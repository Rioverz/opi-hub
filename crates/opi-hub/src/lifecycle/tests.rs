use super::session_logs::{
    LOG_GAP_METHOD, LOG_SEGMENT_METHOD, Limits, SESSION_LOG_FOLD_WINDOW,
    SESSION_LOG_FREE_FLOOR_BYTES, SESSION_LOG_READ_KEYS, lock_until,
};
use super::session_reads::{READ_METHOD, READ_REPEATED_METHOD};
use super::*;
use crate::action_log::tests::entries;
use opi_protocol::DISCOVERY_FILE;
use opi_protocol::{
    RPC_API_VERSION, SESSION_FILE_FORMAT, SessionId, SessionProbe, SinkStopReason, TargetIdentity,
};
use rustls::{ServerConfig, ServerConnection};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread::JoinHandle;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;

fn temporary_dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("opi-hub-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    path
}

#[test]
fn default_endpoint_range_is_frozen() {
    let candidates = EndpointConfig::default().candidates().unwrap();
    assert_eq!(candidates.first().unwrap().port(), 8391);
    assert_eq!(candidates.last().unwrap().port(), 8399);
    assert_eq!(candidates.len(), 9);
    // Port 8400 (IANA registered) never in default scan
    assert!(candidates.iter().all(|candidate| candidate.port() != 8400));
    assert!(
        candidates
            .iter()
            .all(|candidate| candidate.ip().is_loopback())
    );
}

#[test]
fn loopback_endpoints_are_accepted() {
    for endpoint in ["127.0.0.1:8391", "[::1]:8391"] {
        let endpoint = endpoint.parse().unwrap();
        let config = EndpointConfig::exact(endpoint).unwrap();
        assert_eq!(config.candidates().unwrap(), vec![endpoint]);
    }
}

#[test]
fn non_loopback_endpoint_is_rejected() {
    for endpoint in [
        "0.0.0.0:8391",
        "192.0.2.1:8391",
        "[::]:8391",
        "[2001:db8::1]:8391",
    ] {
        let endpoint = endpoint.parse().unwrap();
        assert!(matches!(
            EndpointConfig::exact(endpoint),
            Err(LifecycleError::NonLoopback(found)) if found == endpoint
        ));
    }
}

fn record(endpoint: &str) -> DiscoveryRecord {
    DiscoveryRecord {
        pid: std::process::id(),
        endpoint: endpoint.into(),
        api_version: RPC_API_VERSION.into(),
        started_at_ms: 1_760_000_000_000,
    }
}

// Loopback listener named with scheme, its one client handed to serve
fn stand_in<T: Send + 'static>(
    scheme: &str,
    serve: impl FnOnce(std::net::TcpStream) -> T + Send + 'static,
) -> (String, JoinHandle<T>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("{scheme}://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || serve(listener.accept().unwrap().0));
    (endpoint, server)
}

// Plain WebSocket opi-hub stand-in of an older build, one hub.status
fn plain_status_server(api_version: &'static str) -> (String, JoinHandle<()>) {
    stand_in("ws", move |stream| {
        let mut socket = tungstenite::accept(stream).unwrap();
        let request = socket.read().unwrap();
        assert!(request.to_text().unwrap().contains("\"hub.status\""));
        let reply = serde_json::json!({"jsonrpc": "2.0", "id": 1,
            "result": {"api_version": api_version}});
        socket.send(Message::text(reply.to_string())).unwrap();
        let _ = socket.read();
    })
}

// What a TLS opi-hub stand-in does with one start check
#[derive(Debug, Clone, Copy)]
enum Answer {
    // Reply to hub.status with this api_version
    Status(&'static str),
    // Same with a member this build does not know
    Member(&'static str),
    // Never finish the TLS handshake
    StallTls,
    // Never answer the upgrade
    StallUpgrade,
    // Never reply to hub.status
    StallStatus,
    // Send every byte late, a few at a time
    Trickle,
    // Refuse the upgrade with 403 whatever the header
    Forbidden,
    // Hang up after the TLS handshake, no close_notify
    HangUpAfterTls,
    // Hang up after the upgrade, no close frame
    HangUpAfterUpgrade,
}

// Trickled stand-in write size and gap
const TRICKLE_BYTES: usize = 4;
const TRICKLE_GAP: Duration = Duration::from_millis(400);

// Lock tests: first hold, a wait well past it, one well under the second
const LOCK_HELD: Duration = Duration::from_millis(50);
const LOCK_WAITED: Duration = Duration::from_secs(5);
const LOCK_MISSED: Duration = Duration::from_millis(20);

// Owner key of a run folder as a start writes it, the identity it holds
fn folder_access(run: &PrivateFolder) -> HubIdentity {
    let state_dir = tempfile::tempdir().unwrap();
    let state = PrivateFolder::check(state_dir.path(), FolderKind::State).unwrap();
    HubAccess::write(&state, run).unwrap();
    HubIdentity::load_or_make(&state).unwrap()
}

// Pin and token of the access.key in a run folder
fn key_in(run: &PrivateFolder) -> (Fingerprint, String) {
    let bytes = run.read_entry(ACCESS_KEY_FILE).unwrap().unwrap();
    let record: AccessKeyRecord = serde_json::from_slice(&bytes).unwrap();
    (pin_of_pem(record.cert.as_bytes()).unwrap(), record.token)
}

// TLS 1.3 server setup that presents this identity
fn stand_in_config(identity: &HubIdentity) -> Arc<ServerConfig> {
    Arc::new(crate::rpc::test_hub::server_config(identity).unwrap())
}

// TLS opi-hub stand-in with the key of run, one check answered as told
fn tls_status_server(run: &PrivateFolder, answer: Answer) -> (String, JoinHandle<bool>) {
    let config = stand_in_config(&folder_access(run));
    let (_, token) = key_in(run);
    stand_in("wss", move |stream| {
        serve_check(stream, &config, &token, answer)
    })
}

// Socket that sends a few bytes per gap when trickled
struct StandInSocket {
    socket: std::net::TcpStream,
    trickle: bool,
}

impl Read for StandInSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.read(buf)
    }
}

impl Write for StandInSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.trickle {
            return self.socket.write(buf);
        }
        std::thread::sleep(TRICKLE_GAP);
        let sent = self.socket.write(&buf[..buf.len().min(TRICKLE_BYTES)])?;
        self.socket.flush()?;
        Ok(sent)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

// One start check served as told, whether it sent an Authorization
fn serve_check(
    socket: std::net::TcpStream,
    config: &Arc<ServerConfig>,
    token: &str,
    answer: Answer,
) -> bool {
    let mut socket = StandInSocket {
        socket,
        trickle: matches!(answer, Answer::Trickle),
    };
    if matches!(answer, Answer::StallTls) {
        let _ = io::copy(&mut socket, &mut io::sink());
        return false;
    }
    let mut tls = StreamOwned::new(ServerConnection::new(Arc::clone(config)).unwrap(), socket);
    if matches!(answer, Answer::StallUpgrade) {
        let _ = io::copy(&mut tls, &mut io::sink());
        return false;
    }
    if matches!(answer, Answer::HangUpAfterTls) {
        while tls.conn.is_handshaking() {
            if tls.conn.complete_io(&mut tls.sock).is_err() {
                break;
            }
        }
        return false;
    }
    let bearer = format!("Bearer {token}");
    let mut sent = false;
    #[expect(
        clippy::result_large_err,
        reason = "the upgrade callback type is the library one"
    )]
    let checked = |request: &Request, response: Response| {
        let header = request.headers().get(AUTHORIZATION);
        sent = header.is_some();
        let mut refusal = ErrorResponse::new(None);
        if matches!(answer, Answer::Forbidden) {
            *refusal.status_mut() = StatusCode::FORBIDDEN;
            return Err(refusal);
        }
        if header.is_some_and(|header| header == bearer.as_str()) {
            return Ok(response);
        }
        *refusal.status_mut() = StatusCode::UNAUTHORIZED;
        Err(refusal)
    };
    let Ok(mut socket) = tungstenite::accept_hdr(tls, checked) else {
        return sent;
    };
    if matches!(answer, Answer::HangUpAfterUpgrade) {
        return sent;
    }
    let Ok(request) = socket.read() else {
        return sent;
    };
    assert!(request.to_text().unwrap().contains("\"hub.status\""));
    let mut result = match answer {
        Answer::Status(version) | Answer::Member(version) => {
            serde_json::json!({"api_version": version})
        }
        Answer::Trickle => serde_json::json!({"api_version": RPC_API_VERSION}),
        Answer::StallTls | Answer::StallUpgrade | Answer::StallStatus => {
            while socket.read().is_ok() {}
            return sent;
        }
        // Each returned before the hub.status read
        Answer::Forbidden | Answer::HangUpAfterTls | Answer::HangUpAfterUpgrade => {
            unreachable!("{answer:?}")
        }
    };
    if matches!(answer, Answer::Member(_)) {
        result["from_mars"] = serde_json::json!({"state": "new"});
    }
    let reply = serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": result});
    let _ = socket.send(Message::text(reply.to_string()));
    let _ = socket.read();
    sent
}

// Port run per test (reserved across test processes, checked free)
// GDB tests take 25000 up, RPC 26000 up, opi-client-test 27000 up
fn free_ports(count: u16) -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(28_000);
    crate::test_ports::free_ports(&NEXT, 29_000, count)
}

// Listener kinds a start check meets at a recorded endpoint
#[derive(Debug, Clone, Copy)]
enum Recorded {
    // Reserved test port, nothing listens
    Gone,
    // TLS opi-hub stand-in with another key
    OtherKey,
    // TLS stand-in with this key that refuses the token
    Unauthorized,
    // Program that reads the TLS hello and closes
    ClosesOnHello,
    // Plain WebSocket listener under a wss record
    PlainWebSocket,
    // TLS opi-hub stand-in with this key, answering as told
    Tls(Answer),
}

// Listener of this kind with the key of run in place, its record URL
fn recorded_listener(run: &PrivateFolder, kind: Recorded) -> (String, JoinHandle<bool>) {
    match kind {
        Recorded::Gone => {
            folder_access(run);
            let endpoint = format!("wss://127.0.0.1:{}", free_ports(1));
            (endpoint, std::thread::spawn(|| false))
        }
        Recorded::OtherKey => {
            let other_dir = tempfile::tempdir().unwrap();
            let other = stand_in_config(&folder_access(&run_of(other_dir.path())));
            folder_access(run);
            let (_, token) = key_in(run);
            stand_in("wss", move |stream| {
                serve_check(stream, &other, &token, Answer::Status(RPC_API_VERSION))
            })
        }
        Recorded::Unauthorized => {
            let config = stand_in_config(&folder_access(run));
            stand_in("wss", move |stream| {
                serve_check(
                    stream,
                    &config,
                    "opi_other",
                    Answer::Status(RPC_API_VERSION),
                )
            })
        }
        Recorded::ClosesOnHello => {
            folder_access(run);
            stand_in("wss", |mut stream| {
                let _ = stream.read(&mut [0; 1024]);
                false
            })
        }
        Recorded::PlainWebSocket => {
            folder_access(run);
            stand_in("wss", |stream| {
                // A TLS hello is no upgrade request, so the accept fails
                let _ = tungstenite::accept(stream);
                false
            })
        }
        Recorded::Tls(answer) => tls_status_server(run, answer),
    }
}

// Each listener kind and the outcome the start check gives it
const RECORDED: [Recorded; 8] = [
    Recorded::Gone,
    Recorded::OtherKey,
    Recorded::Unauthorized,
    Recorded::ClosesOnHello,
    Recorded::PlainWebSocket,
    Recorded::Tls(Answer::StallTls),
    Recorded::Tls(Answer::Status("0.1.0")),
    Recorded::Tls(Answer::Status(RPC_API_VERSION)),
];

// Outcome the start check gives a listener kind at url
fn expected_check(kind: Recorded, url: String) -> RecordCheck {
    match kind {
        Recorded::Gone => RecordCheck::NoListener { url },
        Recorded::OtherKey | Recorded::Unauthorized => RecordCheck::NotThisHub { url },
        Recorded::ClosesOnHello | Recorded::PlainWebSocket => {
            RecordCheck::NoSecureConnection { url }
        }
        Recorded::Tls(Answer::Status(RPC_API_VERSION) | Answer::Member(RPC_API_VERSION)) => {
            RecordCheck::Answers { url }
        }
        Recorded::Tls(
            Answer::Status(_)
            | Answer::Member(_)
            | Answer::Forbidden
            | Answer::HangUpAfterTls
            | Answer::HangUpAfterUpgrade,
        ) => RecordCheck::NoUsableReply { url },
        Recorded::Tls(
            Answer::StallTls | Answer::StallUpgrade | Answer::StallStatus | Answer::Trickle,
        ) => RecordCheck::Silent { url },
    }
}

// Bytes of the three files a refused start must keep
fn kept_files(dir: &Path) -> [Vec<u8>; 3] {
    [LOCK_FILE, DISCOVERY_FILE, ACCESS_KEY_FILE].map(|name| fs::read(dir.join(name)).unwrap())
}

// Run folder of a test dir as a hub start checks it
fn run_of(dir: &Path) -> PrivateFolder {
    PrivateFolder::check(dir, FolderKind::Run).unwrap()
}

// Crashed hub files, a lock it no longer holds and its discovery record
fn crashed_hub_files(dir: &Path, endpoint: &str) {
    fs::write(dir.join(LOCK_FILE), b"1").unwrap();
    write_record(dir, endpoint);
}

// Discovery record naming endpoint, alone
fn write_record(dir: &Path, endpoint: &str) {
    fs::write(
        dir.join(DISCOVERY_FILE),
        serde_json::to_vec(&record(endpoint)).unwrap(),
    )
    .unwrap();
}

// Start check bound of the stale tests
const STALE_PIN: Duration =
    STALE_CONNECT_TIMEOUT.saturating_add(STALE_CHECK_TIMEOUT.saturating_mul(3));

// A start over crashed hub files ends inside the pin and takes over
//   return: what its start check found
fn takes_over_inside_the_pin(dir: &Path, case: &str) -> RecordCheck {
    let started = Instant::now();
    let guard = InstanceGuard::acquire(dir).unwrap();
    let took = started.elapsed();
    assert!(took < STALE_PIN, "{case}: {took:?}");
    assert!(!dir.join(DISCOVERY_FILE).exists(), "{case}");
    guard.record_check().clone()
}

#[test]
fn stale_lock_is_recovered_and_discovery_round_trips() {
    let dir = temporary_dir("lifecycle");
    fs::write(dir.join(LOCK_FILE), b"stale").unwrap();
    let mut guard = InstanceGuard::acquire(&dir).unwrap();
    let published = record("ws://127.0.0.1:8391");
    guard.publish(&published).unwrap();
    assert_eq!(read_discovery(&dir).unwrap(), published);
    let fields: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join(DISCOVERY_FILE)).unwrap()).unwrap();
    let mut names: Vec<_> = fields.as_object().unwrap().keys().cloned().collect();
    names.sort();
    assert_eq!(names, ["api_version", "endpoint", "pid", "started_at_ms"]);
    assert!(!dir.join(DISCOVERY_TEMPORARY).exists());
    drop(guard);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn live_instance_is_not_replaced() {
    let dir = temporary_dir("single-instance");
    let mut guard = InstanceGuard::acquire(&dir).unwrap();
    let (endpoint, server) = tls_status_server(&run_of(&dir), Answer::Status(RPC_API_VERSION));
    assert!(endpoint.starts_with("wss://"), "{endpoint}");
    guard.publish(&record(&endpoint)).unwrap();
    assert!(matches!(
        InstanceGuard::acquire(&dir),
        Err(LifecycleError::AlreadyRunning(found)) if found == endpoint
    ));
    server.join().unwrap();
    drop(guard);
    fs::remove_dir_all(dir).unwrap();
}

// Stale: silent listener, incompatible API, or lock without discovery
// Incompatible: another major or minor below 1.0 (within stale timeouts)
#[test]
fn a_lock_whose_endpoint_does_not_answer_hub_status_is_stale() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    for (case, answer) in [None, Some("0.1.0"), Some("1.0.0")].into_iter().enumerate() {
        // Fresh run folder so a child copy of an older lock cannot hold it
        let dir = temporary_dir(&format!("stale-endpoints-{case}"));
        // Lock and discovery file left by crashed hub, its key kept
        let (endpoint, server) = if let Some(version) = answer {
            let (endpoint, server) = tls_status_server(&run_of(&dir), Answer::Status(version));
            (endpoint, Some(server))
        } else {
            folder_access(&run_of(&dir));
            (format!("wss://{}", silent.local_addr().unwrap()), None)
        };
        crashed_hub_files(&dir, &endpoint);
        let found = takes_over_inside_the_pin(&dir, &endpoint);
        let url = endpoint.clone();
        let expected = if answer.is_some() {
            RecordCheck::NoUsableReply { url }
        } else {
            RecordCheck::Silent { url }
        };
        assert_eq!(found, expected, "{endpoint}");
        if let Some(server) = server {
            server.join().unwrap();
        }
        fs::remove_dir_all(dir).unwrap();
    }
    // Lock with no discovery file
    let dir = temporary_dir("stale-endpoints-3");
    fs::write(dir.join(LOCK_FILE), b"1").unwrap();
    let guard = InstanceGuard::acquire(&dir).unwrap();
    assert_eq!(*guard.record_check(), RecordCheck::NotChecked);
    drop(guard);
    fs::remove_dir_all(dir).unwrap();
}

// Check one answer gives no usable reply over crashed hub files
// Start takes over there, under a held lock it is refused
fn no_usable_reply_twice(answer: Answer) {
    let dir = tempfile::tempdir().unwrap();
    let (endpoint, server) = tls_status_server(&run_of(dir.path()), answer);
    crashed_hub_files(dir.path(), &endpoint);
    let found = takes_over_inside_the_pin(dir.path(), &endpoint);
    let url = endpoint.clone();
    assert_eq!(found, RecordCheck::NoUsableReply { url }, "{answer:?}");
    server.join().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let mut holder = InstanceGuard::acquire(dir.path()).unwrap();
    let (endpoint, server) = tls_status_server(&run_of(dir.path()), answer);
    holder.publish(&record(&endpoint)).unwrap();
    let refused = InstanceGuard::acquire(dir.path()).unwrap_err();
    let pid = Some(std::process::id());
    assert!(
        matches!(&refused, LifecycleError::NotAnswering { pid: found } if *found == pid),
        "{answer:?}: {refused:?}"
    );
    server.join().unwrap();
    drop(holder);
}

#[test]
fn a_forbidden_upgrade_is_no_usable_reply_not_another_hub() {
    no_usable_reply_twice(Answer::Forbidden);
}

#[test]
fn a_hang_up_after_tls_is_no_usable_reply_not_silence() {
    no_usable_reply_twice(Answer::HangUpAfterTls);
}

#[test]
fn a_hang_up_after_the_upgrade_is_no_usable_reply_not_silence() {
    no_usable_reply_twice(Answer::HangUpAfterUpgrade);
}

// Thread that holds mutex until released or for hold at most
fn holding(
    mutex: &Arc<std::sync::Mutex<()>>,
    hold: Duration,
) -> (std::sync::mpsc::Sender<()>, JoinHandle<()>) {
    let mutex = Arc::clone(mutex);
    let (release, until) = std::sync::mpsc::channel::<()>();
    let (locked, lock_seen) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let guard = mutex.lock().unwrap();
        locked.send(()).unwrap();
        let _ = until.recv_timeout(hold);
        drop(guard);
    });
    lock_seen.recv().unwrap();
    (release, holder)
}

#[test]
fn a_lock_is_taken_before_its_deadline_and_not_after() {
    let mutex = Arc::new(std::sync::Mutex::new(()));
    let (_release, holder) = holding(&mutex, LOCK_HELD);
    assert!(lock_until(&mutex, Instant::now() + LOCK_WAITED).is_some());
    holder.join().unwrap();
    let (release, holder) = holding(&mutex, LOCK_WAITED);
    assert!(lock_until(&mutex, Instant::now() + LOCK_MISSED).is_none());
    release.send(()).unwrap();
    holder.join().unwrap();
}

#[cfg(unix)]
#[test]
fn a_stale_record_that_cannot_be_removed_refuses_the_start() {
    use std::os::unix::fs::PermissionsExt;
    // Folder modes: owner read and list only, then owner only again
    const READ_ONLY: u32 = 0o500;
    const OWNER_ONLY: u32 = 0o700;
    if nix::unistd::geteuid().is_root() {
        eprintln!("skipped: a_stale_record_that_cannot_be_removed_refuses_the_start: root");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let run = dir.path();
    fs::write(run.join(LOCK_FILE), b"1").unwrap();
    fs::write(run.join(INSTANCE_LOCK_FILE), b"").unwrap();
    write_record(run, "wss://127.0.0.1:1");
    let mode = |bits| fs::set_permissions(run, fs::Permissions::from_mode(bits)).unwrap();
    // Read-only folder: the record cannot be removed
    mode(READ_ONLY);
    let started = InstanceGuard::acquire(run);
    mode(OWNER_ONLY);
    let Err(refused) = started else {
        panic!("a start over a record it cannot remove")
    };
    assert!(
        matches!(&refused, LifecycleError::Io(error)
            if error.kind() == io::ErrorKind::PermissionDenied),
        "{refused:?}"
    );
    assert!(run.join(DISCOVERY_FILE).exists(), "{refused:?}");
}

// Record with the old started_at key does not read, so not checked
// Same record with started_at_ms names the silent listener
#[test]
fn an_old_discovery_record_with_started_at_is_not_checked() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("wss://{}", silent.local_addr().unwrap());
    for old in [false, true] {
        let dir = temporary_dir(&format!("old-record-{old}"));
        folder_access(&run_of(&dir));
        crashed_hub_files(&dir, &endpoint);
        if old {
            let mut fields: serde_json::Value =
                serde_json::from_slice(&fs::read(dir.join(DISCOVERY_FILE)).unwrap()).unwrap();
            let fields_map = fields.as_object_mut().unwrap();
            let started = fields_map.remove("started_at_ms").unwrap();
            fields_map.insert("started_at".into(), started);
            fs::write(dir.join(DISCOVERY_FILE), fields.to_string()).unwrap();
        }
        let found = takes_over_inside_the_pin(&dir, &format!("old {old}"));
        let expected = if old {
            RecordCheck::NotChecked
        } else {
            RecordCheck::Silent {
                url: endpoint.clone(),
            }
        };
        assert_eq!(found, expected, "old {old}");
        fs::remove_dir_all(dir).unwrap();
    }
}

// opi-hub that shows another key is not answering and gets no token
#[test]
fn a_hub_with_another_key_is_not_answering() {
    let dir = temporary_dir("another-key");
    let (endpoint, server) = recorded_listener(&run_of(&dir), Recorded::OtherKey);
    crashed_hub_files(&dir, &endpoint);
    let found = takes_over_inside_the_pin(&dir, "another key");
    assert_eq!(found, RecordCheck::NotThisHub { url: endpoint });
    assert!(!server.join().unwrap(), "the check sent its token");
    fs::remove_dir_all(dir).unwrap();
}

// Plain WebSocket opi-hub on a compatible version is not answering
#[test]
fn a_plain_stand_in_is_not_answering() {
    let dir = temporary_dir("plain-stand-in");
    folder_access(&run_of(&dir));
    let (endpoint, server) = plain_status_server(RPC_API_VERSION);
    crashed_hub_files(&dir, &endpoint);
    let found = takes_over_inside_the_pin(&dir, &endpoint);
    assert_eq!(found, RecordCheck::NotChecked);
    drop(server);
    fs::remove_dir_all(dir).unwrap();
}

// Other program on the port of a crashed hub does not block the start
#[test]
fn a_program_on_a_crashed_hubs_port_does_not_block_the_start() {
    let dir = temporary_dir("program-on-port");
    folder_access(&run_of(&dir));
    let (endpoint, program) = stand_in("wss", |mut stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
        let _ = io::copy(&mut stream, &mut io::sink());
    });
    crashed_hub_files(&dir, &endpoint);
    let found = takes_over_inside_the_pin(&dir, &endpoint);
    assert_eq!(found, RecordCheck::NoSecureConnection { url: endpoint });
    program.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

// Stalls in the handshake, the upgrade and the reply end inside the pin
#[test]
fn the_start_check_ends_inside_its_pin_on_three_stalls() {
    for answer in [Answer::StallTls, Answer::StallUpgrade, Answer::StallStatus] {
        let dir = temporary_dir(&format!("stall-{answer:?}"));
        let (endpoint, server) = tls_status_server(&run_of(&dir), answer);
        crashed_hub_files(&dir, &endpoint);
        let found = takes_over_inside_the_pin(&dir, &format!("{answer:?}"));
        assert_eq!(found, RecordCheck::Silent { url: endpoint }, "{answer:?}");
        server.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

// Stand-in that trickles each reply ends inside the pin
#[test]
fn the_start_check_ends_inside_its_pin_on_a_trickle() {
    let dir = temporary_dir("trickle");
    let (endpoint, server) = tls_status_server(&run_of(&dir), Answer::Trickle);
    crashed_hub_files(&dir, &endpoint);
    let found = takes_over_inside_the_pin(&dir, "trickle");
    assert_eq!(found, RecordCheck::Silent { url: endpoint });
    server.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

// Status check bound far past any thread delay on a loaded PC
const LOADED_STATUS_BOUND: Duration = Duration::from_secs(10);

// A stand-in giving this answer is live inside the loaded bound
fn answers_live(answer: Answer) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let run = run_of(dir.path());
    let (endpoint, server) = tls_status_server(&run, answer);
    let (pin, token) = key_in(&run);
    let live = status_check(&endpoint, pin, &token, LOADED_STATUS_BOUND)
        == RecordCheck::Answers {
            url: endpoint.clone(),
        };
    server.join().unwrap();
    live
}

// opi-hub on another patch of our API version is live
#[test]
fn a_hub_on_a_compatible_api_version_answers_hub_status() {
    assert!(answers_live(Answer::Status("0.3.9")));
}

// Live hub with only api_version and an unknown member still answers
#[test]
fn a_hub_status_reply_with_a_member_this_build_does_not_know_is_live() {
    assert!(answers_live(Answer::Member(RPC_API_VERSION)));
}

// Discovery file with an unknown member still reads
#[test]
fn a_discovery_file_with_a_member_this_build_does_not_know_reads() {
    let dir = temporary_dir("discovery-extra");
    let written = record("ws://127.0.0.1:8391");
    let mut fields = serde_json::to_value(&written).unwrap();
    fields["from_mars"] = 1.into();
    fs::write(dir.join(DISCOVERY_FILE), fields.to_string()).unwrap();
    assert_eq!(read_discovery(&dir).unwrap(), written);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_dropped_guard_removes_the_discovery_and_lock_files() {
    let dir = temporary_dir("shutdown");
    let mut guard = InstanceGuard::acquire(&dir).unwrap();
    guard.publish(&record("ws://127.0.0.1:8391")).unwrap();
    assert!(dir.join(DISCOVERY_FILE).exists() && dir.join(LOCK_FILE).exists());
    drop(guard);
    assert!(!dir.join(DISCOVERY_FILE).exists());
    assert!(!dir.join(LOCK_FILE).exists());
    fs::remove_dir_all(dir).unwrap();
}

// Unremovable stale discovery file stops startup (both files kept)
#[test]
fn an_unremovable_stale_discovery_file_stops_startup() {
    let dir = temporary_dir("unremovable-discovery");
    fs::write(dir.join(LOCK_FILE), b"stale\n").unwrap();
    fs::create_dir(dir.join(DISCOVERY_FILE)).unwrap();
    fs::write(dir.join(DISCOVERY_FILE).join("held"), b"").unwrap();
    let acquired = InstanceGuard::acquire(&dir);
    assert!(acquired.is_err());
    assert_eq!(fs::read(dir.join(LOCK_FILE)).unwrap(), b"stale\n");
    assert!(dir.join(DISCOVERY_FILE).join("held").exists());
    drop(acquired);
    fs::remove_dir_all(dir).unwrap();
}

// Start goes on past an answering opi-hub of a build without OS lock
// Free lock means no hub of this folder runs
#[test]
fn a_free_lock_with_an_answering_record_goes_on() {
    let dir = temporary_dir("earlier-build");
    let (endpoint, server) = tls_status_server(&run_of(&dir), Answer::Status(RPC_API_VERSION));
    fs::write(dir.join(LOCK_FILE), b"1 0\n").unwrap();
    write_record(&dir, &endpoint);
    let guard = InstanceGuard::acquire(&dir).unwrap();
    assert_eq!(
        *guard.record_check(),
        RecordCheck::Answers { url: endpoint }
    );
    assert!(!dir.join(DISCOVERY_FILE).exists());
    assert_eq!(fs::read(dir.join(LOCK_FILE)).unwrap(), guard.mark);
    server.join().unwrap();
    drop(guard);
    fs::remove_dir_all(dir).unwrap();
}

// Free lock: each recorded listener is checked, its record goes
#[test]
fn a_free_lock_checks_each_recorded_listener_and_goes_on() {
    for (case, kind) in RECORDED.into_iter().enumerate() {
        let dir = temporary_dir(&format!("free-sort-{case}"));
        let (endpoint, server) = recorded_listener(&run_of(&dir), kind);
        crashed_hub_files(&dir, &endpoint);
        let found = takes_over_inside_the_pin(&dir, &format!("{kind:?}"));
        assert_eq!(found, expected_check(kind, endpoint), "{kind:?}");
        server.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

// Record with no hub.lock is checked and removed too
#[test]
fn a_record_without_hub_lock_is_checked_and_removed() {
    let dir = temporary_dir("record-only");
    let (endpoint, server) = recorded_listener(&run_of(&dir), Recorded::OtherKey);
    write_record(&dir, &endpoint);
    let found = takes_over_inside_the_pin(&dir, "record only");
    assert_eq!(found, RecordCheck::NotThisHub { url: endpoint });
    assert!(!server.join().unwrap(), "the check sent its token");
    fs::remove_dir_all(dir).unwrap();
}

// Each outcome a start goes on with has its hub log line, none unchecked
#[test]
fn each_record_check_has_its_start_line() {
    let url = "wss://127.0.0.1:8391".to_owned();
    let cases = [
        (
            RecordCheck::Answers { url: url.clone() },
            "is this folder's opi-hub of a build without the OS lock",
        ),
        (RecordCheck::NoListener { url: url.clone() }, "is not there"),
        (
            RecordCheck::NotThisHub { url: url.clone() },
            "is not this folder's opi-hub",
        ),
        (
            RecordCheck::NoSecureConnection { url: url.clone() },
            "did not complete a secure connection",
        ),
        (
            RecordCheck::Silent { url: url.clone() },
            "did not answer in time",
        ),
        (
            RecordCheck::NoUsableReply { url: url.clone() },
            "gave no usable hub.status",
        ),
    ];
    for (check, outcome) in cases {
        assert_eq!(
            check.start_line(),
            Some(format!(
                "opi-hub: the recorded listener at {url} {outcome}; this start goes on"
            ))
        );
    }
    assert_eq!(RecordCheck::NotChecked.start_line(), None);
}

// Hub holding instance lock before publish refuses second hub by name
// First hub files stay its own
#[test]
fn a_second_acquire_refuses_while_the_first_holds_before_it_publishes() {
    let dir = temporary_dir("starting");
    let mut first = InstanceGuard::acquire(&dir).unwrap();
    let refused = InstanceGuard::acquire(&dir).unwrap_err();
    let pid = std::process::id();
    assert!(
        matches!(refused, LifecycleError::NotAnswering { pid: Some(found) } if found == pid),
        "{refused:?}"
    );
    assert!(refused.to_string().contains(&pid.to_string()), "{refused}");
    let published = record("ws://127.0.0.1:8391");
    first.publish(&published).unwrap();
    assert_eq!(fs::read(dir.join(LOCK_FILE)).unwrap(), first.mark);
    assert_eq!(read_discovery(&dir).unwrap(), published);
    assert_eq!(
        Some(fs::read(dir.join(DISCOVERY_FILE)).unwrap()),
        first.published
    );
    drop(first);
    fs::remove_dir_all(dir).unwrap();
}

// Second hub on same state folder refused until first drops
#[test]
fn a_second_state_acquire_is_refused_until_the_first_drops() {
    let dir = temporary_dir("state-lock");
    let first = StateGuard::acquire(&dir).unwrap();
    let refused = StateGuard::acquire(&dir).unwrap_err();
    assert!(
        matches!(&refused, LifecycleError::StateInUse { state_dir, .. } if *state_dir == dir),
        "{refused:?}"
    );
    let pid = std::process::id();
    assert!(
        matches!(&refused, LifecycleError::StateInUse { pid: Some(found), .. } if *found == pid),
        "{refused:?}"
    );
    let text = refused.to_string();
    assert!(text.contains(&dir.display().to_string()), "{text}");
    assert!(text.contains("--data-dir"), "{text}");
    drop(first);
    let again = StateGuard::acquire(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join(STATE_LOCK_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    drop(again);
    fs::remove_dir_all(dir).unwrap();
}

// Child of the state lock test across processes (state folder to take)
const STATE_CHILD: &str = "OPI_HUB_TEST_STATE_LOCK_CHILD";

// A hub refused by another process's state lock names that process's
// pid (not unknown, not its own), and leaves the holder's pid file
#[test]
fn a_state_lock_held_by_another_process_names_that_process() {
    const TEST: &str = "lifecycle::tests::a_state_lock_held_by_another_process_names_that_process";
    const REFUSED: &str = "refused: ";
    if let Some(dir) = std::env::var_os(STATE_CHILD) {
        let refused = StateGuard::acquire(Path::new(&dir)).unwrap_err();
        eprintln!("{REFUSED}{refused}");
        return;
    }
    let dir = temporary_dir("state-other-process");
    let first = StateGuard::acquire(&dir).unwrap();
    let child = opi_spawn::rerun_test(TEST, &[(STATE_CHILD, dir.as_os_str())]).unwrap();
    let child_pid = child.id();
    let output = opi_spawn::wait_rerun(child, crate::test_child::CHILD_BOUND)
        .expect("the test child did not finish");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let line = stderr
        .lines()
        .find_map(|line| line.strip_prefix(REFUSED))
        .unwrap_or_else(|| panic!("{stderr}"));
    let pid = std::process::id();
    assert!(line.contains(&format!("(pid {pid})")), "{line}");
    assert!(!line.contains("pid unknown"), "{line}");
    assert!(!line.contains(&format!("pid {child_pid}")), "{line}");
    let pid_file = dir.join(opi_identity::STATE_PID_FILE);
    assert_eq!(fs::read_to_string(&pid_file).unwrap(), format!("{pid}\n"));
    drop(first);
    assert_eq!(fs::read_to_string(&pid_file).unwrap(), format!("{pid}\n"));
    fs::remove_dir_all(dir).unwrap();
}

// Two run folders sharing one state folder let one hub in
#[test]
fn two_run_folders_with_one_state_folder_let_one_hub_in() {
    let dir = temporary_dir("state-two-runs");
    let state_dir = dir.join("state");
    let first_run = InstanceGuard::acquire(&dir.join("run-1")).unwrap();
    let second_run = InstanceGuard::acquire(&dir.join("run-2")).unwrap();
    let first = StateGuard::acquire(&state_dir).unwrap();
    let refused = StateGuard::acquire(&state_dir).unwrap_err();
    assert!(
        matches!(&refused, LifecycleError::StateInUse { state_dir: found, .. } if *found == state_dir),
        "{refused:?}"
    );
    drop(first);
    drop(second_run);
    drop(first_run);
    fs::remove_dir_all(dir).unwrap();
}

// Held lock: this hub or another program refuses, rest not answering
// No file touched in any case
#[test]
fn a_held_lock_sorts_each_recorded_listener_and_touches_no_file() {
    let dir = temporary_dir("held-sort");
    let mut holder = InstanceGuard::acquire(&dir).unwrap();
    for kind in RECORDED {
        let (endpoint, server) = recorded_listener(&run_of(&dir), kind);
        holder.publish(&record(&endpoint)).unwrap();
        let kept = kept_files(&dir);
        let refused = InstanceGuard::acquire(&dir).unwrap_err();
        let pid = Some(std::process::id());
        match expected_check(kind, endpoint.clone()) {
            RecordCheck::Answers { .. } => assert!(
                matches!(&refused, LifecycleError::AlreadyRunning(found) if *found == endpoint),
                "{kind:?}: {refused:?}"
            ),
            RecordCheck::NotThisHub { .. } | RecordCheck::NoSecureConnection { .. } => assert!(
                matches!(&refused, LifecycleError::NotThisHub { pid: found, run_dir, url }
                    if *found == pid && *run_dir == dir && *url == endpoint),
                "{kind:?}: {refused:?}"
            ),
            RecordCheck::NotChecked
            | RecordCheck::NoListener { .. }
            | RecordCheck::Silent { .. }
            | RecordCheck::NoUsableReply { .. } => assert!(
                matches!(&refused, LifecycleError::NotAnswering { pid: found } if *found == pid),
                "{kind:?}: {refused:?}"
            ),
        }
        assert_eq!(kept_files(&dir), kept, "{kind:?}");
        server.join().unwrap();
    }
    drop(holder);
    fs::remove_dir_all(dir).unwrap();
}

// Other-program refusal names holder pid (or unknown), folder, URL
#[test]
fn the_other_program_text_names_the_pid_the_run_folder_and_the_url() {
    let dir = temporary_dir("other-program-text");
    let mut holder = InstanceGuard::acquire(&dir).unwrap();
    for (lock, pid) in [
        (None, std::process::id().to_string()),
        (Some(b"held 1\n"), "unknown".to_owned()),
    ] {
        let (endpoint, server) = recorded_listener(&run_of(&dir), Recorded::OtherKey);
        holder.publish(&record(&endpoint)).unwrap();
        if let Some(lock) = lock {
            fs::write(dir.join(LOCK_FILE), lock).unwrap();
        }
        let refused = InstanceGuard::acquire(&dir).unwrap_err();
        assert_eq!(
            refused.to_string(),
            format!(
                "an opi-hub (pid {pid}) holds the lock of {}, but the program at {endpoint} does not hold this folder's key. Not starting a second hub and not touching its files.",
                dir.display()
            )
        );
        server.join().unwrap();
    }
    drop(holder);
    fs::remove_dir_all(dir).unwrap();
}

// Silent live hub refused, not taken over (within stale timeouts)
#[test]
fn a_held_lock_whose_endpoint_is_silent_is_not_reclaimed() {
    let dir = temporary_dir("held-silent");
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut holder = InstanceGuard::acquire(&dir).unwrap();
    folder_access(&run_of(&dir));
    holder
        .publish(&record(&format!("wss://{}", silent.local_addr().unwrap())))
        .unwrap();
    let lock = fs::read(dir.join(LOCK_FILE)).unwrap();
    let discovery = fs::read(dir.join(DISCOVERY_FILE)).unwrap();
    let started = Instant::now();
    let refused = InstanceGuard::acquire(&dir).unwrap_err();
    assert!(started.elapsed() < STALE_PIN);
    assert!(
        matches!(refused, LifecycleError::NotAnswering { .. }),
        "{refused:?}"
    );
    assert_eq!(fs::read(dir.join(LOCK_FILE)).unwrap(), lock);
    assert_eq!(fs::read(dir.join(DISCOVERY_FILE)).unwrap(), discovery);
    drop(holder);
    fs::remove_dir_all(dir).unwrap();
}

/// Stale-lock race rounds
///
/// Without exclusion both acquires win every round (rounds vary timing)
const RACE_ROUNDS: usize = 20;

// Two Hubs on a crashed lock: exactly one takes it
// Winner guard kept until both threads join (loser cannot win later)
#[test]
fn two_acquires_on_a_stale_lock_end_with_one_guard() {
    for round in 0..RACE_ROUNDS {
        // Fresh run folder so a child copy of an older lock cannot hold it
        let dir = temporary_dir(&format!("stale-race-{round}"));
        fs::write(dir.join(LOCK_FILE), b"stale").unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let racers: Vec<_> = (0..2)
            .map(|_| {
                let barrier = barrier.clone();
                let dir = dir.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    InstanceGuard::acquire(&dir)
                })
            })
            .collect();
        let results: Vec<_> = racers
            .into_iter()
            .map(|racer| racer.join().unwrap())
            .collect();
        let refusals = results
            .iter()
            .filter(|result| matches!(result, Err(LifecycleError::NotAnswering { .. })))
            .count();
        let guards = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!((guards, refusals), (1, 1), "round {round}: {results:?}");
        drop(results);
        fs::remove_dir_all(dir).unwrap();
    }
}

// hub.lock readable while opi-hub runs (only instance file locked)
#[test]
fn the_lock_file_reads_while_its_guard_holds() {
    let dir = temporary_dir("lock-readable");
    let guard = InstanceGuard::acquire(&dir).unwrap();
    let lock = fs::read(dir.join(LOCK_FILE)).unwrap();
    assert_eq!(lock, guard.mark);
    let text = String::from_utf8(lock).unwrap();
    assert!(
        text.starts_with(&format!("{} ", std::process::id())) && text.ends_with('\n'),
        "{text:?}"
    );
    drop(guard);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hub_directories_follow_the_frozen_paths() {
    let environment = |pairs: &[(&str, &str)]| -> BTreeMap<String, OsString> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), OsString::from(value)))
            .collect()
    };
    let resolve = |pairs: &[(&str, &str)], platform| {
        HubDirectories::resolve(None, &environment(pairs), platform)
    };
    // Windows: POSIX root such as /home/u takes current drive
    let directories = |run_dir: &str, log_dir: &str, state_dir: &str| HubDirectories {
        run_dir: std::path::absolute(run_dir).unwrap(),
        log_dir: std::path::absolute(log_dir).unwrap(),
        state_dir: std::path::absolute(state_dir).unwrap(),
    };
    let windows = resolve(
        &[("LOCALAPPDATA", "C:/Users/u/AppData/Local")],
        HostPlatform::Windows,
    );
    assert_eq!(
        windows.unwrap(),
        directories(
            "C:/Users/u/AppData/Local/OPI/Hub",
            "C:/Users/u/AppData/Local/OPI/Hub/logs",
            "C:/Users/u/AppData/Local/OPI/Hub"
        )
    );
    // --data-dir root holds run folder and kept state
    for platform in [HostPlatform::Windows, HostPlatform::Linux] {
        assert_eq!(
            HubDirectories::resolve(
                Some(Path::new("/d")),
                &environment(&[("XDG_RUNTIME_DIR", "/run/user/1")]),
                platform
            )
            .unwrap(),
            directories("/d", "/d/logs", "/d"),
            "{platform:?}"
        );
    }
    assert_eq!(
        resolve(&[("LOCALAPPDATA", "C:/a")], HostPlatform::Windows)
            .unwrap()
            .discovery_path(),
        std::path::absolute("C:/a/OPI/Hub/endpoint.json").unwrap()
    );
    for (pairs, run_dir, log_dir) in [
        (
            &[("XDG_RUNTIME_DIR", "/run/user/1"), ("HOME", "/home/u")][..],
            "/run/user/1/opi-hub",
            "/home/u/.local/state/opi-hub/logs",
        ),
        (
            &[("HOME", "/home/u")][..],
            "/home/u/.local/state/opi-hub/run",
            "/home/u/.local/state/opi-hub/logs",
        ),
        (
            &[
                ("XDG_RUNTIME_DIR", ""),
                ("XDG_STATE_HOME", "/s"),
                ("HOME", "/home/u"),
            ][..],
            "/s/opi-hub/run",
            "/s/opi-hub/logs",
        ),
        (
            &[("XDG_STATE_HOME", ""), ("HOME", "/home/u")][..],
            "/home/u/.local/state/opi-hub/run",
            "/home/u/.local/state/opi-hub/logs",
        ),
    ] {
        // Kept state is log parent folder, never run folder
        let state_dir = log_dir.strip_suffix("/logs").unwrap();
        assert_eq!(
            resolve(pairs, HostPlatform::Linux).unwrap(),
            directories(run_dir, log_dir, state_dir),
            "{pairs:?}"
        );
    }
    for (pairs, platform) in [
        (&[("LOCALAPPDATA", "")][..], HostPlatform::Windows),
        (
            &[("XDG_RUNTIME_DIR", "/run/user/1"), ("HOME", "")][..],
            HostPlatform::Linux,
        ),
    ] {
        assert!(matches!(
            resolve(pairs, platform),
            Err(LifecycleError::NoUserDirectory(_))
        ));
    }
    for platform in [HostPlatform::Windows, HostPlatform::Linux] {
        let root = HubDirectories::resolve(
            Some(Path::new("relative-root")),
            &environment(&[("LOCALAPPDATA", "C:/a"), ("HOME", "/home/u")]),
            platform,
        )
        .unwrap();
        assert!(root.run_dir.is_absolute() && root.run_dir.ends_with("relative-root"));
        assert_eq!(root.log_dir, root.run_dir.join("logs"));
    }
}

#[test]
fn hub_log_lines_reach_the_file_with_a_time() {
    let dir = temporary_dir("hub-log");
    let log = HubLog::open(&dir.join("logs")).unwrap();
    log.write_line("opi-hub: first");
    log.write_line("opi-hub: second");
    drop(log);
    let written = fs::read_to_string(dir.join("logs").join(LOG_FILE)).unwrap();
    let lines: Vec<_> = written.lines().collect();
    assert_eq!(lines.len(), 2, "{written}");
    for (line, text) in lines.iter().zip(["opi-hub: first", "opi-hub: second"]) {
        let (time, rest) = line.split_once(' ').unwrap();
        assert!(time.parse::<u64>().unwrap() > 0, "{line}");
        assert_eq!(rest, text);
    }
    fs::remove_dir_all(dir).unwrap();
}

const TEST_CAP: u64 = 64;

fn no_warning(line: &str) {
    panic!("unexpected warning: {line}");
}

// Line texts in file (without time)
fn logged(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| line.split_once(' ').unwrap().1.to_owned())
        .collect()
}

// Line 22 bytes (13-digit time, space, line nn, newline), 64 holds 2
#[test]
fn the_hub_log_rolls_over_once_at_the_cap_and_keeps_two_files() {
    let dir = temporary_dir("hub-log-rollover");
    let log = HubLog::open_with(&dir, TEST_CAP, no_warning).unwrap();
    for n in 0..4 {
        log.write_line(&format!("line {n:02}"));
    }
    assert_eq!(logged(&dir.join(ROLLED_LOG_FILE)), ["line 00", "line 01"]);
    for n in 4..6 {
        log.write_line(&format!("line {n:02}"));
    }
    assert!(!log.stopped());
    drop(log);
    assert_eq!(logged(&dir.join(LOG_FILE)), ["line 04", "line 05"]);
    assert_eq!(logged(&dir.join(ROLLED_LOG_FILE)), ["line 02", "line 03"]);
    assert_eq!(entries(&dir), [LOG_FILE, ROLLED_LOG_FILE]);
    for name in [LOG_FILE, ROLLED_LOG_FILE] {
        assert!(
            fs::metadata(dir.join(name)).unwrap().len() <= TEST_CAP,
            "{name}"
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_hub_log_cap_below_the_floor_is_refused_before_any_file_is_made() {
    let dir = temporary_dir("hub-log-floor");
    let logs = dir.join("logs");
    for cap in [0, 4095] {
        assert!(
            matches!(
                HubLog::open_with_cap(&logs, cap),
                Err(LifecycleError::LogCapTooSmall(refused, 4096)) if refused == cap
            ),
            "{cap}"
        );
    }
    assert!(!logs.exists());
    drop(HubLog::open_with_cap(&logs, 4096).unwrap());
    assert_eq!(entries(&logs), [LOG_FILE]);
    fs::remove_dir_all(dir).unwrap();
}

// At floor, line filling file to cap goes in whole, no rollover
// Line: 13-digit time, space, text, newline
#[test]
fn a_hub_log_at_the_floor_keeps_a_line_that_fills_it_whole() {
    let dir = temporary_dir("hub-log-floor-line");
    let logs = dir.join("logs");
    let log = HubLog::open_with_cap(&logs, HUB_LOG_MIN_CAP_BYTES).unwrap();
    let text = "z".repeat(usize::try_from(HUB_LOG_MIN_CAP_BYTES).unwrap() - 15);
    log.write_line(&text);
    drop(log);
    assert_eq!(
        fs::metadata(logs.join(LOG_FILE)).unwrap().len(),
        HUB_LOG_MIN_CAP_BYTES
    );
    assert_eq!(logged(&logs.join(LOG_FILE)), [text]);
    assert_eq!(entries(&logs), [LOG_FILE]);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_hub_log_left_near_the_cap_rolls_over_at_the_first_line_past_it() {
    let dir = temporary_dir("hub-log-left");
    let left = format!("{}\n", "x".repeat(usize::try_from(TEST_CAP).unwrap() - 6));
    fs::write(dir.join(LOG_FILE), &left).unwrap();
    let log = HubLog::open_with(&dir, TEST_CAP, no_warning).unwrap();
    log.write_line("line 00");
    drop(log);
    assert_eq!(fs::read_to_string(dir.join(ROLLED_LOG_FILE)).unwrap(), left);
    assert_eq!(logged(&dir.join(LOG_FILE)), ["line 00"]);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_line_longer_than_the_cap_is_cut_to_fit_it() {
    let dir = temporary_dir("hub-log-long");
    let log = HubLog::open_with(&dir, TEST_CAP, no_warning).unwrap();
    // Two-byte characters (cut must find character boundary)
    log.write_line(&"\u{e9}".repeat(100));
    drop(log);
    let written = fs::read_to_string(dir.join(LOG_FILE)).unwrap();
    assert!(
        written.len() <= usize::try_from(TEST_CAP).unwrap(),
        "{written}"
    );
    assert!(
        written.ends_with("\u{e9}\n") && written.matches('\n').count() == 1,
        "{written}"
    );
    assert_eq!(entries(&dir), [LOG_FILE]);
    fs::remove_dir_all(dir).unwrap();
}

// Line reaching cap goes in, line of exactly cap is not cut
#[test]
fn a_line_that_fills_the_hub_log_exactly_to_the_cap_does_not_roll_it_over() {
    let exact_cap = 3 * 22;
    let dir = temporary_dir("hub-log-exact");
    let log = HubLog::open_with(&dir, exact_cap, no_warning).unwrap();
    for n in 0..3 {
        log.write_line(&format!("line {n:02}"));
    }
    assert_eq!(fs::metadata(dir.join(LOG_FILE)).unwrap().len(), exact_cap);
    assert_eq!(entries(&dir), [LOG_FILE]);
    log.write_line("line 03");
    drop(log);
    assert_eq!(
        logged(&dir.join(ROLLED_LOG_FILE)),
        ["line 00", "line 01", "line 02"]
    );
    assert_eq!(logged(&dir.join(LOG_FILE)), ["line 03"]);
    fs::remove_dir_all(&dir).unwrap();

    let dir = temporary_dir("hub-log-exact-line");
    let log = HubLog::open_with(&dir, exact_cap, no_warning).unwrap();
    let text = "y".repeat(usize::try_from(exact_cap).unwrap() - 15);
    log.write_line(&text);
    drop(log);
    assert_eq!(logged(&dir.join(LOG_FILE)), [text]);
    assert_eq!(fs::metadata(dir.join(LOG_FILE)).unwrap().len(), exact_cap);
    fs::remove_dir_all(dir).unwrap();
}

// Default holds 8 MiB: 8192 lines of 1024 bytes fill hub.log exactly
// Line: 13-digit time, space, 1009 bytes text, newline (next one rolls)
#[test]
fn the_default_hub_log_holds_8_mib_and_rolls_over_once_past_it() {
    let dir = temporary_dir("hub-log-default-cap");
    let log = HubLog::open(&dir).unwrap();
    let text = "d".repeat(1009);
    for _ in 0..8192 {
        log.write_line(&text);
    }
    assert_eq!(entries(&dir), [LOG_FILE]);
    assert_eq!(
        fs::metadata(dir.join(LOG_FILE)).unwrap().len(),
        8 * 1024 * 1024
    );
    log.write_line("past");
    drop(log);
    assert_eq!(entries(&dir), [LOG_FILE, ROLLED_LOG_FILE]);
    assert_eq!(
        fs::metadata(dir.join(ROLLED_LOG_FILE)).unwrap().len(),
        8 * 1024 * 1024
    );
    assert_eq!(logged(&dir.join(LOG_FILE)), ["past"]);
    fs::remove_dir_all(dir).unwrap();
}

// Over-long line rolls earlier lines first (cut line whole in new file)
#[test]
fn an_over_long_line_after_earlier_lines_rolls_them_over_and_is_not_split() {
    let dir = temporary_dir("hub-log-long-after");
    let log = HubLog::open_with(&dir, TEST_CAP, no_warning).unwrap();
    log.write_line("line 00");
    log.write_line(&"\u{e9}".repeat(100));
    drop(log);
    assert_eq!(logged(&dir.join(ROLLED_LOG_FILE)), ["line 00"]);
    let written = fs::read_to_string(dir.join(LOG_FILE)).unwrap();
    assert!(
        written.len() <= usize::try_from(TEST_CAP).unwrap()
            && written.ends_with("\u{e9}\n")
            && written.matches('\n').count() == 1,
        "{written}"
    );
    assert_eq!(entries(&dir), [LOG_FILE, ROLLED_LOG_FILE]);
    fs::remove_dir_all(dir).unwrap();
}

// Rollover replaces old hub.log.1, touches no other log file
#[test]
fn a_rollover_replaces_an_old_hub_log_1_and_touches_no_other_file() {
    let dir = temporary_dir("hub-log-others");
    fs::write(dir.join(ROLLED_LOG_FILE), "old\n").unwrap();
    fs::write(dir.join("hub.log.2"), "older\n").unwrap();
    fs::write(dir.join("notes.txt"), "keep\n").unwrap();
    let log = HubLog::open_with(&dir, TEST_CAP, no_warning).unwrap();
    for n in 0..3 {
        log.write_line(&format!("line {n:02}"));
    }
    assert!(!log.stopped());
    drop(log);
    assert_eq!(logged(&dir.join(ROLLED_LOG_FILE)), ["line 00", "line 01"]);
    assert_eq!(logged(&dir.join(LOG_FILE)), ["line 02"]);
    assert_eq!(
        fs::read_to_string(dir.join("hub.log.2")).unwrap(),
        "older\n"
    );
    assert_eq!(fs::read_to_string(dir.join("notes.txt")).unwrap(), "keep\n");
    assert_eq!(
        entries(&dir),
        [LOG_FILE, ROLLED_LOG_FILE, "hub.log.2", "notes.txt"]
    );
    fs::remove_dir_all(dir).unwrap();
}

// Blocked hub.log.1 (Windows: open without delete sharing)
// Linux: non-empty directory (EISDIR, holds for root too)
#[test]
fn a_rollover_that_cannot_replace_hub_log_1_stops_the_file_sink() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("hub-log-stopped");
    let rolled = dir.join(ROLLED_LOG_FILE);
    #[cfg(windows)]
    let hold = {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(&rolled)
            .unwrap()
    };
    #[cfg(not(windows))]
    fs::create_dir_all(rolled.join("kept")).unwrap();
    let other = dir.join("other");
    fs::write(&other, "x\n").unwrap();
    assert!(
        fs::rename(&other, &rolled).is_err(),
        "nothing blocks the rename"
    );
    fs::remove_file(&other).unwrap();

    let log = HubLog::open_with(&dir, TEST_CAP, record).unwrap();
    for n in 0..3 {
        log.write_line(&format!("line {n:02}"));
    }
    assert!(log.stopped());
    let warnings = WARNINGS.lock().unwrap().clone();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains("cannot roll hub.log over to hub.log.1"),
        "{warnings:?}"
    );
    let kept = fs::read(dir.join(LOG_FILE)).unwrap();
    assert_eq!(logged(&dir.join(LOG_FILE)), ["line 00", "line 01"]);
    log.write_line("line 03");
    assert_eq!(fs::read(dir.join(LOG_FILE)).unwrap(), kept);
    assert_eq!(WARNINGS.lock().unwrap().len(), 1);
    assert_eq!(entries(&dir), [LOG_FILE, ROLLED_LOG_FILE]);
    drop(log);
    #[cfg(windows)]
    drop(hold);
    fs::remove_dir_all(dir).unwrap();
}

// Read-only handle (Windows access denied, Linux bad file descriptor)
fn read_only(path: &Path) -> File {
    OpenOptions::new().read(true).open(path).unwrap()
}

// Line of 22 bytes, floor cap keeps failed bytes far below rollover
// Rollover would open a fresh writable hub.log
#[test]
fn a_failed_hub_log_write_is_reported_once_and_does_not_stop_the_log() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("hub-log-write-failed");
    let path = dir.join(LOG_FILE);
    let log = HubLog::open_with(&dir, HUB_LOG_MIN_CAP_BYTES, record).unwrap();
    log.write_line("line 00");
    let error = read_only(&path).write_all(b"x").unwrap_err().to_string();
    log.sink.lock().unwrap().file = Some(read_only(&path));
    for n in 1..5u64 {
        log.write_line(&format!("line {n:02}"));
        assert!(!log.stopped(), "line {n:02}");
        assert_eq!(log.sink.lock().unwrap().size, 22 * (n + 1));
    }
    let warnings = WARNINGS.lock().unwrap().clone();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains("cannot write to hub.log"),
        "{warnings:?}"
    );
    assert!(warnings[0].contains(&error), "{error}: {warnings:?}");
    assert_eq!(logged(&path), ["line 00"]);
    drop(log);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_hub_log_write_that_succeeds_after_failures_rearms_the_report() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("hub-log-write-rearmed");
    let path = dir.join(LOG_FILE);
    let log = HubLog::open_with(&dir, HUB_LOG_MIN_CAP_BYTES, record).unwrap();
    log.sink.lock().unwrap().file = Some(read_only(&path));
    log.write_line("line 00");
    log.write_line("line 01");
    assert_eq!(WARNINGS.lock().unwrap().len(), 1);
    log.sink.lock().unwrap().file = Some(open_log_file(&path).unwrap());
    log.write_line("line 02");
    assert_eq!(
        WARNINGS.lock().unwrap().len(),
        1,
        "a recovery is not reported"
    );
    log.sink.lock().unwrap().file = Some(read_only(&path));
    log.write_line("line 03");
    log.write_line("line 04");
    let warnings = WARNINGS.lock().unwrap().clone();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(
        warnings
            .iter()
            .all(|warning| warning.contains("cannot write to hub.log")),
        "{warnings:?}"
    );
    assert_eq!(logged(&path), ["line 02"]);
    drop(log);
    fs::remove_dir_all(dir).unwrap();
}

// POSIX modes only (Windows files take profile ACL, opi-hub sets none)
#[test]
fn discovery_lock_and_log_are_user_only() {
    let dir = temporary_dir("user-only");
    let run_dir = dir.join("run");
    let mut guard = InstanceGuard::acquire(&run_dir).unwrap();
    guard.publish(&record("ws://127.0.0.1:8391")).unwrap();
    let log = HubLog::open(&dir.join("logs")).unwrap();
    log.write_line("opi-hub: line");
    let made = [
        (run_dir.clone(), 0o700),
        (dir.join("logs"), 0o700),
        (run_dir.join(LOCK_FILE), 0o600),
        (run_dir.join(DISCOVERY_FILE), 0o600),
        (dir.join("logs").join(LOG_FILE), 0o600),
    ];
    for (path, _mode) in &made {
        assert!(path.exists(), "{}", path.display());
    }
    #[cfg(unix)]
    for (path, mode) in &made {
        use std::os::unix::fs::PermissionsExt;
        let found = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(found, *mode, "{}", path.display());
    }
    drop(log);
    drop(guard);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn endpoint_precedence_and_same_level_conflicts_are_frozen() {
    let resolved = EndpointSources {
        cli_port: Some(9000),
        env_endpoint: Some("127.0.0.1:9001".parse().unwrap()),
        discovery_endpoint: Some("127.0.0.1:9002".parse().unwrap()),
        ..EndpointSources::default()
    }
    .resolve()
    .unwrap();
    assert_eq!(resolved.endpoint.unwrap().port(), 9000);
    assert!(matches!(
        EndpointSources {
            cli_endpoint: Some("127.0.0.1:9000".parse().unwrap()),
            cli_port: Some(9001),
            ..EndpointSources::default()
        }
        .resolve(),
        Err(LifecycleError::EndpointConflict("CLI"))
    ));
}

// Panicking print (eprintln on closed stderr) contained, next one logs
#[test]
fn a_panicking_stderr_print_does_not_stop_the_log_line() {
    let dir = temporary_dir("hub-log-panicking-print");
    let logs = dir.join("logs");
    let log = HubLog::open(&logs).unwrap();
    print_without_panic(|_| panic!("stderr is closed"), "lost");
    print_without_panic(|line| log.write_line(line), "kept");
    drop(log);
    assert_eq!(logged(&logs.join(LOG_FILE)), ["kept"]);
    fs::remove_dir_all(dir).unwrap();
}

// Session Log Files (test-picked event times, file named by first line)
const NOW_MS: u64 = 2_000_000_000_000;
// Guard test size unit
// Half-unit slack per decision (above dir length 4096 and live lines)
const UNIT: u64 = 10_000;
const ROOMY: u64 = 1_000 * UNIT;
// Free-space floor of the guard tests
const GUARD_FLOOR: u64 = 10 * UNIT;

fn session_limits(segment_bytes: u64) -> Limits {
    Limits {
        segment_bytes,
        budget: u64::MAX,
        free_floor: SESSION_LOG_FREE_FLOOR_BYTES,
        fold_window: SESSION_LOG_FOLD_WINDOW,
        read_keys: SESSION_LOG_READ_KEYS,
    }
}

const PLENTY_OF_SPACE: fn(&Path) -> io::Result<u64> = |_| Ok(u64::MAX);

const NO_SPACE: fn(&Path) -> io::Result<u64> = |_| Ok(0);

// Frozen clock (no fold window ends unless test moves it)
fn frozen() -> Instant {
    static AT: OnceLock<Instant> = OnceLock::new();
    *AT.get_or_init(Instant::now)
}

fn open_logs(dir: &Path, limits: Limits, warn: fn(&str)) -> SessionLogs {
    SessionLogs::open_with(dir, limits, warn, PLENTY_OF_SPACE, frozen)
}

fn session_file(start: u64, session: SessionId) -> String {
    format!("{start}-{session}.jsonl")
}

fn segment_file(start: u64, session: SessionId, segment: u64) -> String {
    format!("{start}-{session}.jsonl.{segment}")
}

// JSON object of exactly len bytes (at least 21)
fn json_line(n: usize, len: usize) -> String {
    let line = format!("{{\"n\":\"{n:04}\",\"pad\":\"{}\"}}", "x".repeat(len - 21));
    assert_eq!(line.len(), len);
    line
}

// Lines of file (each checked to parse as JSON)
fn json_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(checked_json)
        .collect()
}

// Line checked to parse as JSON
fn checked_json(line: &str) -> String {
    serde_json::from_str::<serde_json::Value>(line)
        .unwrap_or_else(|error| panic!("{error}: {line}"));
    line.to_owned()
}

// Segment header (checked) and following lines
fn segment(path: &Path) -> (serde_json::Value, Vec<String>) {
    let mut lines = json_lines(path);
    assert!(!lines.is_empty(), "no header: {}", path.display());
    let header: serde_json::Value = serde_json::from_str(&lines.remove(0)).unwrap();
    assert_eq!(header["method"], LOG_SEGMENT_METHOD, "{}", path.display());
    (header["params"].clone(), lines)
}

fn body(path: &Path) -> Vec<String> {
    segment(path).1
}

// Segment lines after header, whole lines only (torn last left out)
//   return: None when file missing, empty or header has no newline
fn written_body(path: &Path) -> Option<Vec<String>> {
    let text = fs::read_to_string(path).ok()?;
    let whole = &text[..=text.rfind('\n')?];
    let mut lines = whole.lines();
    let header: serde_json::Value = serde_json::from_str(lines.next()?).unwrap();
    assert_eq!(header["method"], LOG_SEGMENT_METHOD, "{}", path.display());
    Some(lines.map(checked_json).collect())
}

// Session segments oldest first (.jsonl.1, .jsonl.2, ..., then .jsonl)
fn segments(sessions: &Path, start: u64, session: SessionId) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for n in 1.. {
        let path = sessions.join(segment_file(start, session, n));
        if !path.exists() {
            break;
        }
        found.push(path);
    }
    found.push(sessions.join(session_file(start, session)));
    found
}

// Earlier run file of len bytes
fn plant(path: &Path, len: u64) {
    File::create(path).unwrap().set_len(len).unwrap();
}

// Total file bytes under path
fn bytes_under(path: &Path) -> u64 {
    let Ok(listed) = fs::read_dir(path) else {
        return 0;
    };
    listed
        .map(|entry| {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                bytes_under(&entry.path())
            } else {
                meta.len()
            }
        })
        .sum()
}

// Free space on a disk of capacity bytes holding the files of dir
fn free_on(capacity: &AtomicU64, dir: &Path) -> u64 {
    capacity
        .load(Ordering::SeqCst)
        .saturating_sub(bytes_under(dir))
}

// Set capacity so free bytes are free (with current files)
fn set_free(capacity: &AtomicU64, dir: &Path, free: u64) {
    capacity.store(bytes_under(dir) + free, Ordering::SeqCst);
}

// File held open without delete sharing (blocks delete and rename)
// Linux: non-empty directory (EISDIR, ENOTEMPTY, holds for root too)
#[cfg(windows)]
fn hold_without_delete_sharing(path: &Path) -> File {
    use std::os::windows::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(path)
        .unwrap()
}

fn session_warning(warnings: &[String], what: &str, name: &str) {
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with("session log: "), "{warnings:?}");
    assert!(warnings[0].contains(what), "{what}: {warnings:?}");
    assert!(warnings[0].contains(name), "{name}: {warnings:?}");
}

// Count of warnings containing what
fn warned(warnings: &[String], what: &str) -> usize {
    warnings.iter().filter(|line| line.contains(what)).count()
}

// Append line as event fold passes unchanged
fn put(logs: &SessionLogs, session: SessionId, event_seq: u64, time_ms: u64, line: &str) {
    logs.append(session, event_seq, time_ms, line, &LineKind::Other, true);
}

fn session_json(session: SessionId) -> serde_json::Value {
    serde_json::to_value(session).unwrap()
}

#[test]
fn each_session_writes_its_own_file_named_by_its_first_event() {
    // Append takes event seq, kind and values flag (file starts with header)
    let dir = temporary_dir("session-logs-own-files");
    let logs = open_logs(&dir, session_limits(UNIT), no_warning);
    let sessions = dir.join("sessions");
    assert!(!sessions.exists(), "nothing is made before the first line");
    let (a, b) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
    );
    put(&logs, a, 1, NOW_MS, &json_line(0, 30));
    put(&logs, b, 1, NOW_MS + 5, &json_line(1, 30));
    put(&logs, a, 2, NOW_MS + 9, &json_line(2, 30));
    logs.close(a);
    put(&logs, b, 2, NOW_MS + 12, &json_line(3, 30));
    logs.close(b);
    assert_eq!(logs.stopped(), None);
    drop(logs);
    let (a_name, b_name) = (session_file(NOW_MS, a), session_file(NOW_MS + 5, b));
    assert_eq!(a_name, format!("{NOW_MS}-sess-{:032x}.jsonl", 0xa1));
    assert_eq!(entries(&sessions), [a_name.clone(), b_name.clone()]);
    for (name, session, lines) in [
        (&a_name, a, [json_line(0, 30), json_line(2, 30)]),
        (&b_name, b, [json_line(1, 30), json_line(3, 30)]),
    ] {
        let (header, body) = segment(&sessions.join(name));
        assert_eq!(header["session_id"], session_json(session), "{name}");
        assert_eq!(header["first_event_seq"], 1, "{name}");
        assert_eq!(body, lines, "{name}");
    }
    #[cfg(unix)]
    for (path, mode) in [
        (sessions.clone(), 0o700),
        (sessions.join(&a_name), 0o600),
        (sessions.join(&b_name), 0o600),
    ] {
        use std::os::unix::fs::PermissionsExt;
        let found = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(found, mode, "{}", path.display());
    }
    fs::remove_dir_all(dir).unwrap();
}

// Busy ST-LINK session target and probe (from its state change)
fn busy_target() -> TargetIdentity {
    serde_json::from_value(serde_json::json!({
        "identity_confidence": "resolved", "probe_rs_target": "STM32F072RB",
        "provenance": "builtin", "transport": "swd"
    }))
    .unwrap()
}

fn busy_probe() -> SessionProbe {
    let changed = BUSY_CUT
        .lines()
        .map(|text| serde_json::from_str::<serde_json::Value>(text).unwrap())
        .find(|line| !line["params"]["status"]["probe"].is_null())
        .unwrap();
    serde_json::from_value(changed["params"]["status"]["probe"].clone()).unwrap()
}

// Lines 60 bytes, 1000-byte segment holds header and some lines
// Header grows once state change names target and probe
#[test]
fn a_session_past_its_segment_size_rolls_into_numbered_segments_and_deletes_nothing() {
    const SEGMENT: u64 = 1_000;
    const STATE_SEQ: u64 = 21;
    let dir = temporary_dir("session-logs-segments");
    let logs = open_logs(&dir, session_limits(SEGMENT), no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut sent: Vec<(u64, String)> = Vec::new();
    for seq in 1..=40_u64 {
        let line = json_line(usize::try_from(seq).unwrap(), 60);
        if seq == STATE_SEQ {
            let kind = LineKind::State {
                target: Some(Box::new(busy_target())),
                probe: Some(Box::new(busy_probe())),
            };
            logs.append(a, seq, NOW_MS + seq, &line, &kind, true);
        } else {
            put(&logs, a, seq, NOW_MS + seq, &line);
        }
        sent.push((seq, line));
    }
    // Line longer than segment gets own segment, whole
    let long = json_line(41, 1_500);
    put(&logs, a, 41, NOW_MS + 41, &long);
    sent.push((41, long.clone()));
    put(&logs, a, 42, NOW_MS + 42, &json_line(42, 60));
    sent.push((42, json_line(42, 60)));
    assert_eq!(logs.stopped(), None);
    drop(logs);

    let sessions = dir.join("sessions");
    let found = segments(&sessions, NOW_MS + 1, a);
    assert!(found.len() >= 4, ".1, .2, .3 and the current: {found:?}");
    let mut names: Vec<String> = found
        .iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(entries(&sessions), names, "nothing else, nothing deleted");
    let mut written = Vec::new();
    for path in &found {
        let (header, lines) = segment(path);
        assert!(!lines.is_empty(), "an empty segment: {}", path.display());
        let (first_seq, _) = sent[written.len()];
        assert_eq!(header["session_id"], session_json(a), "{}", path.display());
        assert_eq!(header["first_event_seq"], first_seq, "{}", path.display());
        assert_eq!(header["values"], true, "{}", path.display());
        if first_seq > STATE_SEQ {
            assert_eq!(
                header["target"],
                serde_json::to_value(busy_target()).unwrap()
            );
            assert_eq!(header["probe"], serde_json::to_value(busy_probe()).unwrap());
        } else {
            assert_eq!(header["target"], serde_json::Value::Null);
            assert_eq!(header["probe"], serde_json::Value::Null);
        }
        let len = fs::metadata(path).unwrap().len();
        assert!(
            len <= SEGMENT || lines == [long.clone()],
            "{} is {len} bytes",
            path.display()
        );
        written.extend(lines);
    }
    let expected: Vec<String> = sent.into_iter().map(|(_, line)| line).collect();
    assert_eq!(written, expected);
    fs::remove_dir_all(dir).unwrap();
}

// Folder size above 100 MiB
const PAST_THE_OLD_CEILING_BYTES: u64 = 101 * 1024 * 1024;

#[test]
fn eleven_live_sessions_and_a_folder_past_100_mib_stop_nothing() {
    // Busy ST-LINK field case (eleven live sessions, folder past 100 MiB)
    let dir = temporary_dir("session-logs-no-ceiling");
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    plant(&dir.join("filler.bin"), PAST_THE_OLD_CEILING_BYTES);
    let earlier = session_file(0, SessionId::from_be_bytes(0x01_u128.to_be_bytes()));
    plant(&sessions.join(&earlier), UNIT);
    let logs = open_logs(&dir, session_limits(ROOMY), no_warning);
    let live: Vec<SessionId> = (0..11_u128)
        .map(|n| SessionId::from_be_bytes((0x100 + n).to_be_bytes()))
        .collect();
    for round in 0..3_u64 {
        for (k, &session) in (0_u64..).zip(&live) {
            let text = json_line(usize::try_from(round * 100 + k).unwrap(), 30);
            put(&logs, session, round + 1, NOW_MS + round * 100 + k, &text);
        }
    }
    assert_eq!(logs.stopped(), None);
    drop(logs);
    for (k, &session) in (0_u64..).zip(&live) {
        let lines = body(&sessions.join(session_file(NOW_MS + k, session)));
        assert_eq!(lines.len(), 3, "{session}");
    }
    assert!(sessions.join(&earlier).exists());
    assert_eq!(
        fs::metadata(dir.join("filler.bin")).unwrap().len(),
        PAST_THE_OLD_CEILING_BYTES
    );
    fs::remove_dir_all(dir).unwrap();
}

// Floor 10 units, old c1 .1 .2 current, c2 current, note, 1 unit each
// Free space starts below floor by step delete plus 0.5
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one disk walked through every guard step in order: the warning, each deletion, the floor met"
)]
fn below_the_floor_the_guard_warns_once_and_deletes_the_oldest_rolled_then_closed_segments() {
    static CAPACITY: AtomicU64 = AtomicU64::new(u64::MAX);
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let free_space: fn(&Path) -> io::Result<u64> = |dir| Ok(free_on(&CAPACITY, dir));
    let dir = temporary_dir("session-logs-guard");
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let (c1, c2) = (
        SessionId::from_be_bytes(0xc1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xc2_u128.to_be_bytes()),
    );
    let c1_rolled = [segment_file(1_000, c1, 1), segment_file(1_000, c1, 2)];
    let c1_current = session_file(1_000, c1);
    let c2_current = session_file(2_000, c2);
    for name in [&c1_rolled[0], &c1_rolled[1], &c1_current, &c2_current] {
        plant(&sessions.join(name), UNIT);
    }
    plant(&sessions.join("notes.txt"), UNIT);
    let limits = Limits {
        segment_bytes: 400,
        free_floor: GUARD_FLOOR,
        ..session_limits(ROOMY)
    };
    let logs = SessionLogs::open_with(&dir, limits, record, free_space, frozen);
    let (l, n, m, o) = (
        SessionId::from_be_bytes(0x11_u128.to_be_bytes()),
        SessionId::from_be_bytes(0x22_u128.to_be_bytes()),
        SessionId::from_be_bytes(0x33_u128.to_be_bytes()),
        SessionId::from_be_bytes(0x44_u128.to_be_bytes()),
    );
    let names = |extra: &[&String]| {
        let mut names: Vec<String> = extra.iter().map(|name| (*name).clone()).collect();
        names.sort();
        names
    };

    // Room: live session l rolls once, nothing deleted
    let mut seq = 0;
    while !sessions.join(segment_file(NOW_MS, l, 1)).exists() {
        seq += 1;
        assert!(seq < 20, "l never rolled");
        put(&logs, l, seq, NOW_MS + seq - 1, &json_line(0, 60));
    }
    assert!(WARNINGS.lock().unwrap().is_empty());
    let (l_rolled, l_current) = (segment_file(NOW_MS, l, 1), session_file(NOW_MS, l));
    let note = "notes.txt".to_owned();

    // 1.5 below: c1 rolled segments deleted, current file kept
    set_free(&CAPACITY, &dir, GUARD_FLOOR - 3 * UNIT / 2);
    put(&logs, n, 1, NOW_MS + 100, &json_line(1, 60));
    let n_current = session_file(NOW_MS + 100, n);
    assert_eq!(
        entries(&sessions),
        names(&[
            &c1_current,
            &c2_current,
            &l_rolled,
            &l_current,
            &n_current,
            &note
        ])
    );
    // 0.5 below: c1 current file deleted before c2
    set_free(&CAPACITY, &dir, GUARD_FLOOR - UNIT / 2);
    put(&logs, m, 1, NOW_MS + 200, &json_line(2, 60));
    let m_current = session_file(NOW_MS + 200, m);
    assert_eq!(
        entries(&sessions),
        names(&[
            &c2_current,
            &l_rolled,
            &l_current,
            &n_current,
            &m_current,
            &note
        ])
    );
    // No room: c2 file and l rolled segment deleted
    // Live current segments and note kept, files keep writing
    CAPACITY.store(0, Ordering::SeqCst);
    put(&logs, o, 1, NOW_MS + 300, &json_line(3, 60));
    put(&logs, o, 2, NOW_MS + 301, &json_line(4, 60));
    put(&logs, n, 2, NOW_MS + 302, &json_line(5, 60));
    let o_current = session_file(NOW_MS + 300, o);
    assert_eq!(
        entries(&sessions),
        names(&[&l_current, &n_current, &m_current, &o_current, &note])
    );
    assert_eq!(
        body(&sessions.join(&o_current)),
        [json_line(3, 60), json_line(4, 60)]
    );
    assert_eq!(
        body(&sessions.join(&n_current)),
        [json_line(1, 60), json_line(5, 60)]
    );
    assert_eq!(logs.stopped(), None);
    {
        let warnings = WARNINGS.lock().unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with("session log: "), "{warnings:?}");
        assert_eq!(warned(&warnings, "below the"), 1, "{warnings:?}");
    }

    // Back at floor, then low again: second warning
    CAPACITY.store(u64::MAX, Ordering::SeqCst);
    put(
        &logs,
        SessionId::from_be_bytes(0x55_u128.to_be_bytes()),
        1,
        NOW_MS + 400,
        &json_line(6, 60),
    );
    CAPACITY.store(0, Ordering::SeqCst);
    put(
        &logs,
        SessionId::from_be_bytes(0x66_u128.to_be_bytes()),
        1,
        NOW_MS + 500,
        &json_line(7, 60),
    );
    assert_eq!(warned(&WARNINGS.lock().unwrap(), "below the"), 2);
    assert_eq!(logs.stopped(), None);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// One unit below the floor, one rolled segment deleted meets it
// The guard stops there, so the newer segment stays
#[test]
fn a_deletion_that_brings_free_space_to_the_floor_is_the_last() {
    static CAPACITY: AtomicU64 = AtomicU64::new(u64::MAX);
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let free_space: fn(&Path) -> io::Result<u64> = |dir| Ok(free_on(&CAPACITY, dir));
    let dir = temporary_dir("session-logs-guard-floor");
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let earlier = SessionId::from_be_bytes(0xc1_u128.to_be_bytes());
    let rolled = [
        segment_file(1_000, earlier, 1),
        segment_file(1_000, earlier, 2),
    ];
    for name in &rolled {
        plant(&sessions.join(name), UNIT);
    }
    let limits = Limits {
        segment_bytes: 400,
        free_floor: GUARD_FLOOR,
        ..session_limits(ROOMY)
    };
    let logs = SessionLogs::open_with(&dir, limits, record, free_space, frozen);
    set_free(&CAPACITY, &dir, GUARD_FLOOR - UNIT);
    let new = SessionId::from_be_bytes(0x11_u128.to_be_bytes());
    put(&logs, new, 1, NOW_MS, &json_line(0, 60));
    let mut kept = vec![rolled[1].clone(), session_file(NOW_MS, new)];
    kept.sort();
    assert_eq!(entries(&sessions), kept);
    assert_eq!(warned(&WARNINGS.lock().unwrap(), "below the"), 1);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Budget guard: units of UNIT, free space plenty (floor never met)
// Earlier run p .1, .2 and closed current at 1000, q closed at 2000
#[test]
fn past_the_budget_the_guard_deletes_the_oldest_completed_files_until_at_the_budget() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("session-logs-budget");
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let (closed_one, closed_two) = (
        SessionId::from_be_bytes(0xc1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xc2_u128.to_be_bytes()),
    );
    let planted = [
        segment_file(1_000, closed_one, 1),
        segment_file(1_000, closed_one, 2),
        session_file(1_000, closed_one),
        session_file(2_000, closed_two),
    ];
    for name in &planted {
        plant(&sessions.join(name), UNIT);
    }
    let limits = Limits {
        budget: 3 * UNIT + UNIT / 2,
        ..session_limits(ROOMY)
    };
    let logs = open_logs(&dir, limits, record);
    let (first, second, third) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xc3_u128.to_be_bytes()),
    );
    let names = |kept: &[String], live: &[String]| {
        let mut names: Vec<String> = kept.iter().chain(live).cloned().collect();
        names.sort();
        names
    };
    let live = [
        session_file(NOW_MS, first),
        session_file(NOW_MS + 1, second),
        session_file(NOW_MS + 2, third),
    ];

    // 4 over 3.5: oldest rolled segment only
    put(&logs, first, 1, NOW_MS, &json_line(0, 30));
    assert_eq!(entries(&sessions), names(&planted[1..], &live[..1]));
    // Total exactly at budget: nothing deleted
    let a_len = fs::metadata(sessions.join(&live[0])).unwrap().len();
    logs.set_sizes(SessionSizes {
        segment_bytes: ROOMY,
        budget: 3 * UNIT + a_len,
    });
    put(&logs, second, 1, NOW_MS + 1, &json_line(1, 30));
    assert_eq!(entries(&sessions), names(&planted[1..], &live[..2]));
    // One byte over: next oldest only
    let b_len = fs::metadata(sessions.join(&live[1])).unwrap().len();
    logs.set_sizes(SessionSizes {
        segment_bytes: ROOMY,
        budget: 3 * UNIT + a_len + b_len - 1,
    });
    put(&logs, third, 1, NOW_MS + 2, &json_line(2, 30));
    assert_eq!(entries(&sessions), names(&planted[2..], &live));
    assert_eq!(body(&sessions.join(&live[0])), [json_line(0, 30)]);
    assert!(WARNINGS.lock().unwrap().is_empty());
    assert_eq!(logs.stopped(), None);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Closed 2 under budget 3 alone, live 1.5 takes it over
#[test]
fn a_live_session_file_counts_in_the_budget_total() {
    let dir = temporary_dir("session-logs-budget-live");
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let closed = [
        session_file(1_000, SessionId::from_be_bytes(0xc1_u128.to_be_bytes())),
        session_file(2_000, SessionId::from_be_bytes(0xc2_u128.to_be_bytes())),
    ];
    for name in &closed {
        plant(&sessions.join(name), UNIT);
    }
    let limits = Limits {
        budget: 3 * UNIT,
        ..session_limits(ROOMY)
    };
    let logs = open_logs(&dir, limits, no_warning);
    let (a, b) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
    );
    let big = json_line(0, usize::try_from(3 * UNIT / 2).unwrap());
    put(&logs, a, 1, NOW_MS, &big);
    put(&logs, b, 1, NOW_MS + 1, &json_line(1, 30));
    let mut names = vec![
        closed[1].clone(),
        session_file(NOW_MS, a),
        session_file(NOW_MS + 1, b),
    ];
    names.sort();
    assert_eq!(entries(&sessions), names);
    assert_eq!(body(&sessions.join(session_file(NOW_MS, a))), [big]);
    assert_eq!(logs.stopped(), None);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Budget 1.5: a and b closed this run (1 each), then c created
#[test]
fn a_session_closed_this_run_is_deleted_before_a_newer_one() {
    let dir = temporary_dir("session-logs-budget-closed");
    let sessions = dir.join("sessions");
    let limits = Limits {
        budget: 3 * UNIT / 2,
        ..session_limits(ROOMY)
    };
    let logs = open_logs(&dir, limits, no_warning);
    let (a, b, c) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xc3_u128.to_be_bytes()),
    );
    let unit_line = |n| json_line(n, usize::try_from(UNIT).unwrap());
    put(&logs, a, 1, NOW_MS, &unit_line(0));
    logs.close(a);
    put(&logs, b, 1, NOW_MS + 100, &unit_line(1));
    logs.close(b);
    assert_eq!(
        entries(&sessions),
        [session_file(NOW_MS, a), session_file(NOW_MS + 100, b)]
    );
    put(&logs, c, 1, NOW_MS + 200, &json_line(2, 30));
    assert_eq!(
        entries(&sessions),
        [session_file(NOW_MS + 100, b), session_file(NOW_MS + 200, c)]
    );
    assert_eq!(logs.stopped(), None);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn under_the_budget_and_below_the_floor_the_floor_guard_deletes() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("session-logs-budget-floor");
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    plant(
        &sessions.join(session_file(
            1_000,
            SessionId::from_be_bytes(0xc1_u128.to_be_bytes()),
        )),
        UNIT,
    );
    let limits = Limits {
        budget: ROOMY,
        ..session_limits(ROOMY)
    };
    let logs = SessionLogs::open_with(&dir, limits, record, NO_SPACE, frozen);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    put(&logs, a, 1, NOW_MS, &json_line(0, 30));
    assert_eq!(entries(&sessions), [session_file(NOW_MS, a)]);
    session_warning(&WARNINGS.lock().unwrap(), "below the", "");
    assert_eq!(logs.stopped(), None);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Budget 2: note of 10 never counted, live a grows to 3 alone
#[test]
fn a_live_file_over_the_budget_is_kept_and_written_and_unparsed_names_are_not_counted() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("session-logs-budget-live-alone");
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let note = "notes.txt".to_owned();
    plant(&sessions.join(&note), 10 * UNIT);
    let limits = Limits {
        budget: 2 * UNIT,
        ..session_limits(ROOMY)
    };
    let logs = open_logs(&dir, limits, record);
    let (a, b, c) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xc3_u128.to_be_bytes()),
    );
    put(&logs, a, 1, NOW_MS, &json_line(0, 30));
    assert!(WARNINGS.lock().unwrap().is_empty());
    let big = json_line(1, usize::try_from(3 * UNIT).unwrap());
    put(&logs, a, 2, NOW_MS + 1, &big);
    put(&logs, b, 1, NOW_MS + 2, &json_line(2, 30));
    put(&logs, a, 3, NOW_MS + 3, &json_line(3, 30));
    put(&logs, c, 1, NOW_MS + 4, &json_line(4, 30));
    let mut names = vec![
        note,
        session_file(NOW_MS, a),
        session_file(NOW_MS + 2, b),
        session_file(NOW_MS + 4, c),
    ];
    names.sort();
    assert_eq!(entries(&sessions), names);
    assert_eq!(
        body(&sessions.join(session_file(NOW_MS, a))),
        [json_line(0, 30), big, json_line(3, 30)]
    );
    session_warning(
        &WARNINGS.lock().unwrap(),
        "with nothing left to delete",
        &sessions.display().to_string(),
    );
    assert_eq!(logs.stopped(), None);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Budget under one segment: rolling segment never picked by guard
// Lines 60 bytes, 400-byte segment rolls within a few
#[test]
fn a_segment_rolled_past_the_budget_completes_its_roll_and_writes_on() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("session-logs-budget-roll");
    let sessions = dir.join("sessions");
    let limits = Limits {
        budget: 300,
        ..session_limits(400)
    };
    let logs = open_logs(&dir, limits, record);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut seq = 0;
    while !sessions.join(segment_file(NOW_MS, a, 1)).exists() {
        seq += 1;
        assert!(seq < 20, "never rolled");
        assert_eq!(logs.stopped(), None);
        put(&logs, a, seq, NOW_MS + seq - 1, &json_line(0, 60));
    }
    put(&logs, a, seq + 1, NOW_MS + seq, &json_line(1, 60));
    assert_eq!(logs.stopped(), None);
    assert_eq!(
        entries(&sessions),
        [session_file(NOW_MS, a), segment_file(NOW_MS, a, 1)]
    );
    assert_eq!(
        body(&sessions.join(session_file(NOW_MS, a))).last(),
        Some(&json_line(1, 60))
    );
    session_warning(&WARNINGS.lock().unwrap(), "with nothing left to delete", "");
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Session file name the guards cannot delete
// Windows: held without delete sharing (UNIT / 4), else non-empty dir
struct Undeletable {
    #[cfg(windows)]
    _hold: File,
    // Size the listing gives
    size: u64,
}

impl Undeletable {
    // Let the test folder be removed (Windows: close the held file)
    fn release(self) {
        let Self { .. } = self;
    }
}

fn undeletable(path: &Path) -> Undeletable {
    #[cfg(windows)]
    let hold = {
        let hold = hold_without_delete_sharing(path);
        hold.set_len(UNIT / 4).unwrap();
        hold
    };
    #[cfg(not(windows))]
    fs::create_dir_all(path.join("kept")).unwrap();
    Undeletable {
        #[cfg(windows)]
        _hold: hold,
        size: fs::metadata(path).unwrap().len(),
    }
}

// Undeletable oldest x, closed c1, guard over at each create and roll
// First create warns x once and deletes c1, later runs skip x
fn an_undeletable_file_is_skipped(
    name: &str,
    limits: Limits,
    free_space: fn(&Path) -> io::Result<u64>,
    record: fn(&str),
    warnings: &Mutex<Vec<String>>,
) {
    let dir = temporary_dir(name);
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let x = session_file(0, SessionId::from_be_bytes(0x01_u128.to_be_bytes()));
    let c1 = session_file(1, SessionId::from_be_bytes(0x02_u128.to_be_bytes()));
    let held = undeletable(&sessions.join(&x));
    plant(&sessions.join(&c1), UNIT);
    let logs = SessionLogs::open_with(&dir, limits, record, free_space, frozen);
    let (a, b) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
    );
    put(&logs, a, 1, NOW_MS, &json_line(0, 60));
    assert_eq!(logs.stopped(), None);
    assert_eq!(entries(&sessions), [x.clone(), session_file(NOW_MS, a)]);
    {
        let warnings = warnings.lock().unwrap();
        assert_eq!(warned(&warnings, "cannot delete"), 1, "{warnings:?}");
        assert!(
            warnings.iter().any(|line| line.contains("cannot delete")
                && line.contains(&x)
                && line.contains("not tried again this run")),
            "{warnings:?}"
        );
    }
    put(&logs, b, 1, NOW_MS + 1, &json_line(1, 60));
    let mut seq = 1;
    while !sessions.join(segment_file(NOW_MS, a, 1)).exists() {
        seq += 1;
        assert!(seq < 20, "never rolled");
        put(&logs, a, seq, NOW_MS + seq, &json_line(2, 60));
    }
    put(&logs, a, seq + 1, NOW_MS + seq + 1, &json_line(3, 60));
    assert_eq!(logs.stopped(), None);
    assert_eq!(warned(&warnings.lock().unwrap(), "cannot delete"), 1);
    assert_eq!(
        entries(&sessions),
        [
            x,
            session_file(NOW_MS, a),
            segment_file(NOW_MS, a, 1),
            session_file(NOW_MS + 1, b)
        ]
    );
    assert_eq!(
        body(&sessions.join(session_file(NOW_MS, a))).last(),
        Some(&json_line(3, 60))
    );
    assert_eq!(
        body(&sessions.join(session_file(NOW_MS + 1, b))),
        [json_line(1, 60)]
    );
    drop(logs);
    held.release();
    fs::remove_dir_all(dir).unwrap();
}

// Budget 1 byte: over at every run, x left alone warns nothing left once
#[test]
fn a_file_the_budget_guard_cannot_delete_is_warned_once_and_skipped() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let limits = Limits {
        budget: 1,
        ..session_limits(400)
    };
    an_undeletable_file_is_skipped(
        "session-logs-budget-undeletable",
        limits,
        PLENTY_OF_SPACE,
        record,
        &WARNINGS,
    );
    assert_eq!(
        warned(&WARNINGS.lock().unwrap(), "with nothing left to delete"),
        1
    );
}

#[test]
fn a_file_the_floor_guard_cannot_delete_is_warned_once_and_skipped() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    an_undeletable_file_is_skipped(
        "session-logs-floor-undeletable",
        session_limits(400),
        NO_SPACE,
        record,
        &WARNINGS,
    );
    assert_eq!(warned(&WARNINGS.lock().unwrap(), "below the"), 1);
}

// Undeletable x of size u, closed c1 and c2 (1 each), budget u + 1
// Then budget moved so that x bytes alone take the next create over
#[test]
fn an_undeletable_file_still_counts_in_the_budget_total() {
    let dir = temporary_dir("session-logs-budget-undeletable-counted");
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let x = session_file(0, SessionId::from_be_bytes(0x01_u128.to_be_bytes()));
    let closed = [
        session_file(1, SessionId::from_be_bytes(0x02_u128.to_be_bytes())),
        session_file(2, SessionId::from_be_bytes(0x03_u128.to_be_bytes())),
    ];
    let held = undeletable(&sessions.join(&x));
    assert!(held.size > 0, "undeletable file lists no bytes");
    for name in &closed {
        plant(&sessions.join(name), UNIT);
    }
    let limits = Limits {
        budget: held.size + UNIT,
        ..session_limits(ROOMY)
    };
    let logs = open_logs(&dir, limits, ignore_warning);
    let (a, b) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
    );
    put(&logs, a, 1, NOW_MS, &json_line(0, 30));
    assert_eq!(
        entries(&sessions),
        [x.clone(), closed[1].clone(), session_file(NOW_MS, a)]
    );
    // c2 plus a under, with x over
    let a_len = fs::metadata(sessions.join(session_file(NOW_MS, a)))
        .unwrap()
        .len();
    logs.set_sizes(SessionSizes {
        segment_bytes: ROOMY,
        budget: UNIT + a_len + held.size / 2,
    });
    put(&logs, b, 1, NOW_MS + 1, &json_line(1, 30));
    assert_eq!(
        entries(&sessions),
        [x, session_file(NOW_MS, a), session_file(NOW_MS + 1, b)]
    );
    assert_eq!(logs.stopped(), None);
    drop(logs);
    held.release();
    fs::remove_dir_all(dir).unwrap();
}

// c1 indexed at first create, then removed by someone else
#[test]
fn a_file_removed_by_someone_else_leaves_the_index_without_a_warning() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("session-logs-budget-not-found");
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let closed = [
        session_file(1, SessionId::from_be_bytes(0x02_u128.to_be_bytes())),
        session_file(2, SessionId::from_be_bytes(0x03_u128.to_be_bytes())),
    ];
    for name in &closed {
        plant(&sessions.join(name), UNIT);
    }
    let limits = Limits {
        budget: 3 * UNIT,
        ..session_limits(ROOMY)
    };
    let logs = open_logs(&dir, limits, record);
    let (a, b) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
    );
    put(&logs, a, 1, NOW_MS, &json_line(0, 30));
    fs::remove_file(sessions.join(&closed[0])).unwrap();
    logs.set_sizes(SessionSizes {
        segment_bytes: ROOMY,
        budget: UNIT / 2,
    });
    put(&logs, b, 1, NOW_MS + 1, &json_line(1, 30));
    assert_eq!(
        entries(&sessions),
        [session_file(NOW_MS, a), session_file(NOW_MS + 1, b)]
    );
    assert!(WARNINGS.lock().unwrap().is_empty());
    assert_eq!(logs.stopped(), None);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Old file listed at first create, later one planted after (older name)
// Roll past budget deletes old, later one neither counted nor deleted
#[test]
fn a_file_planted_after_the_first_create_is_neither_counted_nor_deleted() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("session-logs-budget-planted-later");
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let old = session_file(1, SessionId::from_be_bytes(0x02_u128.to_be_bytes()));
    plant(&sessions.join(&old), UNIT);
    let limits = Limits {
        budget: UNIT + 200,
        ..session_limits(400)
    };
    let logs = open_logs(&dir, limits, record);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    put(&logs, a, 1, NOW_MS, &json_line(0, 60));
    let later = session_file(0, SessionId::from_be_bytes(0x01_u128.to_be_bytes()));
    plant(&sessions.join(&later), UNIT);
    let mut seq = 1;
    while !sessions.join(segment_file(NOW_MS, a, 1)).exists() {
        assert!(sessions.join(&old).exists(), "deleted before the roll");
        seq += 1;
        assert!(seq < 20, "never rolled");
        put(&logs, a, seq, NOW_MS + seq - 1, &json_line(0, 60));
    }
    assert_eq!(
        entries(&sessions),
        [later, session_file(NOW_MS, a), segment_file(NOW_MS, a, 1)]
    );
    // Counted, it would leave the total over with nothing to delete
    assert!(WARNINGS.lock().unwrap().is_empty());
    assert_eq!(logs.stopped(), None);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Created and rolled headers carry the file format as last member
#[test]
fn created_and_rolled_segment_headers_end_with_the_file_format() {
    let dir = temporary_dir("session-logs-format");
    let logs = open_logs(&dir, session_limits(400), no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    for seq in 1..=12_u64 {
        let line = json_line(usize::try_from(seq).unwrap(), 60);
        put(&logs, a, seq, NOW_MS + seq - 1, &line);
    }
    assert_eq!(logs.stopped(), None);
    drop(logs);
    let found = segments(&dir.join("sessions"), NOW_MS, a);
    assert!(
        found.len() >= 2,
        "a rolled and the current segment: {found:?}"
    );
    for path in &found {
        let header = &json_lines(path)[0];
        assert!(header.ends_with(r#","format":2}}"#), "{header}");
        assert_eq!(segment(path).0["format"], SESSION_FILE_FORMAT);
    }
    fs::remove_dir_all(dir).unwrap();
}

// Contracts section 10 names the format the hub writes
#[test]
fn the_contracts_session_files_section_states_the_format_written() {
    let section = crate::action_log::tests::contracts_section("## 10. Session files");
    let now = section.split("(now ").nth(1).unwrap();
    let now: u32 = now[..now.find(';').unwrap()].parse().unwrap();
    assert_eq!(now, SESSION_FILE_FORMAT);
}

#[test]
fn the_session_file_budget_is_2_gib_by_default() {
    assert_eq!(SESSION_LOG_BUDGET_BYTES, 2 * 1024 * 1024 * 1024);
    assert_eq!(SessionSizes::default().budget, SESSION_LOG_BUDGET_BYTES);
    assert_eq!(
        SessionSizes::default().segment_bytes,
        SESSION_LOG_SEGMENT_BYTES
    );
}

#[test]
fn a_free_space_read_that_fails_warns_once_and_deletes_nothing() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    fn failing(_: &Path) -> io::Result<u64> {
        Err(io::Error::other("no free-space read here"))
    }
    let dir = temporary_dir("session-logs-guard-unread");
    let sessions = dir.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let c1 = SessionId::from_be_bytes(0xc1_u128.to_be_bytes());
    let planted = [segment_file(1_000, c1, 1), session_file(1_000, c1)];
    for name in &planted {
        plant(&sessions.join(name), UNIT);
    }
    let logs = SessionLogs::open_with(&dir, session_limits(ROOMY), record, failing, frozen);
    let (a, b) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
    );
    put(&logs, a, 1, NOW_MS, &json_line(0, 30));
    put(&logs, b, 1, NOW_MS + 1, &json_line(1, 30));
    put(&logs, a, 2, NOW_MS + 2, &json_line(2, 30));
    assert_eq!(logs.stopped(), None);
    drop(logs);
    session_warning(
        &WARNINGS.lock().unwrap(),
        "cannot read the free space of",
        "",
    );
    assert!(WARNINGS.lock().unwrap()[0].contains("no free-space read here"));
    let mut names = vec![
        planted[0].clone(),
        planted[1].clone(),
        session_file(NOW_MS, a),
        session_file(NOW_MS + 1, b),
    ];
    names.sort();
    assert_eq!(entries(&sessions), names);
    assert_eq!(
        body(&sessions.join(session_file(NOW_MS, a))),
        [json_line(0, 30), json_line(2, 30)]
    );
    fs::remove_dir_all(dir).unwrap();
}

fn ignore_warning(_: &str) {}

#[test]
fn a_sessions_folder_that_cannot_be_made_costs_that_session_its_file_only() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("session-logs-no-folder");
    let sessions = dir.join("sessions");
    fs::write(&sessions, "a file\n").unwrap();
    let logs = open_logs(&dir, session_limits(UNIT), record);
    let (a, b) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
    );
    put(&logs, a, 1, NOW_MS, &json_line(0, 30));
    put(&logs, a, 2, NOW_MS + 1, &json_line(1, 30));
    put(&logs, b, 1, NOW_MS + 2, &json_line(2, 30));
    session_warning(&WARNINGS.lock().unwrap(), "cannot make", "sessions");
    assert_eq!(logs.stopped(), None);
    assert_eq!(fs::read_to_string(&sessions).unwrap(), "a file\n");

    // No retry for session that lost file (next new session gets one)
    fs::remove_file(&sessions).unwrap();
    put(&logs, a, 3, NOW_MS + 3, &json_line(3, 30));
    let c = SessionId::from_be_bytes(0xc3_u128.to_be_bytes());
    put(&logs, c, 1, NOW_MS + 4, &json_line(4, 30));
    assert_eq!(entries(&sessions), [session_file(NOW_MS + 4, c)]);
    assert_eq!(WARNINGS.lock().unwrap().len(), 1);
    assert_eq!(logs.stopped(), None);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_session_file_that_cannot_be_opened_costs_that_session_its_file_only() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("session-logs-no-file");
    let sessions = dir.join("sessions");
    let (a, b) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
    );
    let a_name = session_file(NOW_MS, a);
    fs::create_dir_all(sessions.join(&a_name)).unwrap();
    let logs = open_logs(&dir, session_limits(UNIT), record);
    put(&logs, a, 1, NOW_MS, &json_line(0, 30));
    put(&logs, a, 2, NOW_MS + 1, &json_line(1, 30));
    session_warning(&WARNINGS.lock().unwrap(), "cannot make", &a_name);
    assert_eq!(logs.stopped(), None);
    assert!(sessions.join(&a_name).is_dir());
    put(&logs, b, 1, NOW_MS + 2, &json_line(2, 30));
    let b_name = session_file(NOW_MS + 2, b);
    assert_eq!(body(&sessions.join(&b_name)), [json_line(2, 30)]);
    let mut names = vec![a_name, b_name];
    names.sort();
    assert_eq!(entries(&sessions), names);
    assert_eq!(WARNINGS.lock().unwrap().len(), 1);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_failed_session_file_write_is_reported_once_and_does_not_stop_the_files() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("session-logs-write-failed");
    let logs = open_logs(&dir, session_limits(UNIT), record);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    put(&logs, a, 1, NOW_MS, &json_line(0, 30));
    let name = session_file(NOW_MS, a);
    let path = dir.join("sessions").join(&name);
    let error = read_only(&path).write_all(b"x").unwrap_err().to_string();
    logs.files.lock().unwrap().open.get_mut(&a).unwrap().file = Some(read_only(&path));
    for n in 1..4 {
        put(&logs, a, n as u64 + 1, NOW_MS + n as u64, &json_line(n, 30));
        assert_eq!(logs.stopped(), None, "line {n}");
    }
    let warnings = WARNINGS.lock().unwrap().clone();
    session_warning(&warnings, "cannot write to", &name);
    assert!(warnings[0].contains(&error), "{error}: {warnings:?}");
    assert_eq!(body(&path), [json_line(0, 30)]);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Lines 60 bytes, session writes until roll into blocked next segment
#[test]
fn a_session_roll_that_cannot_make_its_next_segment_stops_the_files() {
    // Blocked name is .jsonl.<rolled + 1>
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("session-logs-roll-failed");
    let sessions = dir.join("sessions");
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let (name, next) = (session_file(NOW_MS, a), segment_file(NOW_MS, a, 1));
    let logs = open_logs(&dir, session_limits(400), record);
    put(&logs, a, 1, NOW_MS, &json_line(0, 60));
    #[cfg(windows)]
    let hold = hold_without_delete_sharing(&sessions.join(&next));
    #[cfg(not(windows))]
    fs::create_dir_all(sessions.join(&next).join("kept")).unwrap();
    let mut sent = vec![json_line(0, 60)];
    while logs.stopped().is_none() {
        assert!(sent.len() < 20, "never rolled");
        let line = json_line(sent.len(), 60);
        put(
            &logs,
            a,
            sent.len() as u64 + 1,
            NOW_MS + sent.len() as u64,
            &line,
        );
        sent.push(line);
    }
    assert_eq!(logs.stopped(), Some(SinkStopReason::RotationFailed));
    session_warning(&WARNINGS.lock().unwrap(), "cannot roll", &name);
    let kept = body(&sessions.join(&name));
    assert_eq!(
        kept,
        sent[..sent.len() - 1],
        "the line that needed the roll"
    );
    put(&logs, a, 50, NOW_MS + 50, &json_line(50, 60));
    put(
        &logs,
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
        1,
        NOW_MS + 51,
        &json_line(51, 60),
    );
    assert_eq!(body(&sessions.join(&name)), kept);
    assert_eq!(entries(&sessions), [name, next]);
    assert_eq!(WARNINGS.lock().unwrap().len(), 1);
    assert_eq!(logs.stopped(), Some(SinkStopReason::RotationFailed));
    drop(logs);
    #[cfg(windows)]
    drop(hold);
    fs::remove_dir_all(dir).unwrap();
}

// Read Fold (events fed as sink hands them over)
// Consecutive seqs 1 ms apart, each with subscriber line and kind
const ADDRESS: u64 = 0x2000_0000;
const VALUE: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
const OTHER_VALUE: [u8; 4] = [0x01, 0x02, 0x03, 0x04];
// Read whole milliseconds (carried by every fed result)
const READ_MS: u64 = 1;

fn gdb_origin() -> serde_json::Value {
    serde_json::json!({"client_id": null, "connection_id": 3, "kind": "gdb"})
}

fn encoded(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

type FeedSink<'a> = Box<dyn Fn(u64, u64, String, LineKind) + 'a>;

struct Feed<'a> {
    send: FeedSink<'a>,
    session: SessionId,
    values: bool,
    operation: u64,
    sent: Vec<serde_json::Value>,
}

impl<'a> Feed<'a> {
    fn of_logs(logs: &'a SessionLogs, session: SessionId, values: bool) -> Self {
        let send: FeedSink<'a> = Box::new(move |seq, time_ms, line, kind| {
            logs.append(session, seq, time_ms, &line, &kind, values);
        });
        Self::with(send, session, values)
    }

    fn of_writer(writer: &'a SessionLogWriter, session: SessionId, values: bool) -> Self {
        let send: FeedSink<'a> = Box::new(move |seq, time_ms, line, kind| {
            writer.line(session, seq, time_ms, line, kind, values);
        });
        Self::with(send, session, values)
    }

    fn with(send: FeedSink<'a>, session: SessionId, values: bool) -> Self {
        Self {
            send,
            session,
            values,
            operation: 0,
            sent: Vec::new(),
        }
    }

    // Feed method with params and event members (returns seq)
    fn event(&mut self, method: &str, mut params: serde_json::Value, kind: LineKind) -> u64 {
        let seq = self.sent.len() as u64 + 1;
        params["event_seq"] = seq.into();
        params["time_ms"] = time_of(seq).into();
        params["session_id"] = session_json(self.session);
        let line = serde_json::json!({"jsonrpc": "2.0", "method": method, "params": params});
        (self.send)(seq, time_of(seq), line.to_string(), kind);
        self.sent.push(line);
        seq
    }

    // Read issued (returns operation id and seq)
    fn issue(&mut self, address: u64, length: u64) -> (u64, u64) {
        self.issue_at(address, length, None)
    }

    // Read issued (with access_width when given)
    fn issue_at(
        &mut self,
        address: u64,
        length: u64,
        access_width: Option<opi_protocol::AccessWidth>,
    ) -> (u64, u64) {
        self.operation += 1;
        let operation_id = self.operation;
        let mut params = serde_json::json!({
            "operation": {"kind": "debug.read_memory", "operation_id": operation_id},
            "origin": gdb_origin(), "phase": "issued",
            "summary": {"address": address, "length": length},
        });
        if let Some(width) = access_width {
            params["summary"]["access_width"] = width.bits().into();
        }
        let kind = LineKind::ReadIssued {
            operation_id,
            address,
            length,
            access_width,
            origin: gdb_origin(),
        };
        (operation_id, self.event("session.operation", params, kind))
    }

    // Read success (data unless over 16 bytes, returns seq)
    fn answer(&mut self, operation_id: u64, data: Option<&[u8]>) -> u64 {
        let mut params = serde_json::json!({
            "duration_ms": READ_MS,
            "operation": {"kind": "debug.read_memory", "operation_id": operation_id},
            "origin": gdb_origin(), "phase": "result",
        });
        if let Some(data) = data.filter(|_| self.values) {
            params["summary"] = serde_json::json!({"data": encoded(data)});
        }
        let kind = LineKind::ReadResult {
            operation_id,
            data: data.map(<[u8]>::to_vec),
            duration_ms: Some(READ_MS),
        };
        self.event("session.operation", params, kind)
    }

    // Read data.len() bytes at address, returns issued and result seqs
    fn read(&mut self, address: u64, data: &[u8]) -> (u64, u64) {
        self.read_at(address, data, None)
    }

    // Read at access_width when given
    fn read_at(
        &mut self,
        address: u64,
        data: &[u8],
        access_width: Option<opi_protocol::AccessWidth>,
    ) -> (u64, u64) {
        let (operation_id, issued) = self.issue_at(address, data.len() as u64, access_width);
        (issued, self.answer(operation_id, Some(data)))
    }

    // Event fold does not read (control change, refusal, cancel)
    fn other(&mut self, method: &str) -> u64 {
        self.event(method, serde_json::json!({}), LineKind::Other)
    }

    fn state(&mut self) -> u64 {
        let kind = LineKind::State {
            target: None,
            probe: None,
        };
        self.event("session.state_changed", serde_json::json!({}), kind)
    }

    // Memory write issued (every address read in full again after it)
    fn write(&mut self) -> u64 {
        self.operation += 1;
        let params = serde_json::json!({
            "operation": {"kind": "debug.write_memory", "operation_id": self.operation},
            "origin": gdb_origin(), "phase": "issued",
        });
        self.event("session.operation", params, LineKind::Resets)
    }

    fn line(&self, seq: u64) -> serde_json::Value {
        self.sent[usize::try_from(seq).unwrap() - 1].clone()
    }
}

fn time_of(seq: u64) -> u64 {
    NOW_MS + seq
}

// Session segment lines after headers, oldest first (none before file)
fn file_events(dir: &Path, session: SessionId) -> Vec<serde_json::Value> {
    events_by(dir, session, body)
}

// As file_events, but segment not yet written reads as no lines
fn written_events(dir: &Path, session: SessionId) -> Vec<serde_json::Value> {
    events_by(dir, session, |path| written_body(path).unwrap_or_default())
}

// Session events, lines of each segment taken by read
fn events_by(
    dir: &Path,
    session: SessionId,
    read: impl Fn(&Path) -> Vec<String>,
) -> Vec<serde_json::Value> {
    let sessions = dir.join("sessions");
    let suffix = format!("-{session}.jsonl");
    if !sessions.exists() {
        return Vec::new();
    }
    let Some(current) = entries(&sessions)
        .into_iter()
        .find(|name| name.ends_with(&suffix))
    else {
        return Vec::new();
    };
    let start: u64 = current.strip_suffix(&suffix).unwrap().parse().unwrap();
    segments(&sessions, start, session)
        .iter()
        .flat_map(|path| read(path))
        .map(|line| serde_json::from_str(&line).unwrap())
        .collect()
}

// log.read line of read fed as issued and result
fn merged(
    feed: &Feed<'_>,
    operation_id: u64,
    (issued, result): (u64, u64),
    (address, length): (u64, u64),
    data: Option<&[u8]>,
) -> serde_json::Value {
    let mut summary = serde_json::json!({"address": address, "length": length});
    if let Some(data) = data.filter(|_| feed.values) {
        summary["data"] = encoded(data).into();
    }
    serde_json::json!({"jsonrpc": "2.0", "method": READ_METHOD, "params": {
        "session_id": session_json(feed.session), "operation_id": operation_id,
        "event_seq": issued, "result_event_seq": result, "time_ms": time_of(issued),
        "duration_ms": READ_MS, "origin": gdb_origin(), "summary": summary,
    }})
}

// Check line summarises count unchanged reads of data at address
//   from_seq: issued seq, to_seq: result seq
fn assert_repeated(
    feed: &Feed<'_>,
    line: &serde_json::Value,
    address: u64,
    data: &[u8],
    count: u64,
    (from_seq, to_seq): (u64, u64),
) {
    assert_eq!(line["method"], READ_REPEATED_METHOD, "{line}");
    let params = &line["params"];
    let mut summary = serde_json::json!({"address": address, "length": data.len()});
    if feed.values {
        summary["data"] = encoded(data).into();
    }
    assert_eq!(params["session_id"], session_json(feed.session), "{line}");
    assert_eq!(params["summary"], summary, "{line}");
    assert_eq!(params["count"], count, "{line}");
    assert_eq!(params["from_event_seq"], from_seq, "{line}");
    assert_eq!(params["to_event_seq"], to_seq, "{line}");
    let (first, last) = (
        params["time_ms"].as_u64().unwrap(),
        params["last_time_ms"].as_u64().unwrap(),
    );
    let span = time_of(from_seq)..=time_of(to_seq);
    assert!(
        span.contains(&first) && span.contains(&last) && first <= last,
        "{line}"
    );
}

#[test]
fn a_fold_ends_on_another_value_with_its_summary_then_the_new_read() {
    let dir = temporary_dir("session-fold-other-value");
    let logs = open_logs(&dir, session_limits(ROOMY), no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut feed = Feed::of_logs(&logs, a, true);
    let first = feed.read(ADDRESS, &VALUE);
    let second = feed.read(ADDRESS, &VALUE);
    let third = feed.read(ADDRESS, &VALUE);
    let changed = feed.read(ADDRESS, &OTHER_VALUE);
    let written = file_events(&dir, a);
    assert_eq!(written.len(), 3, "{written:#?}");
    assert_eq!(
        written[0],
        merged(&feed, 1, first, (ADDRESS, 4), Some(&VALUE))
    );
    assert_repeated(&feed, &written[1], ADDRESS, &VALUE, 2, (second.0, third.1));
    assert_eq!(
        written[2],
        merged(&feed, 4, changed, (ADDRESS, 4), Some(&OTHER_VALUE))
    );
    // New value is last logged, so its repeat folds
    let again = feed.read(ADDRESS, &OTHER_VALUE);
    assert_eq!(file_events(&dir, a).len(), 3);
    logs.finish();
    let written = file_events(&dir, a);
    assert_eq!(written.len(), 4, "{written:#?}");
    assert_repeated(&feed, &written[3], ADDRESS, &OTHER_VALUE, 1, again);
    drop(feed);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Other width or none logs same range and value in full with its width
// Repeat at same width (here none) still folds
#[test]
fn reads_at_different_access_widths_never_fold_together() {
    use opi_protocol::AccessWidth;
    let dir = temporary_dir("session-fold-access-width");
    let logs = open_logs(&dir, session_limits(ROOMY), no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut feed = Feed::of_logs(&logs, a, true);
    let half = feed.read_at(ADDRESS, &VALUE, Some(AccessWidth::Bits16));
    let word = feed.read_at(ADDRESS, &VALUE, Some(AccessWidth::Bits32));
    let plain = feed.read(ADDRESS, &VALUE);
    let again = feed.read(ADDRESS, &VALUE);
    logs.finish();
    let written = file_events(&dir, a);
    assert_eq!(written.len(), 4, "{written:#?}");
    let at = |operation_id, seqs, width: u64| {
        let mut line = merged(&feed, operation_id, seqs, (ADDRESS, 4), Some(&VALUE));
        line["params"]["summary"]["access_width"] = width.into();
        line
    };
    assert_eq!(written[0], at(1, half, 16));
    assert_eq!(written[1], at(2, word, 32));
    assert_eq!(
        written[2],
        merged(&feed, 3, plain, (ADDRESS, 4), Some(&VALUE))
    );
    assert_repeated(&feed, &written[3], ADDRESS, &VALUE, 1, again);
    drop(feed);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_fold_ends_on_a_result_with_no_data_and_the_next_read_is_logged_in_full() {
    // Summary, then failed read in full (pair baseline cleared)
    let dir = temporary_dir("session-fold-no-data");
    let logs = open_logs(&dir, session_limits(ROOMY), no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut feed = Feed::of_logs(&logs, a, true);
    let first = feed.read(ADDRESS, &VALUE);
    let second = feed.read(ADDRESS, &VALUE);
    let (failed_op, failed_issued) = feed.issue(ADDRESS, 4);
    let failed = (failed_issued, feed.answer(failed_op, None));
    let after = feed.read(ADDRESS, &VALUE);
    let written = file_events(&dir, a);
    assert_eq!(written.len(), 4, "{written:#?}");
    assert_eq!(
        written[0],
        merged(&feed, 1, first, (ADDRESS, 4), Some(&VALUE))
    );
    assert_repeated(&feed, &written[1], ADDRESS, &VALUE, 1, second);
    assert_eq!(
        written[2],
        merged(&feed, failed_op, failed, (ADDRESS, 4), None)
    );
    assert_eq!(
        written[3],
        merged(&feed, failed_op + 1, after, (ADDRESS, 4), Some(&VALUE))
    );
    drop(feed);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_fold_ends_on_a_line_that_is_no_read() {
    let dir = temporary_dir("session-fold-other-line");
    let logs = open_logs(&dir, session_limits(ROOMY), no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut feed = Feed::of_logs(&logs, a, true);
    let first = feed.read(ADDRESS, &VALUE);
    let second = feed.read(ADDRESS, &VALUE);
    let control = feed.other("session.control_changed");
    let written = file_events(&dir, a);
    assert_eq!(written.len(), 3, "{written:#?}");
    assert_eq!(
        written[0],
        merged(&feed, 1, first, (ADDRESS, 4), Some(&VALUE))
    );
    assert_repeated(&feed, &written[1], ADDRESS, &VALUE, 1, second);
    assert_eq!(written[2], feed.line(control));
    drop(feed);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_fold_ends_when_its_window_passes_by_the_files_clock() {
    // No writer thread: due fold ends at end_due_folds or next session line
    static MOVED_MS: AtomicU64 = AtomicU64::new(0);
    fn clock() -> Instant {
        frozen() + Duration::from_millis(MOVED_MS.load(Ordering::SeqCst))
    }
    let window_ms = u64::try_from(SESSION_LOG_FOLD_WINDOW.as_millis()).unwrap();
    let dir = temporary_dir("session-fold-window");
    let logs = SessionLogs::open_with(
        &dir,
        session_limits(ROOMY),
        no_warning,
        PLENTY_OF_SPACE,
        clock,
    );
    let (a, b) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
    );
    let mut feed = Feed::of_logs(&logs, a, true);
    feed.read(ADDRESS, &VALUE);
    assert_eq!(logs.fold_due(), None);
    let second = feed.read(ADDRESS, &VALUE);
    assert_eq!(logs.fold_due(), Some(SESSION_LOG_FOLD_WINDOW));
    MOVED_MS.store(window_ms - 1, Ordering::SeqCst);
    logs.end_due_folds();
    assert_eq!(file_events(&dir, a).len(), 1, "ended before its window");
    assert_eq!(logs.fold_due(), Some(Duration::from_millis(1)));
    MOVED_MS.store(window_ms, Ordering::SeqCst);
    logs.end_due_folds();
    let written = file_events(&dir, a);
    assert_eq!(written.len(), 2, "{written:#?}");
    assert_repeated(&feed, &written[1], ADDRESS, &VALUE, 1, second);
    assert_eq!(logs.fold_due(), None);

    // Another session line ends due fold first
    let third = feed.read(ADDRESS, &VALUE);
    MOVED_MS.store(3 * window_ms, Ordering::SeqCst);
    put(&logs, b, 1, NOW_MS + 100, &json_line(0, 30));
    let written = file_events(&dir, a);
    assert_eq!(written.len(), 3, "{written:#?}");
    assert_repeated(&feed, &written[2], ADDRESS, &VALUE, 1, third);
    drop(feed);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Short fold window, and loaded-host slack past it
const FOLD_WINDOW_UNDER_TEST: Duration = Duration::from_millis(50);
const FOLD_END_BOUND: Duration = Duration::from_secs(10);
const FOLD_POLL: Duration = Duration::from_millis(10);

#[test]
fn the_writer_ends_a_fold_when_its_window_passes_with_no_line_after_it() {
    // Writer wait ends at fold deadline
    let dir = temporary_dir("session-writer-fold-window");
    let limits = Limits {
        fold_window: FOLD_WINDOW_UNDER_TEST,
        ..session_limits(ROOMY)
    };
    let logs = Arc::new(SessionLogs::open_with(
        &dir,
        limits,
        no_warning,
        PLENTY_OF_SPACE,
        Instant::now,
    ));
    let writer = SessionLogWriter::start(Arc::clone(&logs), SESSION_LOG_QUEUE_BYTES);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut feed = Feed::of_writer(&writer, a, true);
    feed.read(ADDRESS, &VALUE);
    let second = feed.read(ADDRESS, &VALUE);
    let deadline = Instant::now() + FOLD_END_BOUND;
    let written = loop {
        let written = written_events(&dir, a);
        if written.len() >= 2 || Instant::now() >= deadline {
            break written;
        }
        std::thread::sleep(FOLD_POLL);
    };
    assert_eq!(written.len(), 2, "{written:#?}");
    assert_repeated(&feed, &written[1], ADDRESS, &VALUE, 1, second);
    drop(feed);
    writer.drain();
    assert_eq!(file_events(&dir, a), written);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_fold_ends_at_its_sessions_close() {
    let dir = temporary_dir("session-fold-close");
    let logs = open_logs(&dir, session_limits(ROOMY), no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut feed = Feed::of_logs(&logs, a, true);
    feed.read(ADDRESS, &VALUE);
    let second = feed.read(ADDRESS, &VALUE);
    let third = feed.read(ADDRESS, &VALUE);
    logs.close(a);
    let written = file_events(&dir, a);
    assert_eq!(written.len(), 2, "{written:#?}");
    assert_repeated(&feed, &written[1], ADDRESS, &VALUE, 2, (second.0, third.1));
    drop(feed);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_fold_ends_at_the_hubs_stop_and_the_session_keeps_its_file() {
    // finish on files, and writer drain on stop path
    let dir = temporary_dir("session-fold-finish");
    let logs = open_logs(&dir, session_limits(ROOMY), no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut feed = Feed::of_logs(&logs, a, true);
    feed.read(ADDRESS, &VALUE);
    let second = feed.read(ADDRESS, &VALUE);
    logs.finish();
    let written = file_events(&dir, a);
    assert_eq!(written.len(), 2, "{written:#?}");
    assert_repeated(&feed, &written[1], ADDRESS, &VALUE, 1, second);
    let control = feed.other("session.control_changed");
    let written = file_events(&dir, a);
    assert_eq!(written.len(), 3, "{written:#?}");
    assert_eq!(written[2], feed.line(control));
    drop(feed);
    drop(logs);

    let (dir_w, logs) = writer_logs("session-fold-drain");
    let writer = SessionLogWriter::start(logs, SESSION_LOG_QUEUE_BYTES);
    let mut feed = Feed::of_writer(&writer, a, true);
    feed.read(ADDRESS, &VALUE);
    let second = feed.read(ADDRESS, &VALUE);
    writer.drain();
    let written = file_events(&dir_w, a);
    assert_eq!(written.len(), 2, "{written:#?}");
    assert_repeated(&feed, &written[1], ADDRESS, &VALUE, 1, second);
    drop(feed);
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(dir_w).unwrap();
}

#[test]
fn the_same_value_read_after_a_write_is_logged_in_full() {
    let dir = temporary_dir("session-fold-resets");
    let logs = open_logs(&dir, session_limits(ROOMY), no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut feed = Feed::of_logs(&logs, a, true);
    let first = feed.read(ADDRESS, &VALUE);
    let write = feed.write();
    let done = feed.other("session.operation");
    let again = feed.read(ADDRESS, &VALUE);
    logs.finish();
    assert_eq!(
        file_events(&dir, a),
        [
            merged(&feed, 1, first, (ADDRESS, 4), Some(&VALUE)),
            feed.line(write),
            feed.line(done),
            merged(&feed, 3, again, (ADDRESS, 4), Some(&VALUE)),
        ]
    );
    drop(feed);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Room for four read lines below, not for dropped line
const GAP_BOUND: usize = 2_000;

#[test]
fn the_same_value_read_after_a_gap_is_logged_in_full() {
    // Lines lost to bound may have changed value
    let (dir, logs) = writer_logs("session-fold-gap");
    let writer = SessionLogWriter::start(Arc::clone(&logs), GAP_BOUND);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let held = logs.files.lock().unwrap();
    let mut feed = Feed::of_writer(&writer, a, true);
    let first = feed.read(ADDRESS, &VALUE);
    let dropped = feed.event(
        "session.control_changed",
        serde_json::json!({"pad": "x".repeat(GAP_BOUND)}),
        LineKind::Other,
    );
    let again = feed.read(ADDRESS, &VALUE);
    drop(held);
    writer.drain();
    let gap: serde_json::Value =
        serde_json::from_str(&gap_line(a, dropped, dropped, 1, time_of(dropped))).unwrap();
    assert_eq!(
        file_events(&dir, a),
        [
            merged(&feed, 1, first, (ADDRESS, 4), Some(&VALUE)),
            gap,
            merged(&feed, 2, again, (ADDRESS, 4), Some(&VALUE)),
        ]
    );
    drop(feed);
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_issued_read_with_no_result_is_written_in_full() {
    // Refusal, cancel, state change, loss, opi-hub stop before read result
    let dir = temporary_dir("session-fold-held");
    let logs = open_logs(&dir, session_limits(ROOMY), no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut feed = Feed::of_logs(&logs, a, true);
    let mut expected = Vec::new();
    for ends in ["session.operation", "session.operation"] {
        let (_, issued) = feed.issue(ADDRESS, 4);
        let ended = feed.other(ends);
        expected.extend([feed.line(issued), feed.line(ended)]);
    }
    let (_, issued) = feed.issue(ADDRESS, 4);
    let state = feed.state();
    expected.extend([feed.line(issued), feed.line(state)]);
    let (_, issued) = feed.issue(ADDRESS, 4);
    let recovery = feed.event("session.recovery", serde_json::json!({}), LineKind::Resets);
    expected.extend([feed.line(issued), feed.line(recovery)]);
    let (_, issued) = feed.issue(ADDRESS, 4);
    expected.push(feed.line(issued));
    logs.finish();
    assert_eq!(file_events(&dir, a), expected);
    drop(feed);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_read_split_by_another_line_is_written_as_its_lines_and_sets_the_last_value() {
    // Result after split is own line (old value read again is change)
    let dir = temporary_dir("session-fold-split");
    let logs = open_logs(&dir, session_limits(ROOMY), no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut feed = Feed::of_logs(&logs, a, true);
    let first = feed.read(ADDRESS, &VALUE);
    let (operation_id, issued) = feed.issue(ADDRESS, 4);
    let state = feed.state();
    let result = feed.answer(operation_id, Some(&OTHER_VALUE));
    let again = feed.read(ADDRESS, &VALUE);
    logs.finish();
    assert_eq!(
        file_events(&dir, a),
        [
            merged(&feed, 1, first, (ADDRESS, 4), Some(&VALUE)),
            feed.line(issued),
            feed.line(state),
            feed.line(result),
            merged(&feed, 3, again, (ADDRESS, 4), Some(&VALUE)),
        ]
    );
    drop(feed);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Over 16 bytes (OPERATION_VALUE_BYTES): result carries no data
const LONG_READ: u64 = 32;

#[test]
fn past_the_last_value_bound_and_without_data_reads_are_logged_in_full() {
    let dir = temporary_dir("session-fold-bound");
    let limits = Limits {
        read_keys: 2,
        ..session_limits(ROOMY)
    };
    let logs = open_logs(&dir, limits, no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let pairs = [ADDRESS, ADDRESS + 0x100, ADDRESS + 0x200];
    let mut feed = Feed::of_logs(&logs, a, true);
    let reads: Vec<(u64, u64)> = pairs.iter().map(|&at| feed.read(at, &VALUE)).collect();
    let past = feed.read(pairs[2], &VALUE);
    let folded = feed.read(pairs[0], &VALUE);
    let (long_op, long_issued) = feed.issue(ADDRESS + 0x300, LONG_READ);
    let long = (long_issued, feed.answer(long_op, None));
    let (again_op, again_issued) = feed.issue(ADDRESS + 0x300, LONG_READ);
    let long_again = (again_issued, feed.answer(again_op, None));
    logs.finish();
    let written = file_events(&dir, a);
    assert_eq!(written.len(), 7, "{written:#?}");
    for (n, (&at, &read)) in pairs.iter().zip(&reads).enumerate() {
        let operation_id = n as u64 + 1;
        assert_eq!(
            written[n],
            merged(&feed, operation_id, read, (at, 4), Some(&VALUE))
        );
    }
    assert_eq!(
        written[3],
        merged(&feed, 4, past, (pairs[2], 4), Some(&VALUE))
    );
    let no_data = (ADDRESS + 0x300, LONG_READ);
    assert_eq!(written[4], merged(&feed, long_op, long, no_data, None));
    assert_eq!(
        written[5],
        merged(&feed, again_op, long_again, no_data, None)
    );
    assert_repeated(&feed, &written[6], pairs[0], &VALUE, 1, folded);
    drop(feed);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn with_values_left_out_no_line_holds_data_and_reads_still_fold_on_it() {
    let dir = temporary_dir("session-fold-no-values");
    let logs = open_logs(&dir, session_limits(ROOMY), no_warning);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let mut feed = Feed::of_logs(&logs, a, false);
    let first = feed.read(ADDRESS, &VALUE);
    let second = feed.read(ADDRESS, &VALUE);
    let changed = feed.read(ADDRESS, &OTHER_VALUE);
    logs.finish();
    let written = file_events(&dir, a);
    assert_eq!(written.len(), 3, "{written:#?}");
    assert_eq!(written[0], merged(&feed, 1, first, (ADDRESS, 4), None));
    assert_repeated(&feed, &written[1], ADDRESS, &VALUE, 1, second);
    assert_eq!(written[2], merged(&feed, 3, changed, (ADDRESS, 4), None));
    for path in segments(&dir.join("sessions"), time_of(1), a) {
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("\"data\""), "{text}");
        assert!(!text.contains(&encoded(&VALUE)), "{text}");
    }
    drop(feed);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Busy ST-LINK log cut, first 40 KiB then 72 KiB GDB loop three times
// Log start has no repeated read (one loop pass about 256 KiB)
const BUSY_CUT: &str = include_str!("testdata/busy-stlink-cut.jsonl");
const BUSY_CUT_MAX_BYTES: usize = 256 * 1024;
// Hand-changed repeated reads (by result event_seq)
// Second pass pair, third pass pair second folded, one near end
const CHANGED_BY_HAND: [u64; 3] = [4500, 6600, 6680];
// Methods that reset last values (none in cut)
const RESETTING: [&str; 9] = [
    "debug.write_memory",
    "debug.write_register",
    "flash.program",
    "flash.erase",
    "debug.reset",
    "debug.reset_halt",
    "debug.run",
    "debug.step",
    "rtt.write",
];

// Sink line kind for busy cut
fn busy_kind(line: &serde_json::Value) -> LineKind {
    use base64::Engine;
    let params = &line["params"];
    match line["method"].as_str().unwrap() {
        "session.state_changed" => LineKind::State {
            target: serde_json::from_value(params["status"]["target"].clone())
                .ok()
                .map(Box::new),
            probe: serde_json::from_value(params["status"]["probe"].clone())
                .ok()
                .map(Box::new),
        },
        "session.operation" => {
            let method = params["operation"]["kind"].as_str().unwrap();
            assert!(!RESETTING.contains(&method), "{line}");
            let operation_id = params["operation"]["operation_id"].as_u64().unwrap();
            match (method, params["phase"].as_str().unwrap()) {
                ("debug.read_memory", "issued") => LineKind::ReadIssued {
                    operation_id,
                    address: params["summary"]["address"].as_u64().unwrap(),
                    length: params["summary"]["length"].as_u64().unwrap(),
                    access_width: None,
                    origin: params["origin"].clone(),
                },
                ("debug.read_memory", "result") => LineKind::ReadResult {
                    operation_id,
                    data: params["summary"]["data"].as_str().map(|data| {
                        base64::engine::general_purpose::STANDARD
                            .decode(data)
                            .unwrap()
                    }),
                    duration_ms: params["duration_ms"].as_u64(),
                },
                _ => LineKind::Other,
            }
        }
        _ => LineKind::Other,
    }
}

#[test]
fn the_busy_cut_logs_every_value_change_in_order_and_its_folds_count_the_rest() {
    assert!(BUSY_CUT.len() <= BUSY_CUT_MAX_BYTES);
    let dir = temporary_dir("session-fold-busy-cut");
    let logs = open_logs(&dir, session_limits(ROOMY), no_warning);
    let lines: Vec<(&str, serde_json::Value)> = BUSY_CUT
        .lines()
        .map(|text| (text, serde_json::from_str(text).unwrap()))
        .collect();
    let session: SessionId =
        serde_json::from_value(lines[0].1["params"]["session_id"].clone()).unwrap();
    // Value changes, by last logged value per pair
    let mut last: std::collections::HashMap<(u64, u64), serde_json::Value> =
        std::collections::HashMap::new();
    let mut pair = (0, 0);
    let (mut changes, mut reads, mut passed) = (Vec::new(), 0_u64, Vec::new());
    for (text, line) in &lines {
        let params = &line["params"];
        let kind = busy_kind(line);
        match &kind {
            LineKind::ReadIssued {
                address, length, ..
            } => pair = (*address, *length),
            LineKind::ReadResult { .. } => {
                reads += 1;
                let data = params["summary"]["data"].clone();
                if last.get(&pair) != Some(&data) {
                    changes.push(serde_json::json!({"address": pair.0, "length": pair.1,
                        "data": data, "result_event_seq": params["event_seq"]}));
                    last.insert(pair, data);
                }
            }
            _ => passed.push(line.clone()),
        }
        let seq = params["event_seq"].as_u64().unwrap();
        let time_ms = params["time_ms"].as_u64().unwrap();
        logs.append(session, seq, time_ms, text, &kind, true);
    }
    logs.finish();
    assert_eq!(logs.stopped(), None);
    let written = file_events(&dir, session);
    let logged: Vec<serde_json::Value> = written
        .iter()
        .filter(|line| line["method"] == READ_METHOD)
        .map(|line| {
            let params = &line["params"];
            serde_json::json!({"address": params["summary"]["address"],
                "length": params["summary"]["length"], "data": params["summary"]["data"],
                "result_event_seq": params["result_event_seq"]})
        })
        .collect();
    assert_eq!(logged, changes);
    let folded: u64 = written
        .iter()
        .filter(|line| line["method"] == READ_REPEATED_METHOD)
        .map(|line| line["params"]["count"].as_u64().unwrap())
        .sum();
    assert!(folded > 0);
    assert_eq!(folded + logged.len() as u64, reads);
    for seq in CHANGED_BY_HAND {
        assert!(
            logged.iter().any(|line| line["result_event_seq"] == seq),
            "the hand-changed read at {seq}"
        );
    }
    let others: Vec<serde_json::Value> = written
        .into_iter()
        .filter(|line| line["method"] != READ_METHOD && line["method"] != READ_REPEATED_METHOD)
        .collect();
    assert_eq!(others, passed);
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Writer held by locking logs.files (taken for every append and close)
const HELD_WAIT: Duration = Duration::from_secs(10);

fn writer_logs(name: &str) -> (PathBuf, Arc<SessionLogs>) {
    let dir = temporary_dir(name);
    let limits = session_limits(ROOMY);
    (dir.clone(), Arc::new(open_logs(&dir, limits, no_warning)))
}

// Run call on own thread (fail unless it returns while writer held)
fn returns_while_held(what: &str, call: impl FnOnce() + Send + 'static) {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        call();
        let _ = done.send(());
    });
    assert!(
        finished.recv_timeout(HELD_WAIT).is_ok(),
        "{what} waited on the held writer"
    );
}

// Writer gap line for count lines lost by session
fn gap_line(session: SessionId, from_seq: u64, to_seq: u64, count: u64, time_ms: u64) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"log.gap\",\"params\":{{\"session_id\":{},\
         \"from_event_seq\":{from_seq},\"to_event_seq\":{to_seq},\"count\":{count},\"time_ms\":{time_ms}}}}}",
        serde_json::to_string(&session).unwrap()
    )
}

#[test]
fn a_held_writer_never_holds_up_a_line_a_close_or_a_stop_read() {
    // Bound of lines plus one, close and stopped return while writer held
    assert_eq!(LOG_GAP_METHOD, "log.gap");
    let (dir, logs) = writer_logs("session-writer-held");
    let writer = Arc::new(SessionLogWriter::start(Arc::clone(&logs), 90));
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let held = logs.files.lock().unwrap();
    let lines = Arc::clone(&writer);
    returns_while_held("a bound's worth of lines and one past it", move || {
        for (n, seq) in (1..=4_u64).enumerate() {
            lines.line(
                a,
                seq,
                NOW_MS + seq - 1,
                json_line(n, 30),
                LineKind::Other,
                true,
            );
        }
    });
    let close = Arc::clone(&writer);
    returns_while_held("the close", move || close.close(a));
    let stop = Arc::clone(&writer);
    returns_while_held("the stop read", move || assert_eq!(stop.stopped(), None));
    drop(held);
    writer.drain();
    assert_eq!(
        body(&dir.join("sessions").join(session_file(NOW_MS, a))),
        [
            json_line(0, 30),
            json_line(1, 30),
            json_line(2, 30),
            gap_line(a, 4, 4, 1, NOW_MS + 3)
        ]
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn interleaved_sessions_each_get_their_lines_in_order_and_then_the_close() {
    // Close before last line would send that line to second file
    let (dir, logs) = writer_logs("session-writer-order");
    let writer = SessionLogWriter::start(logs, SESSION_LOG_QUEUE_BYTES);
    let sessions = [
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xc3_u128.to_be_bytes()),
    ];
    for (n, step) in (0..30_u64).enumerate() {
        writer.line(
            sessions[n % 3],
            step / 3 + 1,
            NOW_MS + step,
            json_line(n, 40),
            LineKind::Other,
            true,
        );
    }
    for session in sessions {
        writer.close(session);
    }
    writer.drain();
    let folder = dir.join("sessions");
    let names: Vec<String> = sessions
        .iter()
        .zip(0_u64..)
        .map(|(&session, k)| session_file(NOW_MS + k, session))
        .collect();
    assert_eq!(entries(&folder), names);
    for (k, name) in names.iter().enumerate() {
        let expected: Vec<String> = (0..10).map(|step| json_line(step * 3 + k, 40)).collect();
        assert_eq!(body(&folder.join(name)), expected, "{name}");
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lines_past_the_bound_drop_and_the_next_message_carries_one_gap_line() {
    // Held writer, 90-byte bound: two 30-byte lines kept, two 40-byte drop
    // Line filling bound carries gap, next drops, close carries its own gap
    let (dir, logs) = writer_logs("session-writer-gap");
    let writer = SessionLogWriter::start(Arc::clone(&logs), 90);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let held = logs.files.lock().unwrap();
    writer.line(a, 1, NOW_MS, json_line(1, 30), LineKind::Other, true);
    writer.line(a, 2, NOW_MS + 1, json_line(2, 30), LineKind::Other, true);
    writer.line(a, 3, NOW_MS + 2, json_line(3, 40), LineKind::Other, true);
    writer.line(a, 4, NOW_MS + 3, json_line(4, 40), LineKind::Other, true);
    writer.line(a, 5, NOW_MS + 4, json_line(5, 30), LineKind::Other, true);
    writer.line(a, 6, NOW_MS + 5, json_line(6, 30), LineKind::Other, true);
    writer.close(a);
    drop(held);
    writer.drain();
    assert_eq!(
        body(&dir.join("sessions").join(session_file(NOW_MS, a))),
        [
            json_line(1, 30),
            json_line(2, 30),
            gap_line(a, 3, 4, 2, NOW_MS + 2),
            json_line(5, 30),
            gap_line(a, 6, 6, 1, NOW_MS + 5)
        ]
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_session_whose_every_line_dropped_gets_a_file_with_only_its_gap_line() {
    // Line over bound drops even into empty queue (close writes gap alone)
    // File named by first dropped line time, other session untouched
    let (dir, logs) = writer_logs("session-writer-all-dropped");
    let writer = SessionLogWriter::start(logs, 29);
    let (a, b) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
    );
    writer.line(a, 7, NOW_MS + 3, json_line(7, 30), LineKind::Other, true);
    writer.line(b, 1, NOW_MS + 4, json_line(1, 29), LineKind::Other, true);
    writer.line(a, 8, NOW_MS + 5, json_line(8, 30), LineKind::Other, true);
    writer.close(a);
    writer.close(b);
    writer.drain();
    let folder = dir.join("sessions");
    let (a_name, b_name) = (session_file(NOW_MS + 3, a), session_file(NOW_MS + 4, b));
    assert_eq!(entries(&folder), [a_name.clone(), b_name.clone()]);
    assert_eq!(
        body(&folder.join(a_name)),
        [gap_line(a, 7, 8, 2, NOW_MS + 3)]
    );
    assert_eq!(body(&folder.join(b_name)), [json_line(1, 29)]);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn drain_writes_what_was_queued_while_held_and_later_lines_write_on_the_caller() {
    let (dir, logs) = writer_logs("session-writer-drain");
    let writer = SessionLogWriter::start(Arc::clone(&logs), SESSION_LOG_QUEUE_BYTES);
    let (a, b) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
    );
    let held = logs.files.lock().unwrap();
    writer.line(a, 1, NOW_MS, json_line(1, 30), LineKind::Other, true);
    writer.line(b, 1, NOW_MS + 1, json_line(2, 30), LineKind::Other, true);
    writer.close(a);
    drop(held);
    writer.drain();
    writer.drain();
    let folder = dir.join("sessions");
    assert_eq!(
        body(&folder.join(session_file(NOW_MS, a))),
        [json_line(1, 30)]
    );
    writer.line(b, 2, NOW_MS + 2, json_line(3, 30), LineKind::Other, true);
    assert_eq!(
        body(&folder.join(session_file(NOW_MS + 1, b))),
        [json_line(2, 30), json_line(3, 30)]
    );
    writer.close(b);
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

// Writer takes queued line (non-waiting drain would have returned)
const WRITER_TAKES_LINE: Duration = Duration::from_millis(200);

#[test]
fn drain_waits_for_the_line_the_held_writer_has_taken() {
    // Line taken by writer before files held is written before drain returns
    let (dir, logs) = writer_logs("session-writer-drain-held");
    let writer = Arc::new(SessionLogWriter::start(
        Arc::clone(&logs),
        SESSION_LOG_QUEUE_BYTES,
    ));
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let held = logs.files.lock().unwrap();
    writer.line(a, 1, NOW_MS, json_line(1, 30), LineKind::Other, true);
    std::thread::sleep(WRITER_TAKES_LINE);
    let (done, drained) = std::sync::mpsc::channel();
    let draining = Arc::clone(&writer);
    let call = std::thread::spawn(move || {
        draining.drain();
        let _ = done.send(());
    });
    assert!(
        drained.recv_timeout(WRITER_TAKES_LINE).is_err(),
        "drain returned while the writer held a line"
    );
    drop(held);
    call.join().unwrap();
    assert_eq!(
        body(&dir.join("sessions").join(session_file(NOW_MS, a))),
        [json_line(1, 30)]
    );
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

// Short SESSION_LOG_EXIT_WAIT stand-in, and loaded-host slack
const EXIT_WAIT_UNDER_TEST: Duration = Duration::from_millis(300);
const EXIT_WAIT_SLACK: Duration = Duration::from_secs(2);

#[test]
fn flush_before_exit_waits_for_the_queue_and_gives_up_at_its_bound_on_a_held_writer() {
    // Free writer: flush returns after all queued lines written
    // Held writer: costs bound only, lines wait for it
    let (dir, logs) = writer_logs("session-writer-exit");
    let folder = dir.join("sessions");
    let writer = SessionLogWriter::start(Arc::clone(&logs), SESSION_LOG_QUEUE_BYTES);
    let (a, b) = (
        SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        SessionId::from_be_bytes(0xb2_u128.to_be_bytes()),
    );
    for (n, seq) in (1..=2000_u64).enumerate() {
        writer.line(a, seq, NOW_MS, json_line(n, 100), LineKind::Other, true);
    }
    writer.flush_before_exit(EXIT_WAIT_UNDER_TEST * 10);
    assert_eq!(body(&folder.join(session_file(NOW_MS, a))).len(), 2000);

    let writer = SessionLogWriter::start(Arc::clone(&logs), SESSION_LOG_QUEUE_BYTES);
    let held = logs.files.lock().unwrap();
    writer.line(b, 1, NOW_MS + 1, json_line(1, 30), LineKind::Other, true);
    let begun = Instant::now();
    writer.flush_before_exit(EXIT_WAIT_UNDER_TEST);
    let took = begun.elapsed();
    assert!(
        took >= EXIT_WAIT_UNDER_TEST && took < EXIT_WAIT_UNDER_TEST + EXIT_WAIT_SLACK,
        "{took:?}"
    );
    assert_eq!(entries(&folder), [session_file(NOW_MS, a)]);
    drop(held);
    writer.drain();
    assert_eq!(
        body(&folder.join(session_file(NOW_MS + 1, b))),
        [json_line(1, 30)]
    );
    fs::remove_dir_all(dir).unwrap();
}

// Lines 100 bytes, bound holds ten, each batch of 8 waits for writer
// Five batches pass four bounds of lines
const KEPT_UP_BOUND: usize = 1_000;
const KEPT_UP_BATCH: usize = 8;

#[test]
fn more_lines_than_the_bound_in_total_all_reach_the_file_while_the_writer_keeps_up() {
    // Bound limits what waits, not what passes
    let (dir, logs) = writer_logs("session-writer-kept-up");
    let writer = SessionLogWriter::start(Arc::clone(&logs), KEPT_UP_BOUND);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let path = dir.join("sessions").join(session_file(NOW_MS, a));
    let mut sent = Vec::new();
    for batch in 0..5 {
        for _ in 0..KEPT_UP_BATCH {
            let line = json_line(sent.len(), 100);
            let seq = sent.len() as u64 + 1;
            writer.line(
                a,
                seq,
                NOW_MS + seq - 1,
                line.clone(),
                LineKind::Other,
                true,
            );
            sent.push(line);
        }
        let deadline = Instant::now() + HELD_WAIT;
        while written_body(&path).is_none_or(|lines| lines.len() != sent.len()) {
            assert!(Instant::now() < deadline, "batch {batch} never written");
            std::thread::sleep(FOLD_POLL);
        }
    }
    assert!(sent.len() * 101 > 4 * KEPT_UP_BOUND);
    writer.drain();
    assert_eq!(body(&path), sent);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_polled_segment_read_waits_for_a_whole_header_line() {
    let dir = temporary_dir("session-polled-read");
    let path = dir.join("segment.jsonl");
    assert_eq!(written_body(&path), None);
    let header = serde_json::json!({ "method": LOG_SEGMENT_METHOD }).to_string();
    let (first, second) = (json_line(1, 30), json_line(2, 30));
    for (text, expected) in [
        (String::new(), None),
        (header.clone(), None),
        (format!("{header}\n"), Some(vec![])),
        (format!("{header}\n{}", &first[..10]), Some(vec![])),
        (
            format!("{header}\n{first}\n{second}\n"),
            Some(vec![first.clone(), second.clone()]),
        ),
    ] {
        fs::write(&path, &text).unwrap();
        assert_eq!(written_body(&path), expected, "{text}");
    }
    // Segment walk with no sessions folder, then no current file
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    assert!(written_events(&dir, a).is_empty());
    fs::create_dir(dir.join("sessions")).unwrap();
    assert!(written_events(&dir, a).is_empty());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
#[should_panic(expected = "segment.jsonl")]
fn a_polled_segment_read_still_checks_a_whole_header() {
    let dir = temporary_dir("session-polled-header");
    let path = dir.join("segment.jsonl");
    let gap = serde_json::json!({ "method": LOG_GAP_METHOD });
    fs::write(&path, format!("{gap}\n")).unwrap();
    written_body(&path);
}

// Operator token: 64 lowercase hex, owner only, no temporary left
// Clean stop removes it, a file another hub wrote stays
#[test]
fn the_operator_token_file_is_private_and_goes_only_while_it_is_ours() {
    let dir = temporary_dir("operator-token");
    let file = dir.join(OPERATOR_TOKEN_FILE);
    let mut guard = InstanceGuard::acquire(&dir).unwrap();
    let token = guard.write_operator_token().unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), token);
    assert_eq!(token.len(), 64);
    assert!(
        token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "{token}"
    );
    assert!(!dir.join(format!("{OPERATOR_TOKEN_FILE}.tmp")).exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    }
    let again = guard.write_operator_token().unwrap();
    assert_ne!(again, token);
    assert_eq!(fs::read_to_string(&file).unwrap(), again);
    drop(guard);
    assert!(!file.exists());

    // Fresh run folder so a child copy of an older lock cannot hold it
    let second_dir = temporary_dir("operator-token-second");
    let file = second_dir.join(OPERATOR_TOKEN_FILE);
    let mut guard = InstanceGuard::acquire(&second_dir).unwrap();
    guard.write_operator_token().unwrap();
    fs::write(&file, "another hub").unwrap();
    drop(guard);
    assert_eq!(fs::read_to_string(&file).unwrap(), "another hub");
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(second_dir).unwrap();
}

// With or without a data root override the hub writes its token
#[test]
fn a_hub_writes_its_operator_token_with_and_without_a_data_root_override() {
    let dir = temporary_dir("operator-token-roots");
    let environment: BTreeMap<String, OsString> = [
        ("LOCALAPPDATA", dir.join("local")),
        ("XDG_STATE_HOME", dir.join("state")),
        ("XDG_RUNTIME_DIR", dir.join("runtime")),
    ]
    .into_iter()
    .map(|(name, folder)| (name.to_owned(), folder.into_os_string()))
    .collect();
    for data_dir in [Some(dir.join("data")), None] {
        let paths =
            HubPaths::for_user(data_dir.as_deref(), &environment, HostOs::current()).unwrap();
        let mut guard = InstanceGuard::acquire(&paths.run_dir).unwrap();
        let token = guard.write_operator_token().unwrap();
        let file = paths.run_dir.join(OPERATOR_TOKEN_FILE);
        assert_eq!(fs::read_to_string(&file).unwrap(), token, "{data_dir:?}");
    }
    fs::remove_dir_all(dir).unwrap();
}

// Discovery and operator token writes are renamed only
// Proves call order only, not sync effect
#[test]
fn discovery_and_operator_token_writes_are_renamed_only() {
    use opi_crash::test_support::take_write_steps;
    let dir = temporary_dir("renamed-only");
    let mut guard = InstanceGuard::acquire(&dir.join("run")).unwrap();
    let _ = take_write_steps();
    guard.publish(&record("ws://127.0.0.1:8391")).unwrap();
    assert_eq!(take_write_steps(), ["write", "rename"]);
    guard.write_operator_token().unwrap();
    assert_eq!(take_write_steps(), ["write", "rename"]);
    drop(guard);
    fs::remove_dir_all(dir).unwrap();
}

// Sessions folder that is a link: refused, its target left alone
#[cfg(unix)]
#[test]
fn a_sessions_folder_link_is_refused_in_the_hub_log() {
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let dir = temporary_dir("session-logs-folder-link");
    let outside = dir.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("kept"), "kept\n").unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("sessions")).unwrap();
    let logs = open_logs(&dir, session_limits(UNIT), record);
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    put(&logs, a, 1, NOW_MS, &json_line(0, 30));
    session_warning(&WARNINGS.lock().unwrap(), "is a link", "sessions");
    assert_eq!(entries(&outside), ["kept"]);
    assert_eq!(fs::read_to_string(outside.join("kept")).unwrap(), "kept\n");
    drop(logs);
    fs::remove_dir_all(dir).unwrap();
}

// Session file that is a link, or loose, is refused and left alone
#[cfg(unix)]
#[test]
fn a_session_file_link_is_left_alone() {
    use std::os::unix::fs::PermissionsExt;
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record(line: &str) {
        WARNINGS.lock().unwrap().push(line.to_owned());
    }
    let a = SessionId::from_be_bytes(0xa1_u128.to_be_bytes());
    let name = session_file(NOW_MS, a);
    for (row, reason) in [
        ("link", "is a link"),
        ("loose", "is open to other accounts"),
    ] {
        WARNINGS.lock().unwrap().clear();
        let dir = temporary_dir(&format!("session-file-{row}"));
        let sessions = dir.join("sessions");
        fs::create_dir(&sessions).unwrap();
        fs::set_permissions(&sessions, fs::Permissions::from_mode(0o700)).unwrap();
        let target = if row == "link" {
            let outside = dir.join("outside");
            fs::write(&outside, "kept\n").unwrap();
            std::os::unix::fs::symlink(&outside, sessions.join(&name)).unwrap();
            outside
        } else {
            let planted = sessions.join(&name);
            fs::write(&planted, "kept\n").unwrap();
            fs::set_permissions(&planted, fs::Permissions::from_mode(0o664)).unwrap();
            planted
        };
        let logs = open_logs(&dir, session_limits(UNIT), record);
        put(&logs, a, 1, NOW_MS, &json_line(0, 30));
        session_warning(&WARNINGS.lock().unwrap(), reason, &name);
        assert_eq!(fs::read_to_string(&target).unwrap(), "kept\n", "{row}");
        drop(logs);
        fs::remove_dir_all(dir).unwrap();
    }
}

// Each host OS maps to its catalog platform, on every host
#[test]
fn each_host_os_maps_to_its_catalog_platform() {
    assert_eq!(
        catalog_platform(HostOs::Windows),
        Some(HostPlatform::Windows)
    );
    assert_eq!(catalog_platform(HostOs::Linux), Some(HostPlatform::Linux));
    assert_eq!(catalog_platform(HostOs::Unsupported), None);
}

// Each supported OS comes back from its catalog platform
#[test]
fn each_supported_os_comes_back_from_its_catalog_platform() {
    for os in [HostOs::Windows, HostOs::Linux] {
        assert_eq!(host_os(catalog_platform(os).unwrap()), os);
    }
}

// Key to the state folder, hub.crt and access.key to the run folder
#[test]
fn access_writes_the_key_to_state_and_the_access_files_to_run() {
    let dir = temporary_dir("access-folders");
    let (state_dir, run_dir) = (dir.join("state"), dir.join("run"));
    let state = PrivateFolder::check(&state_dir, FolderKind::State).unwrap();
    let run = PrivateFolder::check(&run_dir, FolderKind::Run).unwrap();
    let access = HubAccess::write(&state, &run).unwrap();
    assert_eq!(entries(&state_dir), ["hub-identity.key"]);
    assert_eq!(entries(&run_dir), [ACCESS_KEY_FILE, "hub.crt"]);
    let written: serde_json::Value =
        serde_json::from_slice(&fs::read(run_dir.join(ACCESS_KEY_FILE)).unwrap()).unwrap();
    let token = written["token"].as_str().unwrap();
    assert!(access.owner().admits(token));
    assert_eq!(written["cert"], access.identity().cert_pem());
    fs::remove_dir_all(dir).unwrap();
}
