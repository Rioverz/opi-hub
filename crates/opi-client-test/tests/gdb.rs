//! opi-hub GDB door over the wire (per-session loopback listener)

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use opi_client_test::{SECOND_REGION, SECOND_REGION_NAME};
use opi_hub::{
    CatalogConfig, CommandDeadlines, EndpointConfig, HubLog, HubServer, HubServerTask,
    HubTargetCatalog, OriginPolicy, RpcState, STATUS_POLL_INTERVAL, SupervisorConfig, TestSocket,
    dial_task, unix_time_ms,
};
use opi_protocol::{
    GDB_WRITE_STALL_BOUND, HubNegotiateParams, RPC_API_VERSION, RpcNotification, RpcResponse,
};
use opi_spawn::{WorkerProgram, scripted_worker as worker_path};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio_tungstenite::tungstenite::Message;

#[path = "common/hub_log_child.rs"]
mod hub_log_child;
use hub_log_child::{HUB_LOG_CHILD, hub_log_of_child};

type Socket = TestSocket;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(20);
// GDB answer, close or event wait (hang guard, not speed bound)
const ANSWER_BOUND: Duration = Duration::from_secs(5);
// Closed listener refuses connect within this bound
const CLOSE_BOUND: Duration = Duration::from_secs(2);
// Quiet time that ends a notification collection
const QUIET_PERIOD: Duration = Duration::from_millis(300);

fn command_log(label: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("opi-client-test-gdb-{label}-{unique}.log"))
}

fn logged(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

// Worker commands in log (without heartbeats)
fn commands(log: &Path) -> Vec<String> {
    logged(log)
        .into_iter()
        .filter(|line| line != "heartbeat")
        .collect()
}

async fn server(scenario: &str, log: &Path) -> HubServerTask {
    hub(scenario, &[], log).spawn().await.unwrap()
}

// Server polled as shipped hub (sees core halt by itself)
//   extra: extra worker options
async fn polled_server(scenario: &str, extra: &[&str], log: &Path) -> HubServerTask {
    hub(scenario, extra, log)
        .poll_status(STATUS_POLL_INTERVAL)
        .spawn()
        .await
        .unwrap()
}

fn hub(scenario: &str, extra: &[&str], log: &Path) -> HubServer {
    HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        hub_state(scenario, extra, log),
    )
    .unwrap()
}

// opi-hub state (scripted worker runs scenario with extra options)
fn hub_state(scenario: &str, extra: &[&str], log: &Path) -> RpcState {
    budgeted_state(scenario, extra, log, 4)
}

// opi-hub state with max_restarts worker restarts (the crash budget)
fn budgeted_state(scenario: &str, extra: &[&str], log: &Path, max_restarts: u32) -> RpcState {
    let none = std::env::temp_dir().join("opi-client-test-no-user-targets");
    catalog_state(scenario, extra, log, max_restarts, &none)
}

// opi-hub state whose catalog reads user target files from user_targets
fn catalog_state(
    scenario: &str,
    extra: &[&str],
    log: &Path,
    max_restarts: u32,
    user_targets: &Path,
) -> RpcState {
    let catalog = CatalogConfig {
        user_target_dir: user_targets.to_owned(),
    };
    let mut args = vec![scenario, "--command-log", log.to_str().unwrap()];
    args.extend_from_slice(extra);
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(worker_path(), &args),
        queue_capacity: 4,
        startup_timeout: CommandDeadlines::FROZEN.short,
        deadlines: CommandDeadlines::uniform(COMMAND_TIMEOUT),
        max_restarts,
        discovery_deadline: COMMAND_TIMEOUT,
    };
    RpcState::with_supervisor(config, Arc::new(HubTargetCatalog::load(&catalog).unwrap()))
}

async fn negotiated(task: &HubServerTask) -> Socket {
    let mut socket = dial_task(task).await.unwrap();
    let params = serde_json::to_value(HubNegotiateParams {
        client_api_version: RPC_API_VERSION.to_owned(),
    })
    .unwrap();
    let negotiation = rpc(&mut socket, "hub.negotiate", params).await;
    assert_eq!(negotiation.result.unwrap()["accepted"], true);
    socket
}

async fn rpc(socket: &mut Socket, method: &str, params: serde_json::Value) -> RpcResponse {
    let mut request = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method});
    if !params.is_null() {
        request["params"] = params;
    }
    socket
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    loop {
        let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
        let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
        if frame.get("id").is_some() {
            return serde_json::from_value(frame).unwrap();
        }
    }
}

// Error code of a request that must fail
async fn refused(socket: &mut Socket, method: &str, params: serde_json::Value) -> i32 {
    let response = rpc(socket, method, params).await;
    response
        .error
        .unwrap_or_else(|| panic!("{method} succeeded: {:?}", response.result))
        .code
}

// Notifications until quiet time (method and params)
async fn notifications(socket: &mut Socket) -> Vec<(String, serde_json::Value)> {
    let mut seen = Vec::new();
    while let Ok(Some(Ok(frame))) = tokio::time::timeout(QUIET_PERIOD, socket.next()).await {
        if let Message::Text(text) = frame {
            let notification: RpcNotification = serde_json::from_str(&text).unwrap();
            seen.push((notification.method, notification.params.unwrap()));
        }
    }
    seen
}

// Control and recovery events among seen (with params)
fn lease_events(seen: &[(String, serde_json::Value)]) -> Vec<(&str, &serde_json::Value)> {
    seen.iter()
        .filter(|(method, _)| {
            method == "session.control_changed" || method == "session.target_recovered"
        })
        .map(|(method, params)| (method.as_str(), params))
        .collect()
}

// Controller on running core (attached without reset)
// Plus subscribed watcher that has read everything so far
struct Bench {
    task: HubServerTask,
    log: PathBuf,
    owner: Socket,
    watcher: Socket,
    session: serde_json::Value,
    controller: serde_json::Value,
    // GDB door named by attach reply status
    door: String,
}

impl Bench {
    async fn start(scenario: &str, label: &str) -> Self {
        let log = command_log(label);
        let task = server(scenario, &log).await;
        let bench = Self::on(task, log, serde_json::json!({})).await;
        let status = bench.status().await;
        assert_eq!(status["run_state"], "running", "{status}");
        bench
    }

    // Polled hub running scenario with extra (core as worker reports)
    async fn polled(scenario: &str, extra: &[&str], label: &str) -> Self {
        let log = command_log(label);
        let task = polled_server(scenario, extra, &log).await;
        Self::on(task, log, serde_json::json!({})).await
    }

    // Attach to F030 by name under reset (as hub_shell.rs flash tests)
    // Explicit identity, so flash gate passes
    async fn flashable(scenario: &str, label: &str) -> Self {
        let log = command_log(label);
        let task = server(scenario, &log).await;
        Self::flashable_on(task, log).await
    }

    // As flashable, on a hub already started
    async fn flashable_on(task: HubServerTask, log: PathBuf) -> Self {
        Self::on(
            task,
            log,
            serde_json::json!({"target": "stm32f030c8", "under_reset": true}),
        )
        .await
    }

    // Attach with extra added to attach params
    async fn on(task: HubServerTask, log: PathBuf, extra: serde_json::Value) -> Self {
        let mut owner = negotiated(&task).await;
        let mut watcher = negotiated(&task).await;
        let attached = rpc(&mut owner, "session.attach", {
            let mut params = serde_json::json!(
                {"client_id": "cli", "probe": "scripted-probe", "under_reset": false}
            );
            params
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            params
        })
        .await;
        let status = attached
            .result
            .unwrap_or_else(|| panic!("the attach failed: {:?}", attached.error))["status"]
            .clone();
        let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
        assert!(subscribed.result.is_some(), "{subscribed:?}");
        let door = status["gdb_address"]
            .as_str()
            .unwrap_or_else(|| panic!("the attach opened no GDB door: {status}"))
            .to_owned();
        Self {
            task,
            log,
            owner,
            watcher,
            session: status["session_id"].clone(),
            controller: status["controller"].clone(),
            door,
        }
    }

    fn named(&self) -> serde_json::Value {
        serde_json::json!({"session_id": self.session})
    }

    // Session GDB door (gdb.info from own connection)
    async fn address(&self) -> String {
        let mut socket = negotiated(&self.task).await;
        let info = rpc(&mut socket, "gdb.info", self.named()).await;
        let info = info.result.unwrap();
        assert_eq!(info["enabled"], true, "{info}");
        info["connection_string"].as_str().unwrap().to_owned()
    }

    // Door with control released for GDB (release event read)
    async fn open(&mut self) -> String {
        let address = self.address().await;
        assert_eq!(address, self.door);
        let named = self.named();
        let released = rpc(&mut self.owner, "session.release_control", named).await;
        assert!(released.result.is_some(), "{released:?}");
        notifications(&mut self.watcher).await;
        address
    }

    async fn controller_now(&mut self) -> serde_json::Value {
        let named = self.named();
        let status = rpc(&mut self.watcher, "session.status", named).await;
        status.result.unwrap()["controller"].clone()
    }

    async fn run_state(&mut self) -> serde_json::Value {
        let named = self.named();
        let status = rpc(&mut self.watcher, "session.status", named).await;
        status.result.unwrap()["run_state"].clone()
    }

    async fn status(&self) -> serde_json::Value {
        let mut socket = negotiated(&self.task).await;
        let status = rpc(&mut socket, "session.status", self.named()).await;
        status.result.unwrap()
    }

    async fn finish(self) {
        self.task.shutdown().await;
        let _ = std::fs::remove_file(self.log);
    }
}

// Frame body as RSP packet with checksum
fn packet(body: &str) -> Vec<u8> {
    let sum = body.bytes().fold(0u8, u8::wrapping_add);
    format!("${body}#{sum:02x}").into_bytes()
}

async fn connect(address: &str) -> TcpStream {
    tokio::time::timeout(ANSWER_BOUND, TcpStream::connect(address))
        .await
        .expect("the GDB endpoint did not accept")
        .expect("the GDB endpoint refused a connect")
}

// opi-hub reply to bytes (up to hash and two checksum digits)
async fn ask(stream: &mut TcpStream, bytes: &[u8]) -> String {
    stream.write_all(bytes).await.unwrap();
    reply(stream).await
}

// Next opi-hub output up to end of one packet
async fn reply(stream: &mut TcpStream) -> String {
    let mut answer = Vec::new();
    let mut chunk = [0u8; 1024];
    let deadline = Instant::now() + ANSWER_BOUND;
    loop {
        if let Some(hash) = answer.iter().position(|byte| *byte == b'#')
            && answer.len() >= hash + 3
        {
            return String::from_utf8(answer).unwrap();
        }
        let read = tokio::time::timeout_at(deadline.into(), stream.read(&mut chunk))
            .await
            .expect("no GDB answer in time")
            .unwrap();
        assert_ne!(read, 0, "the GDB endpoint closed instead of answering");
        answer.extend_from_slice(&chunk[..read]);
    }
}

// opi-hub closes socket (read sees end, nothing before it)
async fn closed_by_the_hub(stream: &mut TcpStream) {
    let mut chunk = [0u8; 1024];
    let read = tokio::time::timeout(ANSWER_BOUND, stream.read(&mut chunk))
        .await
        .expect("opi-hub kept the socket open");
    match read {
        Ok(count) => assert_eq!(count, 0, "{:?}", &chunk[..count]),
        // Reset counts as close
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
    }
}

// opi-hub acks packet then closes socket (nothing else before end)
async fn acked_then_closed(stream: &mut TcpStream) {
    let mut seen = Vec::new();
    let mut chunk = [0u8; 1024];
    let deadline = Instant::now() + ANSWER_BOUND;
    loop {
        let read = tokio::time::timeout_at(deadline.into(), stream.read(&mut chunk))
            .await
            .expect("opi-hub kept the socket open");
        match read {
            Ok(0) => break,
            Ok(count) => seen.extend_from_slice(&chunk[..count]),
            // Reset counts as close
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
                break;
            }
        }
    }
    assert_eq!(seen, b"+", "{:?}", String::from_utf8_lossy(&seen));
}

// Listener gone (connect refused within close bound)
async fn refuses_connects(address: &str) {
    let deadline = Instant::now() + CLOSE_BOUND;
    loop {
        match TcpStream::connect(address).await {
            Err(_) => return,
            Ok(stream) => drop(stream),
        }
        assert!(
            Instant::now() < deadline,
            "the GDB listener at {address} still accepts"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// GDB client holding control (its events read)
async fn seized(bench: &mut Bench, address: &str) -> (TcpStream, serde_json::Value) {
    let mut client = connect(address).await;
    let answer = ask(&mut client, &packet("qSupported:multiprocess+;swbreak+")).await;
    assert!(answer.starts_with("+$PacketSize=1000;"), "{answer}");
    let seen = notifications(&mut bench.watcher).await;
    let lease = lease_events(&seen);
    assert_eq!(lease.len(), 1, "{seen:?}");
    assert_eq!(lease[0].0, "session.control_changed");
    (client, lease[0].1["to"].clone())
}

// Decoded refusal of first GDB packet (after its ack)
// opi-hub then waits for GDB ack
async fn refused_gdb(address: &str) -> (TcpStream, String) {
    let mut gdb = connect(address).await;
    let answer = ask(&mut gdb, &packet("qSupported:multiprocess+;swbreak+")).await;
    let refusal = body(&answer);
    assert!(refusal.starts_with("E."), "{answer}");
    (gdb, refusal)
}

// Seconds from a refusal text of the form held by name (kind) for n s
fn held_seconds(text: &str, name_and_kind: &str) -> Option<u64> {
    text.strip_prefix(&format!("held by {name_and_kind} for "))?
        .strip_suffix(" s")?
        .parse()
        .ok()
}

// Seconds of a wire refusal body (E. then the held by text)
fn wire_refusal_seconds(body: &str, name_and_kind: &str) -> Option<u64> {
    held_seconds(body.strip_prefix("E.")?, name_and_kind)
}

// Seconds of refusal line GDB printed (E. kept by GDB 10, not 15 on)
fn printed_refusal_seconds(line: &str, name_and_kind: &str) -> Option<u64> {
    let (_, shown) = line.split_once("Remote failure reply: ")?;
    let shown = shown.trim_end();
    held_seconds(shown.strip_prefix("E.").unwrap_or(shown), name_and_kind)
}

// Check refusal reads held by name (kind) for n s
fn assert_held_by(refusal: &str, name_and_kind: &str) {
    assert!(
        wire_refusal_seconds(refusal, name_and_kind).is_some(),
        "not a refusal by {name_and_kind}: {refusal}"
    );
}

// Attach status names loopback door (accepts before any gdb.info)
#[tokio::test]
async fn the_attach_reply_carries_a_gdb_address_that_accepts_before_any_gdb_info() {
    let bench = Bench::start("success", "door").await;
    let port = bench
        .door
        .strip_prefix("127.0.0.1:")
        .unwrap_or_else(|| panic!("not a loopback door: {}", bench.door));
    assert!(port.parse::<u16>().unwrap() > 0, "{}", bench.door);
    drop(connect(&bench.door).await);
    assert_eq!(bench.status().await["gdb_address"], bench.door.as_str());
    bench.finish().await;
}

// gdb.info gives door to controller and observer alike
// Request without session is invalid params
#[tokio::test]
async fn gdb_info_answers_the_controller_and_an_observer_alike() {
    let mut bench = Bench::start("success", "info").await;
    let named = bench.named();
    let expected = serde_json::json!({"enabled": true, "connection_string": bench.door});
    let from_owner = rpc(&mut bench.owner, "gdb.info", named.clone()).await;
    assert_eq!(from_owner.result, Some(expected.clone()), "{from_owner:?}");
    let from_watcher = rpc(&mut bench.watcher, "gdb.info", named).await;
    assert_eq!(from_watcher.result, Some(expected), "{from_watcher:?}");
    assert_eq!(
        refused(&mut bench.owner, "gdb.info", serde_json::json!({})).await,
        -32602
    );
    assert_eq!(bench.controller_now().await, bench.controller);
    bench.finish().await;
}

// Detach closes door (connect refused in time, gdb.info -32012)
#[tokio::test]
async fn a_detach_closes_the_gdb_address() {
    let mut bench = Bench::start("success", "detach-door").await;
    let named = bench.named();
    let detached = rpc(&mut bench.owner, "session.detach", named.clone()).await;
    assert!(detached.result.is_some(), "{detached:?}");
    refuses_connects(&bench.door).await;
    assert_eq!(refused(&mut bench.watcher, "gdb.info", named).await, -32012);
    bench.finish().await;
}

// Ways controller lets go of session with no GDB connected
#[derive(Debug, Clone, Copy)]
enum LetGo {
    Release,
    Disconnect,
    SeizedByAnother,
}

// Door survives every control change (accepts, still in status)
async fn the_gdb_address_outlives(how: LetGo) {
    let mut bench = Bench::start("success", "let-go").await;
    let named = bench.named();
    match how {
        LetGo::Release => {
            let released = rpc(&mut bench.owner, "session.release_control", named).await;
            assert!(released.result.is_some(), "{released:?}");
        }
        LetGo::Disconnect => {
            bench.owner.close(None).await.unwrap();
        }
        LetGo::SeizedByAnother => {
            let mut params = named;
            params["approval"] = "interactive".into();
            params["reason"] = "bench reset".into();
            let forced = rpc(&mut bench.watcher, "session.force_control", params).await;
            assert!(forced.result.is_some(), "{forced:?}");
        }
    }
    notifications(&mut bench.watcher).await;
    drop(connect(&bench.door).await);
    assert_eq!(bench.status().await["gdb_address"], bench.door.as_str());
    assert_eq!(bench.address().await, bench.door);
    bench.finish().await;
}

#[tokio::test]
async fn the_gdb_address_outlives_its_controllers_release() {
    the_gdb_address_outlives(LetGo::Release).await;
}

#[tokio::test]
async fn the_gdb_address_outlives_its_controllers_disconnect() {
    the_gdb_address_outlives(LetGo::Disconnect).await;
}

#[tokio::test]
async fn the_gdb_address_outlives_a_force_by_another_connection() {
    the_gdb_address_outlives(LetGo::SeizedByAnother).await;
}

// GDB first valid packet halts and takes released running core
// One event (from nobody, as gdb, no reason), old controller refused
#[tokio::test]
async fn a_gdb_entering_a_free_session_takes_the_key_with_one_event() {
    let mut bench = Bench::start("success", "enter").await;
    let address = bench.open().await;
    let mut client = connect(&address).await;
    let answer = ask(&mut client, &packet("qSupported:multiprocess+;swbreak+")).await;
    // Halt sent before answer
    assert!(
        commands(&bench.log).iter().any(|line| line == "halt 1000"),
        "{:?}",
        commands(&bench.log)
    );
    assert!(answer.starts_with("+$PacketSize=1000;"), "{answer}");
    assert!(!answer.contains("QStartNoAckMode"), "{answer}");
    let seen = notifications(&mut bench.watcher).await;
    let lease = lease_events(&seen);
    assert_eq!(lease.len(), 1, "{seen:?}");
    let (method, params) = lease[0];
    assert_eq!(method, "session.control_changed");
    assert!(params["from"].is_null(), "{params}");
    assert!(params["reason"].is_null(), "{params}");
    let to = params["to"].clone();
    assert_eq!(to["role"], "controller");
    assert_eq!(to["kind"], "gdb");
    assert!(to["client_id"].is_null(), "{to}");
    assert_ne!(to["connection_id"], bench.controller["connection_id"]);
    assert_eq!(bench.controller_now().await, to);
    assert!(ask(&mut client, &packet("?")).await.starts_with("+$T05"));
    let named = bench.named();
    assert_eq!(refused(&mut bench.owner, "debug.halt", named).await, -32011);
    assert_eq!(bench.address().await, address);
    bench.finish().await;
}

// Already halted core (first GDB packet takes control, no halt)
#[tokio::test]
async fn a_gdb_entering_a_halted_core_sends_no_halt() {
    let mut bench = Bench::start("success", "enter-halted").await;
    let named = bench.named();
    let halted = rpc(&mut bench.owner, "debug.halt", named).await;
    assert!(halted.result.is_some(), "{halted:?}");
    assert_eq!(bench.run_state().await, "halted");
    let address = bench.open().await;
    let before = commands(&bench.log);
    let mut client = connect(&address).await;
    let answer = ask(&mut client, &packet("qSupported:multiprocess+;swbreak+")).await;
    assert!(answer.starts_with("+$PacketSize=1000;"), "{answer}");
    let seen = notifications(&mut bench.watcher).await;
    let lease = lease_events(&seen);
    assert_eq!(lease.len(), 1, "{seen:?}");
    assert_eq!(lease[0].0, "session.control_changed");
    assert!(lease[0].1["from"].is_null(), "{seen:?}");
    assert_eq!(lease[0].1["to"]["kind"], "gdb");
    assert!(
        seen.iter()
            .all(|(method, params)| method != "session.operation"
                || params["operation"]["kind"] == "debug.list_registers"),
        "{seen:?}"
    );
    let mut described = before;
    described.push("describe_target".to_owned());
    assert_eq!(commands(&bench.log), described);
    assert!(ask(&mut client, &packet("?")).await.starts_with("+$T05"));
    bench.finish().await;
}

// Bare qSupported (no feature list) gets the feature reply, client stays
// Empty list means multiprocess off: thread ids come without a pid
#[tokio::test]
async fn a_bare_qsupported_gets_the_feature_list_and_keeps_the_client() {
    let mut bench = Bench::start("success", "bare-qsupported").await;
    let address = bench.open().await;
    let mut client = connect(&address).await;
    let answer = ask(&mut client, &packet("qSupported")).await;
    assert!(answer.starts_with("+$PacketSize=1000;"), "{answer}");
    assert!(answer.contains(";vContSupported+"), "{answer}");
    assert!(ask(&mut client, &packet("?")).await.starts_with("+$T05"));
    assert_eq!(
        body(&ask(&mut client, &packet("qfThreadInfo")).await),
        "m01"
    );
    bench.finish().await;
}

// Bare qSupported after entry is refused as before: ack, then close
#[tokio::test]
async fn a_bare_qsupported_after_entry_still_closes_the_client() {
    let (bench, mut client) = attended("success", "bare-qsupported-later").await;
    client.write_all(&packet("qSupported")).await.unwrap();
    assert_eq!(until_closed(&mut client).await, b"+");
    bench.finish().await;
}

// Junk first bytes close socket and take nothing (door stays)
#[tokio::test]
async fn junk_closes_the_socket_and_moves_no_lease() {
    let mut bench = Bench::start("success", "junk").await;
    let address = bench.open().await;
    let mut bad_checksum = packet("qSupported");
    let last = bad_checksum.len() - 1;
    bad_checksum[last] = if bad_checksum[last] == b'0' {
        b'1'
    } else {
        b'0'
    };
    for junk in [
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
        bad_checksum,
        vec![0x03],
    ] {
        let mut stream = connect(&address).await;
        stream.write_all(&junk).await.unwrap();
        closed_by_the_hub(&mut stream).await;
        let seen = notifications(&mut bench.watcher).await;
        assert!(seen.is_empty(), "{junk:?}: {seen:?}");
        assert!(bench.controller_now().await.is_null());
    }
    assert!(!commands(&bench.log).iter().any(|line| line == "halt 1000"));
    seized(&mut bench, &address).await;
    bench.finish().await;
}

// Clean D answers OK, resumes core and releases control
// Events as for WebSocket disconnect, old controller retakes door
#[tokio::test]
async fn a_clean_detach_resumes_and_releases_and_the_door_stays() {
    let mut bench = Bench::start("success", "detach").await;
    let address = bench.open().await;
    let (mut client, gdb) = seized(&mut bench, &address).await;
    assert_eq!(ask(&mut client, &packet("D;1")).await, "+$OK#9a");
    closed_by_the_hub(&mut client).await;
    let seen = notifications(&mut bench.watcher).await;
    assert_eq!(commands(&bench.log).last().map(String::as_str), Some("run"));
    assert_released(&seen, &gdb);
    retaken(&mut bench, &address).await;
    bench.finish().await;
}

// While GDB holds, old controller halt refused -32011
// Refusal names GDB client (holding by gdb, since GDB connect)
#[tokio::test]
async fn a_refusal_names_the_gdb_client_that_holds() {
    let mut bench = Bench::start("success", "gdb-holder").await;
    let address = bench.open().await;
    let before_connect = unix_time_ms();
    let (_client, gdb) = seized(&mut bench, &address).await;
    let named = bench.named();
    let halted = rpc(&mut bench.owner, "debug.halt", named).await;
    let after_refusal = unix_time_ms();
    let error = halted.error.expect("the old controller's halt ran");
    assert_eq!(error.code, -32011, "{error:?}");
    let data = error.data.expect("a -32011 with no data");
    assert_eq!(data["code"], "no_controller", "{data}");
    assert_eq!(data["holder"], gdb, "{data}");
    assert_eq!(data["holder"]["kind"], "gdb", "{data}");
    assert_eq!(data["hold"], "gdb", "{data}");
    let since = data["since_ms"].as_u64().expect("no since_ms");
    assert!(
        (before_connect..=after_refusal).contains(&since),
        "{before_connect} <= {since} <= {after_refusal}"
    );
    bench.finish().await;
}

// After GDB release old controller retakes control (same door)
async fn retaken(bench: &mut Bench, address: &str) {
    let named = bench.named();
    let acquired = rpc(&mut bench.owner, "session.acquire_control", named).await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    assert_eq!(bench.address().await, address);
    drop(connect(address).await);
}

// GDB client release after its own command events
// Lease goes to nobody, then session reports client gone
fn assert_released(seen: &[(String, serde_json::Value)], gdb: &serde_json::Value) {
    let lease = lease_events(seen);
    assert_eq!(lease.len(), 2, "{seen:?}");
    assert_eq!(lease[0].0, "session.control_changed");
    assert_eq!(lease[0].1["from"], *gdb);
    assert!(lease[0].1["to"].is_null(), "{seen:?}");
    assert_eq!(lease[1].0, "session.target_recovered");
    assert_eq!(lease[1].1["reason"], "client_disconnected");
    let first = seen
        .iter()
        .position(|(method, _)| method == "session.control_changed")
        .unwrap();
    assert!(
        seen[first..]
            .iter()
            .all(|(method, _)| method != "session.operation"),
        "{seen:?}"
    );
}

// Controller polled on a fresh socket until none, time taken
async fn released(bench: &Bench) -> Duration {
    let started = Instant::now();
    while !bench.status().await["controller"].is_null() {
        assert!(started.elapsed() < ANSWER_BOUND, "control never released");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    started.elapsed()
}

// Refused resume still releases (core left halted, door stays)
#[tokio::test]
async fn a_refused_resume_still_releases_and_the_door_stays() {
    let mut bench = Bench::start("refused-on-run", "refused-run").await;
    let address = bench.open().await;
    let (mut client, gdb) = seized(&mut bench, &address).await;
    assert_eq!(ask(&mut client, &packet("D")).await, "+$OK#9a");
    closed_by_the_hub(&mut client).await;
    let seen = notifications(&mut bench.watcher).await;
    assert_eq!(commands(&bench.log).last().map(String::as_str), Some("run"));
    assert_released(&seen, &gdb);
    assert!(bench.controller_now().await.is_null());
    assert_eq!(bench.run_state().await, "halted");
    retaken(&mut bench, &address).await;
    bench.finish().await;
}

// Unclean end without D (control released, core halted, no run)
#[tokio::test]
async fn a_dropped_client_releases_without_resuming() {
    let mut bench = Bench::start("success", "dropped").await;
    let address = bench.open().await;
    let (client, gdb) = seized(&mut bench, &address).await;
    drop(client);
    let seen = notifications(&mut bench.watcher).await;
    assert_released(&seen, &gdb);
    assert!(
        !commands(&bench.log).iter().any(|line| line == "run"),
        "{:?}",
        commands(&bench.log)
    );
    retaken(&mut bench, &address).await;
    bench.finish().await;
}

// GDB client closed while its core runs releases control
// Core left running with no halt or run after the close
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_closed_while_the_core_runs_releases_and_leaves_it_running() {
    let mut bench = Bench::polled("success", &[], "closed-running").await;
    let address = bench.open().await;
    let (stream, seized_by) = seized(&mut bench, &address).await;
    let mut gdb = WireClient::new(stream);
    let runs = count(&bench.log, "run");
    gdb.send("vCont;c").await;
    running_after(&mut bench, runs).await;
    // Resume labels the holder gdb and the release names that holder
    let gdb_holder = bench.status().await["controller"].clone();
    assert_eq!(gdb_holder["connection_id"], seized_by["connection_id"]);
    assert_eq!(gdb_holder["client_id"], "gdb");
    let halts = count(&bench.log, "halt 1000");
    let runs = count(&bench.log, "run");
    drop(gdb);
    eprintln!("released {:?} after the close", released(&bench).await);
    let seen = notifications(&mut bench.watcher).await;
    assert_released(&seen, &gdb_holder);
    assert_eq!(
        count(&bench.log, "halt 1000"),
        halts,
        "{:?}",
        commands(&bench.log)
    );
    assert_eq!(count(&bench.log, "run"), runs, "{:?}", commands(&bench.log));
    assert_eq!(bench.run_state().await, "running");
    bench.finish().await;
}

// GDB into RPC-held session gets ack and one packet naming holder
// opi-hub closes after GDB ack, nothing moves
#[tokio::test]
async fn a_gdb_into_a_held_session_is_told_who_holds_and_nothing_moves() {
    let mut bench = Bench::start("success", "held").await;
    let (mut gdb, refusal) = refused_gdb(&bench.door).await;
    assert_held_by(&refusal, "cli (rpc)");
    gdb.write_all(b"+").await.unwrap();
    closed_by_the_hub(&mut gdb).await;
    assert!(notifications(&mut bench.watcher).await.is_empty());
    assert_eq!(bench.controller_now().await, bench.controller);
    assert!(!commands(&bench.log).iter().any(|line| line == "halt 1000"));
    bench.finish().await;
}

// Second GDB refused naming first (bench-gdb as gdb)
// Nothing moves, first GDB still answered
#[tokio::test]
async fn a_second_gdb_is_refused_naming_the_first_which_keeps_working() {
    let mut bench = Bench::start("success", "second").await;
    let mut labelled = bench.named();
    labelled["gdb_client_id"] = "bench-gdb".into();
    let info = rpc(&mut bench.owner, "gdb.info", labelled).await;
    assert!(info.result.is_some(), "{info:?}");
    let address = bench.open().await;
    let (mut first, gdb) = seized(&mut bench, &address).await;
    assert_eq!(gdb["client_id"], "bench-gdb");
    let (mut second, refusal) = refused_gdb(&address).await;
    assert_held_by(&refusal, "bench-gdb (gdb)");
    second.write_all(b"+").await.unwrap();
    closed_by_the_hub(&mut second).await;
    assert!(notifications(&mut bench.watcher).await.is_empty());
    assert_eq!(bench.controller_now().await, gdb);
    assert!(ask(&mut first, &packet("?")).await.starts_with("+$T05"));
    bench.finish().await;
}

// Label RSP bytes and newline shown as ? (one line, valid frame)
#[tokio::test]
async fn a_holder_label_with_rsp_bytes_is_shown_safe_on_one_line() {
    let mut bench = Bench::start("success", "unsafe-label").await;
    let mut labelled = bench.named();
    labelled["gdb_client_id"] = "a$b#c}d*e\nf".into();
    let info = rpc(&mut bench.owner, "gdb.info", labelled).await;
    assert!(info.result.is_some(), "{info:?}");
    let address = bench.open().await;
    let (_first, gdb) = seized(&mut bench, &address).await;
    assert_eq!(gdb["client_id"], "a$b#c}d*e\nf");
    let mut second = connect(&address).await;
    let answer = ask(&mut second, &packet("qSupported")).await;
    let frame = answer.strip_prefix('+').unwrap();
    let (sent, checksum) = frame
        .strip_prefix('$')
        .and_then(|rest| rest.split_once('#'))
        .unwrap_or_else(|| panic!("not one frame: {answer}"));
    let sum = sent.bytes().fold(0u8, u8::wrapping_add);
    assert_eq!(checksum, format!("{sum:02x}"), "{answer}");
    assert!(!answer.contains('\n'), "{answer}");
    assert_held_by(sent, "a?b?c?d?e?f (gdb)");
    bench.finish().await;
}

// GDB during a slow one-shot write: ack, E.busy naming write and client
// Then closed, nothing moves, GDB enters after the write reply
#[tokio::test]
async fn a_gdb_during_a_one_shot_write_is_told_the_session_is_busy() {
    let log = command_log("one-shot-busy");
    let task = server("slow-write", &log).await;
    let mut bench = Bench::on(task, log, serde_json::json!({})).await;
    let address = bench.open().await;
    let mut writer = negotiated(&bench.task).await;
    let mut params = bench.named();
    params["client_id"] = "w$r#t".into();
    params["address"] = 0x2000_0000_u32.into();
    params["data"] = "AAAAAA==".into();
    let writing = tokio::spawn(async move { rpc(&mut writer, "debug.write_memory", params).await });
    let started = Instant::now();
    while count(&bench.log, "write_memory") == 0 {
        assert!(
            started.elapsed() < ANSWER_BOUND,
            "no write reached the worker"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (mut gdb, refusal) = refused_gdb(&address).await;
    assert_eq!(refusal, "E.busy: debug.write_memory by w?r?t, try again");
    gdb.write_all(b"+").await.unwrap();
    closed_by_the_hub(&mut gdb).await;
    assert!(bench.controller_now().await.is_null());
    let written = writing.await.unwrap();
    assert!(written.result.is_some(), "{written:?}");
    let seen = notifications(&mut bench.watcher).await;
    assert!(lease_events(&seen).is_empty(), "{seen:?}");
    let (_entered, gdb) = seized(&mut bench, &address).await;
    assert_eq!(gdb["kind"], "gdb", "{gdb}");
    bench.finish().await;
}

// Door label names only next GDB (the one after has no label)
#[tokio::test]
async fn the_door_label_names_the_next_gdb_only() {
    let mut bench = Bench::start("success", "label").await;
    let mut labelled = bench.named();
    labelled["gdb_client_id"] = "bench-gdb".into();
    let info = rpc(&mut bench.watcher, "gdb.info", labelled).await;
    assert!(info.result.is_some(), "{info:?}");
    let address = bench.open().await;
    let (first, gdb) = seized(&mut bench, &address).await;
    assert_eq!(gdb["client_id"], "bench-gdb");
    drop(first);
    let seen = notifications(&mut bench.watcher).await;
    assert_released(&seen, &gdb);
    let (_next, next) = seized(&mut bench, &address).await;
    assert!(next["client_id"].is_null(), "{next}");
    bench.finish().await;
}

// 70-byte label cut to 64 bytes on character boundary
// Non-string label is invalid params
#[tokio::test]
async fn a_door_label_is_cut_to_64_bytes_on_a_character_boundary() {
    let mut bench = Bench::start("success", "long-label").await;
    let mut labelled = bench.named();
    labelled["gdb_client_id"] = "é".repeat(35).into();
    let info = rpc(&mut bench.owner, "gdb.info", labelled.clone()).await;
    assert!(info.result.is_some(), "{info:?}");
    labelled["gdb_client_id"] = 7.into();
    assert_eq!(
        refused(&mut bench.owner, "gdb.info", labelled).await,
        -32602
    );
    let address = bench.open().await;
    let (_client, gdb) = seized(&mut bench, &address).await;
    assert_eq!(gdb["client_id"], "é".repeat(32));
    bench.finish().await;
}

// RPC force with reason ends GDB socket, door refuses GDB naming rpc
// After seizer release new GDB enters from nobody
#[tokio::test]
async fn an_rpc_force_ends_the_gdb_client_and_keeps_the_door() {
    let mut bench = Bench::start("success", "rpc-force").await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    let mut params = bench.named();
    params["approval"] = "interactive".into();
    params["reason"] = "bench reset".into();
    let forced = rpc(&mut bench.owner, "session.force_control", params).await;
    assert!(forced.result.is_some(), "{forced:?}");
    closed_by_the_hub(&mut client).await;
    assert_eq!(bench.controller_now().await, bench.controller);
    let (mut refused_gdb_client, refusal) = refused_gdb(&address).await;
    assert_held_by(&refusal, "cli (rpc)");
    refused_gdb_client.write_all(b"+").await.unwrap();
    closed_by_the_hub(&mut refused_gdb_client).await;
    let named = bench.named();
    let released = rpc(&mut bench.owner, "session.release_control", named).await;
    assert!(released.result.is_some(), "{released:?}");
    notifications(&mut bench.watcher).await;
    let mut entering = connect(&address).await;
    let answer = ask(&mut entering, &packet("qSupported:multiprocess+;swbreak+")).await;
    assert!(answer.starts_with("+$PacketSize=1000;"), "{answer}");
    let seen = notifications(&mut bench.watcher).await;
    let lease = lease_events(&seen);
    assert_eq!(lease.len(), 1, "{seen:?}");
    assert!(lease[0].1["from"].is_null(), "{seen:?}");
    assert_eq!(lease[0].1["to"]["kind"], "gdb");
    bench.finish().await;
}

// Session loss closes GDB socket and door
// Old controller reads as observer (crash-on-read kills worker)
#[tokio::test]
async fn a_session_loss_closes_the_gdb_client_and_listener() {
    let mut bench = Bench::start("crash-on-read", "loss").await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    let mut read = bench.named();
    read["address"] = 0x2000_0000_u32.into();
    read["length"] = 4.into();
    let _ = rpc(&mut bench.owner, "debug.read_memory", read).await;
    closed_by_the_hub(&mut client).await;
    refuses_connects(&address).await;
    bench.finish().await;
}

// Env var with GDB executable path (not program name)
const REAL_GDB: &str = "OPI_TEST_GDB";
// Batch GDB run bound (hang guard, real GDB answers under 1 s)
const REAL_GDB_BOUND: Duration = Duration::from_secs(30);

// GDB at REAL_GDB path (unset or not a file fails test)
fn real_gdb() -> PathBuf {
    let path = std::env::var_os(REAL_GDB).map_or_else(
        || panic!("{REAL_GDB} must be the path of a GDB executable"),
        PathBuf::from,
    );
    assert!(
        path.is_file(),
        "{REAL_GDB} names no file (give a path, not a program name): {}",
        path.display()
    );
    path
}

// Batch GDB at address, output stdout then stderr, killed at bound
//   commands: GDB commands run in order
fn batch_gdb(gdb: &Path, address: &str, commands: &[&str]) -> String {
    let target = format!("target extended-remote {address}");
    let mut args = vec!["-batch", "-nx", "-ex", target.as_str()];
    for command in commands {
        args.extend(["-ex", command]);
    }
    let program = WorkerProgram::scripted(gdb.to_owned(), &args);
    let (lines, stderr) = std::sync::mpsc::channel();
    let (mut process, mut stdout) =
        opi_spawn::WorkerProcess::start_with_stderr(&program, move |_, line| {
            let _ = lines.send(line.to_owned());
            Ok(())
        })
        .unwrap();
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = std::io::Read::read_to_string(&mut stdout, &mut text);
        let _ = done.send(text);
    });
    let printed = finished.recv_timeout(REAL_GDB_BOUND);
    // Reap GDB (kill if running), wait for last stderr lines
    process.terminate().unwrap();
    let mut printed =
        printed.unwrap_or_else(|_| panic!("GDB did not finish within {REAL_GDB_BOUND:?}"));
    for line in stderr.try_iter() {
        printed.push_str(&line);
        printed.push('\n');
    }
    printed
}

// GDB 10.2 and 15.2 refusal lines, then a split label and another holder
#[test]
fn a_printed_refusal_reads_with_or_without_e_and_only_for_its_holder() {
    let gdb_10 = "warning: Remote failure reply: E.held by bench?gdb?x (gdb) for 0 s";
    assert_eq!(
        printed_refusal_seconds(gdb_10, "bench?gdb?x (gdb)"),
        Some(0)
    );
    let gdb_15 = "warning: Remote failure reply: held by bench (rpc) for 0 s";
    assert_eq!(printed_refusal_seconds(gdb_15, "bench (rpc)"), Some(0));
    let split = "warning: Remote failure reply: held by bench$gdb\nx (gdb) for 0 s";
    assert_eq!(printed_refusal_seconds(split, "bench?gdb?x (gdb)"), None);
    assert_eq!(printed_refusal_seconds(gdb_10, "cli (rpc)"), None);
}

// Wire body keeps E. before the held by text
#[test]
fn a_wire_refusal_body_needs_the_e_prefix() {
    assert_eq!(
        wire_refusal_seconds("E.held by cli (rpc) for 3 s", "cli (rpc)"),
        Some(3)
    );
    assert_eq!(
        wire_refusal_seconds("held by cli (rpc) for 3 s", "cli (rpc)"),
        None
    );
}

// Real GDB prints refusal on one line, label dollar and newline as ?
// then reads pc in Free session (ignored, run by name with GDB)
#[tokio::test]
#[ignore = "needs the GDB at the OPI_TEST_GDB path"]
async fn a_real_gdb_prints_the_refusal_on_one_line_and_reads_pc_in_a_free_session() {
    let gdb = real_gdb();
    let mut bench = Bench::start("success", "real-gdb").await;
    let mut labelled = bench.named();
    labelled["gdb_client_id"] = "bench$gdb\nx".into();
    let info = rpc(&mut bench.owner, "gdb.info", labelled).await;
    assert!(info.result.is_some(), "{info:?}");
    let address = bench.open().await;
    let (holder, held_by) = seized(&mut bench, &address).await;
    assert_eq!(held_by["client_id"], "bench$gdb\nx");

    let (run_gdb, run_address) = (gdb.clone(), address.clone());
    let refused = tokio::task::spawn_blocking(move || batch_gdb(&run_gdb, &run_address, &[]))
        .await
        .unwrap();
    let line = refused
        .lines()
        .find(|line| line.contains("Remote failure reply:"))
        .unwrap_or_else(|| panic!("GDB printed no refusal:\n{refused}"));
    assert!(
        printed_refusal_seconds(line, "bench?gdb?x (gdb)").is_some(),
        "not a refusal by bench?gdb?x (gdb): {line}"
    );
    assert!(!refused.contains("held by bench$"), "{refused}");
    assert!(notifications(&mut bench.watcher).await.is_empty());
    assert_eq!(bench.controller_now().await, held_by);

    drop(holder);
    notifications(&mut bench.watcher).await;
    assert!(bench.controller_now().await.is_null());
    let read = tokio::task::spawn_blocking(move || batch_gdb(&gdb, &address, &["p $pc"]))
        .await
        .unwrap();
    assert!(
        read.lines().any(|line| line.starts_with("$1 = ")),
        "GDB read no $pc:\n{read}"
    );
    assert!(!read.contains("Remote failure reply:"), "{read}");
    bench.finish().await;
}

// Worker-refused halt ends client unanswered (packet acked on entry)
// Lease released, core left running, never described
#[tokio::test]
async fn a_refused_halt_closes_the_client_and_releases_the_lease() {
    let mut bench = Bench::start("refused-on-halt", "refused-halt").await;
    let address = bench.open().await;
    let mut client = connect(&address).await;
    client
        .write_all(&packet("qSupported:multiprocess+;swbreak+"))
        .await
        .unwrap();
    acked_then_closed(&mut client).await;
    let seen = notifications(&mut bench.watcher).await;
    let lease = lease_events(&seen);
    assert_eq!(lease.len(), 3, "{seen:?}");
    assert_eq!(lease[0].0, "session.control_changed");
    let gdb = lease[0].1["to"].clone();
    assert_eq!(gdb["kind"], "gdb");
    let released = seen
        .iter()
        .rposition(|(method, params)| method == "session.control_changed" && params["to"].is_null())
        .unwrap();
    assert_released(&seen[released..], &gdb);
    let commands = commands(&bench.log);
    assert!(
        commands.iter().any(|line| line == "halt 1000"),
        "{commands:?}"
    );
    assert!(
        !commands.iter().any(|line| line == "describe_target"),
        "{commands:?}"
    );
    assert_eq!(bench.run_state().await, "running");
    bench.finish().await;
}

// GDB reply body between +$ and # (run-length decoded)
fn body(answer: &str) -> String {
    let sent = answer
        .strip_prefix("+$")
        .and_then(|rest| rest.split('#').next())
        .unwrap_or_else(|| panic!("not a reply: {answer}"));
    run_length_decoded(sent)
}

// gdbstub sends x*n for x and n - 29 more of it
fn run_length_decoded(sent: &str) -> String {
    let mut decoded = String::new();
    let mut chars = sent.chars();
    while let Some(next) = chars.next() {
        if next == '*' {
            let repeated = decoded.chars().last().unwrap();
            let more = usize::from(u8::try_from(chars.next().unwrap()).unwrap()) - 29;
            decoded.extend(std::iter::repeat_n(repeated, more));
        } else {
            decoded.push(next);
        }
    }
    decoded
}

// GDB error reply (E and two hex digits)
fn is_error(answer: &str) -> bool {
    let body = body(answer);
    body.len() == 3 && body.starts_with('E')
}

// Bench on scenario with GDB holding lease, core halted
async fn attended(scenario: &str, label: &str) -> (Bench, TcpStream) {
    let bench = Bench::start(scenario, label).await;
    with_client(bench).await
}

// As attended, on session flash gate passes
async fn flash_attended(scenario: &str, label: &str) -> (Bench, TcpStream) {
    let bench = Bench::flashable(scenario, label).await;
    with_client(bench).await
}

async fn with_client(mut bench: Bench) -> (Bench, TcpStream) {
    let address = bench.open().await;
    let (client, _) = seized(&mut bench, &address).await;
    (bench, client)
}

fn count(log: &Path, command: &str) -> usize {
    commands(log).iter().filter(|line| *line == command).count()
}

// qXfer:features:read gives worker target XML
// Described once after seize and halt
#[tokio::test]
async fn qxfer_features_gives_the_workers_target_xml() {
    let (bench, mut client) = attended("success", "describe").await;
    let answer = ask(&mut client, &packet("qXfer:features:read:target.xml:0,ffb")).await;
    // l is whole document, m its first part
    let xml = body(&answer);
    assert!(xml.starts_with('l') || xml.starts_with('m'), "{answer}");
    assert!(
        xml.contains("<architecture>armv6-m</architecture>"),
        "{answer}"
    );
    assert!(xml.contains("<reg name='r0' bitsize='32'"), "{answer}");
    let commands = commands(&bench.log);
    let halt = commands.iter().position(|line| line == "halt 1000");
    let describe = commands.iter().position(|line| line == "describe_target");
    assert!(halt.is_some() && describe > halt, "{commands:?}");
    assert_eq!(count(&bench.log, "describe_target"), 1);
    assert_eq!(
        body(&ask(&mut client, &packet("qXfer:features:read:foo.xml:0,ffb")).await),
        "E16"
    );
    bench.finish().await;
}

// Core not describable (packets needing description error)
// Client stays
#[tokio::test]
async fn a_describe_failure_answers_an_error_and_keeps_the_client() {
    let (bench, mut client) = attended("describe-refused", "describe-refused").await;
    let answer = ask(&mut client, &packet("qXfer:features:read:target.xml:0,ffb")).await;
    assert_eq!(body(&answer), "E05", "{answer}");
    assert_eq!(body(&ask(&mut client, &packet("g")).await), "E05");
    assert_eq!(body(&ask(&mut client, &packet("p0")).await), "E05");
    assert!(ask(&mut client, &packet("?")).await.starts_with("+$T05"));
    bench.finish().await;
}

// P, G write and p, g read via debug register calls (little-endian)
// G cut short inside a register is EINVAL
#[tokio::test]
async fn registers_read_and_write_through_the_session() {
    let (mut bench, mut client) = attended("success", "registers").await;
    assert_eq!(ask(&mut client, &packet("P0=78563412")).await, "+$OK#9a");
    assert_eq!(body(&ask(&mut client, &packet("p0")).await), "78563412");
    let named = serde_json::json!({"session_id": bench.session, "name": "R0"});
    let read = rpc(&mut bench.watcher, "debug.read_register", named).await;
    assert_eq!(read.result.unwrap()["value"], 0x1234_5678);
    let all = ask(&mut client, &packet("g")).await;
    assert_eq!(body(&all).len(), 17 * 8, "{all}");
    assert!(body(&all).starts_with("78563412"), "{all}");
    let before = count(&bench.log, "write_register");
    let every = "01000000".repeat(17);
    assert_eq!(
        ask(&mut client, &packet(&format!("G{every}"))).await,
        "+$OK#9a"
    );
    assert_eq!(count(&bench.log, "write_register"), before + 17);
    assert_eq!(body(&ask(&mut client, &packet("p10")).await), "01000000");
    assert_eq!(
        body(&ask(&mut client, &packet("G010000000100")).await),
        "E16"
    );
    bench.finish().await;
}

// Unavailable register is xx in g, p answers error (client stays)
// Never a made-up value (p cannot mark unavailable in RSP)
#[tokio::test]
async fn an_unavailable_register_reads_as_xx() {
    let (bench, mut client) = attended("unavailable-register", "unavailable").await;
    let all = ask(&mut client, &packet("g")).await;
    let registers = body(&all);
    assert_eq!(registers.len(), 17 * 8, "{all}");
    assert_eq!(&registers[7 * 8..8 * 8], "xxxxxxxx", "{all}");
    assert!(!registers[..7 * 8].contains('x'), "{all}");
    assert!(!registers[8 * 8..].contains('x'), "{all}");
    assert_eq!(body(&ask(&mut client, &packet("p7")).await), "E05");
    assert_eq!(body(&ask(&mut client, &packet("p6")).await), "00000000");
    assert_eq!(body(&ask(&mut client, &packet("pff")).await), "E16");
    bench.finish().await;
}

// GDB entering Free session reads memory before any write
// Issued and result share one id, origin kind gdb on key connection
#[tokio::test]
async fn a_gdbs_read_is_issued_and_ended_with_a_gdb_origin() {
    let mut bench = Bench::start("success", "gdb-origin").await;
    let address = bench.open().await;
    let mut client = connect(&address).await;
    ask(&mut client, &packet("qSupported:multiprocess+;swbreak+")).await;
    let read = ask(&mut client, &packet("m20000000,4")).await;
    assert!(!is_error(&read), "{read}");
    let seen = notifications(&mut bench.watcher).await;
    let gdb = lease_events(&seen)
        .first()
        .map(|(_, params)| params["to"]["connection_id"].clone())
        .expect("the GDB took the key");
    let reads: Vec<_> = seen
        .iter()
        .filter(|(method, params)| {
            method == "session.operation" && params["operation"]["kind"] == "debug.read_memory"
        })
        .map(|(_, params)| params)
        .collect();
    let phases: Vec<_> = reads.iter().map(|params| params["phase"].clone()).collect();
    assert_eq!(phases, ["issued", "result"], "{seen:?}");
    assert!(reads[0]["operation"]["operation_id"].is_u64(), "{seen:?}");
    assert_eq!(
        reads[0]["operation"]["operation_id"],
        reads[1]["operation"]["operation_id"]
    );
    for params in &reads {
        assert_eq!(params["origin"]["kind"], "gdb", "{params}");
        assert_eq!(params["origin"]["connection_id"], gdb, "{params}");
    }
    bench.finish().await;
}

// Core-refused read answers error, never partial data
#[tokio::test]
async fn a_refused_read_answers_an_error() {
    let (bench, mut client) = attended("read-refused", "read-refused").await;
    assert!(is_error(&ask(&mut client, &packet("m20000000,4")).await));
    assert!(is_error(&ask(&mut client, &packet("g")).await));
    assert!(ask(&mut client, &packet("?")).await.starts_with("+$T05"));
    bench.finish().await;
}

// Unwritten small-memory-blocks bytes as hex (address bytes XORed)
fn unwritten(address: u64, length: u64) -> String {
    let mut hex = String::new();
    for at in address..address + length {
        let byte = at
            .to_le_bytes()
            .into_iter()
            .fold(0, |folded, byte| folded ^ byte);
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

// Read over block limit split into cap-sized debug.read_memory
// Each from its own address
#[tokio::test]
async fn a_long_read_is_split_into_the_sessions_blocks() {
    let (mut bench, mut client) = attended("small-memory-blocks", "split").await;
    let named = bench.named();
    let capabilities = rpc(&mut bench.watcher, "session.capabilities", named).await;
    assert_eq!(capabilities.result.unwrap()["max_memory_block_bytes"], 256);
    let before = count(&bench.log, "read_memory");
    // 600 bytes (blocks of 256, 256 and 88)
    let answer = ask(&mut client, &packet("m20000000,258")).await;
    assert_eq!(body(&answer), unwritten(0x2000_0000, 600), "{answer}");
    assert_eq!(count(&bench.log, "read_memory"), before + 3);
    bench.finish().await;
}

// Each block of a split GDB read is own feed operation, origin gdb
// Issued gives address and length, result with same id repeats neither
#[tokio::test]
async fn each_block_of_a_gdbs_split_read_is_issued_with_its_address_and_length() {
    let (mut bench, mut client) = attended("small-memory-blocks", "split-summaries").await;
    notifications(&mut bench.watcher).await;
    // 600 bytes (blocks of 256, 256 and 88)
    let answer = ask(&mut client, &packet("m20000000,258")).await;
    assert!(!is_error(&answer), "{answer}");
    let seen = notifications(&mut bench.watcher).await;
    let reads: Vec<_> = seen
        .iter()
        .filter(|(method, params)| {
            method == "session.operation" && params["operation"]["kind"] == "debug.read_memory"
        })
        .map(|(_, params)| params)
        .collect();
    let blocks = [
        (0x2000_0000_u64, 256_u64),
        (0x2000_0100, 256),
        (0x2000_0200, 88),
    ];
    assert_eq!(reads.len(), 2 * blocks.len(), "{seen:?}");
    for (pair, (address, length)) in reads.chunks(2).zip(blocks) {
        let (issued, resulted) = (pair[0], pair[1]);
        assert_eq!(issued["phase"], "issued", "{seen:?}");
        assert_eq!(resulted["phase"], "result", "{seen:?}");
        assert!(issued["operation"]["operation_id"].is_u64(), "{issued}");
        assert_eq!(issued["operation"], resulted["operation"], "{seen:?}");
        assert_eq!(
            issued["summary"],
            serde_json::json!({"address": address, "length": length}),
            "{issued}"
        );
        assert!(resulted.get("summary").is_none(), "{resulted}");
        assert_eq!(issued["origin"]["kind"], "gdb", "{issued}");
        assert_eq!(resulted["origin"]["kind"], "gdb", "{resulted}");
    }
    bench.finish().await;
}

// Write over block limit split into cap-sized debug.write_memory
// Each to its own address (as reads)
#[tokio::test]
async fn a_long_write_is_split_into_the_sessions_blocks() {
    let (bench, mut client) = attended("small-memory-blocks", "split-write").await;
    let before = count(&bench.log, "write_memory");
    // 600 bytes (blocks of 256, 256 and 88)
    let data = "a5".repeat(600);
    assert_eq!(
        ask(&mut client, &packet(&format!("M20000000,258:{data}"))).await,
        "+$OK#9a"
    );
    assert_eq!(count(&bench.log, "write_memory"), before + 3);
    assert_eq!(
        body(&ask(&mut client, &packet("m20000000,258")).await),
        data
    );
    bench.finish().await;
}

// Zero block limit (m, M answer error, worker gets nothing)
// Client stays
#[tokio::test]
async fn a_zero_block_limit_answers_memory_packets_with_an_error() {
    let (mut bench, mut client) = attended("zero-memory-blocks", "zero-blocks").await;
    let named = bench.named();
    let capabilities = rpc(&mut bench.watcher, "session.capabilities", named).await;
    assert_eq!(capabilities.result.unwrap()["max_memory_block_bytes"], 0);
    let before = (
        count(&bench.log, "read_memory"),
        count(&bench.log, "write_memory"),
    );
    assert_eq!(body(&ask(&mut client, &packet("m20000000,4")).await), "E05");
    assert_eq!(
        body(&ask(&mut client, &packet("M20000000,1:00")).await),
        "E05"
    );
    assert_eq!(
        (
            count(&bench.log, "read_memory"),
            count(&bench.log, "write_memory")
        ),
        before
    );
    assert!(ask(&mut client, &packet("?")).await.starts_with("+$T05"));
    bench.finish().await;
}

// M and X write via debug.write_memory, each byte at own address
// m reads worker bytes back (unaligned, one unwritten byte each side)
#[tokio::test]
async fn memory_writes_go_through_the_session() {
    let (bench, mut client) = attended("success", "memory").await;
    assert_eq!(
        ask(&mut client, &packet("M20000001,5:0102030405")).await,
        "+$OK#9a"
    );
    assert_eq!(
        ask(&mut client, &packet("X20000009,3:\u{6}\u{7}\u{8}")).await,
        "+$OK#9a"
    );
    assert_eq!(count(&bench.log, "write_memory"), 2);
    assert_eq!(
        body(&ask(&mut client, &packet("m20000000,d")).await),
        "00010203040500000006070800"
    );
    bench.finish().await;
}

// Wider than its 8-byte words: g gives xx at full size, p an error
// q0 128 bits in 1 word, v0 128 bits in 2 (works), w0 256 bits in 2
#[tokio::test]
async fn registers_wider_than_two_words_keep_their_described_size() {
    let (bench, mut client) = attended("wide-registers", "wide").await;
    let v0 = "0102030405060708090a0b0c0d0e0f10";
    assert_eq!(
        ask(&mut client, &packet(&format!("P12={v0}"))).await,
        "+$OK#9a"
    );
    let all = ask(&mut client, &packet("g")).await;
    let registers = body(&all);
    // 17 core registers of 4 bytes, then 16, 16 and 32 bytes
    assert_eq!(registers.len(), 2 * (17 * 4 + 16 + 16 + 32), "{all}");
    assert_eq!(&registers[2 * 68..2 * 84], "xx".repeat(16), "{all}");
    assert_eq!(&registers[2 * 84..2 * 100], v0, "{all}");
    assert_eq!(&registers[2 * 100..], "xx".repeat(32), "{all}");
    assert!(is_error(&ask(&mut client, &packet("p11")).await));
    assert_eq!(body(&ask(&mut client, &packet("p12")).await), v0);
    assert!(is_error(&ask(&mut client, &packet("p13")).await));
    bench.finish().await;
}

// P of wrong size refused before worker: r0 5, 3, 12 bytes, v0 20 bytes
// q0 and w0 (wider than opi-hub writes) refused at own size too
#[tokio::test]
async fn a_register_value_of_another_size_is_refused() {
    let (bench, mut client) = attended("wide-registers", "wrong-size").await;
    let before = count(&bench.log, "write_register");
    for (register, bytes) in [
        ("0", 5),
        ("0", 3),
        ("0", 12),
        ("12", 20),
        ("11", 16),
        ("13", 32),
    ] {
        let value = format!("P{register}={}", "ab".repeat(bytes));
        assert_eq!(
            body(&ask(&mut client, &packet(&value)).await),
            "E16",
            "{value}"
        );
    }
    assert_eq!(count(&bench.log, "write_register"), before);
    bench.finish().await;
}

// G longer or shorter than register file refused (writes nothing)
#[tokio::test]
async fn a_g_value_of_another_length_writes_nothing() {
    let (bench, mut client) = attended("success", "g-length").await;
    let before = count(&bench.log, "write_register");
    for registers in [18, 16] {
        let every = "01000000".repeat(registers);
        assert_eq!(
            body(&ask(&mut client, &packet(&format!("G{every}"))).await),
            "E16",
            "{registers}"
        );
    }
    assert_eq!(count(&bench.log, "write_register"), before);
    bench.finish().await;
}

// FPU d register is its two s registers (low word first, both ways)
#[tokio::test]
async fn an_fpu_d_register_joins_and_splits_its_s_pair() {
    let (mut bench, mut client) = attended("fpu-registers", "fpu").await;
    // d0 is register 17 (0x11), after 17 core registers
    assert_eq!(
        ask(&mut client, &packet("P11=1122334455667788")).await,
        "+$OK#9a"
    );
    for (name, value) in [("S0", 0x4433_2211_u32), ("S1", 0x8877_6655)] {
        let named = serde_json::json!({"session_id": bench.session, "name": name});
        let read = rpc(&mut bench.watcher, "debug.read_register", named).await;
        assert_eq!(read.result.unwrap()["value"], value, "{name}");
    }
    assert_eq!(
        body(&ask(&mut client, &packet("p11")).await),
        "1122334455667788"
    );
    let all = ask(&mut client, &packet("g")).await;
    assert_eq!(body(&all).len(), 17 * 8 + 16, "{all}");
    assert!(body(&all).ends_with("1122334455667788"), "{all}");
    bench.finish().await;
}

// session.state_changed run states and stop reasons among seen
fn run_states(seen: &[(String, serde_json::Value)]) -> Vec<(serde_json::Value, serde_json::Value)> {
    seen.iter()
        .filter(|(method, _)| method == "session.state_changed")
        .map(|(_, params)| {
            (
                params["status"]["run_state"].clone(),
                params["status"]["stop_reason"].clone(),
            )
        })
        .collect()
}

// Wait until worker told command
async fn sent(log: &Path, command: &str) {
    let deadline = Instant::now() + ANSWER_BOUND;
    while !commands(log).iter().any(|line| line == command) {
        assert!(
            Instant::now() < deadline,
            "no {command}: {:?}",
            commands(log)
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// Core halting by itself for reason after run
// c gives one stop reply (the one OpenOCD maps reason to)
async fn stop_after_continue(reason: &str) -> String {
    let mut bench = Bench::polled("success", &["--self-halt", reason], reason).await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    let stop = ask(&mut client, &packet("c")).await;
    assert_eq!(
        commands(&bench.log)
            .iter()
            .filter(|line| *line == "run")
            .count(),
        1
    );
    bench.finish().await;
    stop
}

// RSP bodies the hub sends until it is quiet
async fn bodies_until_quiet(stream: &mut TcpStream) -> Vec<String> {
    let mut bytes = reply(stream).await.into_bytes();
    let mut chunk = [0u8; 1024];
    while let Ok(read) = tokio::time::timeout(QUIET_PERIOD, stream.read(&mut chunk)).await {
        let read = read.unwrap();
        assert_ne!(read, 0, "the GDB endpoint closed: {bytes:?}");
        bytes.extend_from_slice(&chunk[..read]);
    }
    frame_bodies(&bytes)
}

// Core that locks up after c: one halt, one console line, one stop reply
// The next c locks up again and gets the same
#[tokio::test]
async fn a_locked_up_core_stops_gdb_continue_with_a_console_line() {
    let mut bench = Bench::polled("success", &["--lock-up"], "gdb-lockup").await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    for _ in 0..2 {
        let halts = count(&bench.log, "halt");
        client.write_all(&packet("c")).await.unwrap();
        let bodies = bodies_until_quiet(&mut client).await;
        assert_eq!(bodies.len(), 2, "{bodies:?}");
        assert_eq!(unhex(&bodies[0][1..]), "core locked up; halted\n");
        assert_eq!(bodies[1], "S02", "{bodies:?}");
        assert_eq!(count(&bench.log, "halt"), halts + 1);
        assert_eq!(bench.run_state().await, "halted");
    }
    bench.finish().await;
}

// Locked up core whose halt fails: asked once, GDB is told nothing
// Ctrl-C asks again
#[tokio::test]
async fn a_failed_halt_of_a_locked_up_core_prints_nothing_and_ctrl_c_tries_again() {
    let log = command_log("gdb-lockup-refused");
    let task = polled_server("refused-on-halt", &["--lock-up"], &log).await;
    // Halted by its attach, so the GDB entry asks no halt
    let mut bench = Bench::on(task, log, serde_json::json!({"under_reset": true})).await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    assert_eq!(count(&bench.log, "halt"), 0);
    client.write_all(&packet("c")).await.unwrap();
    sent(&bench.log, "halt").await;
    let mut seen = [0u8; 64];
    assert_eq!(client.read(&mut seen).await.unwrap(), 1);
    assert_eq!(seen[0], b'+');
    let more = tokio::time::timeout(QUIET_PERIOD, client.read(&mut seen)).await;
    assert!(more.is_err(), "{more:?}");
    assert_eq!(count(&bench.log, "halt"), 1);
    client.write_all(b"\x03").await.unwrap();
    let deadline = Instant::now() + ANSWER_BOUND;
    while count(&bench.log, "halt") < 2 {
        assert!(Instant::now() < deadline, "Ctrl-C asked no halt");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    bench.finish().await;
}

// A firmware BKPT (no client breakpoint) stops GDB: no hwbreak field
#[tokio::test]
async fn a_breakpoint_stop_after_c_is_sigtrap() {
    assert_eq!(body(&stop_after_continue("breakpoint").await), "S05");
}

// GDB's own hbreak gives the same plain SIGTRAP; GDB matches the PC
#[tokio::test]
async fn a_stop_at_gdbs_own_breakpoint_is_sigtrap() {
    let mut bench = Bench::polled(
        "pinned-comparators",
        &["--self-halt", "breakpoint"],
        "own-break",
    )
    .await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    assert_eq!(ask(&mut client, &packet("Z1,8000000,2")).await, "+$OK#9a");
    assert_eq!(body(&ask(&mut client, &packet("c")).await), "S05");
    assert_eq!(count(&bench.log, "run"), 1);
    bench.finish().await;
}

// Breakpoint another client set in the session stops GDB as SIGTRAP
#[tokio::test]
async fn a_stop_at_another_clients_breakpoint_is_sigtrap() {
    let mut bench = Bench::polled(
        "pinned-comparators",
        &["--self-halt", "breakpoint"],
        "break-rpc",
    )
    .await;
    let named = serde_json::json!({
        "session_id": bench.session, "client_id": "cli", "address": 0x0800_0000_u32, "kind": "hardware"
    });
    let set = rpc(&mut bench.owner, "debug.set_breakpoint", named).await;
    assert!(set.result.is_some(), "{set:?}");
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    assert_eq!(body(&ask(&mut client, &packet("c")).await), "S05");
    assert_eq!(count(&bench.log, "run"), 1);
    bench.finish().await;
}

#[tokio::test]
async fn a_fault_stop_after_c_is_sigtrap() {
    assert_eq!(body(&stop_after_continue("fault").await), "S05");
}

#[tokio::test]
async fn a_reset_stop_after_c_is_sigtrap() {
    assert_eq!(body(&stop_after_continue("reset").await), "S05");
}

#[tokio::test]
async fn an_unknown_stop_after_c_is_sigtrap() {
    assert_eq!(body(&stop_after_continue("unknown").await), "S05");
}

// s is one debug.step, answered as done step
#[tokio::test]
async fn s_steps_once_and_answers_a_done_step() {
    let (bench, mut client) = attended("success", "step").await;
    assert_eq!(body(&ask(&mut client, &packet("s")).await), "S05");
    assert_eq!(count(&bench.log, "step"), 1);
    assert!(ask(&mut client, &packet("?")).await.starts_with("+$T05"));
    bench.finish().await;
}

// Ctrl-C on running core halts as debug.halt (SIGINT)
// Observer sees same run states as debug.run then debug.halt
#[tokio::test]
async fn ctrl_c_while_running_halts_and_gives_sigint() {
    let mut bench = Bench::polled("success", &[], "ctrl-c").await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    client.write_all(&packet("c")).await.unwrap();
    sent(&bench.log, "run").await;
    let halts = count(&bench.log, "halt 1000");
    assert_eq!(body(&ask(&mut client, &[0x03]).await), "S02");
    assert_eq!(count(&bench.log, "halt 1000"), halts + 1);
    let by_gdb = run_states(&notifications(&mut bench.watcher).await);
    // Same pair over RPC once GDB gone and control back
    assert_eq!(ask(&mut client, &packet("D")).await, "+$OK#9a");
    closed_by_the_hub(&mut client).await;
    retaken(&mut bench, &address).await;
    let named = bench.named();
    rpc(&mut bench.owner, "debug.halt", named.clone()).await;
    notifications(&mut bench.watcher).await;
    rpc(&mut bench.owner, "debug.run", named.clone()).await;
    rpc(&mut bench.owner, "debug.halt", named).await;
    let by_rpc = run_states(&notifications(&mut bench.watcher).await);
    assert_eq!(by_gdb, by_rpc);
    assert_eq!(
        by_gdb,
        [
            (serde_json::json!("running"), serde_json::Value::Null),
            (serde_json::json!("halted"), serde_json::json!("user_halt")),
        ]
    );
    bench.finish().await;
}

// Watchpoint stop names kind and address (one armed, this connection)
#[tokio::test]
async fn a_watch_stop_names_this_connections_watchpoint() {
    let mut bench = Bench::polled("watchpoint-hit", &[], "watch").await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    assert_eq!(ask(&mut client, &packet("Z2,20000000,4")).await, "+$OK#9a");
    let stop = body(&ask(&mut client, &packet("c")).await);
    assert!(stop.starts_with("T05"), "{stop}");
    assert!(
        stop.split(';').any(|field| field == "watch:20000000"),
        "{stop}"
    );
    bench.finish().await;
}

// Stop reply of a c on a watchpoint-hit core after the given packets
async fn watch_stop_after(sets: &[&str], label: &str) -> String {
    let mut bench = Bench::polled("watchpoint-hit", &[], label).await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    for set in sets {
        assert_eq!(ask(&mut client, &packet(set)).await, "+$OK#9a", "{set}");
    }
    let stop = body(&ask(&mut client, &packet("c")).await);
    bench.finish().await;
    stop
}

// Fields of a stop reply named as GDB reads them (kind:address)
fn watch_fields(stop: &str) -> Vec<&str> {
    stop.split(';')
        .filter(|field| {
            ["watch:", "rwatch:", "awatch:"]
                .iter()
                .any(|kind| field.starts_with(kind))
        })
        .collect()
}

// Two armed, both reported matched: the hub names the one set first
// (the hub's pick among matched ones, not which one hit)
// A cleared one drops out of the order (set A, B, clear A, set C: B)
#[tokio::test]
async fn with_two_watchpoints_hit_the_stop_names_the_one_set_first() {
    let stop = watch_stop_after(&["Z2,20000000,4", "Z2,20000010,4"], "watch-two").await;
    assert!(stop.starts_with("T05"), "{stop}");
    assert_eq!(watch_fields(&stop), ["watch:20000000"], "{stop}");
    let stop = watch_stop_after(
        &[
            "Z2,20000000,4",
            "Z2,20000010,4",
            "z2,20000000,4",
            "Z2,20000020,4",
        ],
        "watch-cleared",
    )
    .await;
    assert_eq!(watch_fields(&stop), ["watch:20000010"], "{stop}");
}

// Z3 stop is rwatch, Z4 stop is awatch (the kind stored with the watchpoint)
#[tokio::test]
async fn read_and_access_watchpoint_stops_name_rwatch_and_awatch() {
    for (set, field) in [
        ("Z3,20000000,4", "rwatch:20000000"),
        ("Z4,20000000,4", "awatch:20000000"),
    ] {
        let stop = watch_stop_after(&[set], "watch-kind").await;
        assert!(stop.starts_with("T05"), "{set}: {stop}");
        assert_eq!(watch_fields(&stop), [field], "{set}: {stop}");
    }
}

// Step that halts on a watchpoint names it; another client's read keeps it
#[tokio::test]
async fn a_step_onto_a_watchpoint_names_it_and_a_read_keeps_it() {
    let mut bench = Bench::start("watchpoint-hit", "watch-step").await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    assert_eq!(ask(&mut client, &packet("Z2,20000000,4")).await, "+$OK#9a");
    let stop = body(&ask(&mut client, &packet("s")).await);
    assert!(stop.starts_with("T05"), "{stop}");
    assert_eq!(watch_fields(&stop), ["watch:20000000"], "{stop}");
    let mut read = bench.named();
    read["address"] = 0x2000_0000_u32.into();
    read["length"] = 4.into();
    let answer = rpc(&mut bench.owner, "debug.read_memory", read).await;
    assert!(answer.result.is_some(), "{answer:?}");
    // GDB's ? is a fixed T05 (gdbstub), so the kept stop shows in status
    let status = bench.status().await;
    assert_eq!(status["stop_reason"], "watchpoint", "{status}");
    assert_eq!(status["watchpoint_address"], 0x2000_0000_u32, "{status}");
    bench.finish().await;
}

// Ctrl-C halt that halts on a watchpoint names it in the stop reply
#[tokio::test]
async fn a_halt_onto_a_watchpoint_names_it() {
    let (bench, mut client) = attended("watchpoint-hit", "watch-halt").await;
    assert_eq!(ask(&mut client, &packet("Z2,20000000,4")).await, "+$OK#9a");
    client.write_all(&packet("c")).await.unwrap();
    sent(&bench.log, "run").await;
    let halts = count(&bench.log, "halt 1000");
    let stop = body(&ask(&mut client, &[0x03]).await);
    assert_eq!(count(&bench.log, "halt 1000"), halts + 1);
    assert!(stop.starts_with("T05"), "{stop}");
    assert_eq!(watch_fields(&stop), ["watch:20000000"], "{stop}");
    bench.finish().await;
}

// Watchpoint set by earlier controller gives SIGTRAP
#[tokio::test]
async fn a_watch_stop_on_an_earlier_controllers_watchpoint_is_sigtrap() {
    let mut bench = Bench::polled(
        "pinned-comparators",
        &["--self-halt", "watchpoint"],
        "watch-rpc",
    )
    .await;
    let named = serde_json::json!({
        "session_id": bench.session, "client_id": "cli", "address": 0x2000_0000_u32, "access": "write"
    });
    let set = rpc(&mut bench.owner, "debug.set_watchpoint", named).await;
    assert!(set.result.is_some(), "{set:?}");
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    assert_eq!(body(&ask(&mut client, &packet("c")).await), "S05");
    bench.finish().await;
}

// Z0 and Z1 set hardware breakpoints (opi-hub refuses software ones)
// Fifth with four units taken answers E16, close clears nothing
#[tokio::test]
async fn z0_and_z1_set_hardware_breakpoints_until_the_units_run_out() {
    let (bench, mut client) = attended("pinned-comparators", "breakpoints").await;
    for set in [
        "Z0,8000000,2",
        "Z1,8000004,2",
        "Z0,8000008,2",
        "Z1,800000c,2",
    ] {
        assert_eq!(ask(&mut client, &packet(set)).await, "+$OK#9a", "{set}");
    }
    assert_eq!(count(&bench.log, "breakpoint_set"), 4);
    assert_eq!(
        body(&ask(&mut client, &packet("Z0,8000010,2")).await),
        "E1c"
    );
    assert_eq!(count(&bench.log, "breakpoint_set"), 4);
    assert_eq!(ask(&mut client, &packet("z0,8000000,2")).await, "+$OK#9a");
    assert_eq!(count(&bench.log, "breakpoint_clear"), 1);
    drop(client);
    released(&bench).await;
    assert_eq!(count(&bench.log, "breakpoint_clear"), 1);
    bench.finish().await;
}

// Thumb address with bit 0 set (hbreak *0x08000001) sets half-word
// z1 at either address clears it
#[tokio::test]
async fn z1_at_an_odd_address_sets_and_clears_the_half_word() {
    let (bench, mut client) = attended("pinned-comparators", "thumb-bit").await;
    for clear in ["z1,8000000,2", "z1,8000001,2"] {
        assert_eq!(ask(&mut client, &packet("Z1,8000001,2")).await, "+$OK#9a");
        assert_eq!(ask(&mut client, &packet(clear)).await, "+$OK#9a", "{clear}");
    }
    assert_eq!(count(&bench.log, "breakpoint_set"), 2);
    assert_eq!(count(&bench.log, "breakpoint_clear"), 2);
    bench.finish().await;
}

// Z2, Z3, Z4 send GDB's length; bytes ending past 2^32 answer E0e (EFAULT)
// before any request
#[tokio::test]
async fn watchpoints_take_one_word_and_other_lengths_are_refused() {
    let (bench, mut client) = attended("pinned-comparators", "watchpoints").await;
    assert_eq!(ask(&mut client, &packet("Z2,20000000,4")).await, "+$OK#9a");
    assert_eq!(count(&bench.log, "watchpoint_set"), 1);
    assert_eq!(
        body(&ask(&mut client, &packet("Z4,fffffffc,8")).await),
        "E0e"
    );
    assert_eq!(count(&bench.log, "watchpoint_set"), 1);
    // A one-byte length reaches the worker
    assert_eq!(ask(&mut client, &packet("Z4,20000004,1")).await, "+$OK#9a");
    assert_eq!(count(&bench.log, "watchpoint_set"), 2);
    assert_eq!(ask(&mut client, &packet("z2,20000000,4")).await, "+$OK#9a");
    assert_eq!(count(&bench.log, "watchpoint_clear"), 1);
    bench.finish().await;
}

// monitor console line (O packet hex text)
fn console(packet: &str) -> String {
    let hex = body(packet);
    let hex = hex.strip_prefix('O').unwrap_or_else(|| panic!("{packet}"));
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect();
    String::from_utf8(bytes).unwrap()
}

fn monitor(command: &str) -> Vec<u8> {
    let mut hex = String::new();
    for byte in command.bytes() {
        let _ = write!(hex, "{byte:02x}");
    }
    packet(&format!("qRcmd,{hex}"))
}

// monitor console packet and final reply (one write, maybe one read)
async fn monitored(stream: &mut TcpStream, command: &str) -> (String, String) {
    let mut line = ask(stream, &monitor(command)).await;
    let end = line.find('#').unwrap() + 3;
    let mut last = line.split_off(end);
    if last.is_empty() {
        last = reply(stream).await;
    }
    (line, last)
}

// monitor reset (halt) each send one command and one console line
// Other monitor commands answer E16 and send nothing
#[tokio::test]
async fn monitor_reset_and_reset_halt_send_one_command_each() {
    let (bench, mut client) = attended("success", "monitor").await;
    let (line, last) = monitored(&mut client, "reset halt").await;
    assert_eq!(console(&line), "Resetting and halting target\n");
    assert_eq!(last, "$OK#9a");
    assert_eq!(count(&bench.log, "reset_halt"), 1);
    let (line, last) = monitored(&mut client, "reset").await;
    assert_eq!(console(&line), "Resetting target\n");
    assert_eq!(last, "$OK#9a");
    assert_eq!(count(&bench.log, "reset"), 1);
    let before = commands(&bench.log);
    let (line, last) = monitored(&mut client, "bogus").await;
    assert_eq!(
        console(&line),
        "Supported monitor commands: reset, reset halt, halt, accept-user-file [check], load-warnings\n"
    );
    assert_eq!(last, "$E16#ac");
    assert_eq!(commands(&bench.log), before);
    bench.finish().await;
}

// One load (16 bytes at flash start, 8 after gap)
const BLOCKS: [(u32, &str); 2] = [(0x0800_0000, "0123456789abcdef"), (0x0800_0100, "ghijklmn")];
// Block starting inside BLOCKS[0]
const INSIDE_FIRST_BLOCK: (u32, &str) = (0x0800_0008, "01234567");
// Its runs as the scripted worker logs them (address, length, bytes)
const BLOCK_RUNS: [&str; 2] = [
    "run 134217728 16 30313233343536373839616263646566",
    "run 134217984 8 6768696a6b6c6d6e",
];
// Worker line of a load holds a path, never the image
const PATH_LINE_BOUND: usize = 4096;

fn flash_write(address: u32, data: &str) -> Vec<u8> {
    packet(&format!("vFlashWrite:{address:x}:{data}"))
}

// Sends each BLOCKS block and asserts each answer is kept
async fn send_blocks(client: &mut TcpStream, kept: &str) {
    for (address, data) in BLOCKS {
        assert_eq!(ask(client, &flash_write(address, data)).await, kept);
    }
}

// Load: erase answered erased, blocks (E16 after refusal), vFlashDone
//   return: vFlashDone answer
async fn load(client: &mut TcpStream, erased: &str) -> String {
    assert_eq!(
        ask(client, &packet("vFlashErase:8000000,800")).await,
        erased
    );
    let kept = if erased == "+$OK#9a" {
        "+$OK#9a"
    } else {
        "+$E16#ac"
    };
    send_blocks(client, kept).await;
    ask(client, &packet("vFlashDone")).await
}

// Flash progress and run states among seen (no ids, no sequence)
fn load_events(seen: &[(String, serde_json::Value)]) -> Vec<serde_json::Value> {
    seen.iter()
        .filter_map(|(method, params)| match method.as_str() {
            "flash.progress" => Some(serde_json::json!([
                method,
                params["stage"],
                params["bytes_done"],
                params["total_bytes"]
            ])),
            "session.state_changed" => Some(serde_json::json!([
                method,
                params["status"]["run_state"],
                params["status"]["stop_reason"]
            ])),
            _ => None,
        })
        .collect()
}

// Logged lines of the first flash program (from its tag to the next tag)
// (line_bytes, reset, skip_erase when set, then a run line per run)
fn program_lines(log: &Path) -> Vec<String> {
    let commands = commands(log);
    let start = commands
        .iter()
        .position(|line| line == "flash_program")
        .unwrap_or_else(|| panic!("no flash_program: {commands:?}"));
    commands[start + 1..]
        .iter()
        .take_while(|line| {
            line.starts_with("line_bytes ")
                || line.starts_with("reset ")
                || *line == "skip_erase"
                || line.starts_with("run ")
        })
        .cloned()
        .collect()
}

// Logged line size of the one flash program
fn line_bytes(lines: &[String]) -> usize {
    lines[0]
        .strip_prefix("line_bytes ")
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or_else(|| panic!("{lines:?}"))
}

// Issued events seen for an operation kind (params)
fn issued<'a>(seen: &'a [(String, serde_json::Value)], kind: &str) -> Vec<&'a serde_json::Value> {
    seen.iter()
        .filter(|(method, params)| {
            method == "session.operation"
                && params["phase"] == "issued"
                && params["operation"]["kind"] == kind
        })
        .map(|(_, params)| params)
        .collect()
}

// qXfer:memory-map:read gives worker map (GDB loads as flash packets)
#[tokio::test]
async fn qxfer_memory_map_gives_the_workers_memory_map() {
    let (bench, mut client) = attended("success", "memory-map").await;
    let supported = ask(&mut client, &packet("qSupported:multiprocess+")).await;
    assert!(supported.contains("qXfer:memory-map:read+"), "{supported}");
    let answer = ask(&mut client, &packet("qXfer:memory-map:read::0,ffb")).await;
    let xml = body(&answer);
    // l is whole document, m its first part
    assert!(xml.starts_with('l') || xml.starts_with('m'), "{answer}");
    assert!(
        xml.contains("<memory type=\"flash\" start=\"0x8000000\" length=\"0x20000\">"),
        "{answer}"
    );
    bench.finish().await;
}

// load is one flash.program with reset halt (no debug.reset_halt), OK
// Logs runs as path line, gdb label, image length, halted at reset
#[tokio::test]
async fn a_load_is_one_flash_program_that_ends_halted() {
    let (mut bench, mut client) = flash_attended("unknown-silicon", "load").await;
    assert_eq!(load(&mut client, "+$OK#9a").await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_program"), 1);
    assert_eq!(count(&bench.log, "reset_halt"), 0);
    let lines = program_lines(&bench.log);
    assert_eq!(
        lines[1..],
        ["reset halt", "skip_erase", BLOCK_RUNS[0], BLOCK_RUNS[1]]
    );
    assert!(line_bytes(&lines) < PATH_LINE_BOUND, "{lines:?}");
    let seen = notifications(&mut bench.watcher).await;
    let programs = issued(&seen, "flash.program");
    assert_eq!(programs.len(), 1, "{seen:?}");
    assert_eq!(programs[0]["summary"]["image_bytes"], 24, "{seen:?}");
    let erases = issued(&seen, "flash.erase");
    assert_eq!(erases.len(), 1, "{seen:?}");
    assert_eq!(erases[0]["origin"]["client_id"], "gdb", "{seen:?}");
    assert_eq!(programs[0]["origin"]["client_id"], "gdb", "{seen:?}");
    assert!(issued(&seen, "debug.reset_halt").is_empty(), "{seen:?}");
    assert!(
        load_events(&seen)
            .iter()
            .any(|event| event[0] == "flash.progress"),
        "{seen:?}"
    );
    let status = bench.status().await;
    assert_eq!(status["run_state"], "halted", "{status}");
    assert_eq!(status["stop_reason"], "reset", "{status}");
    bench.finish().await;
}

// load with no erase packet names the gdb client in its program event
#[tokio::test]
async fn a_load_with_no_erase_names_the_gdb_client_in_its_program_event() {
    let (mut bench, mut client) = flash_attended("unknown-silicon", "load-no-erase").await;
    send_blocks(&mut client, "+$OK#9a").await;
    assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
    let seen = notifications(&mut bench.watcher).await;
    let programs = issued(&seen, "flash.program");
    assert_eq!(programs.len(), 1, "{seen:?}");
    assert_eq!(programs[0]["origin"]["client_id"], "gdb", "{seen:?}");
    assert!(issued(&seen, "flash.erase").is_empty(), "{seen:?}");
    bench.finish().await;
}

// Load lost to crashed worker marks session from load start
// Loss closes this GDB door, the rebuild opens one on a new address
#[tokio::test]
async fn a_load_that_dies_marks_the_session() {
    let mut bench = Bench::flashable("crash-on-flash", "load-dies").await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    let started = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    // Lost load ends the GDB connection or answers error, never OK
    // (its erase is its first flash command, so the loss comes there)
    an_erase_is_lost(&mut client, &bench.log).await;
    let status = bench.status().await;
    let mark = status["flash_uncertain_since_ms"]
        .as_u64()
        .unwrap_or_else(|| panic!("no mark: {status}"));
    assert!(mark >= started, "{mark} < {started}");
    refuses_connects(&address).await;
    bench.finish().await;
}

// Blocks across a 64 KiB boundary and after a gap reach the worker as
// runs with GDB addresses and bytes (no image bytes on the line)
#[tokio::test]
async fn a_load_across_a_64k_boundary_and_a_gap_sends_gdbs_bytes_as_runs() {
    let (bench, mut client) = flash_attended("unknown-silicon", "load-runs").await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,20000")).await,
        "+$OK#9a"
    );
    for (address, data) in [(0x0800_fff8_u32, "0123456789abcdef"), (0x0801_0100, "wxyz")] {
        assert_eq!(
            ask(&mut client, &flash_write(address, data)).await,
            "+$OK#9a"
        );
    }
    assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
    let lines = program_lines(&bench.log);
    assert_eq!(
        lines[1..],
        [
            "reset halt",
            "skip_erase",
            "run 134283256 16 30313233343536373839616263646566",
            "run 134283520 4 7778797a",
        ]
    );
    assert!(line_bytes(&lines) < PATH_LINE_BOUND, "{lines:?}");
    bench.finish().await;
}

// vFlashErase starts a fresh load: blocks before it are not written
// Both erases are sent and the program skips the erase
#[tokio::test]
async fn an_erase_after_blocks_starts_a_fresh_load() {
    let (bench, mut client) = flash_attended("unknown-silicon", "load-fresh").await;
    for (address, data) in BLOCKS {
        assert_eq!(
            ask(&mut client, &packet("vFlashErase:8000000,800")).await,
            "+$OK#9a"
        );
        assert_eq!(
            ask(&mut client, &flash_write(address, data)).await,
            "+$OK#9a"
        );
    }
    assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_erase_range"), 2);
    assert_eq!(count(&bench.log, "flash_program"), 1);
    assert_eq!(
        program_lines(&bench.log)[1..],
        ["reset halt", "skip_erase", BLOCK_RUNS[1]]
    );
    bench.finish().await;
}

// Erase after blocks keeps the ranges erased before it in this load
// so a later block in the first range still skips the erase
#[tokio::test]
async fn an_erase_after_blocks_keeps_the_earlier_erased_range() {
    let (bench, mut client) = flash_attended("unknown-silicon", "erase-keeps-earlier").await;
    for erase in ["vFlashErase:8000000,800", "vFlashErase:8001000,800"] {
        assert_eq!(ask(&mut client, &packet(erase)).await, "+$OK#9a");
        assert_eq!(
            ask(&mut client, &flash_write(BLOCKS[0].0, BLOCKS[0].1)).await,
            "+$OK#9a"
        );
    }
    assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_erase_range"), 2);
    assert_eq!(
        program_lines(&bench.log)[1..],
        ["reset halt", "skip_erase", BLOCK_RUNS[0]]
    );
    bench.finish().await;
}

// GDB load of 2 MiB (whole flash of the large-flash map) is one
// flash_program: OK at vFlashDone, one run, line holds a path
#[tokio::test]
async fn a_two_mib_load_is_one_flash_program() {
    const FLASH_BYTES: u32 = 0x20_0000;
    // Bytes per vFlashWrite (Z needs no escape, packet fits PacketSize)
    const BLOCK_BYTES: u32 = 0x800;
    let (bench, mut client) = flash_attended("large-flash", "load-two-mib").await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,200000")).await,
        "+$OK#9a"
    );
    let block = "Z".repeat(BLOCK_BYTES as usize);
    for offset in (0..FLASH_BYTES).step_by(BLOCK_BYTES as usize) {
        assert_eq!(
            ask(&mut client, &flash_write(0x0800_0000 + offset, &block)).await,
            "+$OK#9a",
            "{offset:x}"
        );
    }
    assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_program"), 1);
    let lines = program_lines(&bench.log);
    assert_eq!(
        lines[1..],
        ["reset halt", "skip_erase", "run 134217728 2097152"]
    );
    assert!(line_bytes(&lines) < PATH_LINE_BOUND, "{lines:?}");
    bench.finish().await;
}

// vFlashErase sends one range erase of the range before the blocks
// and the program then skips the erase (log order and OK)
#[tokio::test]
async fn vflasherase_erases_gdbs_range_before_the_blocks() {
    let (bench, mut client) = flash_attended("unknown-silicon", "erase-range").await;
    assert_eq!(load(&mut client, "+$OK#9a").await, "+$OK#9a");
    let commands = commands(&bench.log);
    let erase = commands
        .iter()
        .position(|line| line == "flash_erase_range")
        .unwrap_or_else(|| panic!("no flash_erase_range: {commands:?}"));
    let program = commands
        .iter()
        .position(|line| line == "flash_program")
        .unwrap_or_else(|| panic!("no flash_program: {commands:?}"));
    assert_eq!(commands[erase + 1], "erase_range 134217728 2048");
    assert!(erase < program, "{commands:?}");
    assert_eq!(count(&bench.log, "flash_erase_range"), 1);
    assert!(
        program_lines(&bench.log).contains(&"skip_erase".to_owned()),
        "{commands:?}"
    );
    bench.finish().await;
}

// GDB erase is a flash.erase operation on the feed with region main
// and the address and length GDB sent
#[tokio::test]
async fn a_gdb_erase_is_a_flash_erase_operation() {
    let (mut bench, mut client) = flash_attended("unknown-silicon", "erase-feed").await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,800")).await,
        "+$OK#9a"
    );
    let seen = notifications(&mut bench.watcher).await;
    let erases = issued(&seen, "flash.erase");
    assert_eq!(erases.len(), 1, "{seen:?}");
    let summary = &erases[0]["summary"];
    assert_eq!(summary["region"], "main", "{seen:?}");
    assert_eq!(summary["address"], 0x0800_0000, "{seen:?}");
    assert_eq!(summary["length"], 0x800, "{seen:?}");
    bench.finish().await;
}

// Block outside the erased range: the program erases (no skip_erase)
#[tokio::test]
async fn a_block_outside_the_erased_range_programs_with_the_erase() {
    let (bench, mut client) = flash_attended("unknown-silicon", "erase-partial").await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,800")).await,
        "+$OK#9a"
    );
    for (address, data) in [BLOCKS[0], (0x0800_1000, "abcd")] {
        assert_eq!(
            ask(&mut client, &flash_write(address, data)).await,
            "+$OK#9a"
        );
    }
    assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
    let lines = program_lines(&bench.log);
    assert!(!lines.contains(&"skip_erase".to_owned()), "{lines:?}");
    bench.finish().await;
}

// Erase not inside one flash region (past the end or across a gap)
// answers E16 and sends nothing (a later block programs with the erase)
#[tokio::test]
async fn an_erase_outside_flash_answers_e16_and_the_load_goes_on() {
    for (scenario, label, erase) in [
        (
            "unknown-silicon",
            "erase-past-end",
            "vFlashErase:801f800,1000",
        ),
        (
            "second-flash-region",
            "erase-gap",
            "vFlashErase:801f800,e1000",
        ),
    ] {
        let (bench, mut client) = flash_attended(scenario, label).await;
        a_refused_erase_keeps_the_load(&mut client, &bench.log, erase, "E16", 0).await;
        bench.finish().await;
    }
}

// Erase outside flash after blocks drops them (later blocks programmed)
#[tokio::test]
async fn an_outside_flash_erase_after_blocks_drops_them() {
    let (bench, mut client) = flash_attended("unknown-silicon", "erase-outside-drops").await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,800")).await,
        "+$OK#9a"
    );
    assert_eq!(
        ask(&mut client, &flash_write(BLOCKS[0].0, BLOCKS[0].1)).await,
        "+$OK#9a"
    );
    assert_eq!(
        body(&ask(&mut client, &packet("vFlashErase:8020000,800")).await),
        "E16"
    );
    assert_eq!(
        ask(&mut client, &flash_write(BLOCKS[1].0, BLOCKS[1].1)).await,
        "+$OK#9a"
    );
    assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
    assert_eq!(
        program_lines(&bench.log)[1..],
        ["reset halt", "skip_erase", BLOCK_RUNS[1]]
    );
    bench.finish().await;
}

// Gate refusal at the erase (no arm): E05, nothing erased, the load is
// dropped (its blocks and vFlashDone answer E16, nothing programmed)
#[tokio::test]
async fn a_refused_erase_erases_nothing_and_drops_the_load() {
    let (bench, mut client, user_targets) =
        user_file_bench("erase-refused", Some(ONE_CHECK_CORRECTION)).await;
    assert_eq!(body(&load(&mut client, "+$E05#aa").await), "E16");
    assert_eq!(count(&bench.log, "flash_erase_range"), 0);
    assert_eq!(count(&bench.log, "flash_program"), 0);
    finish_user_file_bench(bench, user_targets).await;
}

// Action log lines of event of the hub whose state folder is state
fn flash_lines(state: &Path, event: &str) -> Vec<serde_json::Value> {
    std::fs::read_to_string(state.join("actions.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|line| line["event"] == event)
        .collect()
}

// Wait until count lines of event are written (the writer runs apart)
async fn flash_lines_until(state: &Path, event: &str, count: usize) -> Vec<serde_json::Value> {
    let by = Instant::now() + ANSWER_BOUND;
    loop {
        let lines = flash_lines(state, event);
        if lines.len() >= count {
            return lines;
        }
        assert!(
            Instant::now() < by,
            "under {count} {event} lines: {lines:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// Lines without the member that differs from call to call
fn timeless(lines: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut lines = lines.to_vec();
    for line in &mut lines {
        line.as_object_mut().unwrap().remove("time_ms");
    }
    lines
}

// user_file_bench with ONE_CHECK_CORRECTION on a hub with an action log
//   return: bench, GDB client holding the lease, the hub's state folder
async fn action_log_bench(label: &str) -> (Bench, TcpStream, PathBuf) {
    let dir = command_log(label);
    let user_targets = dir.join("targets");
    std::fs::create_dir_all(&user_targets).unwrap();
    std::fs::write(
        user_targets.join("stm32f0-correction.yaml"),
        ONE_CHECK_CORRECTION,
    )
    .unwrap();
    let state = dir.join("state");
    let folder =
        opi_crash::private::PrivateFolder::check(&state, opi_crash::private::FolderKind::State)
            .unwrap();
    let log = dir.join("worker.log");
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        catalog_state("success", &[], &log, 4, &user_targets).with_action_log(folder),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let target = serde_json::json!({"target": USER_FILE_TARGET, "under_reset": true});
    let (bench, client) = with_client(Bench::on(task, log, target).await).await;
    (bench, client, state)
}

// A vFlashErase the write gate refuses writes one refused flash_erase
// line, the same line the RPC flash.erase writes for the same refusal
#[tokio::test]
async fn a_refused_gdb_erase_writes_the_refused_line_of_the_rpc_erase() {
    let (mut bench, mut client, state) = action_log_bench("erase-refused-line").await;
    assert_eq!(
        body(&ask(&mut client, &packet("vFlashErase:8000000,800")).await),
        "E05"
    );
    let from_gdb = flash_lines_until(&state, "flash_erase", 1).await[0].clone();
    let erase = serde_json::json!({"session_id": bench.session, "client_id": "cli",
        "region": "main", "start": 0x0800_0000_u64, "end": 0x0800_0800_u64,
        "erase_token": {"target": USER_FILE_TARGET, "region": "main"}});
    let refused = rpc(&mut bench.owner, "flash.erase", erase).await;
    assert!(refused.error.is_some(), "{refused:?}");
    let lines = flash_lines_until(&state, "flash_erase", 2).await;
    assert_eq!(lines[0], from_gdb, "{lines:?}");
    assert_eq!(lines[0]["outcome"], "refused", "{lines:?}");
    let same = timeless(&lines);
    assert_eq!(same[0], same[1], "{lines:?}");
    assert_eq!(count(&bench.log, "flash_erase_range"), 0);
    bench.finish().await;
    assert_eq!(flash_lines(&state, "flash_erase").len(), 2);
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
}

// A flash.program and a GDB load the write gate refuses each write one
// refused flash_program line, an accepted load one done line
#[tokio::test]
async fn a_refused_program_and_a_refused_gdb_load_write_one_refused_line_each() {
    let (mut bench, mut client, state) = action_log_bench("program-refused-line").await;
    let program = serde_json::json!({"session_id": bench.session, "client_id": "cli",
        "format": "raw", "image": "AA==", "base_address": 0x0800_0000_u32});
    let refused = rpc(&mut bench.owner, "flash.program", program).await;
    let data = refused.error.expect("refused").data.expect("refusal data");
    assert_eq!(data["code"], "user_file_check_failed", "{data}");
    let from_rpc = flash_lines_until(&state, "flash_program", 1).await[0].clone();
    // No erase first, so the refusal is that of the load's program
    send_blocks(&mut client, "+$OK#9a").await;
    assert_eq!(body(&ask(&mut client, &packet("vFlashDone")).await), "E05");
    flash_lines_until(&state, "flash_program", 2).await;
    assert_eq!(count(&bench.log, "flash_program"), 0);
    monitor_text(&mut client, "accept-user-file sectors_do_not_tile").await;
    send_blocks(&mut client, "+$OK#9a").await;
    assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
    flash_lines_until(&state, "flash_program", 3).await;
    assert_eq!(count(&bench.log, "flash_program"), 1);
    bench.finish().await;
    let lines = flash_lines(&state, "flash_program");
    let outcomes: Vec<_> = lines.iter().map(|line| &line["outcome"]).collect();
    assert_eq!(outcomes, ["refused", "refused", "done"], "{lines:?}");
    assert_eq!(lines[0], from_rpc, "{lines:?}");
    assert_eq!(lines[0]["reason"], "user_file_check_failed", "{lines:?}");
    let same = timeless(&lines);
    assert_eq!(same[0], same[1], "{lines:?}");
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
}

// Worker with no flash step: the erase is refused at the gate (E05)
#[tokio::test]
async fn an_erase_with_no_flash_step_answers_e05() {
    let log = command_log("erase-no-step");
    let task = hub("unknown-silicon", &["--flash-step-ms", "none"], &log)
        .spawn()
        .await
        .unwrap();
    let (bench, mut client) = with_client(Bench::flashable_on(task, log).await).await;
    assert_eq!(
        body(&ask(&mut client, &packet("vFlashErase:8000000,800")).await),
        "E05"
    );
    assert_eq!(count(&bench.log, "flash_erase_range"), 0);
    bench.finish().await;
}

// Two erases send two range erases and the program skips the erase
// over a block across their seam (touching ranges joined)
#[tokio::test]
async fn two_erases_send_two_commands_and_skip_the_erase() {
    let (bench, mut client) = flash_attended("unknown-silicon", "erase-two").await;
    for erase in ["vFlashErase:8000000,800", "vFlashErase:8000800,800"] {
        assert_eq!(ask(&mut client, &packet(erase)).await, "+$OK#9a");
    }
    assert_eq!(
        ask(&mut client, &flash_write(0x0800_07fc, "01234567")).await,
        "+$OK#9a"
    );
    assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_erase_range"), 2);
    assert_eq!(
        program_lines(&bench.log)[1..],
        [
            "reset halt",
            "skip_erase",
            "run 134219772 8 3031323334353637"
        ]
    );
    bench.finish().await;
}

// Client leaving after an erase and blocks programs nothing
#[tokio::test]
async fn a_close_after_an_erase_programs_nothing() {
    let (mut bench, mut client) = flash_attended("unknown-silicon", "erase-close").await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,800")).await,
        "+$OK#9a"
    );
    assert_eq!(
        ask(&mut client, &flash_write(BLOCKS[0].0, BLOCKS[0].1)).await,
        "+$OK#9a"
    );
    drop(client);
    notifications(&mut bench.watcher).await;
    assert_eq!(count(&bench.log, "flash_erase_range"), 1);
    assert_eq!(count(&bench.log, "flash_program"), 0);
    bench.finish().await;
}

// Erased ranges end with their load: after vFlashDone, after a gate
// refusal and after a reconnect a block they cover still erases
#[tokio::test]
async fn erased_ranges_end_with_their_load() {
    let (mut bench, mut client, user_targets) =
        user_file_bench("erase-ends", Some(ONE_CHECK_CORRECTION)).await;
    let arm = "accept-user-file sectors_do_not_tile";
    let skips = |bench: &Bench| count(&bench.log, "skip_erase");
    monitor_text(&mut client, arm).await;
    assert_eq!(load(&mut client, "+$OK#9a").await, "+$OK#9a");
    assert_eq!(skips(&bench), 1);
    monitor_text(&mut client, arm).await;
    assert_eq!(load_elsewhere(&mut client).await, "+$OK#9a");
    assert_eq!(skips(&bench), 1, "vFlashDone kept the erased ranges");
    monitor_text(&mut client, arm).await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,800")).await,
        "+$OK#9a"
    );
    assert_eq!(
        ask(&mut client, &flash_write(BLOCKS[0].0, BLOCKS[0].1)).await,
        "+$OK#9a"
    );
    assert_eq!(
        body(&ask(&mut client, &packet("vFlashErase:8000000,800")).await),
        "E05"
    );
    monitor_text(&mut client, arm).await;
    assert_eq!(load_elsewhere(&mut client).await, "+$OK#9a");
    assert_eq!(skips(&bench), 1, "a gate refusal kept the erased ranges");
    monitor_text(&mut client, arm).await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,800")).await,
        "+$OK#9a"
    );
    assert_eq!(ask(&mut client, &packet("D;1")).await, "+$OK#9a");
    closed_by_the_hub(&mut client).await;
    notifications(&mut bench.watcher).await;
    let address = bench.door.clone();
    let (mut client, _) = seized(&mut bench, &address).await;
    monitor_text(&mut client, arm).await;
    assert_eq!(load_elsewhere(&mut client).await, "+$OK#9a");
    assert_eq!(skips(&bench), 1, "a reconnect kept the erased ranges");
    finish_user_file_bench(bench, user_targets).await;
}

// Load whose only erase is elsewhere, so a skip needs an old range
//   return: vFlashDone answer
async fn load_elsewhere(client: &mut TcpStream) -> String {
    assert_eq!(
        ask(client, &packet("vFlashErase:8001000,800")).await,
        "+$OK#9a"
    );
    assert_eq!(
        ask(client, &flash_write(BLOCKS[0].0, BLOCKS[0].1)).await,
        "+$OK#9a"
    );
    ask(client, &packet("vFlashDone")).await
}

// Sends one erase that the worker fails and checks no OK comes back
// and the worker saw one erase and no program
async fn an_erase_is_lost(client: &mut TcpStream, log: &Path) {
    client
        .write_all(&packet("vFlashErase:8000000,800"))
        .await
        .unwrap();
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(ANSWER_BOUND, client.read_to_end(&mut answer)).await;
    assert!(
        !String::from_utf8_lossy(&answer).contains("$OK#9a"),
        "{answer:?}"
    );
    assert_eq!(count(log, "flash_erase_range"), 1);
    assert_eq!(count(log, "flash_program"), 0);
}

// Erase that fails in the worker never answers OK and programs nothing
// (a failed erase leaves the target uncertain, so the session ends)
#[tokio::test]
async fn a_failed_erase_answers_an_error_and_programs_nothing() {
    let (bench, mut client) = flash_attended("uncertain-on-flash", "erase-failed").await;
    an_erase_is_lost(&mut client, &bench.log).await;
    bench.finish().await;
}

const KNOWN_ERASE_TEST: &str = "a_known_erase_error_answers_e05_and_the_load_goes_on";

// Erase refused for want of a flash algorithm answers E05, load kept
// Log has the worker reason once and never says outside boot flash
#[test]
fn a_known_erase_error_answers_e05_and_the_load_goes_on() {
    let Some(log) = hub_log_of_child(KNOWN_ERASE_TEST, HUB_LOG_CHILD_BOUND, known_erase) else {
        return;
    };
    assert_eq!(hub_logged(&log, "flash.erase failed"), 1, "{log}");
    assert_eq!(hub_logged(&log, "scripted flash_erase_failed"), 1, "{log}");
    assert_eq!(hub_logged(&log, "outside boot flash"), 0, "{log}");
}

async fn known_erase() {
    let (bench, mut client) = flash_attended("erase-range-known-error", "erase-known").await;
    let erase = "vFlashErase:8000000,800";
    a_refused_erase_keeps_the_load(&mut client, &bench.log, erase, "E05", 1).await;
    bench.finish().await;
}

// Erase answering errno then a block and vFlashDone answering OK
// programs once with the erase (sent is the range erases logged)
async fn a_refused_erase_keeps_the_load(
    client: &mut TcpStream,
    log: &Path,
    erase: &str,
    errno: &str,
    sent: usize,
) {
    assert_eq!(body(&ask(client, &packet(erase)).await), errno, "{erase}");
    assert_eq!(
        ask(client, &flash_write(BLOCKS[0].0, BLOCKS[0].1)).await,
        "+$OK#9a",
        "{erase}"
    );
    assert_eq!(
        ask(client, &packet("vFlashDone")).await,
        "+$OK#9a",
        "{erase}"
    );
    assert_eq!(count(log, "flash_erase_range"), sent, "{erase}");
    assert_eq!(count(log, "flash_program"), 1, "{erase}");
    assert_eq!(count(log, "skip_erase"), 0, "{erase}");
}

// Delayed worker: the erase answers after its reply and a close while
// it runs programs nothing and hangs nothing (a new client then loads)
#[tokio::test]
async fn a_delayed_erase_answers_after_its_reply_and_a_close_does_not_hang() {
    let (bench, mut client) = flash_attended("delayed", "erase-delayed").await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,800")).await,
        "+$OK#9a"
    );
    client
        .write_all(&packet("vFlashErase:8000800,800"))
        .await
        .unwrap();
    drop(client);
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    while count(&bench.log, "flash_erase_range") < 2 && Instant::now() < deadline {
        tokio::time::sleep(LOG_POLL).await;
    }
    assert_eq!(count(&bench.log, "flash_erase_range"), 2);
    assert_eq!(count(&bench.log, "flash_program"), 0);
    // opi-hub frees the session once the erase it runs answers
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    let mut client = loop {
        let mut client = connect(&bench.door).await;
        let answer = ask(&mut client, &packet("qSupported:multiprocess+;swbreak+")).await;
        if answer.starts_with("+$PacketSize=1000;") {
            break client;
        }
        assert!(Instant::now() < deadline, "{answer}");
        tokio::time::sleep(QUIET_PERIOD).await;
    };
    assert_eq!(load(&mut client, "+$OK#9a").await, "+$OK#9a");
    drop(client);
    let closing = Instant::now();
    bench.finish().await;
    assert!(
        closing.elapsed() < COMMAND_TIMEOUT,
        "{:?}",
        closing.elapsed()
    );
}

// Load of kept, a refused block, then BLOCKS[1]: the refused block alone
// answers E16 and vFlashDone programs the other two
async fn a_refused_block_keeps_the_load(
    client: &mut TcpStream,
    kept: (u32, &str),
    refused: (u32, &str),
) {
    assert_eq!(
        ask(client, &packet("vFlashErase:8000000,800")).await,
        "+$OK#9a"
    );
    assert_eq!(ask(client, &flash_write(kept.0, kept.1)).await, "+$OK#9a");
    assert_eq!(
        body(&ask(client, &flash_write(refused.0, refused.1)).await),
        "E16",
        "{:x}",
        refused.0
    );
    assert_eq!(
        ask(client, &flash_write(BLOCKS[1].0, BLOCKS[1].1)).await,
        "+$OK#9a"
    );
    assert_eq!(ask(client, &packet("vFlashDone")).await, "+$OK#9a");
}

// Nothing written so far and the next load is whole
async fn the_next_load_is_whole(bench: Bench, client: &mut TcpStream) {
    assert_eq!(count(&bench.log, "flash_program"), 0);
    assert_eq!(load(client, "+$OK#9a").await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_program"), 1);
    bench.finish().await;
}

// Block outside or past end of flash ranges is refused E16
// The load goes on and programs its other blocks
#[tokio::test]
async fn a_block_outside_flash_is_refused_and_the_load_goes_on() {
    let (bench, mut client) = flash_attended("unknown-silicon", "load-outside").await;
    let refused = [
        (0x2000_0000_u32, "0123"),
        (0x0801_fffc, "01234567"),
        (0x07ff_fffc, "01234567"),
    ];
    for block in refused {
        a_refused_block_keeps_the_load(&mut client, BLOCKS[0], block).await;
    }
    assert_eq!(count(&bench.log, "flash_program"), refused.len());
    assert_eq!(
        program_lines(&bench.log)[1..],
        ["reset halt", "skip_erase", BLOCK_RUNS[0], BLOCK_RUNS[1]]
    );
    bench.finish().await;
}

// Overlapping block is refused E16 and the load goes on
#[tokio::test]
async fn an_overlapping_block_is_refused_and_the_load_goes_on() {
    let (bench, mut client) = flash_attended("unknown-silicon", "load-overlap").await;
    let loads = [
        (BLOCKS[0], INSIDE_FIRST_BLOCK),
        ((0x0800_0010, "0123"), (0x0800_000c, "01234567")),
    ];
    for (kept, refused) in loads {
        a_refused_block_keeps_the_load(&mut client, kept, refused).await;
    }
    assert_eq!(count(&bench.log, "flash_program"), loads.len());
    assert_eq!(
        program_lines(&bench.log)[1..],
        ["reset halt", "skip_erase", BLOCK_RUNS[0], BLOCK_RUNS[1]]
    );
    bench.finish().await;
}

// Empty block ignored (vFlashDone programs nothing)
#[tokio::test]
async fn an_empty_block_is_ignored() {
    let (bench, mut client) = flash_attended("unknown-silicon", "load-empty-block").await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,800")).await,
        "+$OK#9a"
    );
    assert_eq!(
        ask(&mut client, &flash_write(BLOCKS[0].0, "")).await,
        "+$OK#9a"
    );
    assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
    Box::pin(the_next_load_is_whole(bench, &mut client)).await;
}

// Client leaving before vFlashDone writes nothing
#[tokio::test]
async fn a_close_before_vflashdone_writes_nothing() {
    let (mut bench, mut client) = flash_attended("unknown-silicon", "load-close").await;
    send_blocks(&mut client, "+$OK#9a").await;
    drop(client);
    let seen = notifications(&mut bench.watcher).await;
    assert_eq!(lease_events(&seen).len(), 2, "{seen:?}");
    assert_eq!(count(&bench.log, "flash_program"), 0);
    bench.finish().await;
}

// Worker-failed program answers error (no ResetHalt)
// Blocks dropped (later vFlashDone writes nothing)
#[tokio::test]
async fn a_failed_program_answers_an_error_and_drops_the_blocks() {
    let (bench, mut client) = flash_attended("verify-failed-on-program", "load-failed").await;
    assert_eq!(body(&load(&mut client, "+$OK#9a").await), "E05");
    assert_eq!(count(&bench.log, "flash_program"), 1);
    assert_eq!(count(&bench.log, "reset_halt"), 0);
    assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_program"), 1);
    bench.finish().await;
}

// Default attach resolves shipped F072, its record pins bench facts
// the scripted worker does not report: load still writes, answers OK
#[tokio::test]
async fn a_load_on_a_target_whose_record_pin_differs_writes_and_answers_ok() {
    let (bench, mut client) = attended("success", "load-differing-pin").await;
    let status = bench.status().await;
    assert_eq!(
        status["target"]["probe_rs_target"], "STM32F072RB",
        "{status}"
    );
    assert_eq!(
        status["target"]["identity_confidence"], "resolved",
        "{status}"
    );
    assert_eq!(load(&mut client, "+$OK#9a").await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_program"), 1);
    bench.finish().await;
}

// Warning line of a load whose reset halt failed (scripted worker), as specified
const RESET_HALT_FAILED_LINE: &str = "the flash is written, but the reset halt after it failed, so the core \
    may be running (monitor reset halt stops it): program-reset-halt-failed";

// Failed reset halt after a good load still answers OK, as OpenOCD
// Logged failed halt, no debug.reset_halt, p0 errs on running core
// monitor load-warnings then shows the failure, no worker command
#[tokio::test]
async fn a_failed_reset_halt_after_a_load_still_answers_ok() {
    let (mut bench, mut client) = flash_attended("refused-on-reset-halt", "load-reset-halt").await;
    assert_eq!(load(&mut client, "+$OK#9a").await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_program"), 1);
    assert_eq!(count(&bench.log, "program-reset-halt-failed"), 1);
    assert_eq!(count(&bench.log, "reset_halt"), 0);
    assert_eq!(bench.run_state().await, "running");
    let read = body(&ask(&mut client, &packet("p0")).await);
    assert!(is_errno(&read), "{read}");
    let before = commands(&bench.log);
    let (line, last) = monitored(&mut client, "load-warnings").await;
    assert_eq!(console(&line), format!("{RESET_HALT_FAILED_LINE}\n"));
    assert_eq!(last, "$OK#9a");
    assert_eq!(commands(&bench.log), before);
    bench.finish().await;
}

// monitor load-warnings console line, the reply is OK
async fn load_warnings(client: &mut TcpStream) -> String {
    let (line, last) = monitored(client, "load-warnings").await;
    assert_eq!(last, "$OK#9a");
    console(&line)
}

// monitor load-warnings: no load yet, then the warned load's line, then an
// empty vFlashDone clears it; a next GDB connection starts with no load
#[tokio::test]
async fn load_warnings_show_the_last_load_of_this_connection() {
    let mut bench = Bench::flashable("refused-on-reset-halt", "load-warnings").await;
    let address = bench.open().await;
    let (mut first, gdb) = seized(&mut bench, &address).await;
    assert_eq!(
        load_warnings(&mut first).await,
        "No load yet on this connection\n"
    );
    assert_eq!(load(&mut first, "+$OK#9a").await, "+$OK#9a");
    assert_eq!(
        load_warnings(&mut first).await,
        format!("{RESET_HALT_FAILED_LINE}\n")
    );
    assert_eq!(ask(&mut first, &packet("vFlashDone")).await, "+$OK#9a");
    assert_eq!(
        load_warnings(&mut first).await,
        "No warnings from the last load\n"
    );
    // The load labels the holder gdb and the release names that holder
    let holder = bench.status().await["controller"].clone();
    assert_eq!(holder["connection_id"], gdb["connection_id"]);
    drop(first);
    let seen = notifications(&mut bench.watcher).await;
    assert_released(&seen, &holder);
    let (mut next, _) = seized(&mut bench, &address).await;
    assert_eq!(
        load_warnings(&mut next).await,
        "No load yet on this connection\n"
    );
    bench.finish().await;
}

// monitor load-warnings shows erase lines before program lines
// A refused program and a failed erase keep them
#[tokio::test]
async fn load_warnings_keep_the_erase_lines_of_the_last_load() {
    const ERASE: &str = "vFlashErase:8000000,800";
    const OK: &str = "+$OK#9a";
    const E05: &str = "+$E05#aa";
    let warned = opi_protocol::FALLBACK_ERASE_WARNING;
    let not_done = "erase not done: 0x08000000..0x08000800 is outside boot flash";
    for (scenario, erases, done, lines) in [
        (
            "refused-on-reset-halt",
            &[OK][..],
            OK,
            &[warned, RESET_HALT_FAILED_LINE][..],
        ),
        ("wrong-image-on-program", &[OK], E05, &[warned]),
        (
            "erase-range-outside-boot",
            &[OK, OK],
            OK,
            &[warned, not_done],
        ),
        ("erase-range-known-error", &[OK, E05], OK, &[warned]),
    ] {
        let log = command_log(&format!("erase-lines-{scenario}"));
        let task = hub(scenario, &["--first-erase-warns"], &log)
            .spawn()
            .await
            .unwrap();
        let (bench, mut client) = with_client(Bench::flashable_on(task, log).await).await;
        for answer in erases {
            assert_eq!(
                ask(&mut client, &packet(ERASE)).await,
                *answer,
                "{scenario}"
            );
        }
        send_blocks(&mut client, OK).await;
        assert_eq!(
            ask(&mut client, &packet("vFlashDone")).await,
            done,
            "{scenario}"
        );
        assert_eq!(
            load_warnings(&mut client).await,
            format!("{}\n", lines.join("\n")),
            "{scenario}"
        );
        bench.finish().await;
    }
}

// A GDB flash-erase (no blocks) shows its line, the next one none
// An erase after blocks drops the lines of the load given up
#[tokio::test]
async fn load_warnings_after_flash_erase_show_its_warning() {
    for given_up in [false, true] {
        let log = command_log(&format!("flash-erase-lines-{given_up}"));
        let task = hub("success", &["--first-erase-warns"], &log)
            .spawn()
            .await
            .unwrap();
        let (bench, mut client) = with_client(Bench::flashable_on(task, log).await).await;
        for first in [true, false] {
            let erase = packet("vFlashErase:8000000,800");
            assert_eq!(ask(&mut client, &erase).await, "+$OK#9a");
            if first && given_up {
                send_blocks(&mut client, "+$OK#9a").await;
                continue;
            }
            assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
            let expected = if first {
                opi_protocol::FALLBACK_ERASE_WARNING
            } else {
                "No warnings from the last load"
            };
            assert_eq!(
                load_warnings(&mut client).await,
                format!("{expected}\n"),
                "given up {given_up}, first {first}"
            );
        }
        bench.finish().await;
    }
}

// An erase after a refused erase or block starts another load
#[tokio::test]
async fn load_warnings_after_a_refusal_start_at_the_next_erase() {
    const OK: &str = "+$OK#9a";
    let erase = packet("vFlashErase:8000000,800");
    let outside_flash = flash_write(0x2000_0000, "0123");
    for (scenario, refused, answer) in [
        ("erase-range-known-error", &erase, "+$E05#aa"),
        ("success", &outside_flash, "+$E16#ac"),
    ] {
        let log = command_log(&format!("refused-then-erased-{scenario}"));
        let task = hub(scenario, &["--first-erase-warns"], &log)
            .spawn()
            .await
            .unwrap();
        let (bench, mut client) = with_client(Bench::flashable_on(task, log).await).await;
        for (request, expected) in [(&erase, OK), (refused, answer), (&erase, OK)] {
            assert_eq!(ask(&mut client, request).await, expected, "{scenario}");
        }
        send_blocks(&mut client, OK).await;
        assert_eq!(
            ask(&mut client, &packet("vFlashDone")).await,
            OK,
            "{scenario}"
        );
        assert_eq!(
            load_warnings(&mut client).await,
            "No warnings from the last load\n",
            "{scenario}"
        );
        bench.finish().await;
    }
}

// Load whose reset halt failed, core then at a breakpoint, keeps that
// reason (the reply says no reset halt)
#[tokio::test]
async fn a_load_whose_reset_halt_failed_keeps_the_breakpoint_its_status_reports() {
    let log = command_log("load-reset-halt-self-halt");
    let task = hub(
        "refused-on-reset-halt",
        &["--self-halt", "breakpoint"],
        &log,
    )
    .spawn()
    .await
    .unwrap();
    let bench = Bench::flashable_on(task, log).await;
    let (bench, mut client) = with_client(bench).await;
    assert_eq!(load(&mut client, "+$OK#9a").await, "+$OK#9a");
    assert_eq!(count(&bench.log, "program-reset-halt-failed"), 1);
    let status = bench.status().await;
    assert_eq!(status["run_state"], "halted", "{status}");
    assert_eq!(status["stop_reason"], "breakpoint", "{status}");
    bench.finish().await;
}

// Packets outside matrix as GDB sends them (and vCont with signal)
// qRcmd,696e666f is monitor info
const OUTSIDE_THE_MATRIX: [&str; 23] = [
    "!",
    "R00",
    "vRun;",
    "vAttach;1",
    "vFile:open:2f746d702f61,0,0",
    "qXfer:auxv:read::0,1000",
    "qXfer:exec-file:read::0,1000",
    "qOffsets",
    "QTinit",
    "qTStatus",
    "bc",
    "bs",
    "QCatchSyscalls:1",
    "qRegisterInfo0",
    "qSymbol::",
    "qCRC:0,4",
    "QNonStop:1",
    "vCont;t",
    "vCont;r0,4",
    "vCont;c;s",
    "vCont;C1e",
    "Z2,fffffffc,8",
    "qRcmd,696e666f",
];

// Served-family packets past limits answer E16, never empty reply
const OUTSIDE_THE_LIMITS: [&str; 4] = ["vCont;t", "vCont;r0,4", "vCont;c;s", "vCont;C1e"];

// Error reply with non-zero errno (E and two hex digits, not 00)
fn is_errno(body: &str) -> bool {
    body.len() == 3
        && body.starts_with('E')
        && u8::from_str_radix(&body[1..], 16).is_ok_and(|errno| errno != 0)
}

// Outside-matrix packet: empty or errno, no worker command, no event
// monitor info names the two served commands, thread packets one thread
#[tokio::test]
async fn packets_outside_the_matrix_answer_empty_or_an_errno_and_change_nothing() {
    let (mut bench, mut client) = attended("pinned-comparators", "sweep").await;
    let before = commands(&bench.log);
    for sent in OUTSIDE_THE_MATRIX {
        let answer = if sent.starts_with("qRcmd,") {
            let (line, last) = monitored(&mut client, "info").await;
            assert_eq!(
                console(&line),
                "Supported monitor commands: reset, reset halt, halt, accept-user-file [check], load-warnings\n"
            );
            format!("+{last}")
        } else {
            ask(&mut client, &packet(sent)).await
        };
        let answered = body(&answer);
        if sent.starts_with('Z') {
            // Refused watchpoint is EFAULT (hub refuses bytes past 2^32)
            assert_eq!(answered, "E0e", "{sent}: {answer}");
        } else if OUTSIDE_THE_LIMITS.contains(&sent) || sent.starts_with("qRcmd,") {
            assert_eq!(answered, "E16", "{sent}: {answer}");
        } else {
            assert!(
                answered.is_empty() || is_errno(&answered),
                "{sent}: {answer}"
            );
        }
    }
    assert!(ask(&mut client, &packet("?")).await.starts_with("+$T05"));
    for (sent, reply) in [
        ("Hg0", "OK"),
        ("Tp1.1", "OK"),
        ("qAttached", "1"),
        ("qfThreadInfo", "mp01.01"),
        ("qsThreadInfo", "l"),
    ] {
        assert_eq!(
            body(&ask(&mut client, &packet(sent)).await),
            reply,
            "{sent}"
        );
    }
    assert_eq!(commands(&bench.log), before);
    let seen = notifications(&mut bench.watcher).await;
    assert!(seen.is_empty(), "{seen:?}");
    bench.finish().await;
}

// Error names its errno (outside limits E16)
// No free breakpoint comparator E1c, session refusal E05,
// watchpoint refused or not removed E0e
#[tokio::test]
async fn refusals_answer_their_errno() {
    let (bench, mut client) = attended("pinned-comparators", "errno").await;
    assert_eq!(
        body(&ask(&mut client, &packet("mfffffffffffffffc,8")).await),
        "E16"
    );
    assert_eq!(
        body(&ask(&mut client, &packet("Z2,fffffffc,8")).await),
        "E0e"
    );
    for set in [
        "Z1,8000000,2",
        "Z1,8000004,2",
        "Z1,8000008,2",
        "Z1,800000c,2",
    ] {
        assert_eq!(ask(&mut client, &packet(set)).await, "+$OK#9a", "{set}");
    }
    assert_eq!(
        body(&ask(&mut client, &packet("Z1,8000010,2")).await),
        "E1c"
    );
    assert_eq!(
        body(&ask(&mut client, &packet("z1,8000020,2")).await),
        "E05"
    );
    assert_eq!(
        body(&ask(&mut client, &packet("z2,20000040,4")).await),
        "E0e"
    );
    bench.finish().await;

    let (bench, mut client) = attended("read-refused", "errno-read").await;
    assert_eq!(body(&ask(&mut client, &packet("m20000000,4")).await), "E05");
    bench.finish().await;
}

// Everything hub sends until it closes socket
async fn until_closed(stream: &mut TcpStream) -> Vec<u8> {
    let mut sent = Vec::new();
    let mut chunk = [0u8; 1024];
    let deadline = Instant::now() + ANSWER_BOUND;
    loop {
        let read = tokio::time::timeout_at(deadline.into(), stream.read(&mut chunk))
            .await
            .expect("opi-hub kept the socket open");
        match read {
            Ok(0) | Err(_) => return sent,
            Ok(count) => sent.extend_from_slice(&chunk[..count]),
        }
    }
}

// k and vKill get only ack, then socket closes
// Lease goes to nobody, core not resumed
#[tokio::test]
async fn k_and_vkill_close_without_a_reply_and_resume_nothing() {
    for sent in ["k", "vKill;1"] {
        let (mut bench, mut client) = attended("success", "kill").await;
        client.write_all(&packet(sent)).await.unwrap();
        assert_eq!(until_closed(&mut client).await, b"+", "{sent}");
        let seen = notifications(&mut bench.watcher).await;
        let lease = lease_events(&seen);
        assert_eq!(
            lease.first().map(|event| event.0),
            Some("session.control_changed"),
            "{seen:?}"
        );
        assert!(lease[0].1["to"].is_null(), "{seen:?}");
        assert_eq!(count(&bench.log, "run"), 0, "{sent}");
        bench.finish().await;
    }
}

// No description means no memory map (GDB load comes as M or X)
// opi-hub refuses every memory write E05 (writes nothing), map is E05
#[tokio::test]
async fn without_a_description_memory_writes_are_refused() {
    let (bench, mut client) = attended("describe-refused", "no-description-load").await;
    assert_eq!(
        body(&ask(&mut client, &packet("qXfer:memory-map:read::0,ffb")).await),
        "E05"
    );
    assert_eq!(
        body(&ask(&mut client, &packet("M8000000,4:01020304")).await),
        "E05"
    );
    assert_eq!(
        body(&ask(&mut client, &packet("X8000000,4:abcd")).await),
        "E05"
    );
    assert_eq!(count(&bench.log, "write_memory"), 0);
    bench.finish().await;
}

// Write-stall bound given to opi-hub GDB clients in stall tests
const TEST_STALL: Duration = Duration::from_secs(1);
// Time for a read to be served, or its reply to fill buffers and stall
const FILL_ALLOWANCE: Duration = Duration::from_secs(3);
// Slack for client end to reach watcher after stall bound
const STALL_CLOSE_MARGIN: Duration = Duration::from_secs(2);
const _: () = assert!(
    FILL_ALLOWANCE.as_millis() + TEST_STALL.as_millis() + STALL_CLOSE_MARGIN.as_millis()
        < GDB_WRITE_STALL_BOUND.as_millis(),
    "an opi-hub that ignores the test's stall bound must fail the stall test"
);
// opi-hub GDB send buffer and client receive buffer (OS may round up)
const SMALL_BUFFER: u32 = 2048;
// Largest one-packet read (0x7f0 bytes, 4064 hex digits)
const BIG_READ_ADDRESS: u64 = 0x2000_0000;
const BIG_READ_BYTES: u64 = 0x7f0;
// Reads that fill buffers of a non-reading client
const FILL_READS: usize = 16;
// Time for the reply of a served read to go out before the next read
// (a read sent while a reply is owed drops that reply, as GDB gave up)
const REPLY_OUT: Duration = Duration::from_millis(100);
const LOG_POLL: Duration = Duration::from_millis(10);
// Reads a slow client takes, and its per-step take (about one reply)
// Windows takes a write whole or not (reply moves once that drained)
const SLOW_READS: usize = 8;
const SLOW_STEP: Duration = Duration::from_millis(333);
const SLOW_STEP_BYTES: usize = 4096;
// Slow client whole-read hang guard (not speed bound)
const SLOW_READ_BOUND: Duration = Duration::from_mins(1);

// Big read number n: one byte shorter per n, so no read is a resend
fn big_read_bytes(read: usize) -> u64 {
    BIG_READ_BYTES - u64::try_from(read).unwrap()
}

fn big_read(read: usize) -> Vec<u8> {
    packet(&format!("m{BIG_READ_ADDRESS:x},{:x}", big_read_bytes(read)))
}

// Worker served the last block of big read n within bound
async fn served(log: &Path, read: usize, bound: Duration) -> bool {
    let end = BIG_READ_ADDRESS + big_read_bytes(read);
    let deadline = Instant::now() + bound;
    loop {
        let read_ends = logged(log).iter().any(|line| {
            let mut words = line.split_whitespace();
            let (Some("read_memory"), Some(address), Some(length)) =
                (words.next(), words.next(), words.next())
            else {
                return false;
            };
            matches!(
                (address.parse::<u64>(), length.parse::<u64>()),
                (Ok(address), Ok(length)) if address + length == end
            )
        });
        if read_ends {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(LOG_POLL).await;
    }
}

// opi-hub with TEST_STALL and SMALL_BUFFER GDB clients, Bench session
// Unwritten reads skip run-length shrink, each big read fills a packet
async fn stall_bench(label: &str) -> Bench {
    let log = command_log(label);
    let task = hub("small-memory-blocks", &[], &log)
        .gdb_write_stall(TEST_STALL)
        .gdb_send_buffer(SMALL_BUFFER)
        .spawn()
        .await
        .unwrap();
    Bench::on(task, log, serde_json::json!({})).await
}

// GDB client with small receive buffer holding lease
async fn small_buffer_client(bench: &mut Bench) -> (TcpStream, serde_json::Value) {
    let address = bench.open().await;
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(SMALL_BUFFER).unwrap();
    let mut client = tokio::time::timeout(ANSWER_BOUND, socket.connect(address.parse().unwrap()))
        .await
        .expect("the GDB endpoint did not accept")
        .expect("the GDB endpoint refused a connect");
    let answer = ask(&mut client, &packet("qSupported:multiprocess+;swbreak+")).await;
    assert!(answer.starts_with("+$PacketSize=1000;"), "{answer}");
    let seen = notifications(&mut bench.watcher).await;
    let lease = lease_events(&seen);
    assert_eq!(lease.len(), 1, "{seen:?}");
    (client, lease[0].1["to"].clone())
}

// Notifications until GDB client release (two lease events)
//   return: also arrival time of first of them
async fn until_released(
    socket: &mut Socket,
    deadline: Instant,
) -> (Vec<(String, serde_json::Value)>, Instant) {
    let mut seen = Vec::new();
    let mut released = None;
    while lease_events(&seen).len() < 2 {
        let frame = tokio::time::timeout_at(deadline.into(), socket.next())
            .await
            .unwrap_or_else(|_| panic!("the GDB client was not released in time: {seen:?}"))
            .unwrap()
            .unwrap();
        if let Message::Text(text) = frame {
            let notification: RpcNotification = serde_json::from_str(&text).unwrap();
            seen.push((notification.method, notification.params.unwrap()));
            if released.is_none() && !lease_events(&seen).is_empty() {
                released = Some(Instant::now());
            }
        }
    }
    (seen, released.unwrap())
}

// Read opi-hub output to socket end (reset counts as end)
async fn read_to_the_end(stream: &mut TcpStream) {
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + ANSWER_BOUND;
    loop {
        let read = tokio::time::timeout_at(deadline.into(), stream.read(&mut chunk))
            .await
            .expect("opi-hub kept the socket open");
        match read {
            Ok(0) => return,
            Ok(_) => {}
            Err(error) => {
                assert!(
                    matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ),
                    "{error}"
                );
                return;
            }
        }
    }
}

// opi-hub log dir (set only in child process stall test starts)
const STALL_LOG_CHILD: &str = "OPI_HUB_TEST_GDB_STALL_LOG_DIR";
const STALL_LOG_TEST: &str = "a_gdb_client_that_takes_no_byte_is_ended_after_the_stall_bound";
const STALL_LOG_CHILD_BOUND: Duration = Duration::from_mins(1);

// Non-reading client ended within bound to fill, bound and margin
// Lease freed, core not resumed, hub log says why (child test)
#[test]
fn a_gdb_client_that_takes_no_byte_is_ended_after_the_stall_bound() {
    if let Some(log_dir) = std::env::var_os(STALL_LOG_CHILD) {
        opi_hub::install_hub_log(HubLog::open(Path::new(&log_dir)).unwrap());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(a_client_that_takes_no_byte());
        return;
    }
    let log_dir = command_log("stall-hub-log");
    let child =
        opi_spawn::rerun_test(STALL_LOG_TEST, &[(STALL_LOG_CHILD, log_dir.as_os_str())]).unwrap();
    let output = opi_spawn::wait_rerun(child, STALL_LOG_CHILD_BOUND)
        .expect("the stall test's child did not finish");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let log = std::fs::read_to_string(log_dir.join("hub.log")).unwrap();
    let stalled = format!(
        ": a reply took no byte for {} ms; the client is ended",
        TEST_STALL.as_millis()
    );
    assert!(
        log.lines()
            .any(|line| line.contains("gdb: session ") && line.ends_with(&stalled)),
        "{log}"
    );
    let _ = std::fs::remove_dir_all(&log_dir);
}

async fn a_client_that_takes_no_byte() {
    let mut bench = stall_bench("stall").await;
    let (mut client, gdb) = small_buffer_client(&mut bench).await;
    let mut other = negotiated(&bench.task).await;
    let named = bench.named();
    assert_eq!(
        refused(&mut other, "session.acquire_control", named.clone()).await,
        -32011
    );
    // Reads until one is not served: the reply before it is stuck
    let mut stuck_sent = None;
    for read in 0..FILL_READS {
        let sent = Instant::now();
        client.write_all(&big_read(read)).await.unwrap();
        if !served(&bench.log, read, FILL_ALLOWANCE).await {
            break;
        }
        stuck_sent = Some(sent);
        tokio::time::sleep(REPLY_OUT).await;
    }
    let stuck_sent = stuck_sent.expect("the first read was not served");
    let (seen, released) = until_released(
        &mut bench.watcher,
        stuck_sent + FILL_ALLOWANCE + TEST_STALL + STALL_CLOSE_MARGIN,
    )
    .await;
    let after = released - stuck_sent;
    assert!(
        after >= TEST_STALL,
        "released {after:?} after the stuck read, before the stall bound"
    );
    assert_released(&seen, &gdb);
    read_to_the_end(&mut client).await;
    assert!(
        !commands(&bench.log).iter().any(|line| line == "run"),
        "{:?}",
        commands(&bench.log)
    );
    let acquired = rpc(&mut other, "session.acquire_control", named).await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    bench.finish().await;
}

// Slow but steady GDB reader keeps client and control
// Steps well under stall bound apart, over bound in all, replies intact
#[tokio::test]
async fn a_slow_gdb_client_that_keeps_taking_bytes_keeps_control() {
    let mut bench = stall_bench("slow").await;
    let (client, gdb) = small_buffer_client(&mut bench).await;
    let (mut reading, mut writing) = client.into_split();
    let log = bench.log.clone();
    // Reads go out faster than the client takes replies
    let send = async {
        for read in 0..SLOW_READS {
            writing.write_all(&big_read(read)).await.unwrap();
            assert!(
                served(&log, read, SLOW_READ_BOUND).await,
                "read {read} was not served"
            );
            tokio::time::sleep(REPLY_OUT).await;
        }
    };
    let take = async {
        let deadline = Instant::now() + SLOW_READ_BOUND;
        let mut chunk = vec![0u8; SLOW_STEP_BYTES];
        let mut replies = Vec::new();
        let mut current = Vec::new();
        let mut first = None;
        while replies.len() < SLOW_READS {
            tokio::time::sleep(SLOW_STEP).await;
            let read = tokio::time::timeout_at(deadline.into(), reading.read(&mut chunk))
                .await
                .expect("the slow client's replies did not arrive in time")
                .unwrap();
            assert_ne!(
                read,
                0,
                "opi-hub ended a client that kept taking bytes after {} replies",
                replies.len()
            );
            first.get_or_insert_with(Instant::now);
            for byte in &chunk[..read] {
                current.push(*byte);
                if let Some(hash) = current.iter().position(|byte| *byte == b'#')
                    && current.len() == hash + 3
                {
                    replies.push(String::from_utf8(std::mem::take(&mut current)).unwrap());
                }
            }
        }
        (replies, first.unwrap().elapsed())
    };
    let ((), (replies, taking)) = tokio::join!(send, take);
    // Each reply after its own ack, in read order
    for (read, answer) in replies.iter().enumerate() {
        let expected = unwritten(BIG_READ_ADDRESS, big_read_bytes(read));
        assert_eq!(body(answer), expected, "{answer}");
    }
    let mut client = reading.reunite(writing).unwrap();
    assert!(
        taking > TEST_STALL,
        "the replies took {taking:?} to arrive, not more than the stall bound, so nothing was proven"
    );
    assert!(ask(&mut client, &packet("?")).await.starts_with("+$"));
    assert!(lease_events(&notifications(&mut bench.watcher).await).is_empty());
    assert_eq!(bench.controller_now().await, gdb);
    bench.finish().await;
}

// opi-hub without stall setter gives GDB clients shipped bound
#[tokio::test]
async fn the_default_gdb_write_stall_bound_is_the_constant() {
    let log = command_log("default-stall");
    assert_eq!(
        hub("success", &[], &log).gdb_write_stall_bound(),
        GDB_WRITE_STALL_BOUND
    );
    let _ = std::fs::remove_file(log);
}

// Range per fixed-port test, free on loopback, child takes upper half
// Below ephemeral ports (Linux 32768, Windows 49152) so no door lands
fn free_ports(count: u16) -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(27_000);
    static CHILD_NEXT: std::sync::atomic::AtomicU16 =
        std::sync::atomic::AtomicU16::new(CHILD_PORTS);
    let (next, end) = if std::env::var_os(HUB_LOG_CHILD).is_some() {
        (&CHILD_NEXT, 28_000)
    } else {
        (&NEXT, CHILD_PORTS)
    };
    loop {
        let first = next.fetch_add(count, std::sync::atomic::Ordering::Relaxed);
        assert!(first + count <= end, "no free test ports left");
        let free =
            |port| std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_ok();
        if (first..first + count).all(free) {
            return first;
        }
    }
}

// First port of the child test process half of the range
const CHILD_PORTS: u16 = 27_500;

// Fresh folder for one hub kept state
fn state_dir(label: &str) -> PathBuf {
    let dir = command_log(&format!("state-{label}")).with_extension("d");
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// opi-hub with GDB door ports from table in dir (count from first)
async fn ported_server(log: &Path, dir: &Path, first: u16, count: u16) -> HubServerTask {
    ported(hub_state("success", &[], log), dir, first, count).await
}

// opi-hub on state with door ports from table in dir (count from first)
async fn ported(state: RpcState, dir: &Path, first: u16, count: u16) -> HubServerTask {
    HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        state.with_gdb_ports_in(dir, first, count),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap()
}

fn saved_ports(dir: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(dir.join("gdb-ports.json")).unwrap()).unwrap()
}

// Scripted probe door on first range port (no fallback), GDB talks
// opi-hub restarted on same state folder gives same port
#[tokio::test]
async fn the_probe_keeps_its_gdb_port_across_a_hub_restart() {
    let dir = state_dir("restart");
    let first = free_ports(2);
    let fixed = format!("127.0.0.1:{first}");
    let log = command_log("fixed-port");
    let task = ported_server(&log, &dir, first, 2).await;
    let mut bench = Bench::on(task, log, serde_json::json!({})).await;
    assert_eq!(bench.door, fixed);
    assert_eq!(bench.status().await["gdb_port_fallback"], false);
    assert_eq!(saved_ports(&dir), serde_json::json!({"SCRIPTED": first}));
    let address = bench.open().await;
    let (mut gdb, _) = seized(&mut bench, &address).await;
    assert!(ask(&mut gdb, &packet("?")).await.starts_with("+$T05"));
    bench.finish().await;
    drop(gdb);
    refuses_connects(&fixed).await;

    let log = command_log("fixed-port-restarted");
    let task = ported_server(&log, &dir, first, 2).await;
    let bench = Bench::on(task, log, serde_json::json!({})).await;
    assert_eq!(bench.door, fixed);
    assert_eq!(bench.status().await["gdb_port_fallback"], false);
    assert_eq!(saved_ports(&dir), serde_json::json!({"SCRIPTED": first}));
    bench.finish().await;
    std::fs::remove_dir_all(dir).unwrap();
}

// GDB on fixed port detaches, opi-hub closes first (wait on hub side)
// Session detach closes door, next attach reuses port (no fallback)
#[tokio::test]
async fn a_reattach_after_the_hub_closed_a_gdb_client_gets_the_same_port() {
    let dir = state_dir("rebind");
    let first = free_ports(1);
    let fixed = format!("127.0.0.1:{first}");
    let log = command_log("fixed-port-rebind");
    let task = ported_server(&log, &dir, first, 1).await;
    let mut bench = Bench::on(task, log, serde_json::json!({})).await;
    assert_eq!(bench.door, fixed);
    let address = bench.open().await;
    let (mut gdb, _) = seized(&mut bench, &address).await;
    assert_eq!(ask(&mut gdb, &packet("D;1")).await, "+$OK#9a");
    closed_by_the_hub(&mut gdb).await;
    notifications(&mut bench.watcher).await;
    retaken(&mut bench, &address).await;
    let named = bench.named();
    let detached = rpc(&mut bench.owner, "session.detach", named).await;
    assert!(detached.result.is_some(), "{detached:?}");
    refuses_connects(&fixed).await;
    drop(gdb);

    let mut owner = negotiated(&bench.task).await;
    let attached = rpc(
        &mut owner,
        "session.attach",
        serde_json::json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": false}),
    )
    .await;
    let status = attached
        .result
        .unwrap_or_else(|| panic!("the attach failed: {:?}", attached.error))["status"]
        .clone();
    assert_eq!(status["gdb_address"], fixed.as_str(), "{status}");
    assert_eq!(status["gdb_port_fallback"], false, "{status}");
    drop(connect(&fixed).await);
    bench.finish().await;
    std::fs::remove_dir_all(dir).unwrap();
}

// Ack on receipt, replies in step (slow, freezing, early-halt cores)

// Ack bound for a packet, well under the 2 s GDB ack wait
const ACK_BOUND: Duration = Duration::from_millis(500);
// GDB wait for an ack and for each reply character (remotetimeout)
const GDB_WAIT: Duration = Duration::from_secs(2);
// Sends of one packet before GDB gives up on its ack
const GDB_SENDS: usize = 4;
// Reply waits before GDB gives up on an ordinary reply (about 6 s)
const GDB_REPLY_WAITS: u32 = 3;
// Wait for a reply GDB never gives up on (g, stop reply), hang guard
const NO_LIMIT_BOUND: Duration = Duration::from_mins(1);
// Stepi loop length, a duplicate s every RESEND_EVERY, a g every G_EVERY
const STEPI_STEPS: usize = 50;
const RESEND_EVERY: usize = 10;
const G_EVERY: usize = 5;
// Resumes for the one-stop-reply count
const STEPS: usize = 200;
const CONTINUES: usize = 50;
// Slow-core Step time (an extra packet must land inside it)
const SLOW_CORE_STEP: Duration = Duration::from_secs(1);
// Wait for a hub log child (one log a process)
const HUB_LOG_CHILD_BOUND: Duration = Duration::from_mins(5);

// opi-hub GDB client log lines holding text
fn hub_logged(log: &str, text: &str) -> usize {
    log.lines()
        .filter(|line| line.contains("gdb: session ") && line.contains(text))
        .count()
}

// Next byte by deadline (None: none came, Some(None): socket closed)
async fn next_byte(stream: &mut TcpStream, deadline: Instant) -> Option<Option<u8>> {
    let mut byte = [0u8; 1];
    match tokio::time::timeout_at(deadline.into(), stream.read(&mut byte)).await {
        Err(_) => None,
        Ok(Ok(0)) => Some(None),
        Ok(Ok(_)) => Some(Some(byte[0])),
        Ok(Err(error)) => {
            assert!(
                matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ),
                "{error}"
            );
            Some(None)
        }
    }
}

// Ack of a packet just sent: exactly + within ACK_BOUND
async fn acked(stream: &mut TcpStream, sent: Instant) -> Duration {
    let byte = next_byte(stream, sent + ACK_BOUND)
        .await
        .unwrap_or_else(|| panic!("no ack within {ACK_BOUND:?}"));
    assert_eq!(
        byte,
        Some(b'+'),
        "the first byte after a packet is not its ack"
    );
    sent.elapsed()
}

// A packet with a bad checksum sent now: exactly - within ANSWER_BOUND
async fn nak_for_a_bad_checksum(stream: &mut TcpStream) {
    stream.write_all(BAD_CHECKSUM_PACKET).await.unwrap();
    assert_eq!(
        next_byte(stream, Instant::now() + ANSWER_BOUND).await,
        Some(Some(b'-'))
    );
}

// One reply frame that starts at once with $ (no second ack before it)
async fn bare_reply(stream: &mut TcpStream, bound: Duration) -> String {
    let deadline = Instant::now() + bound;
    let mut frame = Vec::new();
    loop {
        let byte = next_byte(stream, deadline)
            .await
            .unwrap_or_else(|| panic!("no reply within {bound:?}: {frame:?}"))
            .expect("the GDB endpoint closed instead of answering");
        if frame.is_empty() {
            assert_eq!(byte, b'$', "a byte other than $ before the reply");
        }
        frame.push(byte);
        if frame.len() >= 4 && frame[frame.len() - 3] == b'#' {
            return String::from_utf8(frame).unwrap();
        }
    }
}

// Ack then reply of one packet: ack time, reply time, reply
async fn timed(stream: &mut TcpStream, body: &str) -> (Duration, Duration, String) {
    let sent = Instant::now();
    stream.write_all(&packet(body)).await.unwrap();
    let ack = acked(stream, sent).await;
    let answer = bare_reply(stream, NO_LIMIT_BOUND).await;
    (ack, sent.elapsed(), answer)
}

// Reply body after $ (no ack in front), run-length decoded
fn bare_body(answer: &str) -> String {
    body(&format!("+{answer}"))
}

// A g that takes longer than the GDB ack wait is acked on receipt,
// before its reply, and answered once with no second ack
#[tokio::test]
async fn a_slow_packet_is_acked_on_receipt_before_its_reply() {
    let (bench, mut client) = attended("slow-core", "ack-on-receipt").await;
    let mut slowest = Duration::ZERO;
    for _ in 0..3 {
        let (ack, took, answer) = timed(&mut client, "g").await;
        assert!(ack <= ACK_BOUND, "{ack:?}");
        assert!(is_registers(&bare_body(&answer)), "{answer}");
        slowest = slowest.max(took);
    }
    assert!(
        slowest > GDB_WAIT,
        "no g took longer than GDB's ack wait ({slowest:?}), so nothing was proven"
    );
    // Nothing left over: ack and reply of the next packet are its own
    let (ack, _, answer) = timed(&mut client, "?").await;
    assert!(ack <= ACK_BOUND, "{ack:?}");
    assert!(answer.starts_with("$T05"), "{answer}");
    bench.finish().await;
}

// What a GDB-like client read back for a packet
#[derive(Debug, PartialEq)]
enum Got {
    Reply(String),
    GaveUp,
    Closed,
}

// GDB-like client, bench GDB remote.c rules: waits, sends, give-ups
// g reads on after a give-up, stop replies wait with no limit
struct WireClient {
    stream: TcpStream,
    acks: Vec<Duration>,
    resends: usize,
    // Frames read while waiting for an ack, and bytes skipped before $
    stray_frames: usize,
    skipped: Vec<u8>,
}

impl WireClient {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            acks: Vec::new(),
            resends: 0,
            stray_frames: 0,
            skipped: Vec::new(),
        }
    }

    async fn write(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.unwrap();
    }

    // Send body until acked (GDB gives up after GDB_SENDS sends)
    async fn send(&mut self, body: &str) {
        let bytes = packet(body);
        for send in 0..GDB_SENDS {
            if send > 0 {
                self.resends += 1;
            }
            let sent = Instant::now();
            self.write(&bytes).await;
            let mut in_frame = false;
            loop {
                match next_byte(&mut self.stream, sent + GDB_WAIT).await {
                    None => break,
                    Some(None) => panic!("the GDB endpoint closed before acking {body}"),
                    Some(Some(b'+')) if !in_frame => {
                        self.acks.push(sent.elapsed());
                        return;
                    }
                    Some(Some(b'$')) => {
                        in_frame = true;
                        self.stray_frames += 1;
                    }
                    Some(Some(b'#')) if in_frame => {
                        for _ in 0..2 {
                            next_byte(&mut self.stream, sent + GDB_WAIT).await;
                        }
                        in_frame = false;
                        self.write(b"+").await;
                    }
                    Some(Some(_)) => {}
                }
            }
        }
        panic!("{body} was never acked in {GDB_SENDS} sends");
    }

    // Reply with the ordinary GDB limit (Got::GaveUp past it)
    async fn reply(&mut self) -> Got {
        self.read_reply(Some(GDB_WAIT)).await
    }

    // Reply GDB waits for with no limit (stop reply)
    async fn stop_reply(&mut self) -> Got {
        self.read_reply(None).await
    }

    // g reply: GDB reads on after a give-up until one starts with hex
    async fn g_reply(&mut self) -> Got {
        let started = Instant::now();
        loop {
            match self.reply().await {
                Got::GaveUp => assert!(started.elapsed() < NO_LIMIT_BOUND, "no g reply"),
                got => return got,
            }
        }
    }

    async fn read_reply(&mut self, wait: Option<Duration>) -> Got {
        let mut misses = 0;
        let mut frame = Vec::new();
        loop {
            let deadline = Instant::now() + wait.unwrap_or(NO_LIMIT_BOUND);
            let Some(byte) = next_byte(&mut self.stream, deadline).await else {
                assert!(wait.is_some(), "no stop reply within {NO_LIMIT_BOUND:?}");
                misses += 1;
                if misses == GDB_REPLY_WAITS {
                    self.write(b"+").await;
                    return Got::GaveUp;
                }
                self.write(b"-").await;
                frame.clear();
                continue;
            };
            let Some(byte) = byte else {
                return Got::Closed;
            };
            if frame.is_empty() && byte != b'$' {
                self.skipped.push(byte);
                continue;
            }
            frame.push(byte);
            if frame.len() >= 4 && frame[frame.len() - 3] == b'#' {
                self.write(b"+").await;
                return Got::Reply(String::from_utf8(frame).unwrap());
            }
        }
    }

    // Send body and read its ordinary reply body
    async fn ask(&mut self, body: &str) -> String {
        self.send(body).await;
        match self.reply().await {
            Got::Reply(answer) => bare_body(&answer),
            got => panic!("{body}: {got:?}"),
        }
    }

    // Send a resume and read its stop reply body
    async fn resume(&mut self, body: &str) -> String {
        self.send(body).await;
        match self.stop_reply().await {
            Got::Reply(answer) => bare_body(&answer),
            got => panic!("{body}: {got:?}"),
        }
    }

    // g with its time
    async fn g(&mut self) -> (String, Duration) {
        let started = Instant::now();
        self.send("g").await;
        match self.g_reply().await {
            Got::Reply(answer) => (bare_body(&answer), started.elapsed()),
            got => panic!("g: {got:?}"),
        }
    }
}

fn is_stop(body: &str) -> bool {
    body.starts_with('S') || body.starts_with('T')
}

fn is_registers(body: &str) -> bool {
    !body.is_empty()
        && body
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'x')
}

const REPLIES_IN_STEP_TEST: &str = "replies_stay_in_step_under_gdbs_resend_and_give_up_rules";

// Slow core: stepi loop with resends, slow g, a given-up G, then c
// Replies are own, resend runs once, given-up reply unread but logged
#[test]
fn replies_stay_in_step_under_gdbs_resend_and_give_up_rules() {
    let Some(log) = hub_log_of_child(REPLIES_IN_STEP_TEST, HUB_LOG_CHILD_BOUND, replies_in_step)
    else {
        return;
    };
    assert_eq!(
        hub_logged(&log, "a resent s was acknowledged and not run again"),
        STEPI_STEPS / RESEND_EVERY,
        "{log}"
    );
    assert_eq!(
        hub_logged(
            &log,
            "was not sent; the client sent qfThreadInfo after it; the work was done"
        ),
        1,
        "{log}"
    );
    assert_eq!(hub_logged(&log, ": the reply to G"), 1, "{log}");
}

async fn replies_in_step() {
    let mut bench = Bench::polled("slow-core", &["--self-halt", "breakpoint"], "in-step").await;
    let address = bench.open().await;
    let (stream, _) = seized(&mut bench, &address).await;
    let mut gdb = WireClient::new(stream);
    let mut duplicates = 0;
    let mut g_times = Vec::new();
    for step in 0..STEPI_STEPS {
        gdb.send("s").await;
        if step % RESEND_EVERY == 0 {
            // As GDB resends when an ack is lost
            gdb.write(&packet("s")).await;
            duplicates += 1;
        }
        let stop = match gdb.stop_reply().await {
            Got::Reply(answer) => bare_body(&answer),
            got => panic!("step {step}: {got:?}"),
        };
        assert!(is_stop(&stop), "step {step}: {stop}");
        assert!(
            gdb.ask("qfThreadInfo").await.starts_with('m'),
            "step {step}"
        );
        if step % G_EVERY == 0 {
            let (registers, took) = gdb.g().await;
            assert!(is_registers(&registers), "step {step}: {registers}");
            g_times.push(took);
        }
    }
    assert_eq!(
        count(&bench.log, "step"),
        STEPI_STEPS,
        "a resent s ran again"
    );
    assert!(
        g_times.iter().any(|took| *took > GDB_WAIT),
        "no g past GDB's ack wait: {g_times:?}"
    );
    // A g in the slowest round (past the GDB reply limit) read late
    let mut registers = String::new();
    let mut slowest_round = false;
    for _ in 0..3 {
        let (read, took) = gdb.g().await;
        assert!(is_registers(&read), "{read}");
        registers = read;
        if took > GDB_WAIT * GDB_REPLY_WAITS {
            slowest_round = true;
            break;
        }
    }
    assert!(slowest_round, "no g reached the slowest round");
    // Two rounds on, the G falls in the slowest round: the client gives up
    for _ in 0..2 {
        gdb.g().await;
    }
    gdb.send(&format!("G{registers}")).await;
    assert_eq!(gdb.reply().await, Got::GaveUp, "the G was answered in time");
    // Reply of the next packet is its own (OK of the G is never read)
    assert!(gdb.ask("qfThreadInfo").await.starts_with('m'));
    assert_eq!(gdb.resume("c").await, "S05");
    assert_eq!(count(&bench.log, "run"), 1);
    assert_eq!(gdb.resends, 0, "a packet was resent for want of an ack");
    assert!(
        gdb.acks.iter().all(|ack| *ack <= ACK_BOUND),
        "{:?}",
        gdb.acks
    );
    assert_eq!(gdb.stray_frames, 0);
    // Only the acks of the duplicates come outside a reply
    assert_eq!(gdb.skipped, vec![b'+'; duplicates]);
    bench.finish().await;
}

// A register read the worker never answers gives an error reply or a
// closed connection once the hub deadline ends it, never another reply
#[tokio::test]
async fn a_frozen_register_read_gives_an_error_or_a_close_never_another_reply() {
    let (bench, stream) = attended("timeout-on-read-register", "frozen-g").await;
    let mut gdb = WireClient::new(stream);
    let (registers, _) = gdb.g().await;
    assert!(is_registers(&registers), "{registers}");
    gdb.send("g").await;
    match gdb.g_reply().await {
        Got::Closed => {}
        Got::Reply(answer) => {
            assert!(is_error(&format!("+{answer}")), "{answer}");
            assert!(gdb.ask("qfThreadInfo").await.starts_with('m'));
        }
        Got::GaveUp => unreachable!("g reads on"),
    }
    bench.finish().await;
}

// Exactly one stop reply per resume, after it, with the status poll on
// (and on a core that halts by itself at the first status after a run)
#[tokio::test]
async fn each_resume_gets_exactly_one_stop_reply() {
    for (extra, continues) in [
        (&[][..], 0),
        (&["--self-halt", "breakpoint"][..], CONTINUES),
    ] {
        let mut bench = Bench::polled("success", extra, "one-stop").await;
        let address = bench.open().await;
        let (stream, _) = seized(&mut bench, &address).await;
        let mut gdb = WireClient::new(stream);
        for step in 0..STEPS {
            let stop = gdb.resume("s").await;
            assert!(is_stop(&stop), "{extra:?} step {step}: {stop}");
            // An extra stop reply would come before this ack or reply
            let threads = gdb.ask("qfThreadInfo").await;
            assert!(threads.starts_with('m'), "{extra:?} step {step}: {threads}");
            assert_eq!(gdb.stray_frames, 0, "{extra:?} step {step}: two stops");
        }
        for run in 0..continues {
            let stop = gdb.resume("c").await;
            assert_eq!(stop, "S05", "{extra:?} continue {run}");
            let threads = gdb.ask("qfThreadInfo").await;
            assert!(
                threads.starts_with('m'),
                "{extra:?} continue {run}: {threads}"
            );
            assert_eq!(gdb.stray_frames, 0, "{extra:?} continue {run}: two stops");
        }
        assert_eq!(
            next_byte(&mut gdb.stream, Instant::now() + QUIET_PERIOD).await,
            None,
            "{extra:?}: bytes after the last reply"
        );
        assert!(gdb.skipped.is_empty(), "{extra:?}: {:?}", gdb.skipped);
        assert_eq!(count(&bench.log, "step"), STEPS, "{extra:?}");
        assert_eq!(count(&bench.log, "run"), continues, "{extra:?}");
        bench.finish().await;
    }
}

const PACKETS_WHILE_RUNNING_TEST: &str = "a_packet_while_the_core_runs_is_acked_and_answered_e16";

// Packet while core runs: ack at once, hub log line, E16 after stop
// Next reply is its own, during Step exchange and running after c
#[test]
fn a_packet_while_the_core_runs_is_acked_and_answered_e16() {
    let Some(log) = hub_log_of_child(
        PACKETS_WHILE_RUNNING_TEST,
        HUB_LOG_CHILD_BOUND,
        packets_while_running,
    ) else {
        return;
    };
    assert_eq!(
        hub_logged(
            &log,
            "qfThreadInfo came while the core runs; it is answered E16 after the stop reply"
        ),
        2,
        "{log}"
    );
}

async fn packets_while_running() {
    // During the slow-core Step exchange
    let (bench, mut client) = attended("slow-core", "during-step").await;
    let stepped = Instant::now();
    client.write_all(&packet("s")).await.unwrap();
    acked(&mut client, stepped).await;
    let extra = Instant::now();
    client.write_all(&packet("qfThreadInfo")).await.unwrap();
    acked(&mut client, extra).await;
    assert!(
        stepped.elapsed() < SLOW_CORE_STEP,
        "the step was over before the packet"
    );
    assert_eq!(
        bare_body(&bare_reply(&mut client, NO_LIMIT_BOUND).await),
        "S05"
    );
    assert_eq!(bare_reply(&mut client, ANSWER_BOUND).await, "$E16#ac");
    let (_, _, threads) = timed(&mut client, "qfThreadInfo").await;
    assert!(threads.starts_with("$m"), "{threads}");
    assert_eq!(count(&bench.log, "step"), 1);
    bench.finish().await;

    // While running after c, until Ctrl-C
    let mut bench = Bench::polled("success", &[], "while-running").await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    let resumed = Instant::now();
    client.write_all(&packet("c")).await.unwrap();
    acked(&mut client, resumed).await;
    sent(&bench.log, "run").await;
    let extra = Instant::now();
    client.write_all(&packet("qfThreadInfo")).await.unwrap();
    acked(&mut client, extra).await;
    assert_eq!(
        next_byte(&mut client, Instant::now() + QUIET_PERIOD).await,
        None,
        "a reply came while the core runs"
    );
    client.write_all(&[0x03]).await.unwrap();
    assert_eq!(
        bare_body(&bare_reply(&mut client, ANSWER_BOUND).await),
        "S02"
    );
    assert_eq!(bare_reply(&mut client, ANSWER_BOUND).await, "$E16#ac");
    let (_, _, threads) = timed(&mut client, "qfThreadInfo").await;
    assert!(threads.starts_with("$m"), "{threads}");
    assert_eq!(count(&bench.log, "run"), 1);
    bench.finish().await;
}

// Packet size the hub advertises (qSupported PacketSize=1000)
const ADVERTISED_PACKET_BYTES: usize = 0x1000;

// A bad packet from an entered client (checksum of ? is 3f)
const BAD_CHECKSUM_PACKET: &[u8] = b"$?#00";

const BAD_CHECKSUM_TEST: &str = "a_bad_checksum_after_entry_gets_a_nak_and_the_resend_is_answered";

// After entry a bad checksum gets - and the resend is answered
// No lease move, no worker command, one hub log line with its length
#[test]
fn a_bad_checksum_after_entry_gets_a_nak_and_the_resend_is_answered() {
    let Some(log) = hub_log_of_child(
        BAD_CHECKSUM_TEST,
        HUB_LOG_CHILD_BOUND,
        bad_checksum_after_entry,
    ) else {
        return;
    };
    assert_eq!(
        hub_logged(
            &log,
            "a packet with a bad checksum was dropped (5 bytes) and answered -"
        ),
        1,
        "{log}"
    );
}

async fn bad_checksum_after_entry() {
    let mut bench = Bench::start("success", "bad-checksum").await;
    let address = bench.open().await;
    let (mut client, holder) = seized(&mut bench, &address).await;
    let before = commands(&bench.log);
    nak_for_a_bad_checksum(&mut client).await;
    assert_eq!(
        next_byte(&mut client, Instant::now() + QUIET_PERIOD).await,
        None,
        "more than - came"
    );
    assert_eq!(commands(&bench.log), before);
    assert!(notifications(&mut bench.watcher).await.is_empty());
    assert_eq!(bench.controller_now().await, holder);
    let answer = ask(&mut client, &packet("?")).await;
    assert!(answer.starts_with("+$T05"), "{answer}");
    bench.finish().await;
}

const STRAY_BYTES_TEST: &str = "stray_bytes_after_entry_are_dropped_without_a_reply";

// After entry bytes outside a packet are dropped with no reply
#[test]
fn stray_bytes_after_entry_are_dropped_without_a_reply() {
    let Some(log) = hub_log_of_child(
        STRAY_BYTES_TEST,
        HUB_LOG_CHILD_BOUND,
        stray_bytes_after_entry,
    ) else {
        return;
    };
    assert_eq!(
        hub_logged(&log, "3 bytes outside a packet were dropped"),
        1,
        "{log}"
    );
}

async fn stray_bytes_after_entry() {
    let (bench, mut client) = attended("success", "stray-bytes").await;
    // One write so the hub reads the stray bytes as one run
    let mut bytes = b"xyz".to_vec();
    bytes.extend(packet("?"));
    let answer = ask(&mut client, &bytes).await;
    assert!(answer.starts_with("+$T05"), "{answer}");
    bench.finish().await;
}

// After entry a packet past the advertised size still closes
#[tokio::test]
async fn a_packet_past_the_size_limit_after_entry_closes() {
    let (bench, mut client) = attended("success", "too-long").await;
    let mut bytes = vec![b'$'];
    bytes.extend(std::iter::repeat_n(b'a', ADVERTISED_PACKET_BYTES + 1));
    client.write_all(&bytes).await.unwrap();
    closed_by_the_hub(&mut client).await;
    bench.finish().await;
}

// A bad checksum while the core runs gets - and Ctrl-C still stops it
// (the dropped packet is owed no E16)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_checksum_while_the_core_runs_gets_a_nak_and_ctrl_c_still_stops() {
    let mut bench = Bench::polled("success", &[], "nak-while-running").await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    let resumed = Instant::now();
    client.write_all(&packet("vCont;c")).await.unwrap();
    acked(&mut client, resumed).await;
    sent(&bench.log, "run").await;
    nak_for_a_bad_checksum(&mut client).await;
    client.write_all(&[0x03]).await.unwrap();
    assert_eq!(
        bare_body(&bare_reply(&mut client, ANSWER_BOUND).await),
        "S02"
    );
    let (_, _, threads) = timed(&mut client, "qfThreadInfo").await;
    assert!(threads.starts_with("$m"), "{threads}");
    assert_eq!(count(&bench.log, "run"), 1);
    bench.finish().await;
}

// A bad checksum while a step is answered gets - before the stop reply
// The stop reply comes once and the step runs once
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_checksum_while_a_step_is_answered_gets_a_nak_before_the_stop_reply() {
    let (bench, mut client) = attended("slow-core", "nak-during-step").await;
    let stepped = Instant::now();
    client.write_all(&packet("s")).await.unwrap();
    acked(&mut client, stepped).await;
    nak_for_a_bad_checksum(&mut client).await;
    assert!(
        stepped.elapsed() < SLOW_CORE_STEP,
        "the step was over before the bad packet"
    );
    assert_eq!(
        bare_body(&bare_reply(&mut client, NO_LIMIT_BOUND).await),
        "S05"
    );
    let (_, _, stop) = timed(&mut client, "?").await;
    assert!(stop.starts_with("$T05"), "{stop}");
    assert_eq!(count(&bench.log, "step"), 1);
    bench.finish().await;
}

// Door after a rebuild (reopened on reattach, none without one)

// Run states of a connected session
const CONNECTED: [&str; 3] = ["running", "halted", "locked_up"];

// Four bytes at the scripted RAM address of bench session
fn read_at(bench: &Bench) -> serde_json::Value {
    let mut read = bench.named();
    read["address"] = 0x2000_0000_u32.into();
    read["length"] = 4.into();
    read
}

// gdb.info of bench session from own connection
async fn door_info(bench: &Bench) -> serde_json::Value {
    let mut socket = negotiated(&bench.task).await;
    rpc(&mut socket, "gdb.info", bench.named())
        .await
        .result
        .unwrap()
}

// Door address once gdb.info reports one again (polled to bound)
async fn reopened(bench: &Bench, bound: Duration) -> String {
    let deadline = Instant::now() + bound;
    loop {
        let info = door_info(bench).await;
        if info["enabled"] == true {
            return info["connection_string"].as_str().unwrap().to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "no door after the rebuild: {info}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Status once out of recovering (polled to bound)
async fn settled(bench: &Bench) -> serde_json::Value {
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    loop {
        let status = bench.status().await;
        if status["run_state"] != "recovering" {
            return status;
        }
        assert!(Instant::now() < deadline, "still recovering: {status}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn is_state_change(method: &str, params: &serde_json::Value, states: &[&str]) -> bool {
    method == "session.state_changed"
        && states
            .iter()
            .any(|state| params["status"]["run_state"] == *state)
}

// Watcher notifications up to and with the first that ends
async fn events_until(
    watcher: &mut Socket,
    what: &str,
    ends: impl Fn(&str, &serde_json::Value) -> bool,
) -> Vec<(String, serde_json::Value)> {
    let mut seen = Vec::new();
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    loop {
        let frame = tokio::time::timeout_at(deadline.into(), watcher.next())
            .await
            .unwrap_or_else(|_| panic!("no {what}: {seen:?}"))
            .unwrap()
            .unwrap();
        if let Message::Text(text) = frame {
            let notification: RpcNotification = serde_json::from_str(&text).unwrap();
            let params = notification.params.unwrap();
            let end = ends(&notification.method, &params);
            seen.push((notification.method, params));
            if end {
                return seen;
            }
        }
    }
}

// Owner socket taken out of bench (a fresh one left in its place)
async fn take_owner(bench: &mut Bench) -> Socket {
    let fresh = negotiated(&bench.task).await;
    std::mem::replace(&mut bench.owner, fresh)
}

const DOOR_REOPENS_TEST: &str = "a_rebuild_reopens_the_gdb_door_on_the_same_fixed_port";

// Held rebuild on port table: GDB closed, no door or gdb.info held
// After release same port, new GDB enters, one close and reopen log
#[test]
fn a_rebuild_reopens_the_gdb_door_on_the_same_fixed_port() {
    let Some(log) = hub_log_of_child(
        DOOR_REOPENS_TEST,
        HUB_LOG_CHILD_BOUND,
        held_rebuild_on_a_fixed_port,
    ) else {
        return;
    };
    assert_eq!(hub_logged(&log, "door closed: "), 1, "{log}");
    assert_eq!(hub_logged(&log, "door reopened on 127.0.0.1:"), 1, "{log}");
    assert_eq!(hub_logged(&log, "after a rebuild"), 1, "{log}");
    assert_eq!(hub_logged(&log, "port fallback"), 0, "{log}");
    assert_eq!(hub_logged(&log, "no GDB door"), 0, "{log}");
}

async fn held_rebuild_on_a_fixed_port() {
    let dir = state_dir("rebuild-door");
    let first = free_ports(1);
    let fixed = format!("127.0.0.1:{first}");
    let log = command_log("rebuild-door");
    let release = log.with_extension("release");
    let state = hub_state(
        "crash-on-read-reattach-block",
        &["--release", release.to_str().unwrap()],
        &log,
    );
    let task = ported(state, &dir, first, 1).await;
    let mut bench = Bench::on(task, log, serde_json::json!({})).await;
    assert_eq!(bench.door, fixed);
    let address = bench.open().await;
    let (mut gdb, _) = seized(&mut bench, &address).await;
    let mut owner = take_owner(&mut bench).await;
    let read = read_at(&bench);
    let reading = tokio::spawn(async move { rpc(&mut owner, "debug.read_memory", read).await });
    events_until(
        &mut bench.watcher,
        "recovering state change",
        |method, params| is_state_change(method, params, &["recovering"]),
    )
    .await;
    // Replacement waits in its attach for the release file
    closed_by_the_hub(&mut gdb).await;
    refuses_connects(&fixed).await;
    assert_eq!(
        door_info(&bench).await,
        serde_json::json!({"enabled": false, "connection_string": null})
    );
    let status = bench.status().await;
    assert_eq!(status["run_state"], "recovering", "{status}");
    assert!(status["gdb_address"].is_null(), "{status}");
    std::fs::write(&release, b"").unwrap();
    let lost = reading.await.unwrap();
    assert!(lost.error.is_some(), "{lost:?}");
    assert_eq!(reopened(&bench, COMMAND_TIMEOUT).await, fixed);
    let status = bench.status().await;
    assert_eq!(status["gdb_address"], fixed.as_str(), "{status}");
    assert_eq!(status["gdb_port_fallback"], false, "{status}");
    notifications(&mut bench.watcher).await;
    let mut client = connect(&fixed).await;
    let answer = ask(&mut client, &packet("qSupported:multiprocess+;swbreak+")).await;
    assert!(answer.starts_with("+$PacketSize=1000;"), "{answer}");
    let seen = notifications(&mut bench.watcher).await;
    let lease = lease_events(&seen);
    assert_eq!(lease.len(), 1, "{seen:?}");
    assert_eq!(lease[0].0, "session.control_changed");
    assert!(lease[0].1["from"].is_null(), "{seen:?}");
    assert_eq!(lease[0].1["to"]["kind"], "gdb", "{seen:?}");
    let memory = ask(&mut client, &packet("m20000000,4")).await;
    assert!(!is_error(&memory) && body(&memory).len() == 8, "{memory}");
    drop(client);
    drop(gdb);
    bench.finish().await;
    let _ = std::fs::remove_file(release);
    std::fs::remove_dir_all(dir).unwrap();
}

// Unheld rebuild on a port table comes back on the same fixed port
// Prints ms loss to old refused and new accepted (GDB_PORT_RELEASE_WAIT)
#[tokio::test]
async fn an_unheld_rebuild_rebinds_the_fixed_port_and_logs_the_time() {
    let dir = state_dir("rebind-time");
    let first = free_ports(1);
    let fixed = format!("127.0.0.1:{first}");
    let log = command_log("rebind-time");
    let task = ported(hub_state("crash-on-read", &[], &log), &dir, first, 1).await;
    let mut bench = Bench::on(task, log, serde_json::json!({})).await;
    assert_eq!(bench.door, fixed);
    let mut owner = take_owner(&mut bench).await;
    let read = read_at(&bench);
    let sent = Instant::now();
    let reading = tokio::spawn(async move { rpc(&mut owner, "debug.read_memory", read).await });
    let mut released = None;
    let rebound = loop {
        // Reply comes after the rebuild, so an accept after it is the new door
        let replied = reading.is_finished();
        let accepted = TcpStream::connect(&fixed).await.is_ok();
        match (accepted, released) {
            (false, None) => released = Some(sent.elapsed()),
            (true, Some(_)) => break sent.elapsed(),
            (true, None) if replied => break sent.elapsed(),
            _ => {}
        }
        assert!(
            sent.elapsed() < COMMAND_TIMEOUT,
            "the fixed port never came back"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    };
    let lost = reading.await.unwrap();
    assert!(lost.error.is_some(), "{lost:?}");
    let status = bench.status().await;
    println!(
        "GDB DOOR REBIND ms={} released_ms={} fallback={}",
        rebound.as_millis(),
        released.map_or_else(|| "none".to_owned(), |at| at.as_millis().to_string()),
        status["gdb_port_fallback"]
    );
    assert_eq!(status["gdb_address"], fixed.as_str(), "{status}");
    assert_eq!(status["gdb_port_fallback"], false, "{status}");
    bench.finish().await;
    std::fs::remove_dir_all(dir).unwrap();
}

// No port table: first connected state change after loss names door
// gdb.info agrees, old refuses, every connected change has a door
#[tokio::test]
async fn the_connected_state_change_after_a_rebuild_carries_the_new_door() {
    let mut bench = Bench::start("crash-on-read", "rebuild-announce").await;
    let old = bench.door.clone();
    let read = read_at(&bench);
    let lost = rpc(&mut bench.owner, "debug.read_memory", read).await;
    assert!(lost.error.is_some(), "{lost:?}");
    let mut seen = events_until(
        &mut bench.watcher,
        "recovering state change",
        |method, params| is_state_change(method, params, &["recovering"]),
    )
    .await;
    seen.extend(
        events_until(
            &mut bench.watcher,
            "connected state change",
            |method, params| is_state_change(method, params, &CONNECTED),
        )
        .await,
    );
    let announced = seen.last().unwrap().1["status"]["gdb_address"]
        .as_str()
        .unwrap_or_else(|| panic!("connected with no door: {seen:?}"))
        .to_owned();
    assert_eq!(
        door_info(&bench).await["connection_string"],
        announced.as_str()
    );
    // A system port may come back the same (then nothing to refuse)
    if announced != old {
        refuses_connects(&old).await;
    }
    drop(connect(&announced).await);
    seen.extend(notifications(&mut bench.watcher).await);
    for (method, params) in &seen {
        if is_state_change(method, params, &CONNECTED) {
            assert!(params["status"]["gdb_address"].is_string(), "{params}");
        }
    }
    bench.finish().await;
}

// Rebuild whose repeated attach is refused (other facts) or whose
// replacement cannot start: no door, gdb.info disabled, old refuses
#[tokio::test]
async fn a_rebuild_that_does_not_reattach_opens_no_door() {
    for scenario in ["facts-change-on-restart", "crash-on-read-restart-fails"] {
        let mut bench = Bench::start(scenario, scenario).await;
        let old = bench.door.clone();
        let read = read_at(&bench);
        let lost = rpc(&mut bench.owner, "debug.read_memory", read).await;
        assert!(lost.error.is_some(), "{scenario}: {lost:?}");
        let status = settled(&bench).await;
        assert!(status["gdb_address"].is_null(), "{scenario}: {status}");
        assert_eq!(
            door_info(&bench).await,
            serde_json::json!({"enabled": false, "connection_string": null}),
            "{scenario}"
        );
        refuses_connects(&old).await;
        bench.finish().await;
    }
}

const SPENT_BUDGET_TEST: &str = "a_spent_crash_budget_closes_the_door_and_binds_none";

// Loss with no restart left (no rebuild): door closed, none bound
// opi-hub log: one close line, no reopen, fallback or no-door line
#[test]
fn a_spent_crash_budget_closes_the_door_and_binds_none() {
    let Some(log) = hub_log_of_child(SPENT_BUDGET_TEST, HUB_LOG_CHILD_BOUND, spent_budget) else {
        return;
    };
    assert_eq!(hub_logged(&log, "door closed: "), 1, "{log}");
    assert_eq!(hub_logged(&log, "door reopened"), 0, "{log}");
    assert_eq!(hub_logged(&log, "port fallback"), 0, "{log}");
    assert_eq!(hub_logged(&log, "no GDB door"), 0, "{log}");
}

async fn spent_budget() {
    let log = command_log("spent-budget");
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        budgeted_state("crash-on-read", &[], &log, 0),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut bench = Bench::on(task, log, serde_json::json!({})).await;
    let old = bench.door.clone();
    let read = read_at(&bench);
    let lost = rpc(&mut bench.owner, "debug.read_memory", read).await;
    assert!(lost.error.is_some(), "{lost:?}");
    let status = settled(&bench).await;
    assert_eq!(status["run_state"], "detached", "{status}");
    assert!(status["gdb_address"].is_null(), "{status}");
    assert_eq!(
        door_info(&bench).await,
        serde_json::json!({"enabled": false, "connection_string": null})
    );
    refuses_connects(&old).await;
    bench.finish().await;
}

// Un-entered GDB client outlives its controller disconnect, the door
// stays at its address and the client then enters the Free session
#[tokio::test]
async fn an_unentered_gdb_client_stays_connected_across_a_client_disconnect() {
    let mut bench = Bench::start("success", "unentered").await;
    let address = bench.address().await;
    let mut client = connect(&address).await;
    bench.owner.close(None).await.unwrap();
    released(&bench).await;
    assert_eq!(bench.address().await, address);
    let answer = ask(&mut client, &packet("qSupported:multiprocess+;swbreak+")).await;
    assert!(answer.starts_with("+$PacketSize=1000;"), "{answer}");
    assert_eq!(bench.controller_now().await["kind"], "gdb");
    bench.finish().await;
}

// Loss the status poll finds (running core) rebuilds with a door:
// connected state change names it, gdb.info enabled, old refuses
#[tokio::test]
async fn a_loss_found_by_the_status_poll_rebuilds_with_a_door() {
    let log = command_log("poll-loss-door");
    let task = polled_server("crash-on-running-status", &[], &log).await;
    let mut bench = Bench::on(task, log, serde_json::json!({"under_reset": true})).await;
    let old = bench.door.clone();
    let named = bench.named();
    let ran = rpc(&mut bench.owner, "debug.run", named).await;
    assert!(ran.result.is_some(), "{ran:?}");
    events_until(
        &mut bench.watcher,
        "recovering state change",
        |method, params| is_state_change(method, params, &["recovering"]),
    )
    .await;
    let seen = events_until(
        &mut bench.watcher,
        "connected state change",
        |method, params| is_state_change(method, params, &CONNECTED),
    )
    .await;
    let announced = seen.last().unwrap().1["status"]["gdb_address"].clone();
    let address = reopened(&bench, COMMAND_TIMEOUT).await;
    assert_eq!(announced, address.as_str(), "{seen:?}");
    if address != old {
        refuses_connects(&old).await;
    }
    drop(connect(&address).await);
    bench.finish().await;
}

// Prefix of the GDB stop notice text (the cause follows)
const STOP_NOTICE_PREFIX: &str = "opi-hub stopping: ";

// Every byte the hub sends a GDB client until it closes the socket
// Read after the stop returned: a client still open then fails here
async fn bytes_until_closed(stream: &mut TcpStream) -> Vec<u8> {
    let mut seen = Vec::new();
    let mut chunk = [0u8; 1024];
    let deadline = Instant::now() + ANSWER_BOUND;
    loop {
        let read = tokio::time::timeout_at(deadline.into(), stream.read(&mut chunk))
            .await
            .unwrap_or_else(|_| panic!("the GDB socket outlived the stop: {seen:?}"));
        match read {
            Ok(0) => return seen,
            Ok(count) => seen.extend_from_slice(&chunk[..count]),
            // Reset counts as close
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
                return seen;
            }
        }
    }
}

// RSP frame bodies in bytes (acks skipped), each checksum checked,
// run-length decoded
fn frame_bodies(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    let mut bodies = Vec::new();
    let mut rest = text.as_str();
    while let Some(start) = rest.find('$') {
        let after = &rest[start + 1..];
        let end = after
            .find('#')
            .unwrap_or_else(|| panic!("an unended frame: {text}"));
        let body = &after[..end];
        let sum = u8::from_str_radix(&after[end + 1..end + 3], 16).unwrap();
        assert_eq!(body.bytes().fold(0u8, u8::wrapping_add), sum, "{text}");
        bodies.push(run_length_decoded(body));
        rest = &after[end + 3..];
    }
    bodies
}

fn unhex(hex: &str) -> String {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect();
    String::from_utf8(bytes).unwrap()
}

// Decoded text of the one O packet among the bodies (no W or X)
fn one_console_text(bodies: &[String]) -> String {
    assert!(
        bodies
            .iter()
            .all(|body| !body.starts_with('W') && !body.starts_with('X')),
        "an exit reply: {bodies:?}"
    );
    let console: Vec<&String> = bodies.iter().filter(|body| body.starts_with('O')).collect();
    assert_eq!(console.len(), 1, "{bodies:?}");
    unhex(&console[0][1..])
}

// A GDB client waiting on c at a stop gets one O packet naming the
// cause, then its socket closes before the stop returns
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gdb_client_waiting_on_continue_is_told_the_hub_stops_then_closed() {
    let mut bench = Bench::polled("success", &[], "stop-notice").await;
    let address = bench.open().await;
    let (stream, _) = seized(&mut bench, &address).await;
    let mut gdb = WireClient::new(stream);
    continued(&mut bench, &mut gdb).await;
    tokio::time::timeout(opi_protocol::HubBounds::FROZEN.stop_bound(), bench.finish())
        .await
        .expect("the stop did not end inside its bound");
    let bytes = bytes_until_closed(&mut gdb.stream).await;
    let bodies = frame_bodies(&bytes);
    assert_eq!(
        one_console_text(&bodies),
        format!("{STOP_NOTICE_PREFIX}forced=false by signal authority=none\n")
    );
    assert_eq!(bodies.len(), 1, "{bodies:?}");
}

// Notice names the stopping connection, client id cut at char boundary
// The hub keeps at most the label length
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_client_id_in_the_gdb_stop_notice_is_cut_at_a_character_boundary() {
    let mut bench = Bench::polled("success", &[], "stop-notice-long").await;
    let address = bench.open().await;
    let (stream, _) = seized(&mut bench, &address).await;
    let mut gdb = WireClient::new(stream);
    continued(&mut bench, &mut gdb).await;
    // One byte short of the label length, then two-byte characters
    let kept = "a".repeat(opi_hub::MAX_CLIENT_LABEL_BYTES - 1);
    let client_id = format!("{kept}{}", "é".repeat(120));
    assert!(client_id.len() > 200);
    let mut stopper = negotiated(&bench.task).await;
    let named = serde_json::json!({"session_id": bench.session, "client_id": client_id});
    // A refused release still sets the label of the caller
    rpc(&mut stopper, "session.release_control", named).await;
    let shutdown = rpc(&mut stopper, "hub.stop", serde_json::Value::Null).await;
    assert!(shutdown.result.is_some(), "{shutdown:?}");
    tokio::time::timeout(opi_protocol::HubBounds::FROZEN.stop_bound(), bench.finish())
        .await
        .expect("the stop did not end inside its bound");
    let bytes = bytes_until_closed(&mut gdb.stream).await;
    let text = one_console_text(&frame_bodies(&bytes));
    let cause = text
        .strip_prefix(STOP_NOTICE_PREFIX)
        .and_then(|rest| rest.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("{text:?}"));
    assert!(cause.len() <= 200, "{} bytes: {cause}", cause.len());
    assert!(cause.starts_with("forced=false by connection "), "{cause}");
    assert!(
        cause.ends_with(&format!(" ({kept}) authority=none")),
        "{cause}"
    );
}

// A GDB client not waiting for a stop reply sees only the close
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_gdb_client_sees_its_socket_close_at_a_stop_with_no_packet() {
    let mut bench = Bench::polled("success", &[], "stop-notice-idle").await;
    let address = bench.open().await;
    let (mut stream, _) = seized(&mut bench, &address).await;
    tokio::time::timeout(opi_protocol::HubBounds::FROZEN.stop_bound(), bench.finish())
        .await
        .expect("the stop did not end inside its bound");
    let bytes = bytes_until_closed(&mut stream).await;
    assert_eq!(frame_bodies(&bytes), Vec::<String>::new(), "{bytes:?}");
}

// A GDB client whose memory read is in flight at a stop waits for no
// stop reply: its socket closes with no O packet
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gdb_client_whose_memory_read_is_in_flight_at_a_stop_sees_no_stop_notice() {
    let never = std::env::temp_dir().join(format!("opi-gdb-read-held-{}", std::process::id()));
    let hold = ["--hold-read", never.to_str().unwrap()];
    let mut bench = Bench::polled("slow-read", &hold, "stop-notice-read").await;
    let address = bench.open().await;
    let (stream, _) = seized(&mut bench, &address).await;
    let mut gdb = WireClient::new(stream);
    let reads = count(&bench.log, "read_memory");
    gdb.send("m20000000,4").await;
    let started = Instant::now();
    while count(&bench.log, "read_memory") == reads {
        assert!(
            started.elapsed() < ANSWER_BOUND,
            "the read never reached the worker"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::timeout(opi_protocol::HubBounds::FROZEN.stop_bound(), bench.finish())
        .await
        .expect("the stop did not end inside its bound");
    let bytes = bytes_until_closed(&mut gdb.stream).await;
    let bodies = frame_bodies(&bytes);
    assert!(
        !bodies
            .iter()
            .any(|body| body.starts_with('O') && body != "OK"),
        "{bodies:?}"
    );
}

// c sent and the core seen running: the GDB client waits for its stop
async fn continued(bench: &mut Bench, gdb: &mut WireClient) {
    let runs = count(&bench.log, "run");
    gdb.send("c").await;
    running_after(bench, runs).await;
}

// Log has a run past the first runs and the core reads running
async fn running_after(bench: &mut Bench, runs: usize) {
    let started = Instant::now();
    while count(&bench.log, "run") == runs || bench.run_state().await != "running" {
        assert!(started.elapsed() < ANSWER_BOUND, "the core never ran");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// A GDB client whose step is in flight at a stop waits for a stop reply
// too: it gets the one O packet, not only a stop reply
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gdb_client_whose_step_is_in_flight_at_a_stop_is_told_the_hub_stops() {
    let mut bench = Bench::polled("slow-core", &[], "stop-notice-step").await;
    let address = bench.open().await;
    let (stream, _) = seized(&mut bench, &address).await;
    let mut gdb = WireClient::new(stream);
    let steps = count(&bench.log, "step");
    gdb.send("s").await;
    let started = Instant::now();
    while count(&bench.log, "step") == steps {
        assert!(
            started.elapsed() < ANSWER_BOUND,
            "the step never reached the worker"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::timeout(opi_protocol::HubBounds::FROZEN.stop_bound(), bench.finish())
        .await
        .expect("the stop did not end inside its bound");
    let bytes = bytes_until_closed(&mut gdb.stream).await;
    assert_eq!(
        one_console_text(&frame_bodies(&bytes)),
        format!("{STOP_NOTICE_PREFIX}forced=false by signal authority=none\n")
    );
}

const USER_FILE_LOAD_TEST: &str =
    "a_load_of_a_failing_user_target_answers_an_error_and_never_flashes";

// GDB load of a target whose user file fails a static check, unarmed
// Error at erase, log names flash.erase and -32019, worker gets nothing
#[test]
fn a_load_of_a_failing_user_target_answers_an_error_and_never_flashes() {
    let Some(log) = hub_log_of_child(
        USER_FILE_LOAD_TEST,
        HUB_LOG_CHILD_BOUND,
        failing_user_target_load,
    ) else {
        return;
    };
    assert_eq!(hub_logged(&log, "flash.erase failed: -32019 "), 1, "{log}");
}

async fn failing_user_target_load() {
    let user_targets = command_log("user-file-load-targets");
    std::fs::create_dir_all(&user_targets).unwrap();
    // STM32F030C8 correction with its NVM region over its RAM
    let correction = include_str!("../../opi-target-catalog/tests/fixtures/catalog/corrected-family.yaml")
        .replace("STM32F072RBTx", "STM32F030C8Tx")
        .replace("STM32F072RB", "STM32F030C8")
        .replacen(
            "        cores: [main]\n",
            "        cores: [main]\n      - !Nvm\n        range:\n          start: 0x20000000\n          end: 0x20001000\n        cores: [main]\n",
            1,
        );
    std::fs::write(user_targets.join("stm32f030-correction.yaml"), correction).unwrap();
    let log = command_log("user-file-load");
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        catalog_state("unknown-silicon", &[], &log, 4, &user_targets),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut bench = Bench::on(
        task,
        log,
        serde_json::json!({"target": "stm32f030c8", "under_reset": true}),
    )
    .await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    let answer = load(&mut client, "+$E05#aa").await;
    assert!(answer.starts_with("+$E"), "{answer}");
    assert_eq!(count(&bench.log, "flash_program"), 0);
    assert_eq!(count(&bench.log, "flash_erase"), 0);
    assert_eq!(count(&bench.log, "flash_erase_range"), 0);
    bench.finish().await;
    let _ = std::fs::remove_dir_all(user_targets);
}

const SECOND_REGION_LOAD_TEST: &str =
    "a_load_into_a_second_flash_region_answers_ok_and_logs_its_warning";

// GDB load with a block in the second flash region (outside boot flash)
// answers OK and the hub log holds its warning line once
#[test]
fn a_load_into_a_second_flash_region_answers_ok_and_logs_its_warning() {
    // Block of the load at the start of the second region
    const BLOCK: std::ops::Range<u64> = SECOND_REGION.start..SECOND_REGION.start + 8;
    let Some(log) = hub_log_of_child(
        SECOND_REGION_LOAD_TEST,
        HUB_LOG_CHILD_BOUND,
        second_region_load,
    ) else {
        return;
    };
    let expected =
        opi_protocol::outside_boot_warnings(&[BLOCK], &[(SECOND_REGION, Some(SECOND_REGION_NAME))]);
    assert_eq!(expected.len(), 1, "{expected:?}");
    assert_eq!(
        hub_logged(&log, &format!("load warning: {}", expected[0])),
        1,
        "{log}"
    );
}

async fn second_region_load() {
    let (bench, mut client) = flash_attended("second-flash-region", "load-second-region").await;
    let start = u32::try_from(SECOND_REGION.start).unwrap();
    assert_eq!(
        ask(&mut client, &flash_write(start, "01234567")).await,
        "+$OK#9a"
    );
    assert_eq!(ask(&mut client, &packet("vFlashDone")).await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_program"), 1);
    bench.finish().await;
}

const OUTSIDE_BOOT_ERASE_TEST: &str = "an_erase_outside_boot_flash_answers_ok_and_logs_the_range";

// Worker refusal outside boot flash answers OK and erases nothing
// The hub log names the range once and the program then erases
#[test]
fn an_erase_outside_boot_flash_answers_ok_and_logs_the_range() {
    let Some(log) = hub_log_of_child(
        OUTSIDE_BOOT_ERASE_TEST,
        HUB_LOG_CHILD_BOUND,
        outside_boot_erase,
    ) else {
        return;
    };
    assert_eq!(
        hub_logged(
            &log,
            "erase not done: 0x08000000..0x08000800 is outside boot flash"
        ),
        1,
        "{log}"
    );
    assert_eq!(hub_logged(&log, "flash.erase failed"), 0, "{log}");
}

async fn outside_boot_erase() {
    let (bench, mut client) =
        flash_attended("erase-range-outside-boot", "erase-outside-boot").await;
    assert_eq!(load(&mut client, "+$OK#9a").await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_erase_range"), 1);
    assert_eq!(count(&bench.log, "flash_program"), 1);
    assert_eq!(count(&bench.log, "skip_erase"), 0);
    bench.finish().await;
}

const FALLBACK_ERASE_TEST: &str = "a_fallback_erase_over_gdb_answers_ok_and_logs_its_warning";

// GDB erase on a target that would not keep the core answers OK
// The hub log holds the fallback warning once
#[test]
fn a_fallback_erase_over_gdb_answers_ok_and_logs_its_warning() {
    let Some(log) = hub_log_of_child(FALLBACK_ERASE_TEST, HUB_LOG_CHILD_BOUND, fallback_erase)
    else {
        return;
    };
    let warning = format!("erase warning: {}", opi_protocol::FALLBACK_ERASE_WARNING);
    assert_eq!(hub_logged(&log, &warning), 1, "{log}");
}

async fn fallback_erase() {
    let (bench, mut client) = flash_attended("keep-core-refused", "erase-fallback").await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,800")).await,
        "+$OK#9a"
    );
    assert_eq!(count(&bench.log, "flash_erase_range"), 1);
    bench.finish().await;
}

// STM32F072RB algorithm with sectors not starting at 0
// Fails sectors_do_not_tile, variant keeps built-in memory map
const ONE_CHECK_CORRECTION: &str = "name: STM32F0 Series
variants: []
flash_algorithms:
  - name: stm32f0xx_256_2k
    description: check
    default: true
    instructions: AAAAAAAAAAA=
    pc_init: 0x1
    pc_uninit: 0x3
    pc_program_page: 0x5
    pc_erase_sector: 0x7
    data_section_offset: 0x20
    flash_properties:
      address_range: {start: 0x8000000, end: 0x8040000}
      page_size: 0x400
      erased_byte_value: 0xff
      program_page_timeout: 100
      erase_sector_timeout: 3000
      sectors:
        - {size: 0x800, address: 0x400}
    cores: []
";

// ONE_CHECK_CORRECTION loaded off RAM, also fails algorithm_outside_ram
fn two_check_correction() -> String {
    ONE_CHECK_CORRECTION.replace(
        "    data_section_offset: 0x20\n",
        "    data_section_offset: 0x20\n    load_address: 0x30000000\n",
    )
}

const USER_FILE_TARGET: &str = "STM32F072RB";
const LAST_CHECK: &str =
    "probe-rs then makes the last check, and the readback is the only check of what was written.";
const NO_USER_FILE_FAILURE: &str = "The session target has no failed check to accept.\n";

// STM32F072RB bench under reset, user target folder holds correction
//   return: bench, GDB client holding the lease, the folder
async fn user_file_bench(label: &str, correction: Option<&str>) -> (Bench, TcpStream, PathBuf) {
    scenario_user_file_bench("success", label, correction).await
}

// user_file_bench on the scripted silicon of scenario
async fn scenario_user_file_bench(
    scenario: &str,
    label: &str,
    correction: Option<&str>,
) -> (Bench, TcpStream, PathBuf) {
    let user_targets = command_log(&format!("{label}-targets"));
    std::fs::create_dir_all(&user_targets).unwrap();
    if let Some(correction) = correction {
        std::fs::write(user_targets.join("stm32f0-correction.yaml"), correction).unwrap();
    }
    let log = command_log(label);
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        catalog_state(scenario, &[], &log, 4, &user_targets),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let bench = Bench::on(
        task,
        log,
        serde_json::json!({"target": USER_FILE_TARGET, "under_reset": true}),
    )
    .await;
    let (bench, client) = with_client(bench).await;
    (bench, client, user_targets)
}

async fn finish_user_file_bench(bench: Bench, user_targets: PathBuf) {
    bench.finish().await;
    let _ = std::fs::remove_dir_all(user_targets);
}

// Bodies of the whole frames in text (an unended last frame left out),
// run-length decoded
fn whole_bodies(text: &str) -> Vec<String> {
    let mut bodies = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('$') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('#') else {
            break;
        };
        if after.len() < end + 3 {
            break;
        }
        bodies.push(run_length_decoded(&after[..end]));
        rest = &after[end + 3..];
    }
    bodies
}

// monitor console text (every O packet) and final reply body
async fn monitor_text(stream: &mut TcpStream, command: &str) -> (String, String) {
    stream.write_all(&monitor(command)).await.unwrap();
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 1024];
    let deadline = Instant::now() + ANSWER_BOUND;
    loop {
        let bodies = whole_bodies(&String::from_utf8_lossy(&bytes));
        let is_console = |body: &&String| body.starts_with('O') && body.as_str() != "OK";
        if let Some(last) = bodies.iter().find(|body| !is_console(body)) {
            let text = bodies
                .iter()
                .filter(is_console)
                .map(|body| unhex(&body[1..]))
                .collect();
            return (text, last.clone());
        }
        let read = tokio::time::timeout_at(deadline.into(), stream.read(&mut chunk))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "no monitor answer in time: {}",
                    String::from_utf8_lossy(&bytes)
                )
            })
            .unwrap();
        assert_ne!(read, 0, "the GDB endpoint closed instead of answering");
        bytes.extend_from_slice(&chunk[..read]);
    }
}

// Armed line after an arm command
fn armed_line(armed: &str, to_arm: &str) -> String {
    format!(
        "Armed for the next load of {USER_FILE_TARGET}: {armed}; still to arm: {to_arm}. Run load again; {LAST_CHECK}\n"
    )
}

fn not_failed_line(word: &str) -> String {
    format!("{word} is not a failed check of target {USER_FILE_TARGET}; armed nothing\n")
}

// accept-user-file lists failed checks and arm commands, sends nothing
// Bad name arms nothing, load needs both armed, one use then E05
#[tokio::test]
async fn accept_user_file_lists_and_arms_the_failed_checks_for_one_load() {
    let correction = two_check_correction();
    let (bench, mut client, user_targets) =
        user_file_bench("accept-user-file", Some(&correction)).await;
    let before = commands(&bench.log);
    let (text, last) = monitor_text(&mut client, "accept-user-file").await;
    assert_eq!(last, "OK");
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() >= 4, "{text}");
    assert!(lines[0].contains(USER_FILE_TARGET), "{text}");
    assert_eq!(
        &lines[lines.len() - 3..],
        [
            "Run: monitor accept-user-file algorithm_outside_ram",
            "Run: monitor accept-user-file sectors_do_not_tile",
            &format!("Run load again; {LAST_CHECK}"),
        ],
        "{text}"
    );
    for (word, line) in [
        ("regions_overlap", not_failed_line("regions_overlap")),
        ("bogus", not_failed_line("bogus")),
    ] {
        let typed = format!("accept-user-file {word}");
        assert_eq!(
            monitor_text(&mut client, &typed).await,
            (line, "OK".to_owned())
        );
    }
    assert_eq!(
        commands(&bench.log),
        before,
        "a monitor command sent a request"
    );
    assert_eq!(
        body(&load(&mut client, "+$E05#aa").await),
        "E16",
        "nothing armed"
    );
    assert_eq!(
        monitor_text(&mut client, "accept-user-file sectors_do_not_tile").await,
        (
            armed_line("sectors_do_not_tile", "algorithm_outside_ram"),
            "OK".to_owned()
        )
    );
    assert_eq!(
        body(&load(&mut client, "+$E05#aa").await),
        "E16",
        "one of two armed"
    );
    assert_eq!(count(&bench.log, "flash_program"), 0);
    assert_eq!(
        monitor_text(&mut client, "accept-user-file sectors_do_not_tile").await,
        (
            armed_line("sectors_do_not_tile", "algorithm_outside_ram"),
            "OK".to_owned()
        )
    );
    assert_eq!(
        monitor_text(&mut client, "accept-user-file algorithm_outside_ram").await,
        (
            armed_line("algorithm_outside_ram, sectors_do_not_tile", "none"),
            "OK".to_owned()
        )
    );
    assert_eq!(load(&mut client, "+$OK#9a").await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_program"), 1);
    assert_eq!(
        body(&load(&mut client, "+$E05#aa").await),
        "E16",
        "the arm was not used up"
    );
    assert_eq!(count(&bench.log, "flash_program"), 1);
    finish_user_file_bench(bench, user_targets).await;
}

// Arm cleared by empty vFlashDone, erase after blocks and reconnect
// Refused blocks and the opening erase of every load keep it
#[tokio::test]
async fn an_arm_is_cleared_by_an_empty_or_aborted_load_and_a_reconnect() {
    let (mut bench, mut client, user_targets) =
        user_file_bench("accept-user-file-cleared", Some(ONE_CHECK_CORRECTION)).await;
    let arm = "accept-user-file sectors_do_not_tile";
    monitor_text(&mut client, arm).await;
    ask(&mut client, &packet("vFlashDone")).await;
    assert_eq!(
        body(&load(&mut client, "+$E05#aa").await),
        "E16",
        "an empty load kept the arm"
    );
    monitor_text(&mut client, arm).await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,800")).await,
        "+$OK#9a"
    );
    let (address, data) = BLOCKS[0];
    assert_eq!(
        ask(&mut client, &flash_write(address, data)).await,
        "+$OK#9a"
    );
    for (address, data) in [(0x2000_0000_u32, "00"), INSIDE_FIRST_BLOCK] {
        assert!(is_error(
            &ask(&mut client, &flash_write(address, data)).await
        ));
    }
    assert_eq!(
        ask(&mut client, &packet("vFlashDone")).await,
        "+$OK#9a",
        "a refused block cleared the arm"
    );
    assert_eq!(count(&bench.log, "flash_program"), 1);
    monitor_text(&mut client, arm).await;
    assert_eq!(
        ask(&mut client, &packet("vFlashErase:8000000,800")).await,
        "+$OK#9a"
    );
    assert_eq!(
        ask(&mut client, &flash_write(address, data)).await,
        "+$OK#9a"
    );
    assert_eq!(
        body(&load(&mut client, "+$E05#aa").await),
        "E16",
        "an erase after blocks kept the arm"
    );
    assert_eq!(count(&bench.log, "flash_program"), 1);
    monitor_text(&mut client, arm).await;
    assert_eq!(ask(&mut client, &packet("D;1")).await, "+$OK#9a");
    closed_by_the_hub(&mut client).await;
    notifications(&mut bench.watcher).await;
    let address = bench.door.clone();
    let (mut client, _) = seized(&mut bench, &address).await;
    assert_eq!(
        body(&load(&mut client, "+$E05#aa").await),
        "E16",
        "a reconnect kept the arm"
    );
    monitor_text(&mut client, arm).await;
    assert_eq!(load(&mut client, "+$OK#9a").await, "+$OK#9a");
    assert_eq!(count(&bench.log, "flash_program"), 2);
    finish_user_file_bench(bench, user_targets).await;
}

// monitor reset adds the warning line on a failed user file, no request
// No failure: own line only, accept-user-file prints no-failure line
#[tokio::test]
async fn a_reset_warns_only_on_a_target_whose_user_file_failed_a_check() {
    let warning = format!(
        "Warning: the user target file of {USER_FILE_TARGET} failed checks sectors_do_not_tile; a load \
         is refused until each is accepted (monitor accept-user-file).\n"
    );
    let resets = [
        ("reset", "Resetting target\n"),
        ("reset halt", "Resetting and halting target\n"),
    ];
    // Worker commands each reset added, failing target then no failure
    let mut sent = [Vec::new(), Vec::new()];
    for (bench_at, correction) in [Some(ONE_CHECK_CORRECTION), None].into_iter().enumerate() {
        let (bench, mut client, user_targets) =
            user_file_bench(&format!("reset-warning-{bench_at}"), correction).await;
        for (command, own) in resets {
            let before = commands(&bench.log).len();
            let expected = if correction.is_some() {
                format!("{own}{warning}")
            } else {
                own.to_owned()
            };
            assert_eq!(
                monitor_text(&mut client, command).await,
                (expected, "OK".to_owned())
            );
            sent[bench_at].push(commands(&bench.log)[before..].to_vec());
        }
        if correction.is_none() {
            for command in ["accept-user-file", "accept-user-file sectors_do_not_tile"] {
                assert_eq!(
                    monitor_text(&mut client, command).await,
                    (NO_USER_FILE_FAILURE.to_owned(), "OK".to_owned())
                );
            }
        }
        finish_user_file_bench(bench, user_targets).await;
    }
    assert_eq!(sent[0], sent[1], "the warning sent a request");
    assert_eq!(sent[0][0], ["reset"]);
}

const ARMED_LOAD_LOG_TEST: &str =
    "a_refused_load_and_each_gated_step_of_an_armed_load_write_one_hub_log_line";

// A refused load writes one hub log line naming target, check and arm
// An armed load writes one acceptance line per gated request
#[test]
fn a_refused_load_and_each_gated_step_of_an_armed_load_write_one_hub_log_line() {
    let Some(log) = hub_log_of_child(
        ARMED_LOAD_LOG_TEST,
        HUB_LOG_CHILD_BOUND,
        refused_then_armed_load,
    ) else {
        return;
    };
    assert_eq!(
        hub_logged(
            &log,
            &format!(
                "load refused: target {USER_FILE_TARGET} failed user target file checks \
                 sectors_do_not_tile; arm each with monitor accept-user-file <check>, then load again"
            )
        ),
        1,
        "{log}"
    );
    let accepted: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("user file check accepted: "))
        .collect();
    assert_eq!(accepted.len(), 2, "{log}");
    for (line, method) in accepted.iter().zip(["flash.erase", "flash.program"]) {
        assert!(
            line.contains(&format!(
                " target {USER_FILE_TARGET} checks sectors_do_not_tile file "
            )),
            "{log}"
        );
        assert!(line.ends_with(&format!(" method {method}")), "{log}");
    }
}

async fn refused_then_armed_load() {
    let (bench, mut client, user_targets) =
        user_file_bench("armed-load-log", Some(ONE_CHECK_CORRECTION)).await;
    assert_eq!(body(&load(&mut client, "+$E05#aa").await), "E16");
    monitor_text(&mut client, "accept-user-file sectors_do_not_tile").await;
    assert_eq!(load(&mut client, "+$OK#9a").await, "+$OK#9a");
    finish_user_file_bench(bench, user_targets).await;
}

// Help line of the hub for an unknown monitor command
const MONITOR_HELP_LINE: &str = "Supported monitor commands: reset, reset halt, halt, accept-user-file [check], load-warnings\n";

// monitor halt sends one halt, as debug.halt does (default timeout, no reset),
// prints Target halted and answers OK, also on a core already halted
// halt with an argument, upper case or a trailing space is unknown: help, E16, nothing sent
#[tokio::test]
async fn monitor_halt_sends_one_halt_and_answers_target_halted() {
    let (bench, mut client) = attended("success", "monitor-halt").await;
    for _ in 0..2 {
        let mut expected = commands(&bench.log);
        // The worker log has a name line and an argument line per halt command
        expected.extend(["halt", "halt 1000"].map(str::to_owned));
        let (line, last) = monitored(&mut client, "halt").await;
        assert_eq!(console(&line), "Target halted\n");
        assert_eq!(last, "$OK#9a");
        assert_eq!(commands(&bench.log), expected);
    }
    let before = commands(&bench.log);
    for text in ["halt 100", "HALT", "halt "] {
        let (line, last) = monitored(&mut client, text).await;
        assert_eq!(console(&line), MONITOR_HELP_LINE, "{text}");
        assert_eq!(last, "$E16#ac", "{text}");
    }
    assert_eq!(commands(&bench.log), before);
    bench.finish().await;
}

// A halt the worker refuses prints the error line with its message, then OK
// (GDB enters a core that halted by itself, so the entry sends no halt)
#[tokio::test]
async fn a_refused_monitor_halt_prints_the_error_line_and_answers_ok() {
    let mut bench = Bench::polled(
        "refused-on-halt",
        &["--self-halt", "breakpoint"],
        "monitor-halt-refused",
    )
    .await;
    let deadline = Instant::now() + ANSWER_BOUND;
    while bench.run_state().await != "halted" {
        assert!(Instant::now() < deadline, "the core did not halt by itself");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    assert_eq!(count(&bench.log, "halt 1000"), 0);
    let (line, last) = monitored(&mut client, "halt").await;
    let text = console(&line);
    let message = text
        .strip_prefix("Error while halting target: ")
        .and_then(|rest| rest.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("{text:?}"));
    assert!(!message.is_empty(), "{text:?}");
    assert_eq!(last, "$OK#9a");
    assert_eq!(count(&bench.log, "halt 1000"), 1);
    assert!(ask(&mut client, &packet("?")).await.starts_with("+$T05"));
    bench.finish().await;
}

// monitor halt after c is not run: no reply while the core runs,
// E16 after the stop reply (the halt is Ctrl-C's only)
#[tokio::test]
async fn a_monitor_halt_after_c_is_answered_e16_after_the_stop_reply() {
    let mut bench = Bench::polled("success", &[], "monitor-halt-running").await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    let resumed = Instant::now();
    client.write_all(&packet("c")).await.unwrap();
    acked(&mut client, resumed).await;
    sent(&bench.log, "run").await;
    let halts = count(&bench.log, "halt 1000");
    let extra = Instant::now();
    client.write_all(&monitor("halt")).await.unwrap();
    acked(&mut client, extra).await;
    assert_eq!(
        next_byte(&mut client, Instant::now() + QUIET_PERIOD).await,
        None,
        "a reply came while the core runs"
    );
    assert_eq!(count(&bench.log, "halt 1000"), halts);
    client.write_all(&[0x03]).await.unwrap();
    assert_eq!(
        bare_body(&bare_reply(&mut client, ANSWER_BOUND).await),
        "S02"
    );
    assert_eq!(bare_reply(&mut client, ANSWER_BOUND).await, "$E16#ac");
    assert_eq!(count(&bench.log, "halt 1000"), halts + 1);
    bench.finish().await;
}

// After monitor reset (core runs), monitor halt halts it: status halted,
// and other clients see the same state change debug.halt gives
#[tokio::test]
async fn monitor_halt_after_monitor_reset_halts_as_debug_halt_does() {
    let mut bench = Bench::polled("success", &[], "monitor-halt-reset").await;
    let address = bench.open().await;
    let (mut client, _) = seized(&mut bench, &address).await;
    let (line, last) = monitored(&mut client, "reset").await;
    assert_eq!(console(&line), "Resetting target\n");
    assert_eq!(last, "$OK#9a");
    notifications(&mut bench.watcher).await;
    assert_eq!(bench.run_state().await, "running");
    let (line, last) = monitored(&mut client, "halt").await;
    assert_eq!(console(&line), "Target halted\n");
    assert_eq!(last, "$OK#9a");
    let by_gdb = run_states(&notifications(&mut bench.watcher).await);
    assert_eq!(bench.run_state().await, "halted");
    // Same over RPC once GDB gone and control back
    assert_eq!(ask(&mut client, &packet("D")).await, "+$OK#9a");
    closed_by_the_hub(&mut client).await;
    retaken(&mut bench, &address).await;
    let named = bench.named();
    rpc(&mut bench.owner, "debug.run", named.clone()).await;
    notifications(&mut bench.watcher).await;
    rpc(&mut bench.owner, "debug.halt", named).await;
    let by_rpc = run_states(&notifications(&mut bench.watcher).await);
    assert_eq!(by_gdb, by_rpc);
    assert_eq!(
        by_gdb,
        [(serde_json::json!("halted"), serde_json::json!("user_halt"))]
    );
    bench.finish().await;
}

// A GDB step that ends at the stop the core already had: the other
// clients get one state event, GDB only the step's own stop reply
#[tokio::test]
async fn a_gdb_step_ending_at_the_same_stop_sends_gdb_one_stop_reply() {
    let (mut bench, mut client) = attended("success", "same-stop-step").await;
    assert_eq!(body(&ask(&mut client, &packet("s")).await), "S05");
    let before = notifications(&mut bench.watcher).await;
    assert_eq!(body(&ask(&mut client, &packet("s")).await), "S05");
    let seen = notifications(&mut bench.watcher).await;
    let states: Vec<_> = seen
        .iter()
        .filter(|(method, _)| method == "session.state_changed")
        .map(|(_, params)| params["status"]["stop_reason"].clone())
        .collect();
    assert_eq!(states, [serde_json::json!("step")], "{before:?} {seen:?}");
    let mut more = [0u8; 64];
    let read = tokio::time::timeout(QUIET_PERIOD, client.read(&mut more)).await;
    assert!(read.is_err(), "GDB got more: {read:?} {:?}", &more[..]);
    bench.finish().await;
}
