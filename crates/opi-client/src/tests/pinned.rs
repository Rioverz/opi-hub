// Pinned connect: key file checks, TLS to the pinned key, one retry
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use opi_crash::private::{EntryReason, FolderKind, FolderRefusal, Place, PrivateFolder, Refusal};
use opi_crash::{Durability, Temporary};
use opi_hub::HubAccess;
use opi_identity::{HubIdentity, PinnedKey, pinned_config};
use opi_protocol::{
    ACCESS_KEY_FILE, AccessKeyRecord, CONNECT_BOUND, DISCOVERY_FILE, DiscoveryRecord, ErrorReason,
    HubBounds, OPERATOR_TOKEN_FILE, RPC_API_VERSION, WORKER_START_BOUND,
};
use rustls::SupportedProtocolVersion;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::ServerConfig;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, ORIGIN};

use super::{
    CASE_BOUND, CONNECT_CASE_BOUND, CONNECT_SLACK, LONG_READ_TIMEOUT, TICK, answer_all,
    connect_options, ended_at, hub_config, options, spawn_tls_test_hub,
};
use crate::error::Fault;
use crate::pinned::{
    ADDR_IN_USE_RETRIES, AccessKey, Failed, NOT_A_KEY_FILE, address, connect_again, connect_tries,
    refused_file,
};
use crate::{
    AccessError, ClientError, Options, connect_discovered_pinned, connect_key_file, connect_pinned,
    read_operator_token,
};

pub(super) const TOKEN: &str = "opi_owner_secret-one";
pub(super) const SECOND_TOKEN: &str = "opi_owner_secret-two";
pub(super) const CLIENT_NAME: &str = "pinned-test";

// Certificate, its PEM twice and its key (second PEM as after a restart)
pub(super) struct TestKey {
    pub(super) cert: CertificateDer<'static>,
    pub(super) pem: String,
    pub(super) pem_again: String,
    pub(super) key: PrivateKeyDer<'static>,
}

pub(super) fn test_key(expired: bool) -> TestKey {
    if expired {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.not_before = rcgen::date_time_ymd(1999, 1, 1);
        params.not_after = rcgen::date_time_ymd(2000, 1, 1);
        let cert = params.self_signed(&key).unwrap();
        return TestKey {
            cert: cert.der().clone(),
            pem: cert.pem(),
            pem_again: cert.pem(),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        };
    }
    let dir = tempfile::tempdir().unwrap();
    let state = PrivateFolder::check(&dir.path().join("state"), FolderKind::State).unwrap();
    let first = HubIdentity::load_or_make(&state).unwrap();
    let again = HubIdentity::load_or_make(&state).unwrap();
    // The restart form: same key, a new certificate
    assert_ne!(first.cert_pem(), again.cert_pem());
    TestKey {
        cert: first.cert_der(),
        pem: first.cert_pem().to_owned(),
        pem_again: again.cert_pem().to_owned(),
        key: first.key_der(),
    }
}

// Scratch folder holding a run folder checked as opi-hub checks it
pub(super) fn run_folder() -> (tempfile::TempDir, PrivateFolder) {
    let dir = tempfile::tempdir().unwrap();
    let run = PrivateFolder::check(&dir.path().join("run"), FolderKind::Run).unwrap();
    (dir, run)
}

pub(super) fn key_record(token: &str, pem: &str) -> AccessKeyRecord {
    AccessKeyRecord {
        token: token.to_owned(),
        cert: pem.to_owned(),
    }
}

pub(super) fn write_key(run: &PrivateFolder, token: &str, pem: &str) {
    write_json(run, ACCESS_KEY_FILE, &key_record(token, pem));
}

pub(super) fn write_discovery(run: &PrivateFolder, url: &str) {
    let record = DiscoveryRecord {
        pid: 1,
        endpoint: url.to_owned(),
        api_version: RPC_API_VERSION.to_owned(),
        started_at_ms: 0,
    };
    write_json(run, DISCOVERY_FILE, &record);
}

// Owner-only file as the hub writes it (a plain write gives 0644)
pub(super) fn write_json(run: &PrivateFolder, name: &str, record: &impl serde::Serialize) {
    let bytes = serde_json::to_vec(record).unwrap();
    run.write_entry(name, &bytes, Temporary::Fixed, Durability::Plain)
        .unwrap();
}

pub(super) fn server_config(
    certified: CertifiedKey,
    version: &'static SupportedProtocolVersion,
) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    Arc::new(config)
}

pub(super) fn certified(
    cert: &CertificateDer<'static>,
    key: &PrivateKeyDer<'static>,
) -> CertifiedKey {
    CertifiedKey::new(vec![cert.clone()], any_supported_type(key).unwrap())
}

// What a listener does after a completed TLS accept
pub(super) enum Upgrade {
    Token {
        wanted: String,
        rewrite: Option<(PrivateFolder, String)>,
    },
    // Every upgrade answered 403 with no body
    Forbidden,
    Never,
}

// Counts and bytes one test listener saw
pub(super) struct Listener {
    address: SocketAddr,
    pub(super) connections: Arc<AtomicUsize>,
    pub(super) handshakes: Arc<AtomicUsize>,
    pub(super) raw: Arc<Mutex<Vec<u8>>>,
    pub(super) authorizations: Arc<Mutex<Vec<String>>>,
    // Decrypted bytes and closed connections of a never upgrade
    pub(super) plain: Arc<Mutex<Vec<u8>>>,
    pub(super) closed: Arc<AtomicUsize>,
}

impl Listener {
    // Listener record at this address, nothing seen yet
    fn at(address: SocketAddr) -> Self {
        Listener {
            address,
            connections: Arc::new(AtomicUsize::new(0)),
            handshakes: Arc::new(AtomicUsize::new(0)),
            raw: Arc::new(Mutex::new(Vec::new())),
            authorizations: Arc::new(Mutex::new(Vec::new())),
            plain: Arc::new(Mutex::new(Vec::new())),
            closed: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(super) fn url(&self) -> String {
        format!("wss://{}", self.address)
    }
}

pub(super) async fn listen(config: Arc<ServerConfig>, upgrade: Upgrade) -> Listener {
    let any_port = SocketAddr::from(([127, 0, 0, 1], 0));
    listen_at(any_port, config, upgrade).await
}

// Listener on this address, a port a hub may want or held before
async fn listen_at(address: SocketAddr, config: Arc<ServerConfig>, upgrade: Upgrade) -> Listener {
    let tcp = TcpListener::bind(address).await.unwrap();
    let listener = Listener::at(tcp.local_addr().unwrap());
    let (connections, handshakes) = (
        Arc::clone(&listener.connections),
        Arc::clone(&listener.handshakes),
    );
    let (raw, authorizations) = (
        Arc::clone(&listener.raw),
        Arc::clone(&listener.authorizations),
    );
    let (plain, closed) = (Arc::clone(&listener.plain), Arc::clone(&listener.closed));
    let upgrade = Arc::new(Mutex::new(upgrade));
    tokio::spawn(async move {
        while let Ok((stream, _)) = tcp.accept().await {
            connections.fetch_add(1, Ordering::SeqCst);
            let acceptor = TlsAcceptor::from(Arc::clone(&config));
            let (handshakes, upgrade) = (Arc::clone(&handshakes), Arc::clone(&upgrade));
            let (raw, authorizations) = (Arc::clone(&raw), Arc::clone(&authorizations));
            let (plain, closed) = (Arc::clone(&plain), Arc::clone(&closed));
            tokio::spawn(async move {
                let recorded = Recorded { stream, seen: raw };
                let Ok(mut tls) = acceptor.accept(recorded).await else {
                    return;
                };
                handshakes.fetch_add(1, Ordering::SeqCst);
                if matches!(*upgrade.lock().unwrap(), Upgrade::Never) {
                    let mut bytes = Vec::new();
                    // An end without close notify errs after the bytes
                    tls.read_to_end(&mut bytes).await.ok();
                    plain.lock().unwrap().extend(bytes);
                    closed.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                #[expect(
                    clippy::result_large_err,
                    reason = "the upgrade callback type is the library one"
                )]
                let check = |request: &Request, response: Response| {
                    let sent = request
                        .headers()
                        .get(AUTHORIZATION)
                        .map(|value| value.to_str().unwrap().to_owned())
                        .unwrap_or_default();
                    authorizations.lock().unwrap().push(sent.clone());
                    let mut upgrade = upgrade.lock().unwrap();
                    // A hub refuses a browser's upgrade, so a client sends no Origin
                    let browser = request.headers().contains_key(ORIGIN);
                    if browser || matches!(*upgrade, Upgrade::Forbidden) {
                        let forbidden: ErrorResponse = Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .body(None)
                            .unwrap();
                        return Err(forbidden);
                    }
                    let Upgrade::Token { wanted, rewrite } = &mut *upgrade else {
                        unreachable!("a never or forbidden upgrade returned above")
                    };
                    if sent == format!("Bearer {wanted}") {
                        return Ok(response);
                    }
                    if let Some((run, pem)) = rewrite.take() {
                        write_key(&run, wanted, &pem);
                    }
                    let refused: ErrorResponse = Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(None)
                        .unwrap();
                    Err(refused)
                };
                if let Ok(mut socket) = tokio_tungstenite::accept_hdr_async(tls, check).await {
                    answer_all(&mut socket).await;
                }
            });
        }
    });
    listener
}

// Stream that keeps every byte read off it
struct Recorded<S> {
    stream: S,
    seen: Arc<Mutex<Vec<u8>>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Recorded<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let read = Pin::new(&mut self.stream).poll_read(context, buffer);
        if let Poll::Ready(Ok(())) = read {
            let fresh = buffer.filled()[before..].to_vec();
            self.seen.lock().unwrap().extend(fresh);
        }
        read
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Recorded<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

// The token shows in neither form of an error
pub(super) fn hidden(error: &ClientError, token: &str) {
    for text in [format!("{error}"), format!("{error:?}")] {
        assert!(!text.contains(token), "{text}");
    }
}

pub(super) fn whole(error: &ClientError) -> String {
    format!("{error:?}")
}

pub(super) fn pinned_options() -> Options {
    Options {
        name: CLIENT_NAME.to_owned(),
        ..options(LONG_READ_TIMEOUT)
    }
}

// Key, run folder and a TLS listener serving that key
async fn keyed_listener(
    upgrade_token: &str,
) -> (tempfile::TempDir, PrivateFolder, TestKey, Listener) {
    keyed_listener_with(Upgrade::Token {
        wanted: upgrade_token.to_owned(),
        rewrite: None,
    })
    .await
}

// Key, run folder and a TLS listener serving that key with this upgrade
async fn keyed_listener_with(
    upgrade: Upgrade,
) -> (tempfile::TempDir, PrivateFolder, TestKey, Listener) {
    let key = test_key(false);
    let (dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let config = server_config(certified(&key.cert, &key.key), &rustls::version::TLS13);
    let listener = listen(config, upgrade).await;
    (dir, run, key, listener)
}

// A connect refused before any dial, with the dials the listener saw
async fn refused_before_dial(run_dir: &Path) -> (ClientError, usize) {
    dials_of_refusal(|url| async move { connect_pinned(&url, run_dir, pinned_options()).await })
        .await
}

// The error of a connect to a keyed listener, with the dials it saw
async fn dials_of_refusal<C, F>(connect: C) -> (ClientError, usize)
where
    C: FnOnce(String) -> F,
    F: Future<Output = Result<crate::Client, ClientError>>,
{
    let (_dir, _run, _key, listener) = keyed_listener(TOKEN).await;
    let error = connect(listener.url()).await.unwrap_err();
    hidden(&error, TOKEN);
    (error, listener.connections.load(Ordering::SeqCst))
}

// File type bits of a stat mode, part of a rights refusal's mode
#[cfg(unix)]
pub(super) const FILE_TYPE: u32 = 0o100_000;
#[cfg(unix)]
const FOLDER_TYPE: u32 = 0o040_000;

fn unsafe_at(place: Place, path: PathBuf, reason: EntryReason) -> String {
    let kind = Some(FolderKind::Run);
    whole(&ClientError::Access(AccessError::Unsafe(Refusal {
        place,
        kind,
        path,
        reason,
    })))
}

// Real hub serving TLS with the access it wrote to its run folder
pub(super) async fn tls_hub() -> (tempfile::TempDir, PrivateFolder, opi_hub::HubServerTask) {
    let dir = tempfile::tempdir().unwrap();
    let state = PrivateFolder::check(&dir.path().join("state"), FolderKind::State).unwrap();
    let run = PrivateFolder::check(&dir.path().join("run"), FolderKind::Run).unwrap();
    let access = HubAccess::write(&state, &run).unwrap();
    let config = hub_config(HubBounds::FROZEN.deadlines, WORKER_START_BOUND);
    let hub = spawn_tls_test_hub(config, access).await.unwrap();
    (dir, run, hub)
}

// First byte of a TLS handshake record
pub(super) const TLS_HANDSHAKE_RECORD: u8 = 0x16;

// Other program with its own key on a loopback port, its capture kept
async fn program_at(address: SocketAddr) -> Listener {
    let key = test_key(false);
    let config = server_config(certified(&key.cert, &key.key), &rustls::version::TLS13);
    let upgrade = Upgrade::Token {
        wanted: TOKEN.to_owned(),
        rewrite: None,
    };
    listen_at(address, config, upgrade).await
}

// Raw program that keeps what it reads and never answers
// Closes after its first read when told, else reads to the end
async fn hello_reader(closes: bool) -> Listener {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = Listener::at(tcp.local_addr().unwrap());
    let (connections, raw) = (Arc::clone(&listener.connections), Arc::clone(&listener.raw));
    tokio::spawn(async move {
        while let Ok((stream, _)) = tcp.accept().await {
            connections.fetch_add(1, Ordering::SeqCst);
            let mut recorded = Recorded {
                stream,
                seen: Arc::clone(&raw),
            };
            tokio::spawn(async move {
                if closes {
                    let _ = recorded.read(&mut [0_u8; 4096]).await;
                } else {
                    super::read_until_closed(&mut recorded).await;
                }
            });
        }
    });
    listener
}

// Error is the no secure connection one for url, the token hidden
pub(super) fn no_secure_connection_at(error: &ClientError, url: &str) {
    hidden(error, TOKEN);
    assert!(
        matches!(error, ClientError::Access(AccessError::NoSecureConnection { url: found, .. })
            if found == url),
        "{error:?}"
    );
}

// A program saw a TLS hello and no token, header or finished handshake
fn only_a_tls_hello(program: &Listener, token: &str) {
    let raw = program.raw.lock().unwrap();
    assert_eq!(raw.first(), Some(&TLS_HANDSHAKE_RECORD), "{raw:?}");
    let text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
    assert!(!text.contains("authorization"), "{text}");
    assert!(!text.contains(&token.to_ascii_lowercase()), "{text}");
    assert!(program.authorizations.lock().unwrap().is_empty());
    assert_eq!(program.handshakes.load(Ordering::SeqCst), 0);
}

// Token of the access.key in a run folder
fn run_token(run: &PrivateFolder) -> String {
    let bytes = run.read_existing(ACCESS_KEY_FILE).unwrap();
    serde_json::from_slice::<AccessKeyRecord>(&bytes)
        .unwrap()
        .token
}

fn not_the_hub(result: Result<crate::Client, ClientError>) {
    let error = result.expect_err("connected to a program");
    assert!(
        matches!(error, ClientError::Access(AccessError::NotTheHub { .. })),
        "{error:?}"
    );
}

// Program on another port gets a hello, the client reaches the hub
#[tokio::test]
async fn a_program_on_another_port_gets_a_tls_hello_and_no_token() {
    let program = program_at(SocketAddr::from(([127, 0, 0, 1], 0))).await;
    let (_dir, run, hub) = tls_hub().await;
    write_discovery(&run, &format!("wss://{}", hub.local_addr()));
    let client = connect_discovered_pinned(run.path(), pinned_options())
        .await
        .unwrap();
    assert_eq!(client.name(), CLIENT_NAME);
    not_the_hub(connect_pinned(&program.url(), run.path(), pinned_options()).await);
    only_a_tls_hello(&program, &run_token(&run));
    hub.shutdown().await;
}

// Program on the port of an ended hub gets only a TLS hello
#[tokio::test]
async fn a_program_on_an_ended_hubs_port_gets_only_a_tls_hello() {
    let (_dir, run, hub) = tls_hub().await;
    let address = hub.local_addr();
    write_discovery(&run, &format!("wss://{address}"));
    hub.shutdown().await;
    let program = program_at(address).await;
    not_the_hub(connect_discovered_pinned(run.path(), pinned_options()).await);
    only_a_tls_hello(&program, &run_token(&run));
}

// Localhost URL reaches a hub recorded on 127.0.0.1, its check passed
#[tokio::test]
async fn wss_localhost_reaches_a_hub_recorded_on_127_0_0_1() {
    let (_dir, run, hub) = tls_hub().await;
    write_discovery(&run, &format!("wss://{}", hub.local_addr()));
    let url = format!("wss://localhost:{}", hub.local_addr().port());
    let client = connect_pinned(&url, run.path(), pinned_options())
        .await
        .unwrap();
    assert_eq!(client.name(), CLIENT_NAME);
    hub.shutdown().await;
}

// Discovered entry connects to a real TLS opi-hub, keeps the caller name
#[tokio::test]
async fn the_discovered_pinned_entry_negotiates_with_a_tls_test_hub() {
    let (_dir, run, hub) = tls_hub().await;
    write_discovery(&run, &format!("wss://{}", hub.local_addr()));
    let client = connect_discovered_pinned(run.path(), pinned_options())
        .await
        .unwrap();
    assert_eq!(client.name(), CLIENT_NAME);
    hub.shutdown().await;
}

// URL entry connects with the key of its run folder (no discovery file)
#[tokio::test]
async fn the_url_pinned_entry_negotiates_with_its_run_folders_key() {
    let (_dir, run, hub) = tls_hub().await;
    let url = format!("wss://{}", hub.local_addr());
    let client = connect_pinned(&url, run.path(), pinned_options())
        .await
        .unwrap();
    assert_eq!(client.name(), CLIENT_NAME);
    hub.shutdown().await;
}

// Upgrade carries the file token as bearer, the client Debug hides it
#[tokio::test]
async fn the_upgrade_carries_the_token_from_access_key_as_bearer() {
    let (_dir, run, _key, listener) = keyed_listener(TOKEN).await;
    let client = connect_pinned(&listener.url(), run.path(), pinned_options())
        .await
        .unwrap();
    assert_eq!(
        *listener.authorizations.lock().unwrap(),
        [format!("Bearer {TOKEN}")]
    );
    assert!(!format!("{client:?}").contains(TOKEN));
}

// Listener serving this key fails the check twice, never sees a byte
async fn not_the_hub_after_two_dials(pinned: &TestKey, served: CertifiedKey) {
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &pinned.pem);
    let listener = listen(
        server_config(served, &rustls::version::TLS13),
        Upgrade::Never,
    )
    .await;
    let error = connect_pinned(&listener.url(), run.path(), pinned_options())
        .await
        .unwrap_err();
    hidden(&error, TOKEN);
    let expected = ClientError::Access(AccessError::NotTheHub {
        url: listener.url(),
        path: run.path().join(ACCESS_KEY_FILE),
    });
    assert_eq!(whole(&error), whole(&expected));
    assert_eq!(listener.connections.load(Ordering::SeqCst), 2);
    assert_eq!(listener.handshakes.load(Ordering::SeqCst), 0);
    let raw = String::from_utf8_lossy(&listener.raw.lock().unwrap()).into_owned();
    assert!(!raw.contains(TOKEN) && !raw.contains("GET "), "{raw}");
}

// Listener with another key: two dials, no TLS accept, nothing sent
#[tokio::test]
async fn a_listener_with_another_key_gets_not_the_hub_after_two_handshakes() {
    let (pinned, other) = (test_key(false), test_key(false));
    not_the_hub_after_two_dials(&pinned, certified(&other.cert, &other.key)).await;
}

// Pinned certificate signed with another key: two dials, not the hub
#[tokio::test]
async fn a_listener_signing_with_another_key_gets_not_the_hub_after_two_handshakes() {
    let (pinned, other) = (test_key(false), test_key(false));
    not_the_hub_after_two_dials(&pinned, certified(&pinned.cert, &other.key)).await;
}

// TLS 1.2 only listener: one dial, no secure connection, no retry
#[tokio::test]
async fn a_tls_1_2_only_listener_gives_no_secure_connection_after_one_handshake() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let config = server_config(certified(&key.cert, &key.key), &rustls::version::TLS12);
    let listener = listen(config, Upgrade::Never).await;
    let error = connect_pinned(&listener.url(), run.path(), pinned_options())
        .await
        .unwrap_err();
    no_secure_connection_at(&error, &listener.url());
    assert_eq!(listener.connections.load(Ordering::SeqCst), 1);
    assert_eq!(listener.handshakes.load(Ordering::SeqCst), 0);
}

// Pinned connect to a stalled peer ends at the connect bound
//   return: its error (the token hidden)
async fn ends_at_the_bound(url: &str, run_dir: &Path) -> ClientError {
    let started = Instant::now();
    let connected =
        tokio::time::timeout(CASE_BOUND, connect_pinned(url, run_dir, connect_options()))
            .await
            .expect("connect never ended");
    let error = connected.unwrap_err();
    hidden(&error, TOKEN);
    ended_at(started.elapsed(), CONNECT_CASE_BOUND, TICK + CONNECT_SLACK);
    error
}

// Silent TLS handshake gives no secure connection in bound, one hello
#[tokio::test]
async fn a_stalled_tls_handshake_gives_no_secure_connection_within_the_connect_bound() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let program = hello_reader(false).await;
    let error = ends_at_the_bound(&program.url(), run.path()).await;
    one_hello_then_no_secure_connection(&error, &program);
}

// Upgrade that never answers after TLS ends at the connect bound
#[tokio::test]
async fn a_stalled_upgrade_after_tls_times_out_within_the_connect_bound() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let config = server_config(certified(&key.cert, &key.key), &rustls::version::TLS13);
    let listener = listen(config, Upgrade::Never).await;
    let error = ends_at_the_bound(&listener.url(), run.path()).await;
    assert!(matches!(error, ClientError::Timeout), "{error:?}");
}

// Program reads the TLS hello and closes, no secure connection now
#[tokio::test]
async fn a_listener_that_closes_on_the_tls_hello_gives_no_secure_connection() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let program = hello_reader(true).await;
    let started = Instant::now();
    let error = connect_pinned(&program.url(), run.path(), pinned_options())
        .await
        .unwrap_err();
    assert!(started.elapsed() < CONNECT_BOUND, "{:?}", started.elapsed());
    one_hello_then_no_secure_connection(&error, &program);
}

// One dial, program sent only a TLS hello, no secure connection
fn one_hello_then_no_secure_connection(error: &ClientError, program: &Listener) {
    no_secure_connection_at(error, &program.url());
    assert_eq!(program.connections.load(Ordering::SeqCst), 1);
    only_a_tls_hello(program, TOKEN);
}

// Pre-TLS opi-hub (plain WebSocket), no secure connection in bound
#[tokio::test]
async fn a_plain_hub_gives_no_secure_connection_within_the_connect_bound() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let endpoint = opi_hub::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let state = opi_hub::RpcState::with_supervisor(
        hub_config(HubBounds::FROZEN.deadlines, WORKER_START_BOUND),
        Arc::new(opi_hub::StaticTargetCatalog::default()),
    );
    let hub = opi_hub::HubServer::plain(endpoint, opi_hub::OriginPolicy::default(), state)
        .spawn()
        .await
        .unwrap();
    let url = format!("wss://{}", hub.local_addr());
    let started = Instant::now();
    let error = connect_pinned(&url, run.path(), pinned_options())
        .await
        .unwrap_err();
    assert!(started.elapsed() < CONNECT_BOUND, "{:?}", started.elapsed());
    no_secure_connection_at(&error, &url);
    hub.shutdown().await;
}

// No-secure-connection error says what happened and what to do
#[test]
fn the_no_secure_connection_text_is_the_design_text() {
    let error = AccessError::NoSecureConnection {
        url: "wss://127.0.0.1:8391".to_owned(),
        source: Arc::new(io::ErrorKind::TimedOut.into()),
    };
    assert_eq!(
        error.to_string(),
        "the program at wss://127.0.0.1:8391 did not complete a secure connection, so the client sent it \
         nothing. It may be an older opi-hub or another program. Run `opi hub stop` and `opi hub start`, \
         or check OPI_HUB_URL."
    );
}

// Pin is the key alone: an expired certificate with no names connects
#[tokio::test]
async fn an_expired_certificate_with_no_names_is_connected_to() {
    let key = test_key(true);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let config = server_config(certified(&key.cert, &key.key), &rustls::version::TLS13);
    let listener = listen(
        config,
        Upgrade::Token {
            wanted: TOKEN.to_owned(),
            rewrite: None,
        },
    )
    .await;
    let url = format!("wss://127.0.0.1:{}", listener.address.port());
    connect_pinned(&url, run.path(), pinned_options())
        .await
        .unwrap();
}

// Client config offers TLS 1.3 only and no early data
#[test]
fn the_client_config_offers_tls_1_3_only_with_no_early_data() {
    let pin = opi_identity::Fingerprint::of_spki(b"");
    let config = pinned_config(Arc::new(PinnedKey::new(pin))).unwrap();
    assert!(!config.enable_early_data);
    let shown = format!("{config:?}");
    assert!(
        shown.contains("TLSv1_3") && !shown.contains("TLSv1_2"),
        "{shown}"
    );
}

// Listener that wants the second token, the key rewritten on a 401
async fn rewriting_listener() -> (tempfile::TempDir, PrivateFolder, Listener) {
    let key = test_key(false);
    let (dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let config = server_config(certified(&key.cert, &key.key), &rustls::version::TLS13);
    let rewrite = Some((run.try_clone().unwrap(), key.pem_again.clone()));
    let listener = listen(
        config,
        Upgrade::Token {
            wanted: SECOND_TOKEN.to_owned(),
            rewrite,
        },
    )
    .await;
    (dir, run, listener)
}

// A 401 then a rewritten key file connects on the second dial
#[tokio::test]
async fn a_401_then_a_rewritten_key_connects_on_the_second_try() {
    let (_dir, run, listener) = rewriting_listener().await;
    connect_pinned(&listener.url(), run.path(), pinned_options())
        .await
        .unwrap();
    assert_eq!(listener.connections.load(Ordering::SeqCst), 2);
    assert_eq!(
        *listener.authorizations.lock().unwrap(),
        [format!("Bearer {TOKEN}"), format!("Bearer {SECOND_TOKEN}")]
    );
}

// Two 401s give refused after two dials
#[tokio::test]
async fn two_401s_give_refused_after_two_connections() {
    let (_dir, run, _key, listener) = keyed_listener(SECOND_TOKEN).await;
    let error = connect_pinned(&listener.url(), run.path(), pinned_options())
        .await
        .unwrap_err();
    hidden(&error, TOKEN);
    let expected = ClientError::Access(AccessError::Refused {
        url: listener.url(),
        path: run.path().join(ACCESS_KEY_FILE),
    });
    assert_eq!(whole(&error), whole(&expected));
    assert_eq!(listener.connections.load(Ordering::SeqCst), 2);
}

// A 403 upgrade is the hub refusal after one dial, not a refused key
#[tokio::test]
async fn a_forbidden_upgrade_is_the_hub_s_refusal_not_a_refused_key() {
    let (_dir, run, _key, listener) = keyed_listener_with(Upgrade::Forbidden).await;
    let error = connect_pinned(&listener.url(), run.path(), pinned_options())
        .await
        .unwrap_err();
    hidden(&error, TOKEN);
    assert!(
        matches!(
            &error,
            ClientError::Hub { code, message, .. }
                if *code == ErrorReason::OriginRejected.code()
                    && message == "opi-hub refused the handshake (HTTP 403)"
        ),
        "{error:?}"
    );
    assert_eq!(listener.connections.load(Ordering::SeqCst), 1);
}

// Linked access.key is unsafe, no dial
#[cfg(unix)]
#[tokio::test]
async fn a_linked_access_key_gives_unsafe_and_no_connection() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let target = run.path().join("real.key");
    std::fs::rename(run.path().join(ACCESS_KEY_FILE), &target).unwrap();
    std::os::unix::fs::symlink(&target, run.path().join(ACCESS_KEY_FILE)).unwrap();
    let (error, dials) = refused_before_dial(run.path()).await;
    let path = run.path().join(ACCESS_KEY_FILE);
    assert_eq!(
        whole(&error),
        unsafe_at(Place::Entry, path, EntryReason::Link)
    );
    assert_eq!(dials, 0);
}

// Access.key with a second hard link is unsafe, no dial
#[tokio::test]
async fn an_access_key_with_a_second_hard_link_gives_unsafe_and_no_connection() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let path = run.path().join(ACCESS_KEY_FILE);
    std::fs::hard_link(&path, run.path().join("second.key")).unwrap();
    let (error, dials) = refused_before_dial(run.path()).await;
    assert_eq!(
        whole(&error),
        unsafe_at(Place::Entry, path, EntryReason::Links(2))
    );
    assert_eq!(dials, 0);
}

#[cfg(unix)]
use opi_crash::test_support::{mode, set_mode};

// Group-readable access.key is unsafe readable and keeps its rights
#[cfg(unix)]
#[tokio::test]
async fn a_group_readable_access_key_gives_unsafe_readable_and_keeps_its_mode() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let path = run.path().join(ACCESS_KEY_FILE);
    set_mode(&path, 0o640).unwrap();
    let (error, dials) = refused_before_dial(run.path()).await;
    assert_eq!(
        whole(&error),
        unsafe_at(
            Place::Entry,
            path.clone(),
            EntryReason::Rights(FILE_TYPE | 0o640)
        )
    );
    assert_eq!(dials, 0);
    assert_eq!(mode(&path).unwrap(), 0o640);
}

// Group-writable access.key is unsafe writable
#[cfg(unix)]
#[tokio::test]
async fn a_group_writable_access_key_gives_unsafe_writable() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let path = run.path().join(ACCESS_KEY_FILE);
    set_mode(&path, 0o620).unwrap();
    let (error, dials) = refused_before_dial(run.path()).await;
    assert_eq!(
        whole(&error),
        unsafe_at(Place::Entry, path, EntryReason::Rights(FILE_TYPE | 0o620))
    );
    assert_eq!(dials, 0);
}

// Linked discovery file is unsafe on the discovered entry
#[cfg(unix)]
#[tokio::test]
async fn a_linked_discovery_file_gives_unsafe() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    write_discovery(&run, "wss://127.0.0.1:1");
    let path = run.path().join(DISCOVERY_FILE);
    let target = run.path().join("real.json");
    std::fs::rename(&path, &target).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    let error = connect_discovered_pinned(run.path(), pinned_options())
        .await
        .unwrap_err();
    hidden(&error, TOKEN);
    assert_eq!(
        whole(&error),
        unsafe_at(Place::Entry, path, EntryReason::Link)
    );
}

// Open folder without sticky above the run folder is unsafe, named
#[cfg(unix)]
#[tokio::test]
async fn an_open_folder_without_sticky_on_the_path_gives_unsafe_naming_it() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let open = dir.path().join("open");
    let run = PrivateFolder::check(&open.join("run"), FolderKind::Run).unwrap();
    write_key(&run, TOKEN, &key.pem);
    set_mode(&open, 0o777).unwrap();
    let (error, dials) = refused_before_dial(run.path()).await;
    assert_eq!(
        whole(&error),
        unsafe_at(Place::Above, open, EntryReason::Rights(FOLDER_TYPE | 0o777))
    );
    assert_eq!(dials, 0);
}

// Loose run folder is unsafe and keeps its rights
#[cfg(unix)]
#[tokio::test]
async fn a_loose_run_folder_gives_unsafe_and_keeps_its_mode() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    set_mode(run.path(), 0o750).unwrap();
    let (error, dials) = refused_before_dial(run.path()).await;
    let expected = unsafe_at(
        Place::Folder,
        run.path().to_path_buf(),
        EntryReason::Rights(FOLDER_TYPE | 0o750),
    );
    assert_eq!(whole(&error), expected);
    assert_eq!(dials, 0);
    assert_eq!(mode(run.path()).unwrap(), 0o750);
}

// Missing access.key is unreadable with the OS error
#[tokio::test]
async fn a_missing_access_key_gives_unreadable_with_the_os_error() {
    let (_dir, run) = run_folder();
    let (error, dials) = refused_before_dial(run.path()).await;
    let ClientError::Access(AccessError::Unreadable { path, source }) = &error else {
        panic!("not unreadable: {error:?}");
    };
    assert_eq!(*path, run.path().join(ACCESS_KEY_FILE));
    assert_eq!(source.kind(), io::ErrorKind::NotFound);
    assert_eq!(dials, 0);
}

// Access.key that is a folder is unsafe, not a plain file
#[tokio::test]
async fn an_access_key_that_is_a_folder_gives_unsafe_not_a_plain_file() {
    let (_dir, run) = run_folder();
    let path = run.path().join(ACCESS_KEY_FILE);
    std::fs::create_dir(&path).unwrap();
    let (error, dials) = refused_before_dial(run.path()).await;
    assert_eq!(
        whole(&error),
        unsafe_at(Place::Entry, path, EntryReason::Other)
    );
    assert_eq!(dials, 0);
}

// Link inside an open sticky folder on the run path is unsafe
#[cfg(unix)]
#[tokio::test]
async fn a_link_in_an_open_folder_on_the_run_path_gives_unsafe() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    let run = PrivateFolder::check(&real.join("run"), FolderKind::Run).unwrap();
    write_key(&run, TOKEN, &key.pem);
    let sticky = dir.path().join("sticky");
    std::fs::create_dir(&sticky).unwrap();
    set_mode(&sticky, 0o1777).unwrap();
    let link = sticky.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let (error, dials) = refused_before_dial(&link.join("run")).await;
    assert_eq!(
        whole(&error),
        unsafe_at(Place::LinkAbove, link, EntryReason::Link)
    );
    assert_eq!(dials, 0);
}

const SHOWN_PATH: &str = "/run/opi/access.key";
const SHOWN_URL: &str = "wss://127.0.0.1:7801";

// Unreadable text is the design text
#[test]
fn the_unreadable_text_is_the_design_text() {
    let error = ClientError::Access(AccessError::Unreadable {
        path: PathBuf::from(SHOWN_PATH),
        source: Arc::new(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
    });
    assert_eq!(
        error.to_string(),
        "cannot read the opi-hub key at /run/opi/access.key: denied. If another OS account started this \
         hub, start your own with `opi hub start`. If the hub runs where this account cannot see its \
         folder, set OPI_HUB_KEY_FILE to the key file's path."
    );
}

// Unsafe text is the design text for each reason
#[test]
fn the_unsafe_text_is_the_design_text_for_each_reason() {
    for (place, reason, shown) in [
        (
            Place::Entry,
            EntryReason::Rights(0o620),
            "File: /run/opi/access.key\nIt is writable by other accounts, so OPI will not use it",
        ),
        (
            Place::Entry,
            EntryReason::Rights(0o640),
            "File: /run/opi/access.key\nIt is open to other accounts, so OPI will not use it",
        ),
        (
            Place::LinkAbove,
            EntryReason::Link,
            "Link: /run/opi/access.key\nIt is a link another account could have made, so OPI will not use \
             the run folder",
        ),
        (
            Place::Entry,
            EntryReason::Other,
            "Path: /run/opi/access.key\nIt is not a plain file, so OPI will not use it",
        ),
    ] {
        let error = ClientError::Access(AccessError::Unsafe(Refusal {
            place,
            kind: Some(FolderKind::Run),
            path: PathBuf::from(SHOWN_PATH),
            reason,
        }));
        assert_eq!(
            error.to_string(),
            format!(
                "{shown}\nSee <https://github.com/Rioverz/opi-hub/blob/main/docs/run.md#the-data-folder>"
            )
        );
    }
}

// Refused text is the design text
#[test]
fn the_refused_text_is_the_design_text() {
    let error = ClientError::Access(AccessError::Refused {
        url: SHOWN_URL.to_owned(),
        path: PathBuf::from(SHOWN_PATH),
    });
    assert_eq!(
        error.to_string(),
        "opi-hub at wss://127.0.0.1:7801 did not accept the key from /run/opi/access.key. The key may \
         belong to a different hub, or the hub restarted twice during the call. Run the command again; \
         if it repeats, check OPI_HUB_URL and OPI_HUB_KEY_FILE."
    );
}

// Not the hub text is the design text
#[test]
fn the_not_the_hub_text_is_the_design_text() {
    let error = ClientError::Access(AccessError::NotTheHub {
        url: SHOWN_URL.to_owned(),
        path: PathBuf::from(SHOWN_PATH),
    });
    assert_eq!(
        error.to_string(),
        "the program at wss://127.0.0.1:7801 could not prove it is opi-hub for the key in \
         /run/opi/access.key, so the client sent it nothing. It may be another program on that port, or a \
         hub that has ended. Run `opi hub start`, or check OPI_HUB_URL."
    );
}

// Each private folder refusal maps to its reason, OS error to unreadable
#[test]
fn each_folder_refusal_maps_to_its_reason_or_unreadable() {
    let key_path = PathBuf::from(SHOWN_PATH);
    let refused = |place, reason| {
        FolderRefusal::Refused(Refusal {
            place,
            kind: Some(FolderKind::Run),
            path: key_path.clone(),
            reason,
        })
    };
    for (place, reason) in [
        (Place::Folder, EntryReason::Owner(1)),
        (Place::Entry, EntryReason::Link),
        (Place::Entry, EntryReason::Links(2)),
        (Place::Entry, EntryReason::Other),
        (Place::Entry, EntryReason::Owner(1)),
        (Place::Entry, EntryReason::Rights(0o640)),
        (Place::Entry, EntryReason::Rights(0o620)),
        (Place::Entry, EntryReason::NoAccessLists),
    ] {
        let mapped = refused_file(refused(place, reason), &key_path);
        assert_eq!(whole(&mapped), unsafe_at(place, key_path.clone(), reason));
    }
    let io = FolderRefusal::Io(io::Error::from(io::ErrorKind::NotFound));
    let mapped = refused_file(io, &key_path);
    assert!(
        matches!(&mapped, ClientError::Access(AccessError::Unreadable { path, source })
            if *path == key_path && source.kind() == io::ErrorKind::NotFound),
        "{mapped:?}"
    );
}

// Key and record Debug hide the token
#[test]
fn the_access_key_debug_hides_the_token() {
    let key = test_key(false);
    let record = key_record(TOKEN, &key.pem);
    let read = AccessKey::parse(
        &serde_json::to_vec(&record).unwrap(),
        PathBuf::from(SHOWN_PATH),
    )
    .unwrap();
    for shown in [format!("{read:?}"), format!("{record:?}")] {
        assert!(!shown.contains(TOKEN), "{shown}");
    }
}

// Content that does not read is unreadable, the OS slot names it
#[tokio::test]
async fn an_access_key_that_does_not_read_gives_unreadable() {
    let bad_pem = serde_json::to_vec(&AccessKeyRecord {
        token: TOKEN.to_owned(),
        cert: "not a certificate".to_owned(),
    })
    .unwrap();
    for bytes in [format!("{{\"token\": \"{TOKEN}\"").into_bytes(), bad_pem] {
        let (_dir, run) = run_folder();
        run.write_entry(ACCESS_KEY_FILE, &bytes, Temporary::Fixed, Durability::Plain)
            .unwrap();
        let (error, dials) = refused_before_dial(run.path()).await;
        let path = run.path().join(ACCESS_KEY_FILE);
        assert_eq!(
            error.to_string(),
            format!(
                "cannot read the opi-hub key at {}: {NOT_A_KEY_FILE}. If another OS account started this \
                 hub, start your own with `opi hub start`. If the hub runs where this account cannot \
                 see its folder, set OPI_HUB_KEY_FILE to the key file's path.",
                path.display()
            )
        );
        assert_eq!(dials, 0);
    }
}

// Missing discovery file keeps the discovery fault
#[tokio::test]
async fn a_missing_discovery_file_keeps_the_discovery_fault() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let error = connect_discovered_pinned(run.path(), pinned_options())
        .await
        .unwrap_err();
    hidden(&error, TOKEN);
    let ClientError::Transport(cause) = &error else {
        panic!("not transport: {error:?}");
    };
    assert!(
        matches!(cause.downcast_ref::<Fault>(), Some(Fault::Discovery { .. })),
        "{error:?}"
    );
}

// opi-hub URL with no port is a transport error, no dial
#[tokio::test]
async fn a_hub_url_with_no_port_is_a_transport_error() {
    let key = test_key(false);
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &key.pem);
    let error = connect_pinned("wss://127.0.0.1", run.path(), pinned_options())
        .await
        .unwrap_err();
    let ClientError::Transport(cause) = &error else {
        panic!("not transport: {error:?}");
    };
    assert!(
        matches!(cause.downcast_ref::<Fault>(), Some(Fault::Address(_))),
        "{error:?}"
    );
    let uri = "wss://[::1]:7801".parse().unwrap();
    assert_eq!(address(&uri), Some(("::1".to_owned(), 7801)));
}

// Name of a key file given by path
pub(super) const KEY_FILE: &str = "hub.key";
const OPERATOR_TOKEN: &str = "opi_operator-one";
#[cfg(unix)]
pub(super) const LOOSE_FILE: u32 = 0o644;
#[cfg(unix)]
const OPEN_READ_FOLDER: u32 = 0o755;

// Key file given by path in folder, owner-only on unix
pub(super) fn named_key(folder: &Path, token: &str, pem: &str) -> PathBuf {
    let bytes = serde_json::to_vec(&key_record(token, pem)).unwrap();
    private_file(folder, KEY_FILE, &bytes)
}

// File in folder, owner-only on unix (a plain write gives 0644)
pub(super) fn private_file(folder: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = folder.join(name);
    std::fs::write(&path, bytes).unwrap();
    #[cfg(unix)]
    set_mode(&path, OWNER_ONLY_FILE).unwrap();
    path
}

// A named connect refused before any dial, with the dials seen
#[cfg(unix)]
async fn named_refused_before_dial(key_file: &Path) -> (ClientError, usize) {
    dials_of_refusal(|url| async move { connect_key_file(&url, key_file, pinned_options()).await })
        .await
}

#[cfg(unix)]
fn named_unsafe_at(place: Place, path: PathBuf, reason: EntryReason) -> String {
    let kind = None;
    whole(&ClientError::Access(AccessError::NamedUnsafe(Refusal {
        place,
        kind,
        path,
        reason,
    })))
}

fn write_operator_token(run: &PrivateFolder) {
    let bytes = format!("{OPERATOR_TOKEN}\n");
    run.write_entry(
        OPERATOR_TOKEN_FILE,
        bytes.as_bytes(),
        Temporary::Fixed,
        Durability::Plain,
    )
    .unwrap();
}

// A private key file in a folder others may read connects
// A missing folder on its path is unreadable and never made
#[tokio::test]
async fn a_private_key_file_in_an_open_folder_connects() {
    let (_dir, _run, key, listener) = keyed_listener(TOKEN).await;
    let open = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    set_mode(open.path(), OPEN_READ_FOLDER).unwrap();
    let path = named_key(open.path(), TOKEN, &key.pem);
    connect_key_file(&listener.url(), &path, pinned_options())
        .await
        .unwrap();
    let missing = open.path().join("missing");
    let below = missing.join(KEY_FILE);
    let error = connect_key_file(&listener.url(), &below, pinned_options())
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            ClientError::Access(AccessError::Unreadable { path, source })
                if *path == below && source.kind() == io::ErrorKind::NotFound
        ),
        "{error:?}"
    );
    assert!(!missing.exists());
    assert_eq!(listener.connections.load(Ordering::SeqCst), 1);
}

// Two 401s on a named key give the named refusal after two dials
#[tokio::test]
async fn a_named_key_refused_twice_gives_the_named_refusal() {
    let (_dir, run, _key, listener) = keyed_listener(SECOND_TOKEN).await;
    let path = run.path().join(ACCESS_KEY_FILE);
    let error = connect_key_file(&listener.url(), &path, pinned_options())
        .await
        .unwrap_err();
    hidden(&error, TOKEN);
    let expected = ClientError::Access(AccessError::NamedRefused {
        url: listener.url(),
        path,
    });
    assert_eq!(whole(&error), whole(&expected));
    assert_eq!(listener.connections.load(Ordering::SeqCst), 2);
}

// A 401 then a rewritten named key file connects on the second dial
#[tokio::test]
async fn a_named_key_file_rewritten_between_tries_connects_on_the_second() {
    let (_dir, run, listener) = rewriting_listener().await;
    let path = run.path().join(ACCESS_KEY_FILE);
    connect_key_file(&listener.url(), &path, pinned_options())
        .await
        .unwrap();
    assert_eq!(
        *listener.authorizations.lock().unwrap(),
        [format!("Bearer {TOKEN}"), format!("Bearer {SECOND_TOKEN}")]
    );
}

// A listener without the pinned key gives not-the-hub after two dials
#[tokio::test]
async fn a_named_key_from_a_listener_without_the_hub_key_gives_not_the_hub() {
    let (pinned, other) = (test_key(false), test_key(false));
    let (_dir, run) = run_folder();
    write_key(&run, TOKEN, &pinned.pem);
    let listener = listen(
        server_config(certified(&other.cert, &other.key), &rustls::version::TLS13),
        Upgrade::Never,
    )
    .await;
    let path = run.path().join(ACCESS_KEY_FILE);
    let error = connect_key_file(&listener.url(), &path, pinned_options())
        .await
        .unwrap_err();
    hidden(&error, TOKEN);
    let expected = ClientError::Access(AccessError::NotTheHub {
        url: listener.url(),
        path,
    });
    assert_eq!(whole(&error), whole(&expected));
    assert_eq!(listener.connections.load(Ordering::SeqCst), 2);
    assert_eq!(listener.handshakes.load(Ordering::SeqCst), 0);
}

// The three named-file forms read as the design texts
#[test]
fn the_named_key_file_texts_are_the_design_texts() {
    let path = PathBuf::from("keys").join(KEY_FILE);
    let shown = path.display();
    let named = AccessError::NamedUnsafe(Refusal {
        place: Place::Entry,
        kind: None,
        path: path.clone(),
        reason: EntryReason::Rights(0o640),
    });
    assert_eq!(
        named.to_string(),
        format!(
            "{shown} is open to other accounts, so the client will not use it. Copy access.key from the \
             trusted opi-hub host to a private file owned by this account, and set OPI_HUB_KEY_FILE to that file."
        )
    );
    let other = AccessError::OtherOwner {
        path: path.clone(),
        owner: "hub".to_owned(),
    };
    assert_eq!(
        other.to_string(),
        format!(
            "{shown} belongs to OS account hub, so the client cannot trust the opi-hub identity in it and sent nothing. \
             Verify the hub once: run `opi doctor` where the hub runs, then `opi hub trust --fingerprint \
             <fingerprint>` here. Or copy access.key to a file only this account can read and set \
             OPI_HUB_KEY_FILE to it; a copy must be made again after each hub start."
        )
    );
    let refused = AccessError::NamedRefused {
        url: "wss://127.0.0.1:1".to_owned(),
        path: path.clone(),
    };
    assert_eq!(
        refused.to_string(),
        format!(
            "opi-hub at wss://127.0.0.1:1 did not accept the key in {shown}. The hub issues a new token at \
             each start. Refresh the private copy from the trusted host, or check that the live credential \
             source has published the current file."
        )
    );
}

// The operator token of a private run folder is read, trimmed
#[test]
fn an_operator_token_in_a_private_run_folder_is_read() {
    let (_dir, run) = run_folder();
    write_operator_token(&run);
    assert_eq!(read_operator_token(run.path()).unwrap(), OPERATOR_TOKEN);
}

#[cfg(unix)]
use opi_crash::test_support::{
    OPEN_FOLDER, OTHER_UID, OWNER_ONLY_FILE, STICKY_OPEN_FOLDER, is_root,
};

// Name of uid in the passwd file, else its number form
#[cfg(unix)]
pub(super) fn account_name(uid: u32) -> String {
    let text = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    text.lines()
        .find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            (fields.nth(1)? == uid.to_string()).then(|| name.to_owned())
        })
        .unwrap_or_else(|| format!("user id {uid}"))
}

// A key file others may read is refused, its and its folder modes kept
#[cfg(unix)]
#[tokio::test]
async fn a_key_file_others_may_read_is_refused_and_nothing_is_sent() {
    let key = test_key(false);
    let open = tempfile::tempdir().unwrap();
    set_mode(open.path(), OPEN_READ_FOLDER).unwrap();
    let path = named_key(open.path(), TOKEN, &key.pem);
    set_mode(&path, LOOSE_FILE).unwrap();
    let (error, dials) = named_refused_before_dial(&path).await;
    assert_eq!(
        whole(&error),
        named_unsafe_at(
            Place::Entry,
            path.clone(),
            EntryReason::Rights(FILE_TYPE | LOOSE_FILE)
        )
    );
    assert_eq!(dials, 0);
    assert_eq!(mode(&path).unwrap(), LOOSE_FILE);
    assert_eq!(mode(open.path()).unwrap(), OPEN_READ_FOLDER);
}

// A key file named through a link is refused, no dial
#[cfg(unix)]
#[tokio::test]
async fn a_linked_key_file_is_refused_and_nothing_is_sent() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let real = named_key(dir.path(), TOKEN, &key.pem);
    let link = dir.path().join("link.key");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let (error, dials) = named_refused_before_dial(&link).await;
    assert_eq!(
        whole(&error),
        named_unsafe_at(Place::Entry, link, EntryReason::Link)
    );
    assert_eq!(dials, 0);
}

// A key file with a second hard link is refused, no dial
#[cfg(unix)]
#[tokio::test]
async fn a_key_file_with_a_second_link_is_refused_and_nothing_is_sent() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let path = named_key(dir.path(), TOKEN, &key.pem);
    std::fs::hard_link(&path, dir.path().join("second.key")).unwrap();
    let (error, dials) = named_refused_before_dial(&path).await;
    assert_eq!(
        whole(&error),
        named_unsafe_at(Place::Entry, path, EntryReason::Links(2))
    );
    assert_eq!(dials, 0);
}

// A folder at the key file path is not a plain file, no dial
#[cfg(unix)]
#[tokio::test]
async fn a_folder_at_the_key_file_path_is_refused_and_nothing_is_sent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(KEY_FILE);
    std::fs::create_dir(&path).unwrap();
    let (error, dials) = named_refused_before_dial(&path).await;
    assert_eq!(
        whole(&error),
        named_unsafe_at(Place::Entry, path, EntryReason::Other)
    );
    assert_eq!(dials, 0);
}

// A folder others may write above the key file is refused, named
#[cfg(unix)]
#[tokio::test]
async fn a_key_file_below_a_folder_others_may_write_is_refused() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let open = dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    set_mode(&open, OPEN_FOLDER).unwrap();
    let path = named_key(&open, TOKEN, &key.pem);
    let (error, dials) = named_refused_before_dial(&path).await;
    assert_eq!(
        whole(&error),
        named_unsafe_at(
            Place::Above,
            open,
            EntryReason::Rights(FOLDER_TYPE | OPEN_FOLDER)
        )
    );
    assert_eq!(dials, 0);
}

// A sticky open folder above the key file passes, it connects
#[cfg(unix)]
#[tokio::test]
async fn a_key_file_below_a_sticky_open_folder_connects() {
    let (_dir, _run, key, listener) = keyed_listener(TOKEN).await;
    let dir = tempfile::tempdir().unwrap();
    let sticky = dir.path().join("sticky");
    std::fs::create_dir(&sticky).unwrap();
    set_mode(&sticky, STICKY_OPEN_FOLDER).unwrap();
    let path = named_key(&sticky, TOKEN, &key.pem);
    connect_key_file(&listener.url(), &path, pinned_options())
        .await
        .unwrap();
    assert_eq!(listener.connections.load(Ordering::SeqCst), 1);
}

// Folder others may read, given to another account in a root run
#[cfg(unix)]
pub(super) fn their_folder(dir: &Path) -> PathBuf {
    let theirs = dir.join("theirs");
    std::fs::create_dir(&theirs).unwrap();
    set_mode(&theirs, OPEN_READ_FOLDER).unwrap();
    std::os::unix::fs::chown(&theirs, Some(OTHER_UID), None).unwrap();
    theirs
}

// Folder and file given to another account in a root run, no key read
#[cfg(unix)]
fn given_away(dir: &Path) -> (PathBuf, PathBuf) {
    let theirs = their_folder(dir);
    let path = theirs.join(KEY_FILE);
    std::fs::write(&path, b"no key").unwrap();
    set_mode(&path, OWNER_ONLY_FILE).unwrap();
    std::os::unix::fs::chown(&path, Some(OTHER_UID), None).unwrap();
    (theirs, path)
}

#[cfg(unix)]
fn other_owner_at(path: PathBuf) -> String {
    whole(&ClientError::Access(AccessError::OtherOwner {
        path,
        owner: account_name(OTHER_UID),
    }))
}

// A key file of another account is never read, its owner named
#[cfg(unix)]
#[tokio::test]
async fn a_key_file_of_another_account_is_refused_with_its_owner_and_nothing_is_sent() {
    if !is_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (_theirs, path) = given_away(dir.path());
    let (error, dials) = named_refused_before_dial(&path).await;
    assert_eq!(whole(&error), other_owner_at(path));
    assert_eq!(dials, 0);
}

// Own key file in a folder of another account: that folder refused
#[cfg(unix)]
#[tokio::test]
async fn a_key_file_below_a_folder_of_another_account_is_refused_with_that_owner() {
    if !is_root() {
        return;
    }
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let theirs = their_folder(dir.path());
    let path = named_key(&theirs, TOKEN, &key.pem);
    let (error, dials) = named_refused_before_dial(&path).await;
    assert_eq!(
        whole(&error),
        named_unsafe_at(Place::Above, theirs, EntryReason::Owner(OTHER_UID))
    );
    assert_eq!(dials, 0);
}

// A link of the file owner on the path passes, the owner form follows
#[cfg(unix)]
#[tokio::test]
async fn a_key_file_through_a_link_of_its_owner_gives_the_owner_form() {
    if !is_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (theirs, _path) = given_away(dir.path());
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&theirs, &link).unwrap();
    std::os::unix::fs::lchown(&link, Some(OTHER_UID), None).unwrap();
    let path = link.join(KEY_FILE);
    let (error, dials) = named_refused_before_dial(&path).await;
    assert_eq!(whole(&error), other_owner_at(path));
    assert_eq!(dials, 0);
}

// An operator token others may read is not read, its mode kept
#[cfg(unix)]
#[test]
fn an_operator_token_others_may_read_is_not_read() {
    let (_dir, run) = run_folder();
    write_operator_token(&run);
    let path = run.path().join(OPERATOR_TOKEN_FILE);
    set_mode(&path, LOOSE_FILE).unwrap();
    let error = read_operator_token(run.path()).unwrap_err();
    assert_eq!(error.path, path);
    assert_eq!(mode(&path).unwrap(), LOOSE_FILE);
}

// Connect again when the local port is still in use

/// OS code of a connect refused for a local address in use
#[cfg(windows)]
const ADDR_IN_USE_CODE: i32 = 10048;
#[cfg(not(windows))]
const ADDR_IN_USE_CODE: i32 = 98;
/// OS code of a loopback connect to a port that does not listen
#[cfg(windows)]
const REFUSED_CODE: i32 = 10061;
#[cfg(not(windows))]
const REFUSED_CODE: i32 = 111;
/// Deadline of a scripted connect, short so a test that waits on it stays quick
const SCRIPT_DEADLINE: std::time::Duration = std::time::Duration::from_millis(300);
/// Time a first try takes before it fails, under the deadline
const SLOW_TRY: std::time::Duration = std::time::Duration::from_millis(200);
/// Room past a deadline for the runtime to wake the waiting task
const WAKE_SLACK: std::time::Duration = std::time::Duration::from_millis(250);

/// What one scripted connect does
enum Try {
    Fails(i32),
    SlowFails(i32),
    Connects,
    Hangs,
}

/// Result of `connect_tries` over a script, and the number of connects made
async fn scripted(script: Vec<Try>, deadline: tokio::time::Instant) -> (Result<u8, Failed>, usize) {
    let calls = Arc::new(AtomicUsize::new(0));
    let script = Arc::new(Mutex::new(std::collections::VecDeque::from(script)));
    let counted = Arc::clone(&calls);
    let result = connect_tries(deadline, move || {
        counted.fetch_add(1, Ordering::SeqCst);
        let next = script.lock().unwrap().pop_front().unwrap_or(Try::Hangs);
        async move {
            match next {
                Try::Fails(code) => Err(io::Error::from_raw_os_error(code)),
                Try::SlowFails(code) => {
                    tokio::time::sleep(SLOW_TRY).await;
                    Err(io::Error::from_raw_os_error(code))
                }
                Try::Connects => Ok(7),
                Try::Hangs => std::future::pending().await,
            }
        }
    })
    .await;
    (result, calls.load(Ordering::SeqCst))
}

/// The raw OS code of a transport error, None for any other result
fn os_code_of(result: &Result<u8, Failed>) -> Option<i32> {
    match result {
        Err(Failed::Other(ClientError::Transport(cause))) => cause
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error),
        _ => None,
    }
}

fn later(by: std::time::Duration) -> tokio::time::Instant {
    tokio::time::Instant::now() + by
}

#[test]
fn the_os_code_for_an_address_in_use_reads_as_addr_in_use() {
    // std's own table, the one the retry rule reads (10048 on Windows)
    assert_eq!(
        io::Error::from_raw_os_error(ADDR_IN_USE_CODE).kind(),
        io::ErrorKind::AddrInUse
    );
}

#[test]
fn only_an_address_in_use_with_tries_left_connects_again() {
    use io::ErrorKind::{AddrInUse, AddrNotAvailable, ConnectionRefused, TimedOut};
    assert_eq!(ADDR_IN_USE_RETRIES, 2);
    for (kind, left, again) in [
        (AddrInUse, 2, true),
        (AddrInUse, 1, true),
        (AddrInUse, 0, false),
        (ConnectionRefused, 2, false),
        (AddrNotAvailable, 2, false),
        (TimedOut, 2, false),
    ] {
        assert_eq!(
            connect_again(&io::Error::from(kind), left),
            again,
            "{kind:?} with {left} left"
        );
    }
}

#[tokio::test]
async fn a_port_in_use_twice_then_free_connects_on_the_third_try() {
    let script = vec![
        Try::Fails(ADDR_IN_USE_CODE),
        Try::Fails(ADDR_IN_USE_CODE),
        Try::Connects,
    ];
    let (result, calls) = scripted(script, later(SCRIPT_DEADLINE)).await;
    assert!(matches!(result, Ok(7)), "{:?}", os_code_of(&result));
    assert_eq!(calls, 3);
}

#[tokio::test]
async fn a_port_in_use_three_times_gives_the_transport_error_with_its_os_code() {
    let script = vec![
        Try::Fails(ADDR_IN_USE_CODE),
        Try::Fails(ADDR_IN_USE_CODE),
        Try::Fails(ADDR_IN_USE_CODE),
        Try::Connects,
    ];
    let (result, calls) = scripted(script, later(SCRIPT_DEADLINE)).await;
    assert_eq!(os_code_of(&result), Some(ADDR_IN_USE_CODE));
    assert_eq!(calls, 3, "no fourth try");
}

#[tokio::test]
async fn a_refused_connect_is_not_tried_again() {
    let script = vec![Try::Fails(REFUSED_CODE), Try::Connects];
    let (result, calls) = scripted(script, later(SCRIPT_DEADLINE)).await;
    assert_eq!(os_code_of(&result), Some(REFUSED_CODE));
    assert_eq!(calls, 1);
}

#[tokio::test]
async fn the_tries_share_one_deadline() {
    // 200 ms to fail, then a try that never ends: the deadline ends it at 300 ms, not 500
    let script = vec![Try::SlowFails(ADDR_IN_USE_CODE), Try::Hangs];
    let started = Instant::now();
    let (result, calls) = scripted(script, later(SCRIPT_DEADLINE)).await;
    let took = started.elapsed();
    assert!(
        matches!(result, Err(Failed::Other(ClientError::Timeout))),
        "{:?}",
        os_code_of(&result)
    );
    assert_eq!(calls, 2);
    assert!(
        took >= SCRIPT_DEADLINE && took < SCRIPT_DEADLINE + WAKE_SLACK,
        "took {took:?}"
    );
}

// A real collision on Windows: the client's side still holds the pair (its
// local port, the listener) in TIME_WAIT, and a new socket bound to that port
// connects to the same listener. Address reuse lets the bind pass, so the
// connect meets the held pair
#[cfg(windows)]
#[tokio::test]
async fn a_connect_from_a_pair_still_in_time_wait_is_an_address_in_use() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpSocket;

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let first = TcpSocket::new_v4().unwrap();
    first.set_reuseaddr(true).unwrap();
    first.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let mut client = first.connect(target).await.unwrap();
    let (mut served, _) = listener.accept().await.unwrap();
    let local = client.local_addr().unwrap();
    // The side that sends the first FIN keeps the pair in TIME_WAIT
    client.shutdown().await.unwrap();
    assert_eq!(served.read(&mut [0u8; 1]).await.unwrap(), 0);
    drop(served);
    assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);
    drop(client);

    let second = TcpSocket::new_v4().unwrap();
    second.set_reuseaddr(true).unwrap();
    if let Err(error) = second.bind(local) {
        panic!(
            "bind to {local} refused: raw os error {:?}, kind {:?}: {error}",
            error.raw_os_error(),
            error.kind()
        );
    }
    let error = second
        .connect(target)
        .await
        .expect_err("the connect from the held pair went through");
    println!(
        "connect from {local} to {target}: raw os error {:?}, kind {:?}",
        error.raw_os_error(),
        error.kind()
    );
    assert_eq!(
        (error.raw_os_error(), error.kind()),
        (Some(ADDR_IN_USE_CODE), io::ErrorKind::AddrInUse),
        "{error}"
    );
    assert!(connect_again(&error, ADDR_IN_USE_RETRIES));
}
