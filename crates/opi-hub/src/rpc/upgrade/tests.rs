use std::fs;
use std::time::{Duration, Instant};

use opi_crash::private::{FolderKind, PrivateFolder};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream as ClientTls;

use super::*;
use crate::lifecycle::{HubAccess, OwnerKey};
use crate::rpc::test_hub::{TestAccess, dial_test_hub};
use crate::rpc::transport::{HubServer, HubServerTask};

// Wait for a refusal or an upgrade reply on a test socket
const REPLY_WAIT: Duration = Duration::from_secs(2);
// Slack past CONNECT_BOUND for the close of a stalled connection
const CLOSE_SLACK: Duration = Duration::from_secs(1);
// Browser origin no opi-hub allows
const BROWSER_ORIGIN: &[u8] = b"https://page.example";
// Set only in the secrets child (its scratch folder)
const SECRETS_CHILD: &str = "OPI_HUB_TEST_SECRETS_DIR";
const SECRETS_TEST: &str =
    "rpc::upgrade::tests::no_token_or_key_line_reaches_the_log_replies_or_a_crash_record";

// Test access written as at start, its token and certificate
fn written_access() -> (TestAccess, HubAccess, String, CertificateDer<'static>) {
    let (folders, access) = TestAccess::new(None).unwrap();
    let (token, cert) = written(folders.run_dir());
    (folders, access, token, cert)
}

// Token of access.key and the certificate of hub.crt
fn written(run: &Path) -> (String, CertificateDer<'static>) {
    let access: Value = serde_json::from_slice(&fs::read(run.join("access.key")).unwrap()).unwrap();
    let cert = CertificateDer::from_pem_file(run.join("hub.crt")).unwrap();
    (access["token"].as_str().unwrap().to_owned(), cert)
}

fn rpc_state() -> RpcState {
    RpcState::with_supervisor(
        crate::rpc::tests::worker_config(),
        Arc::new(super::super::test_hub::load_shipped_catalog_alone().unwrap()),
    )
}

// In-process hub at bind, TLS with access when given
async fn hub(bind: &str, origins: OriginPolicy, access: Option<HubAccess>) -> HubServerTask {
    let endpoint = EndpointConfig::exact(bind.parse().unwrap()).unwrap();
    let server = match access {
        Some(access) => HubServer::new(endpoint, origins, rpc_state(), access),
        None => HubServer::plain(endpoint, origins, rpc_state()),
    };
    server.spawn().await.unwrap()
}

async fn tls_hub(access: HubAccess) -> HubServerTask {
    hub("127.0.0.1:0", OriginPolicy::new([]), Some(access)).await
}

// TLS client check that trusts the pinned hub.crt only
#[derive(Debug)]
struct Pinned {
    cert: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.cert.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("not the pinned hub.crt".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// TLS dial of one version that trusts cert only
async fn tls_dial(
    address: SocketAddr,
    cert: &CertificateDer<'static>,
    version: &'static SupportedProtocolVersion,
) -> std::io::Result<ClientTls<TcpStream>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let pinned = Pinned {
        cert: cert.clone(),
        provider: provider.clone(),
    };
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinned))
        .with_no_client_auth();
    let stream = TcpStream::connect(address).await?;
    let name = ServerName::IpAddress(address.ip().into());
    TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
}

// Upgrade request with these headers, the reply status and body
async fn raw_upgrade<S>(mut stream: S, headers: &[(&str, &[u8])]) -> (u16, String)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut request = b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
        Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        .to_vec();
    for (name, value) in headers {
        request.extend_from_slice(format!("{name}: ").as_bytes());
        request.extend_from_slice(value);
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    stream.write_all(&request).await.unwrap();
    let mut reply = Vec::new();
    let read = async {
        let mut chunk = [0u8; 1024];
        loop {
            let ended = String::from_utf8_lossy(&reply).contains("\r\n\r\n");
            if ended && reply.starts_with(b"HTTP/1.1 101") {
                return;
            }
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(read) => reply.extend_from_slice(&chunk[..read]),
            }
        }
    };
    let _ = tokio::time::timeout(REPLY_WAIT, read).await;
    let text = String::from_utf8_lossy(&reply).into_owned();
    let status = text
        .get(9..12)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default();
    (status, body)
}

fn host_of(address: SocketAddr) -> Vec<u8> {
    address.to_string().into_bytes()
}

fn bearer(token: &str) -> Vec<u8> {
    format!("Bearer {token}").into_bytes()
}

// Upgrade over TLS with these headers besides Host
async fn tls_upgrade(
    address: SocketAddr,
    cert: &CertificateDer<'static>,
    headers: &[(&str, &[u8])],
) -> (u16, String) {
    let tls = tls_dial(address, cert, &rustls::version::TLS13)
        .await
        .unwrap();
    let host = host_of(address);
    let mut all = vec![("Host", host.as_slice())];
    all.extend_from_slice(headers);
    raw_upgrade(tls, &all).await
}

fn no_token_text() -> String {
    "opi-hub: no valid token. Send the token from access.key in the hub's run folder \
     as `Authorization: Bearer`."
        .to_string()
}

// Same token with its last secret digit changed
fn wrong_secret(token: &str) -> String {
    let mut wrong = token.to_owned();
    let last = if wrong.pop() == Some('0') { '1' } else { '0' };
    wrong.push(last);
    wrong
}

// Same secret under a principal id the hub does not know
fn unknown_principal(token: &str) -> String {
    let secret = token.rsplit_once('_').unwrap().1;
    format!("opi_nobody_{secret}")
}

// hub.negotiate over a pinned TLS WebSocket with the token, its reply
async fn negotiated_over_tls(address: SocketAddr, run_dir: &Path) -> Value {
    let mut client = dial_test_hub(&format!("wss://{address}"), run_dir)
        .await
        .unwrap();
    let negotiate = json!({"jsonrpc": "2.0", "id": 1, "method": "hub.negotiate",
        "params": {"client_api_version": RPC_API_VERSION}});
    client
        .send(Message::Text(negotiate.to_string().into()))
        .await
        .unwrap();
    loop {
        if let Message::Text(text) = client.next().await.unwrap().unwrap() {
            return serde_json::from_str(&text).unwrap();
        }
    }
}

#[tokio::test]
async fn a_tls_client_with_the_owner_token_negotiates() {
    let (folders, access, _, _) = written_access();
    let task = tls_hub(access).await;
    let reply = negotiated_over_tls(task.local_addr(), folders.run_dir()).await;
    assert_eq!(reply["result"]["accepted"], true, "{reply}");
}

#[tokio::test]
async fn a_tls_upgrade_without_a_token_gets_401_with_the_no_token_text() {
    let (_folders, access, _, cert) = written_access();
    let task = tls_hub(access).await;
    let (status, body) = tls_upgrade(task.local_addr(), &cert, &[]).await;
    assert_eq!((status, body), (401, no_token_text()));
}

#[tokio::test]
async fn a_wrong_secret_gets_401() {
    let (_folders, access, token, cert) = written_access();
    let task = tls_hub(access).await;
    let sent = bearer(&wrong_secret(&token));
    let (status, body) = tls_upgrade(task.local_addr(), &cert, &[("Authorization", &sent)]).await;
    assert_eq!((status, body), (401, no_token_text()));
}

#[tokio::test]
async fn an_unknown_principal_gets_401() {
    let (_folders, access, token, cert) = written_access();
    let task = tls_hub(access).await;
    let sent = bearer(&unknown_principal(&token));
    let (status, body) = tls_upgrade(task.local_addr(), &cert, &[("Authorization", &sent)]).await;
    assert_eq!((status, body), (401, no_token_text()));
}

#[tokio::test]
async fn a_raw_token_without_bearer_gets_401() {
    let (_folders, access, token, cert) = written_access();
    let task = tls_hub(access).await;
    let (status, body) = tls_upgrade(
        task.local_addr(),
        &cert,
        &[("Authorization", token.as_bytes())],
    )
    .await;
    assert_eq!((status, body), (401, no_token_text()));
}

#[tokio::test]
async fn a_plain_websocket_on_the_tls_port_gets_no_reply() {
    let (_folders, access, _, _) = written_access();
    let task = tls_hub(access).await;
    let address = task.local_addr();
    let stream = TcpStream::connect(address).await.unwrap();
    let dialled = tokio::time::timeout(
        REPLY_WAIT,
        tokio_tungstenite::client_async(format!("ws://{address}"), stream),
    )
    .await;
    assert!(matches!(dialled, Ok(Err(_))), "{dialled:?}");
}

#[tokio::test]
async fn a_tls_1_2_client_fails_the_handshake() {
    let (_folders, access, _, cert) = written_access();
    let task = tls_hub(access).await;
    let dialled = tls_dial(task.local_addr(), &cert, &rustls::version::TLS12).await;
    assert!(dialled.is_err());
}

#[test]
fn the_tls_config_takes_no_early_data() {
    let (folders, _) = TestAccess::new(None).unwrap();
    let identity = HubIdentity::load_or_make(folders.state()).unwrap();
    assert_eq!(server_config(&identity).unwrap().max_early_data_size, 0);
}

#[tokio::test]
async fn a_stall_in_the_tls_handshake_is_dropped_within_the_connect_bound() {
    let (_folders, access, _, _) = written_access();
    let task = tls_hub(access).await;
    let mut stream = TcpStream::connect(task.local_addr()).await.unwrap();
    let started = Instant::now();
    let mut byte = [0u8; 1];
    let closed = tokio::time::timeout(CONNECT_BOUND + CLOSE_SLACK, stream.read(&mut byte)).await;
    assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");
    assert!(
        started.elapsed() >= CONNECT_BOUND,
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_stall_after_tls_before_the_upgrade_is_dropped_within_the_connect_bound() {
    let (_folders, access, _, cert) = written_access();
    let task = tls_hub(access).await;
    let started = Instant::now();
    let mut tls = tls_dial(task.local_addr(), &cert, &rustls::version::TLS13)
        .await
        .unwrap();
    let mut byte = [0u8; 1];
    let closed = tokio::time::timeout(CONNECT_BOUND + CLOSE_SLACK, tls.read(&mut byte)).await;
    assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");
    assert!(
        started.elapsed() >= CONNECT_BOUND,
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_browser_origin_with_a_valid_token_gets_403() {
    let (_folders, access, token, cert) = written_access();
    let task = tls_hub(access).await;
    let sent = bearer(&token);
    let headers = [
        ("Origin", BROWSER_ORIGIN),
        ("Authorization", sent.as_slice()),
    ];
    let (status, body) = tls_upgrade(task.local_addr(), &cert, &headers).await;
    assert_eq!(
        (status, body.as_str()),
        (403, "browser Origin is not allowlisted")
    );
}

#[tokio::test]
async fn after_rotate_the_server_presents_the_new_certificate() {
    let (folders, _, _, old_cert) = written_access();
    opi_identity::rotate(folders.state(), folders.run()).unwrap();
    let access = HubAccess::write(folders.state(), folders.run()).unwrap();
    let (_, cert) = written(folders.run_dir());
    assert_ne!(cert, old_cert);
    let task = tls_hub(access).await;
    assert!(
        tls_dial(task.local_addr(), &old_cert, &rustls::version::TLS13)
            .await
            .is_err()
    );
    let reply = negotiated_over_tls(task.local_addr(), folders.run_dir()).await;
    assert_eq!(reply["result"]["accepted"], true, "{reply}");
}

async fn plain_upgrade(address: SocketAddr, host: Option<&[u8]>) -> (u16, String) {
    let stream = TcpStream::connect(address).await.unwrap();
    let headers: Vec<(&str, &[u8])> = host.into_iter().map(|host| ("Host", host)).collect();
    raw_upgrade(stream, &headers).await
}

fn host_refusal(port: u16, sent: &str) -> String {
    format!(
        "opi-hub: Host must be 127.0.0.1:{port} or localhost:{port} (this request sent {sent})."
    )
}

#[tokio::test]
async fn a_foreign_host_gets_403_naming_it() {
    let task = hub("127.0.0.1:0", OriginPolicy::new([]), None).await;
    let port = task.local_addr().port();
    let host = format!("example.com:{port}");
    let (status, body) = plain_upgrade(task.local_addr(), Some(host.as_bytes())).await;
    assert_eq!(
        (status, body),
        (403, host_refusal(port, &format!("Host {host}")))
    );
}

#[tokio::test]
async fn localhost_and_127_0_0_1_with_the_port_pass() {
    let task = hub("127.0.0.1:0", OriginPolicy::new([]), None).await;
    let port = task.local_addr().port();
    for host in [format!("localhost:{port}"), format!("127.0.0.1:{port}")] {
        let (status, body) = plain_upgrade(task.local_addr(), Some(host.as_bytes())).await;
        assert_eq!(status, 101, "{host}: {body}");
    }
}

#[tokio::test]
async fn another_port_gets_403() {
    let task = hub("127.0.0.1:0", OriginPolicy::new([]), None).await;
    let port = task.local_addr().port();
    let host = format!("127.0.0.1:{}", port.wrapping_add(1));
    let (status, body) = plain_upgrade(task.local_addr(), Some(host.as_bytes())).await;
    assert_eq!(
        (status, body),
        (403, host_refusal(port, &format!("Host {host}")))
    );
}

#[tokio::test]
async fn a_hub_bound_to_ipv6_loopback_takes_its_bracketed_host() {
    let task = hub("[::1]:0", OriginPolicy::new([]), None).await;
    let host = host_of(task.local_addr());
    assert!(host.starts_with(b"[::1]:"));
    let (status, body) = plain_upgrade(task.local_addr(), Some(&host)).await;
    assert_eq!(status, 101, "{body}");
    let port = task.local_addr().port();
    let foreign = format!("example.com:{port}");
    let (status, body) = plain_upgrade(task.local_addr(), Some(foreign.as_bytes())).await;
    let accepted = format!("127.0.0.1:{port}, localhost:{port} or [::1]:{port}");
    assert_eq!(
        (status, body),
        (
            403,
            format!("opi-hub: Host must be {accepted} (this request sent Host {foreign}).")
        )
    );
}

#[tokio::test]
async fn an_upper_case_localhost_passes() {
    let task = hub("127.0.0.1:0", OriginPolicy::new([]), None).await;
    let host = format!("LOCALHOST:{}", task.local_addr().port());
    let (status, body) = plain_upgrade(task.local_addr(), Some(host.as_bytes())).await;
    assert_eq!(status, 101, "{body}");
}

#[tokio::test]
async fn a_missing_host_or_one_with_no_port_gets_403() {
    let task = hub("127.0.0.1:0", OriginPolicy::new([]), None).await;
    let port = task.local_addr().port();
    let long = "a".repeat(100);
    let mut high = b"exa".to_vec();
    high.push(0x80);
    high.extend_from_slice(format!("mple.com:{port}").as_bytes());
    let rows: [(Option<Vec<u8>>, String); 4] = [
        (None, "no Host".into()),
        (Some(b"127.0.0.1".to_vec()), "Host 127.0.0.1".into()),
        (
            Some(long.clone().into_bytes()),
            format!("Host {}", &long[..64]),
        ),
        (Some(high), format!("Host example.com:{port}")),
    ];
    for (host, shown) in rows {
        let (status, body) = plain_upgrade(task.local_addr(), host.as_deref()).await;
        assert_eq!((status, body), (403, host_refusal(port, &shown)), "{shown}");
    }
}

#[test]
fn the_token_is_compared_by_hash() {
    let (owner, token) = OwnerKey::new().unwrap();
    assert!(owner.admits(&token));
    assert!(!owner.admits(&wrong_secret(&token)));
}

// Child dials token with opi-hub log and crash hook, then panics
fn secrets_child(dir: &Path) {
    let state = PrivateFolder::check(&dir.join("state"), FolderKind::State).unwrap();
    let run = PrivateFolder::check(&dir.join("run"), FolderKind::Run).unwrap();
    crate::install_hub_log(crate::HubLog::open(&dir.join("log")).unwrap());
    let crash = dir.join("crash");
    opi_crash::prepare(&crash).unwrap();
    opi_crash::install("opi-hub", HUB_VERSION, Some(crash));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let access = HubAccess::write(&state, &run).unwrap();
        let (token, cert) = written(run.path());
        let task = tls_hub(access).await;
        let address = task.local_addr();
        println!("{}", negotiated_over_tls(address, run.path()).await);
        for sent in [
            None,
            Some(wrong_secret(&token)),
            Some(unknown_principal(&token)),
        ] {
            let sent = sent.map(|token| bearer(&token));
            let headers: Vec<(&str, &[u8])> = sent
                .iter()
                .map(|sent| ("Authorization", sent.as_slice()))
                .collect();
            let (status, body) = tls_upgrade(address, &cert, &headers).await;
            println!("{status} {body}");
        }
    });
    panic!("forced crash record after the dials");
}

#[test]
fn no_token_or_key_line_reaches_the_log_replies_or_a_crash_record() {
    if let Some(dir) = std::env::var_os(SECRETS_CHILD) {
        secrets_child(Path::new(&dir));
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let child =
        opi_spawn::rerun_test(SECRETS_TEST, &[(SECRETS_CHILD, dir.path().as_os_str())]).unwrap();
    let output = opi_spawn::wait_rerun(child, opi_spawn::RERUN_BOUND)
        .expect("the secrets child did not finish");
    assert!(!output.status.success());
    let mut texts = vec![
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ];
    assert!(texts[0].contains("\"accepted\":true"), "{}", texts[0]);
    assert_eq!(texts[0].matches("401 opi-hub: no valid token").count(), 3);
    for folder in ["log", "crash"] {
        for file in opi_crash::test_support::files_under(&dir.path().join(folder)).unwrap() {
            texts.push(String::from_utf8_lossy(&fs::read(file).unwrap()).into_owned());
        }
    }
    assert!(texts.len() > 3, "no crash record or log was written");
    let (token, _) = written(&dir.path().join("run"));
    let secret = token.rsplit_once('_').unwrap().1.to_owned();
    let key = fs::read_to_string(dir.path().join("state").join("hub-identity.key")).unwrap();
    let mut secrets = vec![
        token.clone(),
        secret,
        wrong_secret(&token),
        unknown_principal(&token),
    ];
    secrets.extend(
        key.lines()
            .filter(|line| !line.starts_with("-----"))
            .map(str::to_owned),
    );
    for text in &texts {
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{secret} in {text}");
        }
    }
}
