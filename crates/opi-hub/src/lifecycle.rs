use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use opi_crash::private::{EntryOpen, FolderKind, FolderRefusal};
#[cfg(all(test, unix))]
use opi_identity::STATE_LOCK_FILE;
use opi_identity::{
    Fingerprint, HubIdentity, IdentityError, PinnedKey, STATE_PID_FILE, lock_kept, lock_state,
    pin_of_pem, pinned_config,
};
use opi_protocol::{
    ACCESS_KEY_FILE, AccessKeyRecord, DISCOVERY_FILE, HostOs, HubPaths, NoUserDirectory,
    OPERATOR_TOKEN_FILE, Principal, discovery_path_in,
};
use opi_target_catalog::HostPlatform;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tokio_tungstenite::tungstenite::http::{HeaderValue, StatusCode};
use tokio_tungstenite::tungstenite::{self, HandshakeError, Message};

mod session_logs;
mod session_reads;

pub(crate) use opi_protocol::SESSION_LOG_EXIT_WAIT;
pub(crate) use session_logs::{
    Flush, SESSION_LOG_QUEUE_BYTES, SessionLogWriter, SessionLogs, SessionSizes, available_space,
    lock_until,
};
pub use session_logs::{SESSION_LOG_BUDGET_BYTES, SESSION_LOG_SEGMENT_BYTES};
pub(crate) use session_reads::LineKind;

pub const DEFAULT_PORT_START: u16 = 8391;
pub const DEFAULT_PORT_END: u16 = 8399;

const LOCK_FILE: &str = "hub.lock";
// Instance lock file (kept for good, OS frees lock when holder dies)
const INSTANCE_LOCK_FILE: &str = "hub.instance.lock";
// Discovery temporary file name of the private write
#[cfg(test)]
const DISCOVERY_TEMPORARY: &str = "endpoint.json.tmp";
// Operator and owner token random bytes (hex in the file)
const OPERATOR_TOKEN_BYTES: usize = 32;
// Access token prefix, then principal id and secret
const TOKEN_PREFIX: &str = "opi_";
const LOG_FILE: &str = opi_protocol::HUB_LOG_FILE;
const ROLLED_LOG_FILE: &str = opi_protocol::HUB_LOG_ROLLED_FILE;
/// opi-hub log file cap (8 MiB)
///
/// Past it hub.log rolls once to hub.log.1 (two files at most)
pub const HUB_LOG_CAP_BYTES: u64 = 8 * 1024 * 1024;
/// opi-hub log cap floor (4 KiB, below it lines cut and roll too often)
pub const HUB_LOG_MIN_CAP_BYTES: u64 = 4 * 1024;
const _: () = assert!(
    HUB_LOG_MIN_CAP_BYTES <= HUB_LOG_CAP_BYTES,
    "the default cap must not be below the floor"
);
const _: () = assert!(
    (opi_spawn::WORKER_LINE_MAX_BYTES as u64) < HUB_LOG_MIN_CAP_BYTES,
    "a worker's stderr line is cut by its drain, never by the opi-hub log"
);
// Stale check waits (connect, then each hub.status read or write)
const STALE_CONNECT_TIMEOUT: Duration = Duration::from_millis(150);
const STALE_CHECK_TIMEOUT: Duration = Duration::from_millis(500);
// Whole start check, connect and two reads (1150 ms)
const STALE_CHECK_DEADLINE: Duration = STALE_CONNECT_TIMEOUT
    .saturating_add(STALE_CHECK_TIMEOUT)
    .saturating_add(STALE_CHECK_TIMEOUT);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndpointConfig {
    pub endpoint: Option<SocketAddr>,
    pub exact: bool,
}

#[derive(Debug, Clone, Default)]
pub struct EndpointSources {
    pub cli_endpoint: Option<SocketAddr>,
    pub cli_port: Option<u16>,
    pub env_endpoint: Option<SocketAddr>,
    pub env_port: Option<u16>,
    pub discovery_endpoint: Option<SocketAddr>,
}

impl EndpointSources {
    pub fn resolve(self) -> Result<EndpointConfig, LifecycleError> {
        if self.cli_endpoint.is_some() && self.cli_port.is_some() {
            return Err(LifecycleError::EndpointConflict("CLI"));
        }
        if self.env_endpoint.is_some() && self.env_port.is_some() {
            return Err(LifecycleError::EndpointConflict("environment"));
        }
        let endpoint = self
            .cli_endpoint
            .or_else(|| self.cli_port.map(loopback))
            .or(self.env_endpoint)
            .or_else(|| self.env_port.map(loopback))
            .or(self.discovery_endpoint);
        endpoint
            .map(EndpointConfig::exact)
            .transpose()
            .map(Option::unwrap_or_default)
    }
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

impl EndpointConfig {
    pub fn exact(endpoint: SocketAddr) -> Result<Self, LifecycleError> {
        require_loopback(endpoint)?;
        Ok(Self {
            endpoint: Some(endpoint),
            exact: true,
        })
    }

    pub fn candidates(&self) -> Result<Vec<SocketAddr>, LifecycleError> {
        if let Some(endpoint) = self.endpoint {
            require_loopback(endpoint)?;
            return Ok(vec![endpoint]);
        }
        Ok((DEFAULT_PORT_START..=DEFAULT_PORT_END)
            .map(|port| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
            .collect())
    }
}

fn require_loopback(endpoint: SocketAddr) -> Result<(), LifecycleError> {
    if endpoint.ip().is_loopback() {
        Ok(())
    } else {
        Err(LifecycleError::NonLoopback(endpoint))
    }
}

/// opi-hub directories
///
/// Run dir of lock and discovery file, log dir, state dir kept on restart
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubDirectories {
    pub run_dir: PathBuf,
    pub log_dir: PathBuf,
    pub state_dir: PathBuf,
}

impl HubDirectories {
    /// Resolve from --data-dir or `OPI_HUB_DATA_DIR`, else per-user dirs
    ///
    /// Empty variable counts as unset
    /// All made absolute (as hub.status reports them)
    pub fn resolve(
        data_dir: Option<&Path>,
        environment: &BTreeMap<String, OsString>,
        platform: HostPlatform,
    ) -> Result<Self, LifecycleError> {
        let os = host_os(platform);
        let HubPaths { run_dir, log_dir } = HubPaths::for_user(data_dir, environment, os)?;
        let state_dir = HubPaths::state_dir(data_dir, environment, os)?;
        Ok(Self {
            run_dir: std::path::absolute(run_dir)?,
            log_dir: std::path::absolute(log_dir)?,
            state_dir: std::path::absolute(state_dir)?,
        })
    }

    pub fn discovery_path(&self) -> PathBuf {
        discovery_path_in(&self.run_dir)
    }
}

/// Host family of the per-user folder and operator token rules
pub fn host_os(platform: HostPlatform) -> HostOs {
    match platform {
        HostPlatform::Windows => HostOs::Windows,
        HostPlatform::Linux => HostOs::Linux,
    }
}

/// Catalog platform of a host OS (none for an OS with no module)
pub fn catalog_platform(os: HostOs) -> Option<HostPlatform> {
    match os {
        HostOs::Windows => Some(HostPlatform::Windows),
        HostOs::Linux => Some(HostPlatform::Linux),
        HostOs::Unsupported => None,
    }
}

pub use opi_protocol::DiscoveryRecord;

pub fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

#[derive(Debug, Error)]
pub enum LifecycleError {
    #[error("endpoint must be loopback: {0}")]
    NonLoopback(SocketAddr),
    #[error("another opi-hub instance is responsive at {0}")]
    AlreadyRunning(String),
    #[error(
        "an opi-hub (pid {}) holds the instance lock but is starting or not answering hub.status",
        pid_text(*.pid)
    )]
    NotAnswering { pid: Option<u32> },
    #[error(
        "an opi-hub (pid {}) holds the lock of {}, but the program at {url} does not hold this folder's key. Not starting a second hub and not touching its files.",
        pid_text(*.pid),
        .run_dir.display()
    )]
    NotThisHub {
        pid: Option<u32>,
        run_dir: PathBuf,
        url: String,
    },
    #[error(
        "another opi-hub (pid {}) uses the state folder {}; start this one with --data-dir for its own folders",
        pid_text(*.pid),
        .state_dir.display()
    )]
    StateInUse {
        state_dir: PathBuf,
        pid: Option<u32>,
    },
    #[error("no endpoint in the configured range is available")]
    NoAvailableEndpoint,
    #[error("endpoint and port conflict at the {0} precedence level")]
    EndpointConflict(&'static str),
    #[error("no per-user opi-hub directory: {0}")]
    NoUserDirectory(&'static str),
    #[error("opi-hub log cap of {0} bytes is below the floor of {1} bytes")]
    LogCapTooSmall(u64, u64),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Refused(#[from] FolderRefusal),
    #[error("{0}")]
    Identity(IdentityError),
}

impl From<NoUserDirectory> for LifecycleError {
    fn from(NoUserDirectory(unset): NoUserDirectory) -> Self {
        Self::NoUserDirectory(unset)
    }
}

impl From<IdentityError> for LifecycleError {
    fn from(error: IdentityError) -> Self {
        match error {
            IdentityError::Refused(refusal) => Self::Refused(refusal),
            IdentityError::Io(error) => Self::Io(error),
            error @ (IdentityError::Unreadable(_) | IdentityError::Make(_)) => {
                Self::Identity(error)
            }
        }
    }
}

/// Identity and owner token of the hub, made at start
#[derive(Debug)]
pub struct HubAccess {
    identity: HubIdentity,
    owner: OwnerKey,
}

impl HubAccess {
    /// Load or make the key, write hub.crt and access.key
    ///
    ///   state: folder of the identity key
    ///   run:   folder of hub.crt and access.key (the owner token)
    pub fn write(state: &PrivateFolder, run: &PrivateFolder) -> Result<HubAccess, LifecycleError> {
        let identity = HubIdentity::load_or_make(state)?;
        identity.write_cert(run)?;
        let (owner, token) = OwnerKey::new()?;
        let access = serde_json::to_vec(&AccessKeyRecord {
            token,
            cert: identity.cert_pem().to_owned(),
        })?;
        run.write_entry(
            ACCESS_KEY_FILE,
            &access,
            Temporary::Fixed,
            Durability::Plain,
        )?;
        Ok(HubAccess { identity, owner })
    }

    pub(crate) fn identity(&self) -> &HubIdentity {
        &self.identity
    }

    pub(crate) fn owner(&self) -> &OwnerKey {
        &self.owner
    }
}

/// Hash of the owner token secret, the token itself never kept
pub(crate) struct OwnerKey {
    secret_hash: [u8; 32],
}

impl OwnerKey {
    /// New owner token
    ///
    ///   return: the key and the token, given once for access.key
    pub(crate) fn new() -> io::Result<(OwnerKey, String)> {
        let secret = random_hex()?;
        let token = format!("{TOKEN_PREFIX}{}_{secret}", Principal::Owner.id());
        let secret_hash = Sha256::digest(secret.as_bytes()).into();
        Ok((OwnerKey { secret_hash }, token))
    }

    /// Token of a known principal whose secret hashes to the kept hash
    pub(crate) fn admits(&self, token: &str) -> bool {
        let Some((id, secret)) = token
            .strip_prefix(TOKEN_PREFIX)
            .and_then(|rest| rest.rsplit_once('_'))
        else {
            return false;
        };
        if Principal::from_id(id).is_none() {
            return false;
        }
        token_matches(&self.secret_hash, &Sha256::digest(secret.as_bytes()))
    }
}

impl std::fmt::Debug for OwnerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnerKey(..)")
    }
}

// Compare in constant time per byte (length checked first)
pub(crate) fn token_matches(expected: &[u8], sent: &[u8]) -> bool {
    if expected.len() != sent.len() {
        return false;
    }
    let diff = expected
        .iter()
        .zip(sent)
        .fold(0u8, |diff, (expected, sent)| diff | (expected ^ sent));
    std::hint::black_box(diff) == 0
}

// Lowercase hex of OS random bytes
fn random_hex() -> io::Result<String> {
    let mut bytes = [0u8; OPERATOR_TOKEN_BYTES];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    let mut text = String::with_capacity(2 * OPERATOR_TOKEN_BYTES);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    Ok(text)
}

/// Single-instance lock
///
/// Drop removes discovery file, operator token, then lock
/// (each only if still ours)
#[derive(Debug)]
pub struct InstanceGuard {
    folder: PrivateFolder,
    // Lock contents (pid and per-process unique number)
    mark: Vec<u8>,
    // Published discovery file contents
    published: Option<Vec<u8>>,
    // Written operator token file contents
    token: Option<Vec<u8>>,
    // What the start check found at a record left in the folder
    record_check: RecordCheck,
    // OS lock (fields drop after drop runs, so held while files go)
    _instance: File,
}

/// Outcome of the start check at a recorded endpoint
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecordCheck {
    // No record, no key, or no dial made (bad URL or TLS set-up)
    NotChecked,
    // TCP connect refused or not done in its part of the bound
    NoListener { url: String },
    // Another key in the handshake, or the upgrade refused the token
    NotThisHub { url: String },
    // TCP accepted, then the deadline passed
    Silent { url: String },
    // TCP accepted, then the handshake failed another way
    NoSecureConnection { url: String },
    // This key and the token taken, but no compatible hub.status
    NoUsableReply { url: String },
    // opi-hub of this folder answers hub.status
    Answers { url: String },
}

impl RecordCheck {
    // Hub log line of a continuing start (none when nothing dialled)
    pub(crate) fn start_line(&self) -> Option<String> {
        let (url, outcome) = match self {
            RecordCheck::NotChecked => return None,
            RecordCheck::Answers { url } => (
                url,
                "is this folder's opi-hub of a build without the OS lock",
            ),
            RecordCheck::NoListener { url } => (url, "is not there"),
            RecordCheck::NotThisHub { url } => (url, "is not this folder's opi-hub"),
            RecordCheck::NoSecureConnection { url } => {
                (url, "did not complete a secure connection")
            }
            RecordCheck::Silent { url } => (url, "did not answer in time"),
            RecordCheck::NoUsableReply { url } => (url, "gave no usable hub.status"),
        };
        Some(format!(
            "opi-hub: the recorded listener at {url} {outcome}; this start goes on"
        ))
    }
}

static NEXT_MARK: AtomicU64 = AtomicU64::new(0);

impl InstanceGuard {
    /// Take OS lock on instance file
    ///
    /// Held lock gives `AlreadyRunning` when the record answers hub.status,
    /// `NotThisHub` when the port holder lacks the key, else `NotAnswering`
    /// Free lock removes any record after its check, then the start goes on
    pub fn acquire(run_dir: &Path) -> Result<Self, LifecycleError> {
        Self::acquire_in(PrivateFolder::inner(run_dir, Some(FolderKind::Run))?)
    }

    /// Same in a checked run folder, its entries used through it
    pub fn acquire_in(folder: PrivateFolder) -> Result<Self, LifecycleError> {
        let Some(instance) = lock_kept(&folder, INSTANCE_LOCK_FILE)? else {
            return Err(match check_record(&folder)? {
                RecordCheck::Answers { url } => LifecycleError::AlreadyRunning(url),
                RecordCheck::NotThisHub { url } | RecordCheck::NoSecureConnection { url } => {
                    LifecycleError::NotThisHub {
                        pid: holder_pid(&folder, LOCK_FILE),
                        run_dir: folder.path().to_path_buf(),
                        url,
                    }
                }
                RecordCheck::NotChecked
                | RecordCheck::NoListener { .. }
                | RecordCheck::Silent { .. }
                | RecordCheck::NoUsableReply { .. } => LifecycleError::NotAnswering {
                    pid: holder_pid(&folder, LOCK_FILE),
                },
            });
        };
        // Remove record whatever answers (no hub of this folder runs)
        let record_check = check_record(&folder)?;
        match folder.remove_entry(DISCOVERY_FILE) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(error.into());
            }
            _ => {}
        }
        let token = NEXT_MARK.fetch_add(1, Ordering::Relaxed);
        let mark = format!("{} {token}\n", std::process::id()).into_bytes();
        // Empty lock file only now (a refused start keeps its bytes)
        let mut lock = folder.open_entry(LOCK_FILE, EntryOpen::Write)?;
        lock.set_len(0)?;
        lock.write_all(&mark)?;
        Ok(Self {
            folder,
            mark,
            published: None,
            token: None,
            record_check,
            _instance: instance,
        })
    }

    /// Write the start check outcome to the hub log (none if not dialled)
    pub fn log_record_check(&self) {
        if let Some(line) = self.record_check.start_line() {
            hub_log(&line);
        }
    }

    // Start check outcome this guard keeps
    #[cfg(test)]
    fn record_check(&self) -> &RecordCheck {
        &self.record_check
    }

    /// Publish discovery file (written to a temporary, then renamed)
    pub fn publish(&mut self, record: &DiscoveryRecord) -> Result<(), LifecycleError> {
        let mut encoded = serde_json::to_vec_pretty(record)?;
        encoded.push(b'\n');
        self.folder.write_entry(
            DISCOVERY_FILE,
            &encoded,
            Temporary::Fixed,
            Durability::Plain,
        )?;
        self.published = Some(encoded);
        Ok(())
    }

    /// Write a fresh operator token file
    ///
    ///   return: the token (lowercase hex of OS random bytes)
    pub fn write_operator_token(&mut self) -> Result<String, LifecycleError> {
        let token = random_hex()?;
        self.folder.write_entry(
            OPERATOR_TOKEN_FILE,
            token.as_bytes(),
            Temporary::Fixed,
            Durability::Plain,
        )?;
        self.token = Some(token.clone().into_bytes());
        Ok(token)
    }
}

impl Drop for InstanceGuard {
    // Remove only files still ours (keep ones others replaced)
    fn drop(&mut self) {
        let holds = |name, ours: &[u8]| {
            self.folder
                .read_entry(name)
                .is_ok_and(|now| now.is_some_and(|now| now == ours))
        };
        if let Some(published) = &self.published
            && holds(DISCOVERY_FILE, published)
        {
            let _ = self.folder.remove_entry(DISCOVERY_FILE);
        }
        if let Some(written) = &self.token
            && holds(OPERATOR_TOKEN_FILE, written)
        {
            let _ = self.folder.remove_entry(OPERATOR_TOKEN_FILE);
        }
        if holds(LOCK_FILE, &self.mark) {
            let _ = self.folder.remove_entry(LOCK_FILE);
        }
    }
}

/// State folder lock (one hub per state folder)
///
/// Drop frees OS lock and leaves file
#[derive(Debug)]
pub struct StateGuard {
    _state: File,
    // Checked state folder (held while the hub runs)
    _folder: PrivateFolder,
}

impl StateGuard {
    /// Take OS lock on state lock file
    ///
    /// Held by other hub gives `StateInUse` (with the holder's pid)
    /// Free lock writes this pid to the file beside it
    pub fn acquire(state_dir: &Path) -> Result<Self, LifecycleError> {
        Self::acquire_in(PrivateFolder::inner(state_dir, Some(FolderKind::State))?)
    }

    /// Same in a checked state folder
    pub fn acquire_in(folder: PrivateFolder) -> Result<Self, LifecycleError> {
        let Some(state) = lock_state(&folder)? else {
            return Err(LifecycleError::StateInUse {
                state_dir: folder.path().to_path_buf(),
                pid: holder_pid(&folder, STATE_PID_FILE),
            });
        };
        Ok(Self {
            _state: state,
            _folder: folder,
        })
    }
}

pub fn read_discovery(run_dir: &Path) -> Result<DiscoveryRecord, LifecycleError> {
    Ok(serde_json::from_slice(&fs::read(discovery_path_in(
        run_dir,
    ))?)?)
}

// Check recorded endpoint under this folder key
// Refused discovery file stops the start, bad key or record does not
fn check_record(folder: &PrivateFolder) -> Result<RecordCheck, FolderRefusal> {
    let Some(bytes) = folder.read_entry(DISCOVERY_FILE)? else {
        return Ok(RecordCheck::NotChecked);
    };
    let Ok(record) = serde_json::from_slice::<DiscoveryRecord>(&bytes) else {
        return Ok(RecordCheck::NotChecked);
    };
    let key = folder
        .read_entry(ACCESS_KEY_FILE)
        .ok()
        .flatten()
        .and_then(|bytes| serde_json::from_slice::<AccessKeyRecord>(&bytes).ok())
        .and_then(|key| Some((pin_of_pem(key.cert.as_bytes())?, key.token)));
    Ok(key.map_or(RecordCheck::NotChecked, |(pin, token)| {
        status_check(&record.endpoint, pin, &token, STALE_CHECK_DEADLINE)
    }))
}

// Pid in lock file (first word)
fn holder_pid(folder: &PrivateFolder, name: &str) -> Option<u32> {
    let lock = String::from_utf8(folder.read_entry(name).ok()??).ok()?;
    lock.split_whitespace().next()?.parse().ok()
}

fn pid_text(pid: Option<u32>) -> String {
    pid.map_or_else(|| "unknown".to_owned(), |pid| pid.to_string())
}

// Stale check reads api_version only (other members may differ)
#[derive(Deserialize)]
struct StatusReply {
    result: StatusVersion,
}

#[derive(Deserialize)]
struct StatusVersion {
    api_version: String,
}

// Check pinned TLS, token upgrade and hub.status in one deadline
// Each failed step maps to its own outcome (pid alone proves nothing)
fn status_check(endpoint: &str, pin: Fingerprint, token: &str, bound: Duration) -> RecordCheck {
    let deadline = Instant::now() + bound;
    let url = endpoint.to_owned();
    let Some(address) = endpoint
        .strip_prefix("wss://")
        .and_then(|address| address.parse::<SocketAddr>().ok())
    else {
        return RecordCheck::NotChecked;
    };
    let Ok(mut request) = endpoint.into_client_request() else {
        return RecordCheck::NotChecked;
    };
    let Ok(bearer) = HeaderValue::from_str(&format!("Bearer {token}")) else {
        return RecordCheck::NotChecked;
    };
    request.headers_mut().insert(AUTHORIZATION, bearer);
    // Share pin check, read again on handshake failure
    let key = Arc::new(PinnedKey::new(pin));
    let Ok(config) = pinned_config(Arc::clone(&key)) else {
        return RecordCheck::NotChecked;
    };
    let name = ServerName::IpAddress(address.ip().into());
    let Ok(tls) = ClientConnection::new(Arc::new(config), name) else {
        return RecordCheck::NotChecked;
    };
    let left = deadline.saturating_duration_since(Instant::now());
    let Ok(socket) = TcpStream::connect_timeout(&address, STALE_CONNECT_TIMEOUT.min(left)) else {
        return RecordCheck::NoListener { url };
    };
    let mut stream = StreamOwned::new(tls, DeadlineStream { socket, deadline });
    // Handshake apart to tell its failure from the upgrade
    while stream.conn.is_handshaking() {
        if let Err(error) = stream.conn.complete_io(&mut stream.sock) {
            return if key.hub_check_failed() {
                RecordCheck::NotThisHub { url }
            } else if deadline_kind(&error) {
                RecordCheck::Silent { url }
            } else {
                RecordCheck::NoSecureConnection { url }
            };
        }
    }
    let (mut socket, _) = match tungstenite::client(request, stream) {
        Ok(upgraded) => upgraded,
        Err(HandshakeError::Failure(tungstenite::Error::Http(response)))
            if response.status() == StatusCode::UNAUTHORIZED =>
        {
            return RecordCheck::NotThisHub { url };
        }
        Err(HandshakeError::Interrupted(_)) => return RecordCheck::Silent { url },
        Err(HandshakeError::Failure(tungstenite::Error::Io(error))) if deadline_kind(&error) => {
            return RecordCheck::Silent { url };
        }
        Err(HandshakeError::Failure(_)) => return RecordCheck::NoUsableReply { url },
    };
    // Map deadline to silence, other errors to no usable reply
    let ended = |error: &tungstenite::Error, url: String| match error {
        tungstenite::Error::Io(error) if deadline_kind(error) => RecordCheck::Silent { url },
        _ => RecordCheck::NoUsableReply { url },
    };
    if let Err(error) = socket.send(Message::text(
        r#"{"jsonrpc":"2.0","id":1,"method":"hub.status"}"#,
    )) {
        return ended(&error, url);
    }
    loop {
        match socket.read() {
            Ok(Message::Text(text)) => {
                return match serde_json::from_str::<StatusReply>(text.as_str()) {
                    Ok(reply) if opi_protocol::api_compatible(&reply.result.api_version) => {
                        RecordCheck::Answers { url }
                    }
                    Ok(_) | Err(_) => RecordCheck::NoUsableReply { url },
                };
            }
            Ok(_) => {}
            Err(error) => return ended(&error, url),
        }
    }
}

// Deadline error of the check stream (its own or the socket timeout)
fn deadline_kind(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

// Socket whose every read and write ends at one deadline
struct DeadlineStream {
    socket: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    // Time left to deadline, timed out at zero
    fn left(&self) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(left)
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.left()?))?;
        self.socket.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.left()?))?;
        self.socket.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

pub(crate) use opi_crash::private::{FolderFound, PrivateFolder, open_existing};
pub(crate) use opi_crash::{
    Durability, Temporary, create_private_dir, private_file, write_private_atomic,
};

/// Remove every file in `dir` (a missing folder is made)
///
/// Listed through a no-follow handle, removed by name
/// Logs each failure and goes on
pub(crate) fn sweep_dir(dir: &Path) {
    let listed = PrivateFolder::inner(dir, None)
        .map_err(io::Error::from)
        .and_then(|folder| Ok((folder.names()?, folder)));
    let (names, folder) = match listed {
        Ok(listed) => listed,
        Err(error) => {
            hub_log(&format!("folder {} not read: {error}", dir.display()));
            return;
        }
    };
    for name in names {
        if let Err(error) = folder.remove_entry(&name) {
            hub_log(&format!("file in {} not removed: {error}", dir.display()));
        }
    }
}

/// opi-hub log file (hub.log, lines start with Unix time in ms)
///
/// At cap rolls to hub.log.1 (on failure file stops for the run)
#[derive(Debug)]
pub struct HubLog {
    sink: Mutex<Sink>,
}

#[derive(Debug)]
struct Sink {
    // None after failed rollover (never retried)
    file: Option<File>,
    // Bytes in hub.log, earlier runs included
    size: u64,
    // Write failing (report a run of failures once)
    write_failing: bool,
    path: PathBuf,
    rolled: PathBuf,
    // Log folder check result (roll reopens with it)
    found: FolderFound,
    cap: u64,
    warn: fn(&str),
}

impl HubLog {
    pub fn open(log_dir: &Path) -> Result<Self, LifecycleError> {
        Self::open_with_cap(log_dir, HUB_LOG_CAP_BYTES)
    }

    /// Open with user cap (default [`HUB_LOG_CAP_BYTES`])
    ///
    /// Cap below [`HUB_LOG_MIN_CAP_BYTES`] refused before any file is made
    pub fn open_with_cap(log_dir: &Path, cap: u64) -> Result<Self, LifecycleError> {
        if cap < HUB_LOG_MIN_CAP_BYTES {
            return Err(LifecycleError::LogCapTooSmall(cap, HUB_LOG_MIN_CAP_BYTES));
        }
        Self::open_with(log_dir, cap, warn_on_stderr)
    }

    fn open_with(log_dir: &Path, cap: u64, warn: fn(&str)) -> Result<Self, LifecycleError> {
        let found = PrivateFolder::inner(log_dir, None)?.found();
        let path = log_dir.join(LOG_FILE);
        let file = open_log_in(&path, found)?;
        let size = file.metadata()?.len();
        Ok(Self {
            sink: Mutex::new(Sink {
                file: Some(file),
                size,
                write_failing: false,
                path,
                rolled: log_dir.join(ROLLED_LOG_FILE),
                found,
                cap,
                warn,
            }),
        })
    }

    pub fn write_line(&self, line: &str) {
        let mut sink = self.sink.lock().unwrap_or_else(PoisonError::into_inner);
        let mut text = format!("{} {line}\n", unix_time_ms());
        // Cut line longer than cap (fits one file)
        let cap = usize::try_from(sink.cap).unwrap_or(usize::MAX);
        if text.len() > cap {
            let mut end = cap.saturating_sub(1);
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
            text.push('\n');
        }
        sink.write(text.as_bytes());
    }

    /// Log file stopped (rollover failed this run)
    pub fn stopped(&self) -> bool {
        self.sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .file
            .is_none()
    }
}

impl Sink {
    fn write(&mut self, bytes: &[u8]) {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if self.file.is_some() && self.size > 0 && self.size.saturating_add(len) > self.cap {
            // Close before rename so no handle of ours holds hub.log
            self.file = None;
            let reopen = |()| open_log_in(&self.path, self.found);
            match fs::rename(&self.path, &self.rolled).and_then(reopen) {
                Ok(file) => {
                    self.file = Some(file);
                    self.size = 0;
                }
                Err(error) => (self.warn)(&format!(
                    "hub log: cannot roll {LOG_FILE} over to {ROLLED_LOG_FILE} ({error}); \
                     the log file is stopped for this run"
                )),
            }
        }
        if let Some(file) = &mut self.file {
            // Report failed write once until success (counted, sink not stopped)
            match file.write_all(bytes) {
                Ok(()) => self.write_failing = false,
                Err(error) if !self.write_failing => {
                    self.write_failing = true;
                    (self.warn)(&format!(
                        "hub log: cannot write to {LOG_FILE} ({error}); \
                         lines are lost until a write succeeds"
                    ));
                }
                Err(_) => {}
            }
            self.size += len;
        }
    }
}

/// Bytes of a state file opened through the guard
pub(crate) fn read_guarded(path: &Path, found: FolderFound) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_existing(path, OpenOptions::new().read(true), found)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

// Open session file as in a loose folder (made new 0600)
fn open_log_file(path: &Path) -> io::Result<File> {
    open_log_in(path, FolderFound::Loose)
}

// Open log file through the guard with its folder check result
fn open_log_in(path: &Path, found: FolderFound) -> io::Result<File> {
    open_existing(
        path,
        private_file(OpenOptions::new().create(true).append(true)),
        found,
    )
}

fn warn_on_stderr(line: &str) {
    print_without_panic(eprint_line, line);
}

fn eprint_line(line: &str) {
    eprintln!("{line}");
}

// Print ignoring panic (eprintln panics on closed stderr)
// Use eprintln so libtest captures the line
fn print_without_panic(print: impl Fn(&str), line: &str) {
    let _ = opi_crash::expected(|| print(line));
}

static HUB_LOG: OnceLock<HubLog> = OnceLock::new();

/// Install opi-hub log file (first install stays, returns installed)
pub fn install_hub_log(log: HubLog) -> &'static HubLog {
    HUB_LOG.get_or_init(|| log)
}

/// Log to file only (such as opi-hub start and stop)
pub fn log_to_file(line: &str) {
    if let Some(log) = HUB_LOG.get() {
        log.write_line(line);
    }
}

// Write diagnostic to stderr and installed log file
pub(crate) fn hub_log(line: &str) {
    print_without_panic(eprint_line, line);
    log_to_file(line);
}

// Write worker stderr line (log file line tagged with worker pid)
pub(crate) fn worker_stderr(pid: u32, line: &str) {
    print_without_panic(eprint_line, line);
    log_to_file(&format!("worker {pid} {line}"));
}

#[cfg(test)]
mod tests;
