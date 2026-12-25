//! Pinned opi-hub connect (checked key file, TLS to its key)

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use opi_crash::private::{
    EntryReason, FolderKind, FolderRefusal, MAKE_OWNER_ONLY, NamedEntry, NamedFile, NamedPath,
    OtherFile, PrivateFolder, check_named_file, check_named_path, lets_others_write,
};
use opi_identity::{Fingerprint, PinnedKey, pin_of_pem, pinned_config};
use opi_protocol::{
    ACCESS_KEY_FILE, AccessKeyRecord, DISCOVERY_FILE, DiscoveryRecord, discovery_path_in,
};
use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tokio_tungstenite::tungstenite::http::{HeaderValue, StatusCode, Uri};

use crate::client::{Client, Options, TrustSource, negotiated, refused};
use crate::error::{AccessError, ClientError, Fault, UnsafeReason};
use crate::pins::{self, CLIENT_PINS_FILE};

/// Key reads and dials per connect (one more after a hub restart)
const KEY_ATTEMPTS: usize = 2;
/// TCP connect wait of a pinned dial, before its connect bound starts
/// 2.5x a Windows loopback refusal (about 2 s of retries)
const TCP_CONNECT_BOUND: Duration = Duration::from_secs(5);
// OS error slot of a key file whose content does not read
pub(crate) const NOT_A_KEY_FILE: &str = "not an access key file";
// OS error slot of a key file swapped between two checks
pub(crate) const KEY_FILE_CHANGED: &str = "the key file changed while the client checked it";

type PinnedSocket = WebSocketStream<TlsStream<TcpStream>>;

/// Where one connect reads its key, each try again
#[derive(Debug, Clone, Copy)]
pub(crate) enum KeySource<'a> {
    /// The run folder, with a URL or its discovery file
    RunFolder {
        run_dir: &'a Path,
        url: Option<&'a str>,
    },
    /// A key file named by path, at a URL
    Named { url: &'a str, path: &'a Path },
    /// A key file named by path, its pin saved in the state folder
    Pinned {
        url: &'a str,
        path: &'a Path,
        state_dir: &'a Path,
    },
}

pub(crate) async fn connect_with_key(
    source: KeySource<'_>,
    options: Options,
) -> Result<Client, ClientError> {
    let mut tries = 0;
    loop {
        tries += 1;
        let (endpoint, key) = match source {
            KeySource::RunFolder { run_dir, url } => read_files(run_dir, url)?,
            KeySource::Named { url, path } => (url.to_owned(), read_named(path)?),
            KeySource::Pinned {
                url,
                path,
                state_dir,
            } => (url.to_owned(), read_with_pins(path, state_dir)?),
        };
        let refusal = match dial(&endpoint, &key, options.connect_bound).await {
            Ok(socket) => return negotiated(socket, options).await,
            Err(Failed::Other(error)) => return Err(error),
            Err(Failed::HubCheck(presented)) => match presented.filter(|_| key.saved) {
                Some(presented) => AccessError::SavedPinMismatch {
                    url: endpoint,
                    path: key.path,
                    presented,
                    saved: key.pin,
                },
                None => AccessError::NotTheHub {
                    url: endpoint,
                    path: key.path,
                },
            },
            Err(Failed::Refused) => match source {
                KeySource::RunFolder { .. } => AccessError::Refused {
                    url: endpoint,
                    path: key.path,
                },
                KeySource::Named { .. } | KeySource::Pinned { .. } => AccessError::NamedRefused {
                    url: endpoint,
                    path: key.path,
                },
            },
        };
        if tries == KEY_ATTEMPTS {
            return Err(ClientError::Access(refusal));
        }
    }
}

// Endpoint and key read through a run folder checked read-only
fn read_files(run_dir: &Path, url: Option<&str>) -> Result<(String, AccessKey), ClientError> {
    let key_path = run_dir.join(ACCESS_KEY_FILE);
    let folder = PrivateFolder::check_read_only(run_dir, FolderKind::Run).map_err(|refusal| {
        match (refusal, url) {
            // A run folder the OS will not open reads as no hub
            (FolderRefusal::Io(source), None) => ClientError::transport(Fault::Discovery {
                path: discovery_path_in(run_dir),
                source,
            }),
            (refusal, _) => refused_file(refusal, &key_path),
        }
    })?;
    let endpoint = match url {
        Some(url) => url.to_owned(),
        None => discovered(&folder, run_dir)?,
    };
    let bytes = folder
        .read_existing(ACCESS_KEY_FILE)
        .map_err(|refusal| refused_file(refusal, &key_path))?;
    let key = AccessKey::parse(&bytes, key_path).map_err(ClientError::Access)?;
    Ok((endpoint, key))
}

// Key of a file named by path, read only when this account owns it
fn read_named(path: &Path) -> Result<AccessKey, ClientError> {
    let refused = |refusal| named_refusal(refusal, path);
    match check_named_file(path).map_err(refused)? {
        NamedFile::Own(file) => key_from(file, path),
        NamedFile::OtherOwner(owner) => Err(other_owner(path, owner)),
    }
}

// Key of a file named by path, the saved pin in place of its own
//   a file of another account opens only when a pin is saved
fn read_with_pins(path: &Path, state_dir: &Path) -> Result<AccessKey, ClientError> {
    let NamedPath {
        resolved, entry, ..
    } = checked_path(path, OtherFile::Closed)?;
    let saved = pins::saved_pin(state_dir, &resolved).map_err(ClientError::Access)?;
    let file = match (entry, saved) {
        (NamedEntry::Own(file), _) => file,
        (NamedEntry::Other { owner, .. }, None) => return Err(other_owner(path, owner)),
        (NamedEntry::Other { .. }, Some(_)) => {
            let again = checked_path(path, OtherFile::Open)?;
            match again.entry {
                NamedEntry::Other {
                    file: Some(file), ..
                } if again.resolved == resolved => file,
                _ => return Err(key_file_changed(path)),
            }
        }
    };
    let mut key = key_from(file, path)?;
    if let Some(pin) = saved {
        key.pin = pin;
        key.saved = true;
    }
    Ok(key)
}

// Named check with both paths, refusals in the named-file form
fn checked_path(path: &Path, other: OtherFile) -> Result<NamedPath, ClientError> {
    check_named_path(path, other).map_err(|refusal| named_refusal(refusal, path))
}

// Whole access key of an opened key file
fn key_from(mut file: File, path: &Path) -> Result<AccessKey, ClientError> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|source| named_refusal(FolderRefusal::Io(source), path))?;
    AccessKey::parse(&bytes, path.to_path_buf()).map_err(ClientError::Access)
}

fn named_refusal(refusal: FolderRefusal, path: &Path) -> ClientError {
    ClientError::Access(named_form(refused_access(refusal, path)))
}

fn other_owner(path: &Path, owner: String) -> ClientError {
    ClientError::Access(AccessError::OtherOwner {
        path: path.to_path_buf(),
        owner,
    })
}

fn key_file_changed(path: &Path) -> ClientError {
    ClientError::Access(AccessError::Unreadable {
        path: path.to_path_buf(),
        source: Arc::new(io::Error::other(KEY_FILE_CHANGED)),
    })
}

// Prove the hub at a URL holds the pin with TLS only, then save it
//   no token is read or sent, nothing is saved before the proof
pub(crate) async fn trust_key_file(
    url: &str,
    key_file: &Path,
    source: &TrustSource,
    state_dir: &Path,
    options: Options,
) -> Result<Fingerprint, ClientError> {
    let NamedPath { resolved, .. } = checked_path(key_file, OtherFile::Closed)?;
    let Some(resolved) = resolved.to_str() else {
        let not_utf8 = io::Error::new(
            io::ErrorKind::InvalidInput,
            "the key file path is not UTF-8",
        );
        let store = state_dir.join(CLIENT_PINS_FILE);
        return Err(ClientError::Access(pins::pin_store(&store, not_utf8)));
    };
    let pin = match source {
        TrustSource::Fingerprint(pin) => *pin,
        TrustSource::Certificate(path) => certificate_pin(path)?,
    };
    match prove_key(url, pin, options.connect_bound).await {
        Ok(()) => {}
        Err(Failed::HubCheck(Some(presented))) => {
            return Err(ClientError::Access(AccessError::TrustMismatch {
                url: url.to_owned(),
                given: pin,
                presented,
            }));
        }
        // No upgrade in a proof, so no refused token
        Err(Failed::HubCheck(None) | Failed::Refused) => {
            return Err(ClientError::Access(AccessError::NotTheHub {
                url: url.to_owned(),
                path: key_file.to_path_buf(),
            }));
        }
        Err(Failed::Other(error)) => return Err(error),
    }
    pins::save_pin(state_dir, resolved, pin).map_err(ClientError::Access)?;
    Ok(pin)
}

// Key of the one PEM certificate in a file this account owns
fn certificate_pin(path: &Path) -> Result<Fingerprint, ClientError> {
    let unusable = |source: io::Error| cert_unusable(path, source, None);
    let mut file = match check_named_file(path).map_err(|refusal| refused_cert(path, refusal))? {
        NamedFile::Own(file) => file,
        NamedFile::OtherOwner(owner) => {
            return Err(unusable(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("it belongs to OS account {owner}"),
            )));
        }
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(unusable)?;
    pin_of_pem(&bytes).ok_or_else(|| unusable(pins::invalid("not exactly one PEM certificate")))
}

fn cert_unusable(path: &Path, source: io::Error, advice: Option<&'static str>) -> ClientError {
    ClientError::Access(AccessError::CertUnusable {
        path: path.to_path_buf(),
        advice,
        source: Arc::new(source),
    })
}

// Refused certificate, a copy of the user (never one to remove)
fn refused_cert(path: &Path, refusal: FolderRefusal) -> ClientError {
    let (shown, advice) = match refusal {
        FolderRefusal::Folder { reason, .. } | FolderRefusal::Entry { reason, .. } => {
            (format!("it {reason}"), cert_step(reason))
        }
        FolderRefusal::Owner { owner, .. } => {
            let reason = EntryReason::Owner(owner);
            (format!("it {reason}"), cert_step(reason))
        }
        FolderRefusal::Parent { path, reason, .. } => (
            format!("{}, a folder above it, {reason}", path.display()),
            "Copy the certificate to a folder of yours and give that path",
        ),
        refusal @ (FolderRefusal::OwnerOnly { .. } | FolderRefusal::Io(_)) => {
            return cert_unusable(path, refusal.into(), None);
        }
    };
    let source = io::Error::new(io::ErrorKind::PermissionDenied, shown);
    cert_unusable(path, source, Some(advice))
}

fn cert_step(reason: EntryReason) -> &'static str {
    match reason {
        EntryReason::Rights(_) => MAKE_OWNER_ONLY,
        EntryReason::Link => "Give the path of the file itself",
        EntryReason::Other => "Give the path of a plain file",
        EntryReason::Owner(_) | EntryReason::Links(_) => {
            "Copy it to a file of your own and give that path"
        }
        EntryReason::NoAccessLists => "Copy it to an NTFS drive and give that path",
    }
}

// Named-file form of a key refusal (the unsafe one has its own)
fn named_form(error: AccessError) -> AccessError {
    match error {
        AccessError::Unsafe { path, reason } => AccessError::NamedUnsafe { path, reason },
        AccessError::UnsafeParent { path, reason } => AccessError::NamedUnsafe {
            path,
            reason: unsafe_reason(reason),
        },
        error @ (AccessError::Unreadable { .. }
        | AccessError::Refused { .. }
        | AccessError::NotTheHub { .. }
        | AccessError::NoSecureConnection { .. }
        | AccessError::NamedUnsafe { .. }
        | AccessError::OtherOwner { .. }
        | AccessError::NamedRefused { .. }
        | AccessError::SavedPinMismatch { .. }
        | AccessError::TrustMismatch { .. }
        | AccessError::PinStore { .. }
        | AccessError::CertUnusable { .. }) => error,
    }
}

// Endpoint the hub published, a missing or bad record its own fault
fn discovered(folder: &PrivateFolder, run_dir: &Path) -> Result<String, ClientError> {
    let path = discovery_path_in(run_dir);
    let bytes = folder
        .read_existing(DISCOVERY_FILE)
        .map_err(|refusal| match refusal {
            FolderRefusal::Io(source) => ClientError::transport(Fault::Discovery {
                path: path.clone(),
                source,
            }),
            refusal => refused_file(refusal, &path),
        })?;
    serde_json::from_slice::<DiscoveryRecord>(&bytes)
        .map(|record| record.endpoint)
        .map_err(|source| ClientError::transport(Fault::DiscoveryRecord { path, source }))
}

// Unreadable for a file the OS will not open, unsafe for the rest
pub(crate) fn refused_file(refusal: FolderRefusal, key_path: &Path) -> ClientError {
    ClientError::Access(refused_access(refusal, key_path))
}

// Access error for a private folder refusal
pub(crate) fn refused_access(refusal: FolderRefusal, key_path: &Path) -> AccessError {
    match refusal {
        FolderRefusal::Io(source) => AccessError::Unreadable {
            path: key_path.to_path_buf(),
            source: Arc::new(source),
        },
        // A fix step, never taken by a read-only check
        FolderRefusal::OwnerOnly { path, error, .. } => AccessError::Unreadable {
            path,
            source: Arc::new(error),
        },
        FolderRefusal::Owner { path, owner, .. } => AccessError::Unsafe {
            path,
            reason: UnsafeReason::Owner(owner),
        },
        FolderRefusal::Folder { path, reason, .. } | FolderRefusal::Entry { path, reason, .. } => {
            AccessError::Unsafe {
                path,
                reason: unsafe_reason(reason),
            }
        }
        FolderRefusal::Parent { path, reason, .. } => AccessError::UnsafeParent { path, reason },
    }
}

// Reason a private folder entry refusal shows to the user
fn unsafe_reason(reason: EntryReason) -> UnsafeReason {
    match reason {
        EntryReason::Link | EntryReason::Links(_) => UnsafeReason::Link,
        EntryReason::Other => UnsafeReason::NotPlainFile,
        EntryReason::Rights(mode) if !lets_others_write(mode) => UnsafeReason::ReadableByOther,
        EntryReason::Rights(_) => UnsafeReason::WritableByOther,
        EntryReason::Owner(owner) => UnsafeReason::Owner(owner),
        EntryReason::NoAccessLists => UnsafeReason::NoAccessLists,
    }
}

// Owner token (its Debug prints a fixed mask)
struct Token(String);

impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Token(hidden)")
    }
}

// Token and pinned key of one access.key read
#[derive(Debug)]
pub(crate) struct AccessKey {
    token: Token,
    pin: Fingerprint,
    path: PathBuf,
    // The pin is the one saved for the file, not its own
    saved: bool,
}

impl AccessKey {
    // Any content that does not read is unreadable, no parser text
    pub(crate) fn parse(bytes: &[u8], path: PathBuf) -> Result<AccessKey, AccessError> {
        let read = serde_json::from_slice::<AccessKeyRecord>(bytes)
            .ok()
            .and_then(|record| Some((record.token, pin_of_pem(record.cert.as_bytes())?)));
        match read {
            Some((token, pin)) => Ok(AccessKey {
                token: Token(token),
                pin,
                path,
                saved: false,
            }),
            None => Err(not_a_key_file(path)),
        }
    }
}

fn not_a_key_file(path: PathBuf) -> AccessError {
    AccessError::Unreadable {
        path,
        source: Arc::new(io::Error::new(io::ErrorKind::InvalidData, NOT_A_KEY_FILE)),
    }
}

// Why one dial failed
enum Failed {
    // The key the listener showed, when it read and differed
    HubCheck(Option<Fingerprint>),
    Refused,
    Other(ClientError),
}

// How far a dial got, read when its bound ends
// Atomics keep the dial future Send
#[derive(Default)]
struct Reached {
    // TLS handshake done
    secured: AtomicBool,
}

impl Reached {
    // Error of a bound that ended here (before TLS: no secure connection)
    fn bound_ended(&self, url: &str) -> ClientError {
        if !self.secured.load(Ordering::SeqCst) {
            return no_secure_connection(url, io::ErrorKind::TimedOut.into());
        }
        ClientError::Timeout
    }
}

// Listener at url took TCP but completed no TLS handshake
fn no_secure_connection(url: &str, source: io::Error) -> ClientError {
    ClientError::Access(AccessError::NoSecureConnection {
        url: url.to_owned(),
        source: Arc::new(source),
    })
}

// TCP connect, then TLS and upgrade in one bound, token only in header
async fn dial(endpoint: &str, key: &AccessKey, bound: Duration) -> Result<PinnedSocket, Failed> {
    let other = |error: ClientError| Failed::Other(error);
    let mut request = endpoint
        .into_client_request()
        .map_err(|error| other(ClientError::transport(error)))?;
    let Some((host, port)) = address(request.uri()) else {
        return Err(other(ClientError::transport(Fault::Address(
            endpoint.to_owned(),
        ))));
    };
    let mut bearer = HeaderValue::from_str(&format!("Bearer {}", key.token.0))
        .map_err(|_| other(ClientError::Access(not_a_key_file(key.path.clone()))))?;
    bearer.set_sensitive(true);
    request.headers_mut().insert(AUTHORIZATION, bearer);
    let tcp = tcp_to(&host, port).await?;
    let reached = Reached::default();
    let handshake = async {
        let tls = tls_to(endpoint, &host, tcp, key.pin, &reached).await?;
        match tokio_tungstenite::client_async(request, tls).await {
            Ok((socket, _)) => Ok(socket),
            Err(tungstenite::Error::Http(response))
                if response.status() == StatusCode::UNAUTHORIZED =>
            {
                Err(Failed::Refused)
            }
            Err(error) => Err(other(refused(error))),
        }
    };
    tokio::time::timeout(bound, handshake)
        .await
        .map_err(|_| other(reached.bound_ended(endpoint)))?
}

// TCP connect under its own bound (a refusal is a transport error)
async fn tcp_to(host: &str, port: u16) -> Result<TcpStream, Failed> {
    match tokio::time::timeout(TCP_CONNECT_BOUND, TcpStream::connect((host, port))).await {
        Ok(Ok(tcp)) => Ok(tcp),
        Ok(Err(error)) => Err(Failed::Other(ClientError::transport(error))),
        Err(_) => Err(Failed::Other(ClientError::Timeout)),
    }
}

// TLS handshake over tcp that takes only the pinned key
// Marks the handshake done in reached
async fn tls_to(
    url: &str,
    host: &str,
    tcp: TcpStream,
    pin: Fingerprint,
    reached: &Reached,
) -> Result<TlsStream<TcpStream>, Failed> {
    let other = |error: ClientError| Failed::Other(error);
    let verifier = Arc::new(PinnedKey::new(pin));
    let config = pinned_config(Arc::clone(&verifier))
        .map_err(|error| other(ClientError::transport(error)))?;
    let connector = TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from(host.to_owned())
        .map_err(|error| other(ClientError::transport(error)))?;
    let tls = connector.connect(name, tcp).await.map_err(|error| {
        if verifier.hub_check_failed() {
            Failed::HubCheck(verifier.presented())
        } else {
            other(no_secure_connection(url, error))
        }
    })?;
    reached.secured.store(true, Ordering::SeqCst);
    Ok(tls)
}

// TCP connect, then TLS handshake and close under one bound, no token
async fn prove_key(url: &str, pin: Fingerprint, bound: Duration) -> Result<(), Failed> {
    let other = |error: ClientError| Failed::Other(error);
    let uri = url
        .parse::<Uri>()
        .map_err(|error| other(ClientError::transport(error)))?;
    let Some((host, port)) = address(&uri) else {
        return Err(other(ClientError::transport(Fault::Address(
            url.to_owned(),
        ))));
    };
    let tcp = tcp_to(&host, port).await?;
    let reached = Reached::default();
    let proof = async {
        let mut tls = tls_to(url, &host, tcp, pin, &reached).await?;
        tls.shutdown()
            .await
            .map_err(|error| other(ClientError::transport(error)))
    };
    tokio::time::timeout(bound, proof)
        .await
        .map_err(|_| other(reached.bound_ended(url)))?
}

// Host without IPv6 brackets and port of a URL (no port gives none)
pub(crate) fn address(uri: &Uri) -> Option<(String, u16)> {
    let host = uri.host()?;
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    Some((host.to_owned(), uri.port_u16()?))
}
