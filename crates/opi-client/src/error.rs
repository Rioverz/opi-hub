//! Call and connect failures

use std::error::Error;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use opi_crash::private::{CLOSE_PARENT, EntryReason, MAKE_OWNER_ONLY, owner_name};
use opi_identity::Fingerprint;
use opi_protocol::{
    ErrorAction, ErrorCode, HubStopCause, Lenient, Method, MutationRefusal, RpcErrorData,
    UserFileCheck,
};
use serde_json::Value;

/// Call or connect failure
#[derive(Debug, Clone, thiserror::Error)]
pub enum ClientError {
    /// opi-hub error reply
    #[error("opi-hub answered {code:?} ({}): {message}", code.code())]
    Hub {
        code: ErrorCode,
        message: String,
        /// Error data, None when absent or not an object
        data: Option<Box<RpcErrorData>>,
        /// Raw error data (kept when the data or any member was unreadable)
        raw_data: Option<Value>,
    },
    /// Socket failure or unreadable frame or result
    ///
    /// Also request over the message size limit (nothing sent)
    #[error("transport: {0}")]
    Transport(#[source] Arc<dyn Error + Send + Sync>),
    /// Connection gone (connect again)
    #[error("the connection is closed")]
    Closed,
    /// The hub sent `hub.stopping`, then the connection ended
    #[error("opi-hub stopped: {0}")]
    HubStopped(HubStopCause),
    /// No answer in time
    ///
    ///   connect: connect bound passed (no connection)
    ///   call:    call bound passed (stays open, effect unknown)
    ///            With the hub start deadline in use it may still have
    ///            started, so check the target
    ///   silence: no frame for read timeout (connection closed)
    #[error("opi-hub did not answer in time")]
    Timeout,
    /// opi-hub rejects this client API version
    #[error("opi-hub speaks {api_version} (oldest client {min_client_api_version})")]
    Incompatible {
        api_version: String,
        min_client_api_version: String,
    },
    /// Key file not safe or not readable, or the hub failed the key
    #[error("{0}")]
    Access(AccessError),
}

/// opi-hub key, identity or pin failure (text without program prefix)
#[derive(Debug, Clone, thiserror::Error)]
pub enum AccessError {
    /// Key file the OS will not open or read
    #[error(
        "cannot read the opi-hub key at {}: {source}. If another OS account started this hub, start your own \
         with `opi hub start`. If the hub runs where this account cannot see its folder, set \
         OPI_HUB_KEY_FILE to the key file's path.",
        path.display()
    )]
    Unreadable {
        path: PathBuf,
        #[source]
        source: Arc<io::Error>,
    },
    /// Key file, discovery file or folder on their path not safe
    #[error(
        "{} is {reason}, so the client will not use it. {}",
        path.display(),
        unsafe_step(*reason)
    )]
    Unsafe { path: PathBuf, reason: UnsafeReason },
    /// Folder or link above the run folder not safe
    #[error(
        "{}, a folder above the opi-hub run folder, {reason}, so the client will not use the run folder{}",
        path.display(),
        parent_step(*reason)
    )]
    UnsafeParent { path: PathBuf, reason: EntryReason },
    /// Token refused on both tries
    #[error(
        "opi-hub at {url} did not accept the key from {}. The key may belong to a different hub, or the \
         hub restarted twice during the call. Run the command again; if it repeats, check OPI_HUB_URL and \
         OPI_HUB_KEY_FILE.",
        path.display()
    )]
    Refused { url: String, path: PathBuf },
    /// Listener failed the key check on both tries
    #[error(
        "the program at {url} could not prove it is opi-hub for the key in {}, so the client sent it nothing. It \
         may be another program on that port, or a hub that has ended. Run `opi hub start`, or check \
         OPI_HUB_URL.",
        path.display()
    )]
    NotTheHub { url: String, path: PathBuf },
    /// Listener took TCP but did not complete a TLS handshake
    #[error(
        "the program at {url} did not complete a secure connection, so the client sent it nothing. It may be an \
         older opi-hub or another program. Run `opi hub stop` and `opi hub start`, or check OPI_HUB_URL."
    )]
    NoSecureConnection {
        url: String,
        #[source]
        source: Arc<io::Error>,
    },
    /// Key file named by path, or a folder on its path, not safe
    #[error(
        "{} is {reason}, so the client will not use it. Copy access.key from the trusted opi-hub host to a private \
         file owned by this account, and set OPI_HUB_KEY_FILE to that file.",
        path.display()
    )]
    NamedUnsafe { path: PathBuf, reason: UnsafeReason },
    /// Key file named by path of another account, never read
    #[error(
        "{} belongs to OS account {owner}, so the client cannot trust the opi-hub identity in it and sent nothing. \
         Verify the hub once: run `opi doctor` where the hub runs, then `opi hub trust --fingerprint \
         <fingerprint>` here. Or copy access.key to a file only this account can read and set \
         OPI_HUB_KEY_FILE to it; a copy must be made again after each hub start.",
        path.display()
    )]
    OtherOwner { path: PathBuf, owner: String },
    /// Token of a key file named by path refused on both tries
    #[error(
        "opi-hub at {url} did not accept the key in {}. The hub issues a new token at each start. \
         Refresh the private copy from the trusted host, or check that the live credential source has \
         published the current file.",
        path.display()
    )]
    NamedRefused { url: String, path: PathBuf },
    /// Listener key differs from the pin this account saved for the file
    #[error(
        "the program at {url} shows opi-hub key {presented}, but this account trusts {saved}, so the client sent it \
         nothing. If the hub identity was changed on purpose, verify it again: run `opi doctor` where \
         the hub runs, then `opi hub trust --fingerprint <fingerprint>` here."
    )]
    SavedPinMismatch {
        url: String,
        path: PathBuf,
        presented: Fingerprint,
        saved: Fingerprint,
    },
    /// Listener key differs from the key the trust call was given
    #[error(
        "the program at {url} shows opi-hub key {presented}, not the key {given} you gave, so the client saved \
         nothing and sent it nothing."
    )]
    TrustMismatch {
        url: String,
        given: Fingerprint,
        presented: Fingerprint,
    },
    /// Saved pins file or its folder cannot be read or written
    #[error(
        "cannot use the saved opi-hub pins at {}: {source}; the client sent nothing.{}",
        path.display(),
        after(*advice)
    )]
    PinStore {
        path: PathBuf,
        /// Step that ends a refusal (without its period)
        advice: Option<&'static str>,
        #[source]
        source: Arc<io::Error>,
    },
    /// Certificate given to the trust call cannot give a key
    #[error(
        "cannot use the certificate at {}: {source}; the client saved nothing.{}",
        path.display(),
        after(*advice)
    )]
    CertUnusable {
        path: PathBuf,
        /// Step that ends a refusal (without its period)
        advice: Option<&'static str>,
        #[source]
        source: Arc<io::Error>,
    },
}

/// Why a file or folder is not safe to trust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsafeReason {
    WritableByOther,
    ReadableByOther,
    Link,
    NotPlainFile,
    /// Another account (its number) owns it
    Owner(u32),
    NoAccessLists,
}

impl fmt::Display for UnsafeReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WritableByOther => formatter.write_str("writable by another account"),
            Self::ReadableByOther => formatter.write_str("readable by another account"),
            Self::Link => formatter.write_str("a link another account could have made"),
            Self::NotPlainFile => formatter.write_str("not a plain file"),
            Self::Owner(owner) => write!(formatter, "owned by {}", owner_name(*owner)),
            Self::NoAccessLists => formatter.write_str("on a drive that keeps no access lists"),
        }
    }
}

// Command that ends every opi-hub of this account
const END_HUBS: &str = if cfg!(windows) {
    "taskkill /F /IM opi-hub.exe"
} else {
    "pkill -u $USER -x opi-hub"
};

// Step for a refused run folder or a file in it
fn unsafe_step(reason: UnsafeReason) -> String {
    match reason {
        UnsafeReason::WritableByOther | UnsafeReason::ReadableByOther => {
            format!("{MAKE_OWNER_ONLY} and run the command again.")
        }
        UnsafeReason::Link => {
            "Remove the link itself (not what it points to); opi-hub makes it again at its next \
             start."
                .to_owned()
        }
        UnsafeReason::NotPlainFile => {
            "Move it out of the run folder; opi-hub writes the file again at its next start."
                .to_owned()
        }
        UnsafeReason::Owner(_) => {
            "If that account started the hub, start your own: set OPI_HUB_DATA_DIR to a folder \
             of yours, then `opi hub start`."
                .to_owned()
        }
        UnsafeReason::NoAccessLists => {
            "Set OPI_HUB_DATA_DIR to a folder on an NTFS drive and start opi-hub again.".to_owned()
        }
    }
}

// End of the text for a refused folder above the run folder
fn parent_step(reason: EntryReason) -> String {
    // Another folder needs the old hub ended, and a stop cannot reach it
    if matches!(reason, EntryReason::Rights(_)) {
        format!(". {CLOSE_PARENT}; then run the command again.")
    } else {
        format!(
            ", and `opi hub stop` cannot reach the hub either. End your opi-hub first, not while a flash runs; this \
             ends every opi-hub you run (`{END_HUBS}`). Then set OPI_HUB_DATA_DIR to a folder of yours and start \
             opi-hub again."
        )
    }
}

// Advice as a sentence after the text, nothing when there is none
fn after(advice: Option<&str>) -> String {
    advice.map_or_else(String::new, |advice| format!(" {advice}."))
}

impl ClientError {
    pub(crate) fn transport(cause: impl Error + Send + Sync + 'static) -> Self {
        Self::Transport(Arc::new(cause))
    }

    /// Method whose result did not read (None for every other error)
    pub fn unreadable_result(&self) -> Option<Method> {
        let Self::Transport(cause) = self else {
            return None;
        };
        let Some(Fault::Result { method, .. }) = cause.downcast_ref::<Fault>() else {
            return None;
        };
        Some(*method)
    }

    /// Whether no hub is there (a refused connect or no discovery file)
    pub fn no_listener(&self) -> bool {
        match self {
            Self::Transport(cause) => {
                if let Some(error) = cause.downcast_ref::<io::Error>() {
                    return error.kind() == io::ErrorKind::ConnectionRefused;
                }
                matches!(
                    cause.downcast_ref::<Fault>(),
                    Some(Fault::Discovery { source, .. }) if source.kind() == io::ErrorKind::NotFound
                )
            }
            Self::Hub { .. }
            | Self::Closed
            | Self::HubStopped(_)
            | Self::Timeout
            | Self::Incompatible { .. }
            | Self::Access(_) => false,
        }
    }
}

/// Action and uncertainty a client reads from opi-hub error data
///
/// `ERRORS.md` rules 3.3 and 3.5 (missing action or flag, unknown action)
pub fn error_reading(data: Option<&RpcErrorData>) -> (ErrorAction, bool) {
    let Some(data) = data else {
        return (ErrorAction::Stop, true);
    };
    match (&data.action, data.target_state_uncertain) {
        (Some(Lenient::Known(action)), Some(uncertain)) => (*action, uncertain),
        (Some(Lenient::Unknown(_)), Some(uncertain)) => (ErrorAction::Stop, uncertain),
        (None, _) | (_, None) => (ErrorAction::Stop, true),
    }
}

/// Refused checks a client offers to accept after a hub refusal
///
/// Only on action confirm, reason `user_file_check_failed` and a
/// non-empty list of known checks, in opi-hub order (`detail` not read)
pub fn accept_failed_checks(data: Option<&RpcErrorData>) -> Option<Vec<UserFileCheck>> {
    if error_reading(data).0 != ErrorAction::Confirm {
        return None;
    }
    let data = data?;
    let reason: MutationRefusal =
        serde_json::from_value(Value::from(data.code.as_deref()?)).ok()?;
    if reason != MutationRefusal::UserFileCheckFailed {
        return None;
    }
    let checks = data
        .checks
        .as_ref()?
        .iter()
        .map(|check| check.known().copied())
        .collect::<Option<Vec<_>>>()?;
    (!checks.is_empty()).then_some(checks)
}

/// Causes found by this crate (carried in Transport)
#[derive(Debug, thiserror::Error)]
pub(crate) enum Fault {
    #[error("opi-hub sent a binary frame; the API is text only")]
    Binary,
    #[error("a frame is not a JSON-RPC response or notification: {0}")]
    Frame(#[source] serde_json::Error),
    #[error("the {} result does not read: {source}", .method.name())]
    Result {
        method: Method,
        source: serde_json::Error,
    },
    #[error("the {} params do not encode: {source}", .method.name())]
    Params {
        method: Method,
        source: serde_json::Error,
    },
    #[error(
        "the {} request is {size} bytes, over the {limit}-byte limit of one message; nothing was sent",
        .method.name()
    )]
    TooLong {
        method: Method,
        size: usize,
        limit: usize,
    },
    #[error("cannot read the discovery file {path}: {source}")]
    Discovery {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("the discovery file {path} does not read: {source}")]
    DiscoveryRecord {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("the opi-hub URL {0} names no host and port")]
    Address(String),
    #[error("cannot read the file to upload: {0}")]
    UploadRead(#[source] std::io::Error),
    #[error(
        "this client has not attached, acquired or forced control, so it knows no connection id"
    )]
    NoControl,
    #[error(
        "inside call_with_events only one mutating call, on its own session, may run, and call_with_events cannot nest"
    )]
    InsideCallWithEvents,
}
