//! opi-hub status and stop results, discovery record, liveness

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{FlashLastProgress, SessionId};

/// `hub.status` result
///
/// Logging present when opi-hub writes a managed log file
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HubStatusResult {
    pub api_version: String,
    pub hub_version: String,
    pub pid: u64,
    pub uptime_ms: u64,
    /// Wss URL (for example `wss://127.0.0.1:8391`)
    pub endpoint: String,
    /// Absolute discovery file path
    pub discovery_path: String,
    /// Absolute opi-hub and worker log directory
    pub log_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logging: Option<LogHealth>,
}

/// `hub.stop` params
///
/// Force aborts flashes past their safe point (holder or operator only)
/// Operator token read and sent only with force
/// Plain stop encodes as null, no params sent (older hub takes it)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HubStopParams {
    pub force: bool,
    pub operator_token: Option<String>,
}

// Null reads back as a plain stop
impl<'de> Deserialize<'de> for HubStopParams {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Sent {
            #[serde(default)]
            force: bool,
            #[serde(default)]
            operator_token: Option<String>,
        }
        let sent = Option::<Sent>::deserialize(deserializer)?;
        Ok(sent.map_or_else(Self::default, |sent| Self {
            force: sent.force,
            operator_token: sent.operator_token,
        }))
    }
}

impl Serialize for HubStopParams {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        if !self.force {
            return serializer.serialize_none();
        }
        let token = self.operator_token.as_ref();
        let mut params =
            serializer.serialize_struct("HubStopParams", 1 + usize::from(token.is_some()))?;
        params.serialize_field("force", &self.force)?;
        if let Some(token) = token {
            params.serialize_field("operator_token", token)?;
        }
        params.end()
    }
}

/// `hub.stop` result (sessions open at accept, stop closes each)
///
/// `cutting` only on a forced call: flashes past their safe point
/// at the decision, aborted unless they end first
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubStopResult {
    pub sessions: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutting: Option<Vec<CutFlash>>,
}

/// Flash a forced stop will abort unless it ends first
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutFlash {
    pub session_id: SessionId,
    pub probe: CutProbe,
    /// probe-rs target name, when the session has one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_progress: Option<FlashLastProgress>,
}

/// Probe of a cut flash (serial when the probe has one)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutProbe {
    pub selector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
}

/// Why a hub stop hit a session: forced or not, who, by what right
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubStopCause {
    pub forced: bool,
    pub caller: StopCaller,
    pub authority: StopAuthority,
}

/// Who asked for a hub stop
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StopCaller {
    /// A `hub.stop` call
    Connection {
        connection_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
    },
    /// Ctrl-C or a direct stop
    Signal,
}

/// Right a stop was decided with
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopAuthority {
    /// Sent the operator token of the hub
    Operator,
    /// Holds control of every started flash
    Holder,
    None,
}

/// "forced=<bool> by <caller> authority=<authority>"
///
/// Caller: "connection <id> (<client id or ->)" or "signal"
/// Shared by audit line, GDB notice and client error
impl std::fmt::Display for HubStopCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "forced={} by ", self.forced)?;
        match &self.caller {
            StopCaller::Connection {
                connection_id,
                client_id,
            } => write!(
                f,
                "connection {connection_id} ({})",
                client_id.as_deref().unwrap_or("-")
            )?,
            StopCaller::Signal => f.write_str("signal")?,
        }
        let authority = match self.authority {
            StopAuthority::Operator => "operator",
            StopAuthority::Holder => "holder",
            StopAuthority::None => "none",
        };
        write!(f, " authority={authority}")
    }
}

/// `hub.stopping` params: why the hub stops and the sessions it closes
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubStoppingParams {
    pub stop: HubStopCause,
    /// Sessions open at the commit (each then closes)
    pub sessions: Vec<SessionId>,
}

/// Why a forced `hub.stop` was decided as an unforced one
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForceRefusal {
    /// Caller does not hold control of every started flash
    NotHolder,
}

/// Health of managed hub log files
///
/// `Unknown` keeps whole a state this build does not know
/// or a known one with unreadable members (ok without stopped sinks)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LogHealth {
    Ok {
        stopped_sinks: Vec<StoppedSink>,
    },
    Degraded {
        stopped_sinks: Vec<StoppedSink>,
    },
    #[serde(untagged)]
    Unknown(Value),
}

/// Managed log file sink that stopped, and why
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoppedSink {
    pub sink: LogSink,
    pub reason: SinkStopReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSink {
    Hub,
    Session,
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkStopReason {
    RotationFailed,
    DeletionFailed,
    #[serde(untagged)]
    Unknown(String),
}

/// opi-hub run directory file holding the discovery record
pub const DISCOVERY_FILE: &str = "endpoint.json";

/// opi-hub run directory file holding the operator token (owner only)
pub const OPERATOR_TOKEN_FILE: &str = "operator.token";

/// opi-hub run directory file holding the owner token and hub certificate
pub const ACCESS_KEY_FILE: &str = "access.key";

/// Owner token and opi-hub certificate a hub writes for its clients
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessKeyRecord {
    pub token: String,
    /// opi-hub certificate PEM (the key clients pin)
    pub cert: String,
}

// Debug output hides the token
impl fmt::Debug for AccessKeyRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccessKeyRecord")
            .field("token", &"hidden")
            .field("cert", &self.cert)
            .finish()
    }
}

/// opi-hub state folder file recording flashes a forced stop cut
pub const FLASH_UNCERTAIN_FILE: &str = "flash-uncertain.json";

/// What a running hub publishes for clients to find it
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryRecord {
    pub pid: u32,
    /// Wss URL (same string `hub.status` returns)
    pub endpoint: String,
    pub api_version: String,
    /// Unix time in ms
    pub started_at_ms: u64,
}

/// Max requests waiting per connection behind the one hub handles
///
/// opi-hub drops a connection sending more (unanswered)
pub const PENDING_REQUEST_LIMIT: usize = 64;

/// opi-hub ping timing and wait to hear from a connection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Liveness {
    /// Ping interval (idle connection or one whose own command runs)
    pub ping_interval: std::time::Duration,
    /// Max time with no frame of any kind before close
    ///
    /// Clock also runs while a send to the connection waits
    pub read_timeout: std::time::Duration,
    /// Close frame wait before socket drop
    pub close_bound: std::time::Duration,
}

impl Liveness {
    /// Four pings per read timeout
    ///
    /// Provisional and not measured (stalled client soak settles it)
    pub const DEFAULT: Self = Self {
        ping_interval: std::time::Duration::from_secs(15),
        read_timeout: std::time::Duration::from_mins(1),
        close_bound: std::time::Duration::from_secs(2),
    };
}
