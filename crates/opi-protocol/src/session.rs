//! Session call params and results, notices, id and lag bound

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    AccessWidth, BreakpointKind, DetachResultReason, DetachState, EraseRegion, FlashOutcome,
    FlashRegion, ForceApproval, ImageFormat, Method, MethodBudgets, OwnerKind, ProbeKind,
    RpcErrorData, StopReason, TargetIdentity, WatchAccess,
};

const SESSION_ID_PREFIX: &str = "sess-";
const SESSION_ID_HEX_DIGITS: usize = 32;

/// Opaque process-unique 128-bit session id
///
/// Wire form: `sess-` plus 32 lowercase hex digits (nothing else parses)
///
/// Built from 16 bytes, most significant first:
///
/// ```
/// use opi_protocol::SessionId;
///
/// let mut bytes = [0u8; 16];
/// bytes[15] = 1;
/// let id = SessionId::from_be_bytes(bytes);
/// let wire = "sess-00000000000000000000000000000001";
/// assert_eq!(id.to_string(), wire);
/// assert_eq!(wire.parse::<SessionId>(), Ok(id));
/// ```
///
/// The number is private, so no one builds an id from it:
///
/// ```compile_fail
/// use opi_protocol::SessionId;
///
/// let id = SessionId(5);
/// println!("{id}");
/// ```
///
/// and no one reads it back:
///
/// ```compile_fail
/// use opi_protocol::SessionId;
///
/// let id = SessionId::from_be_bytes([0u8; 16]);
/// let number: u128 = id.0;
/// println!("{number}");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(u128);

impl SessionId {
    /// Id from 16 bytes, most significant first (wire digit order)
    #[must_use]
    pub const fn from_be_bytes(bytes: [u8; 16]) -> Self {
        Self(u128::from_be_bytes(bytes))
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SESSION_ID_PREFIX}{:032x}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidSessionId;

impl fmt::Display for InvalidSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("session id must be sess- followed by 32 lowercase hex digits")
    }
}

impl std::error::Error for InvalidSessionId {}

impl FromStr for SessionId {
    type Err = InvalidSessionId;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digits = text
            .strip_prefix(SESSION_ID_PREFIX)
            .filter(|digits| digits.len() == SESSION_ID_HEX_DIGITS)
            .filter(|digits| {
                digits
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            .ok_or(InvalidSessionId)?;
        u128::from_str_radix(digits, 16)
            .map(SessionId)
            .map_err(|_| InvalidSessionId)
    }
}

impl Serialize for SessionId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Max subscription lag before overflow (events)
pub const OVERFLOW_LAG: u64 = 4096;

/// Max sessions an overflow notice lists (rest fold into one total)
pub const MAX_OVERFLOW_SESSIONS: usize = 16;

/// Closed enum value as read (known, or raw value of unknown one)
///
/// opi-hub only ever writes `Known`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Lenient<T, R = String> {
    Known(T),
    Unknown(R),
}

impl<T, R> From<T> for Lenient<T, R> {
    fn from(value: T) -> Self {
        Self::Known(value)
    }
}

impl<T, R> Lenient<T, R> {
    /// Known value (None for an unknown one)
    pub fn known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unknown(_) => None,
        }
    }
}

/// Stable detached-session code (failed boundary, never backend text)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionDetachedReason {
    ReattachFailed,
    IdentityMismatch,
    CapabilityMismatch,
    /// Replacement worker did not start, or the crash budget is spent
    ///
    /// Each session gets 2 crash rebuilds and the third crash detaches
    WorkerStartFailed,
    /// Recovery open after a worker kill failed (probe may need a replug)
    ProbeNeedsReplug,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Detached,
    Running,
    Halted,
    Recovering,
    LockedUp,
    /// Core state not read yet (`unknown` on the wire)
    ///
    /// An older build reads it as [`Self::Unknown`]
    #[serde(rename = "unknown")]
    NotRead,
    /// Value unknown to this build (newer hub may send, opi-hub never writes)
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlRole {
    Controller,
    /// Value unknown to this build (newer hub may send, opi-hub never writes)
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationPhase {
    Issued,
    Result,
    Cancelled,
    /// Command refused for want of key (draws no operation id)
    Refused,
    /// Value unknown to this build (newer hub may send, opi-hub never writes)
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetachOutcome {
    ReleasedRunning,
    ReleasedHalted,
    ReleasedLockedUp,
    ReleasedUnknown,
    /// Value unknown to this build (newer hub may send, opi-hub never writes)
    #[serde(untagged)]
    Unknown(String),
}

/// Session state (`session.status`, `session.list`, session notices)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatus {
    pub session_id: SessionId,
    pub run_state: RunState,
    pub controller: Option<ControlOwner>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observers: Option<u64>,
    pub target: Option<TargetIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<SessionProbe>,
    pub target_epoch: u64,
    pub stop_reason: Option<Lenient<StopReason>>,
    /// Watchpoint that stopped the core, when the chip said which matched
    ///
    /// Absent from older hub and with any other stop reason
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchpoint_address: Option<u64>,
    pub detached_reason: Option<Lenient<SessionDetachedReason>>,
    /// Session GDB door `127.0.0.1:<port>` (null while none)
    ///
    /// Absent from older hub (reads as null)
    #[serde(default)]
    pub gdb_address: Option<String>,
    /// GDB door on system-chosen port instead of probe fixed port
    ///
    /// Causes: no or shared serial, full range, port held by own account
    /// or a door asked on any port
    /// Absent from older hub (reads as false)
    #[serde(default)]
    pub gdb_port_fallback: bool,
    /// GDB door withheld for a fixed port another account holds
    ///
    /// Absent while a door is open or none was asked for
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdb_door_withheld: Option<GdbDoorWithheld>,
    /// When an uncertain flash marked the session (opi-hub Unix ms)
    ///
    /// Absent from older hub and after a `verified` program (reads as null)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_uncertain_since_ms: Option<u64>,
    /// Longest silent flash step in ms the worker reported at attach
    ///
    /// Absent from older hub and when none was reported, reads as null
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_step_ms: Option<u32>,
    /// Longest silent time of a chip erase in ms the worker reported
    ///
    /// Absent from older hub and when none was reported, reads as null
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chip_erase_step_ms: Option<u32>,
    /// Regions `flash.erase` with `erase_all` erases (its token names them)
    ///
    /// Empty from older hub and when none was reported
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub erase_all_regions: Vec<EraseRegion>,
    /// The target has a debug erase sequence (probe-rs `erase_all` runs it)
    ///
    /// It may clear more than `erase_all_regions`, absent when false
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub erase_sequence: bool,
    /// Probe clock in kHz the driver reported at attach
    ///
    /// Absent when the driver reported none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_khz: Option<u32>,
    /// Call budgets of this session (present when its probe clock is known)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_budgets: Option<MethodBudgets>,
}

/// Withheld GDB door (fixed port and its holder)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GdbDoorWithheld {
    pub port: u16,
    /// Holder OS account (null when the hub could not name it)
    pub holder: Option<String>,
}

/// Session probe members the hub writes
///
/// Contract `SessionProbe`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionProbe {
    pub selector: String,
    pub serial: Option<String>,
    pub kind: ProbeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlOwner {
    pub role: ControlRole,
    pub connection_id: u64,
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<Lenient<OwnerKind>>,
}

/// Operation issuer (connection, given label, how it reaches opi-hub)
///
/// Older hub writes no kind
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationOrigin {
    pub connection_id: u64,
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<Lenient<OwnerKind>>,
}

/// Operation a `session.operation` event names
///
/// `operation_id` null exactly when phase is `refused`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationEventRef {
    pub operation_id: Option<u64>,
    pub kind: Lenient<Method>,
}

/// Command the worker runs at a `session.force_control` seize
///
/// Same id and method name as its `session.operation` events
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InFlightOperation {
    pub operation_id: u64,
    pub kind: Lenient<Method>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<OperationOrigin>,
}

/// `session.force_control` result (new controller, any running command)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionForceControlResult {
    #[serde(flatten)]
    pub owner: ControlOwner,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_flight: Option<InFlightOperation>,
}

/// `session.capabilities` result (what session can execute)
///
/// Contract fixes the booleans (hence the allow)
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub debug: bool,
    pub flash: bool,
    pub hardware_breakpoints: bool,
    pub software_breakpoints: bool,
    pub watchpoints: bool,
    pub trace: bool,
    pub swd: bool,
    pub jtag: bool,
    pub attach_under_reset: bool,
    /// None when probe-rs could not read the count (as `watchpoint_count`)
    pub hardware_breakpoint_count: Option<u64>,
    pub watchpoint_count: Option<u64>,
    pub max_memory_block_bytes: u64,
}

/// One session in a subscribe snapshot
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEntry {
    pub status: SessionStatus,
    pub capabilities: Capabilities,
}

/// `session.subscribe` result
///
/// Every session now, and `event_seq` the following events start from
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub generated_at_ms: u64,
    pub sessions: Vec<SessionEntry>,
    pub event_seq: u64,
}

/// `session.list` result
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionListResult {
    pub sessions: Vec<SessionStatus>,
}

/// `session.attach` result
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAttachResult {
    pub operation_id: u64,
    pub status: SessionStatus,
}

/// `session.detach` result
///
/// One struct for the four contract variants (same members)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDetachResult {
    pub ok: bool,
    pub operation_id: u64,
    pub initial_state: Lenient<DetachState>,
    pub resulting_state: Lenient<DetachState>,
    pub outcome: DetachOutcome,
    /// Only a `released_running` result may lack it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Lenient<DetachResultReason>>,
    pub target_state_uncertain: bool,
}

/// `session.release_control` result
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReleaseControlResult {
    pub released: bool,
}

/// Mutating session call params
///
/// `session.detach`, `session.acquire_control`, `session.release_control`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// Session read params (`session.status`, `session.capabilities`)
///
/// No `client_id`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReadParams {
    pub session_id: SessionId,
}

/// `gdb.info` params
///
/// `gdb_client_id` names next GDB to enter (display only)
/// Written only when set, read from absent or null
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GdbInfoParams {
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdb_client_id: Option<String>,
    /// Open a door on a system port in place of a withheld one
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any_port: bool,
}

/// `gdb.info` result (door open, and while open the address for GDB)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GdbInfoResult {
    pub enabled: bool,
    #[serde(default)]
    pub connection_string: Option<String>,
}

/// `session.force_control` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionForceControlParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub approval: ForceApproval,
    pub reason: String,
}

/// `session.state_changed` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStateChangedParams {
    pub event_seq: u64,
    /// opi-hub wall clock at event store (Unix ms, display only)
    ///
    /// Older hub writes none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_ms: Option<u64>,
    pub session_id: SessionId,
    pub status: SessionStatus,
}

/// How session key changed hands (in `session.control_changed`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlHow {
    /// Attach with hold, or acquire on free session
    Acquire,
    Release,
    Force,
    /// Controller connection closed
    Disconnect,
    /// opi-hub ended session commands on recovery
    ///
    /// Following `session.target_recovered` event names the cause
    Loss,
}

/// `session.control_changed` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionControlChangedParams {
    pub event_seq: u64,
    /// opi-hub wall clock at event store (Unix ms, display only)
    ///
    /// Older hub writes none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_ms: Option<u64>,
    pub session_id: SessionId,
    pub from: Option<ControlOwner>,
    pub to: Option<ControlOwner>,
    /// Force reason on a force (null on every other change)
    ///
    /// Absent from older hub (reads as null)
    #[serde(default)]
    pub reason: Option<String>,
    /// How key changed (opi-hub always sends it)
    ///
    /// Older hub sends none
    /// Word unknown to this build reads as unknown
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how: Option<Lenient<ControlHow>>,
}

/// `session.operation` params
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionOperationParams {
    pub event_seq: u64,
    /// opi-hub wall clock at event store (Unix ms, display only)
    ///
    /// Older hub writes none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_ms: Option<u64>,
    pub session_id: SessionId,
    pub operation: OperationEventRef,
    pub phase: OperationPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<OperationOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcErrorData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<OperationSummary>,
    /// Whole ms from issue to this event (`result`, safe-point `cancelled`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// JSON-RPC code of the reply the error belongs to (with error only)
    ///
    /// opi-hub error classification, not a CLI exit code
    ///
    /// Older hub sends none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<i32>,
}

/// Max memory value bytes shown in operation summary `data`
///
/// Larger read or write shows its length only
pub const OPERATION_VALUE_BYTES: usize = 16;

/// Operation summary (command on `issued`, worker answer on `result`)
///
/// Carried by `session.operation`
/// Every member optional, left out when absent
/// Later hub may add members
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationSummary {
    /// Decoded image length (`flash.program`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_bytes: Option<u64>,
    /// Of a raw image only
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<Lenient<ImageFormat>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<Lenient<FlashRegion>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    /// Access width, when client named one
    ///
    /// For `debug.read_memory` and `debug.write_memory`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_width: Option<Lenient<AccessWidth, u64>>,
    /// At most `OPERATION_VALUE_BYTES` (base64 on wire)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_base64"
    )]
    pub data: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Lenient<FlashOutcome>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_written: Option<u64>,
    /// Register name (`debug.read_register`, `debug.write_register`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<String>,
    /// Register write value, or read value when worker had one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breakpoint_kind: Option<Lenient<BreakpointKind>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<Lenient<WatchAccess>>,
    /// Core stop reason, when command answer says
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<Lenient<StopReason>>,
    /// Watchpoint that stopped the core, when the chip said which matched
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchpoint_address: Option<u64>,
}

// Optional bytes on wire (base64 string when present)
pub(crate) mod optional_base64 {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use serde::{Deserialize, Deserializer, Serializer};

    #[expect(
        clippy::ref_option,
        reason = "serde's `with` passes the member as it is"
    )]
    pub(crate) fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => serializer.serialize_str(&BASE64.encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let text = String::deserialize(deserializer)?;
        BASE64
            .decode(text)
            .map(Some)
            .map_err(serde::de::Error::custom)
    }
}

/// `session.target_recovered` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTargetRecoveredParams {
    pub event_seq: u64,
    /// opi-hub wall clock at event store (Unix ms, display only)
    ///
    /// Older hub writes none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_ms: Option<u64>,
    pub session_id: SessionId,
    pub target_epoch: u64,
    pub reason: String,
}

/// `session.subscription_overflowed` params
///
/// Subscription ended, and what it lost
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSubscriptionOverflowedParams {
    pub lost: LostEvents,
    pub sessions: Vec<MissedInSession>,
    pub other_sessions: MissedEvents,
}

/// Lost hub-wide `event_seq` range (inclusive)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostEvents {
    pub first_event_seq: u64,
    pub last_event_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissedInSession {
    pub session_id: SessionId,
    pub halts: HaltCounts,
    pub recoveries: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissedEvents {
    pub halts: HaltCounts,
    pub recoveries: u64,
}

/// Missed halts by stop reason
///
/// One member per `StopReason` value, left out when not seen
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltCounts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_halt: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breakpoint: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchpoint: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semihosting_exit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown: Option<u64>,
}
