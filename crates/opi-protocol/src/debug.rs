//! Debug call params and results

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{BreakpointKind, MAX_IPC_LINE_BYTES, SessionId, UploadId, WatchAccess};

/// Access width of memory read or write (8, 16 or 32 bits)
///
/// Integer on the wire
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub enum AccessWidth {
    Bits8,
    Bits16,
    Bits32,
}

impl AccessWidth {
    /// Bytes per access (1, 2 or 4)
    pub fn bytes(self) -> u64 {
        self.bits() / 8
    }

    /// Wire integer (8, 16 or 32)
    pub fn bits(self) -> u64 {
        match self {
            Self::Bits8 => 8,
            Self::Bits16 => 16,
            Self::Bits32 => 32,
        }
    }
}

impl From<AccessWidth> for u64 {
    fn from(width: AccessWidth) -> Self {
        width.bits()
    }
}

impl TryFrom<u64> for AccessWidth {
    type Error = UnknownAccessWidth;

    fn try_from(bits: u64) -> Result<Self, Self::Error> {
        match bits {
            8 => Ok(Self::Bits8),
            16 => Ok(Self::Bits16),
            32 => Ok(Self::Bits32),
            other => Err(UnknownAccessWidth(other)),
        }
    }
}

/// Width other than 8, 16 or 32
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownAccessWidth(pub u64);

impl fmt::Display for UnknownAccessWidth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "access width {} is not 8, 16 or 32", self.0)
    }
}

impl std::error::Error for UnknownAccessWidth {}

/// `debug.halt` and `debug.reset_halt` params
///
/// Timeout sent as given (absent means opi-hub default wait)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugHaltParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u32>,
}

/// `debug.read_register` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugReadRegisterParams {
    pub session_id: SessionId,
    pub name: String,
}

/// `debug.write_register` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugWriteRegisterParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub name: String,
    pub value: u64,
}

/// `debug.read_memory` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugReadMemoryParams {
    pub session_id: SessionId,
    pub address: u64,
    pub length: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_width: Option<AccessWidth>,
}

/// `debug.write_memory` params (data base64 on the wire)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugWriteMemoryParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub address: u64,
    #[serde(with = "crate::ipc::base64_bytes")]
    pub data: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_width: Option<AccessWidth>,
}

/// `debug.set_breakpoint` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugSetBreakpointParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub address: u64,
    pub kind: BreakpointKind,
}

/// `debug.set_watchpoint` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugSetWatchpointParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub address: u64,
    /// Bytes watched (absent reads as 4, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u32>,
    pub access: WatchAccess,
}

/// `debug.clear_breakpoint` and `debug.clear_watchpoint` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugAddressParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub address: u64,
}

/// Mutating target operation result (ok always true on the wire)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub ok: bool,
    pub operation_id: u64,
}

/// One register
///
/// opi-hub writes value as u64 (contract says integer)
/// Available reads true when absent (contract default)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterValue {
    pub name: String,
    pub value: u64,
    #[serde(default = "available")]
    pub available: bool,
}

fn available() -> bool {
    true
}

/// `debug.list_registers` result
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugListRegistersResult {
    pub registers: Vec<RegisterValue>,
}

/// `debug.load_debug_info` params (ELF base64 on the wire)
///
/// Exactly one of `elf` and `upload` (opi-hub refuses both or none)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugLoadDebugInfoParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::session::optional_base64"
    )]
    pub elf: Option<Vec<u8>>,
    /// Upload of this connection that holds the ELF
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<UploadId>,
}

/// `debug.load_debug_info` result (length of ELF file worker read)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugLoadDebugInfoResult {
    pub elf_bytes: u64,
}

/// Frames `debug.stack_trace` walks when the call names no `max_frames`
pub const DEFAULT_STACK_FRAMES: u32 = 64;

/// Largest `max_frames` a `debug.stack_trace` call may name
pub const MAX_STACK_FRAMES: u32 = 256;

/// Longest function or file text in a frame, cut with the marker above
pub const MAX_STACK_TEXT_BYTES: usize = 1024;

/// Most bytes of an encoded stack trace reply, keeps its IPC line in cap
pub const STACK_REPLY_BUDGET_BYTES: usize = MAX_IPC_LINE_BYTES / 2;

/// `debug.stack_trace` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugStackTraceParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// 1 to [`MAX_STACK_FRAMES`], absent is [`DEFAULT_STACK_FRAMES`]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_frames: Option<u32>,
}

/// `debug.stack_trace` result, frame 0 the current pc, then each caller
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugStackTraceResult {
    pub frames: Vec<StackFrameInfo>,
    /// The walk reached `max_frames` or the reply budget dropped frames
    pub truncated: bool,
}

/// One call stack frame (absent members not written)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackFrameInfo {
    pub function: String,
    pub pc: u64,
    /// Inlined into the frame after it
    pub inlined: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<FrameLocation>,
}

/// Source place of a frame (absent members not written)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameLocation {
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u64>,
}

/// `debug.read_memory` result (data base64 on the wire)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryBlock {
    pub address: u64,
    #[serde(with = "crate::ipc::base64_bytes")]
    pub data: Vec<u8>,
    #[serde(default)]
    pub truncated: bool,
}
