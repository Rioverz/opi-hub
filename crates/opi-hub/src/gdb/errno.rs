//! GDB error numbers (one of three, never `E00` or catch-all `E79`)

use gdbstub::target::TargetError;
use opi_protocol::RpcError;
use serde_json::Value;

use crate::sessions::{BreakpointRefusal, WatchpointRefusal};

/// Request outside packet matrix limits
pub(super) const EINVAL: u8 = 22;
/// Session operation refused or failed
pub(super) const EIO: u8 = 5;
// No free breakpoint or watchpoint comparator
const ENOSPC: u8 = 28;

// RPC InvalidParams code (copy until both sides use ErrorCode)
const INVALID_PARAMS: i32 = -32602;

// Errno for a session error reply
fn errno(error: &RpcError) -> u8 {
    let data = || error.data.clone().unwrap_or(Value::Null);
    let breakpoints_exhausted = match serde_json::from_value::<BreakpointRefusal>(data()) {
        Ok(BreakpointRefusal::BreakpointUnitsExhausted { .. }) => true,
        Ok(BreakpointRefusal::BreakpointNotSet) | Err(_) => false,
    };
    let watchpoints_exhausted = match serde_json::from_value::<WatchpointRefusal>(data()) {
        Ok(WatchpointRefusal::WatchpointUnitsExhausted { .. }) => true,
        Ok(WatchpointRefusal::WatchpointNotSet) | Err(_) => false,
    };
    if error.code == INVALID_PARAMS {
        EINVAL
    } else if breakpoints_exhausted || watchpoints_exhausted {
        ENOSPC
    } else {
        EIO
    }
}

/// `error` as gdbstub target error
pub(super) fn refused<E>(error: &RpcError) -> TargetError<E> {
    TargetError::Errno(errno(error))
}
