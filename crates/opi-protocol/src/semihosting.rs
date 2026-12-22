//! Semihosting console types and `semihosting.read`

use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

use crate::{Lenient, RttFrom, RttReadLimit, RttStopped, RttWaitMs, SessionId};

/// Console stream a firmware wrote to
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemihostingStream {
    Stdout,
    Stderr,
}

/// Exit a firmware asked for (`SYS_EXIT` or `SYS_EXIT_EXTENDED`)
///
/// Failure fields as probe-rs reports them, none on success
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemihostingExit {
    pub success: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subcode: Option<u32>,
}

/// `semihosting.read` params (bounds as `rtt.read`)
///
/// opi-hub checks `idle_ms` against `wait_ms` and `from` against ring
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemihostingReadParams {
    pub session_id: SessionId,
    pub from: RttFrom,
    pub max_bytes: RttReadLimit,
    #[serde(default)]
    pub wait_ms: RttWaitMs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_ms: Option<NonZeroU32>,
}

/// `semihosting.read` result (text of one stream)
///
/// `stopped` epoch means the next text is of the other stream
/// `unsupported` and `exit` are the session totals at the reply
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemihostingText {
    pub text: String,
    pub stream: Lenient<SemihostingStream>,
    pub next: u64,
    pub lost: u64,
    pub unsupported: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<SemihostingExit>,
    pub stopped: Lenient<RttStopped>,
}
