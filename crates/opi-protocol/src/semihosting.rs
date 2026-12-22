//! Semihosting console types

use serde::{Deserialize, Serialize};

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
