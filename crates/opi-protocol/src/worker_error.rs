use serde::{Deserialize, Serialize};

/// Why a worker command failed (closed list)
///
/// Every code in an `error`, `write_fault` or `read_fault` reply
/// Wire name is the `snake_case` variant name, other codes fail to parse
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerErrorCode {
    AccessFault,
    AlreadyAttached,
    AmbiguousMainFlash,
    BreakpointCleanupFailed,
    CoreNotHalted,
    CoreStateUnknown,
    FlashEraseFailed,
    FlashFailed,
    FlashGateRejected,
    ImageStagingFailed,
    InvalidDebugInfo,
    InvalidImageEncoding,
    InvalidWorkerState,
    NoDebugInfo,
    NotAttached,
    /// Another program holds the probe (worker IPC only)
    ///
    /// opi-hub answers it as its own `busy_device`, never sent to clients
    ProbeBusy,
    ProbeDisconnected,
    ProbeFailed,
    ProbeOpenFailed,
    ProbeSelectionRequired,
    ReadFailed,
    RttAmbiguous,
    RttChannelMissing,
    RttCorrupted,
    RttNotAttached,
    RttNotFound,
    TargetAttachFailed,
    TargetLocked,
    TargetLost,
    /// probe-rs's auto selection named no single target (worker IPC only)
    ///
    /// opi-hub answers it as its own `not_detected`, never sent to clients
    TargetNotDetected,
    TargetOperationFailed,
    TransportMismatch,
    TransportSelectFailed,
    TransportUnknown,
    UnsupportedAccessWidth,
    UnsupportedFlashRegion,
    UnsupportedOperation,
    UnsupportedSpeed,
    WatchpointCleanupFailed,
    /// Length, address or kind the units refuse, before any write
    WatchpointRefused,
    WatchpointUnitsExhausted,
}

impl WorkerErrorCode {
    /// Every code in wire-name order (schema list and tests iterate it)
    pub const ALL: [WorkerErrorCode; 41] = [
        Self::AccessFault,
        Self::AlreadyAttached,
        Self::AmbiguousMainFlash,
        Self::BreakpointCleanupFailed,
        Self::CoreNotHalted,
        Self::CoreStateUnknown,
        Self::FlashEraseFailed,
        Self::FlashFailed,
        Self::FlashGateRejected,
        Self::ImageStagingFailed,
        Self::InvalidDebugInfo,
        Self::InvalidImageEncoding,
        Self::InvalidWorkerState,
        Self::NoDebugInfo,
        Self::NotAttached,
        Self::ProbeBusy,
        Self::ProbeDisconnected,
        Self::ProbeFailed,
        Self::ProbeOpenFailed,
        Self::ProbeSelectionRequired,
        Self::ReadFailed,
        Self::RttAmbiguous,
        Self::RttChannelMissing,
        Self::RttCorrupted,
        Self::RttNotAttached,
        Self::RttNotFound,
        Self::TargetAttachFailed,
        Self::TargetLocked,
        Self::TargetLost,
        Self::TargetNotDetected,
        Self::TargetOperationFailed,
        Self::TransportMismatch,
        Self::TransportSelectFailed,
        Self::TransportUnknown,
        Self::UnsupportedAccessWidth,
        Self::UnsupportedFlashRegion,
        Self::UnsupportedOperation,
        Self::UnsupportedSpeed,
        Self::WatchpointCleanupFailed,
        Self::WatchpointRefused,
        Self::WatchpointUnitsExhausted,
    ];

    /// Wire name as serde writes it (RPC `data.code`, opi-hub reason strings)
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AccessFault => "access_fault",
            Self::AlreadyAttached => "already_attached",
            Self::AmbiguousMainFlash => "ambiguous_main_flash",
            Self::BreakpointCleanupFailed => "breakpoint_cleanup_failed",
            Self::CoreNotHalted => "core_not_halted",
            Self::CoreStateUnknown => "core_state_unknown",
            Self::FlashEraseFailed => "flash_erase_failed",
            Self::FlashFailed => "flash_failed",
            Self::FlashGateRejected => "flash_gate_rejected",
            Self::ImageStagingFailed => "image_staging_failed",
            Self::InvalidDebugInfo => "invalid_debug_info",
            Self::InvalidImageEncoding => "invalid_image_encoding",
            Self::InvalidWorkerState => "invalid_worker_state",
            Self::NoDebugInfo => "no_debug_info",
            Self::NotAttached => "not_attached",
            Self::ProbeBusy => "probe_busy",
            Self::ProbeDisconnected => "probe_disconnected",
            Self::ProbeFailed => "probe_failed",
            Self::ProbeOpenFailed => "probe_open_failed",
            Self::ProbeSelectionRequired => "probe_selection_required",
            Self::ReadFailed => "read_failed",
            Self::RttAmbiguous => "rtt_ambiguous",
            Self::RttChannelMissing => "rtt_channel_missing",
            Self::RttCorrupted => "rtt_corrupted",
            Self::RttNotAttached => "rtt_not_attached",
            Self::RttNotFound => "rtt_not_found",
            Self::TargetAttachFailed => "target_attach_failed",
            Self::TargetLocked => "target_locked",
            Self::TargetLost => "target_lost",
            Self::TargetNotDetected => "target_not_detected",
            Self::TargetOperationFailed => "target_operation_failed",
            Self::TransportMismatch => "transport_mismatch",
            Self::TransportSelectFailed => "transport_select_failed",
            Self::TransportUnknown => "transport_unknown",
            Self::UnsupportedAccessWidth => "unsupported_access_width",
            Self::UnsupportedFlashRegion => "unsupported_flash_region",
            Self::UnsupportedOperation => "unsupported_operation",
            Self::UnsupportedSpeed => "unsupported_speed",
            Self::WatchpointCleanupFailed => "watchpoint_cleanup_failed",
            Self::WatchpointRefused => "watchpoint_refused",
            Self::WatchpointUnitsExhausted => "watchpoint_units_exhausted",
        }
    }
}

/// Whether worker knows target state after a failure
///
/// Bool `target_state_uncertain` on the wire, true means Uncertain
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "bool", into = "bool")]
pub enum TargetStateKnowledge {
    Known,
    Uncertain,
}

impl TargetStateKnowledge {
    pub fn is_uncertain(self) -> bool {
        self == Self::Uncertain
    }
}

impl From<bool> for TargetStateKnowledge {
    fn from(uncertain: bool) -> Self {
        if uncertain {
            Self::Uncertain
        } else {
            Self::Known
        }
    }
}

impl From<TargetStateKnowledge> for bool {
    fn from(knowledge: TargetStateKnowledge) -> Self {
        knowledge.is_uncertain()
    }
}
