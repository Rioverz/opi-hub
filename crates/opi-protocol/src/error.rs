//! opi-hub error answers (contract codes as one enum, typed error data)

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    ControlHold, ControlOwner, FlashOutcome, FlashProgressStage, Lenient, WorkerErrorCode,
};

/// JSON-RPC error code the contract names
///
/// Code unknown to this build reads as Unknown
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    ParseError,
    InvalidRequest,
    MethodNotFound,
    InvalidParams,
    InternalError,
    TransportLoss,
    NoController,
    InvalidState,
    UnknownTarget,
    ProtocolMismatch,
    DetectionFailed,
    CommandOutcomeUnknown,
    TargetRecovering,
    TargetRecoveryFailed,
    FlashGateRejected,
    CapabilityUnavailable,
    OperationCancelled,
    OperationTimeout,
    QueueFull,
    WorkerCrashed,
    OriginRejected,
    FlashResetFailed,
    TargetLocked,
    AccessFault,
    DebugUnitsExhausted,
    /// Reserved for an access policy, not sent by a 1.0 opi-hub
    Forbidden,
    Unknown(i32),
}

impl ErrorCode {
    /// Contract codes in contract order (a client test reads them all)
    pub const ALL: [Self; 26] = [
        Self::ParseError,
        Self::InvalidRequest,
        Self::MethodNotFound,
        Self::InvalidParams,
        Self::InternalError,
        Self::TransportLoss,
        Self::NoController,
        Self::InvalidState,
        Self::UnknownTarget,
        Self::ProtocolMismatch,
        Self::DetectionFailed,
        Self::CommandOutcomeUnknown,
        Self::TargetRecovering,
        Self::TargetRecoveryFailed,
        Self::FlashGateRejected,
        Self::CapabilityUnavailable,
        Self::OperationCancelled,
        Self::OperationTimeout,
        Self::QueueFull,
        Self::WorkerCrashed,
        Self::OriginRejected,
        Self::FlashResetFailed,
        Self::TargetLocked,
        Self::AccessFault,
        Self::DebugUnitsExhausted,
        Self::Forbidden,
    ];

    /// Number on the wire
    pub const fn code(self) -> i32 {
        match self {
            Self::ParseError => -32700,
            Self::InvalidRequest => -32600,
            Self::MethodNotFound => -32601,
            Self::InvalidParams => -32602,
            Self::InternalError => -32603,
            Self::TransportLoss => -32010,
            Self::NoController => -32011,
            Self::InvalidState => -32012,
            Self::UnknownTarget => -32013,
            Self::ProtocolMismatch => -32014,
            Self::DetectionFailed => -32015,
            Self::CommandOutcomeUnknown => -32016,
            Self::TargetRecovering => -32017,
            Self::TargetRecoveryFailed => -32018,
            Self::FlashGateRejected => -32019,
            Self::CapabilityUnavailable => -32021,
            Self::OperationCancelled => -32022,
            Self::OperationTimeout => -32023,
            Self::QueueFull => -32024,
            Self::WorkerCrashed => -32025,
            Self::OriginRejected => -32027,
            Self::FlashResetFailed => -32028,
            Self::TargetLocked => -32029,
            Self::AccessFault => -32030,
            Self::DebugUnitsExhausted => -32031,
            Self::Forbidden => -32032,
            Self::Unknown(code) => code,
        }
    }
}

impl From<i32> for ErrorCode {
    fn from(code: i32) -> Self {
        Self::ALL
            .into_iter()
            .find(|known| known.code() == code)
            .unwrap_or(Self::Unknown(code))
    }
}

/// Next safe step after an error (closed, unknown word reads as Stop)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorAction {
    Retry,
    RetryLater,
    CheckTarget,
    AcquireControl,
    Reattach,
    ReplugProbe,
    FixRequest,
    FixSetup,
    Confirm,
    Stop,
}

/// Where a failure was proven to start (absent means unknown)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorOrigin {
    Request,
    Hub,
    Worker,
    ProbeRs,
    Probe,
    Target,
}

/// How a reason row sets `target_state_uncertain`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UncertaintyRule {
    False,
    True,
    /// The hub sets it per call from what it knows
    ByKnowledge,
}

/// Typed input that splits one reason into two rows
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReasonCondition {
    NotStarted,
    MayHaveStarted,
    BeforeCommand,
    NoBytesWritten,
    BytesWritten,
    ChangesTarget,
    DoesNotChangeTarget,
}

impl ReasonCondition {
    /// Contract word
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::MayHaveStarted => "may_have_started",
            Self::BeforeCommand => "before_command",
            Self::NoBytesWritten => "no_bytes_written",
            Self::BytesWritten => "bytes_written",
            Self::ChangesTarget => "changes_target",
            Self::DoesNotChangeTarget => "does_not_change_target",
        }
    }
}

// Closed word enum with its list and contract words
macro_rules! reason_words {
    ($(#[$doc:meta])* $name:ident { $($variant:ident => $word:literal,)* }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $($variant,)*
        }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// Contract word (`data.code`)
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $word,)*
                }
            }
        }
    };
}

reason_words! {
    /// Code a probe setup fault is sent under
    SetupCode {
        TransportLoss => "transport_loss",
        DetectionFailed => "detection_failed",
    }
}

reason_words! {
    /// Probe discovery fault the PC setup causes
    SetupFault {
        Permission => "permission",
        Driver => "driver",
        BusyDevice => "busy_device",
        NoDevice => "no_device",
    }
}

reason_words! {
    /// Probe another holder has (-32015 from target.resolve)
    ProbeHeldWord {
        ProbeInSession => "probe_in_session",
        ProbeReleasing => "probe_releasing",
        ProbeReserved => "probe_reserved",
    }
}

reason_words! {
    /// -32012 reason the hub raises itself
    HubStateReason {
        BreakpointNotSet => "breakpoint_not_set",
        FlashInProgress => "flash_in_progress",
        NoOperationInFlight => "no_operation_in_flight",
        ObserverReadInFlight => "observer_read_in_flight",
        OperationInFlight => "operation_in_flight",
        ProbeInSession => "probe_in_session",
        ProbeMismatch => "probe_mismatch",
        ProbeReleasing => "probe_releasing",
        ProbeReserved => "probe_reserved",
        ReservationsExhausted => "reservations_exhausted",
        RttChannelMissing => "rtt_channel_missing",
        RttNotSubscribed => "rtt_not_subscribed",
        SessionDetached => "session_detached",
        StaleReservation => "stale_reservation",
        StatusInFlight => "status_in_flight",
        UnknownProbe => "unknown_probe",
        UnknownSession => "unknown_session",
        WatchpointNotSet => "watchpoint_not_set",
    }
}

reason_words! {
    /// -32019 reason of the hub's own gate
    FlashGateReason {
        EraseTokenMismatch => "erase_token_mismatch",
        IdentityNotExact => "identity_not_exact",
        NoTarget => "no_target",
        QualificationStale => "qualification_stale",
        UserFileCheckFailed => "user_file_check_failed",
    }
}

reason_words! {
    /// -32021 reason the hub raises itself
    CapabilityWord {
        NoFlashStep => "no_flash_step",
        SoftwareBreakpoints => "software_breakpoints",
        Watchpoints => "watchpoints",
    }
}

reason_words! {
    /// Worker fault that ends the worker (-32025)
    WorkerCrashWord {
        MalformedReply => "malformed_reply",
        WorkerCrashed => "worker_crashed",
        WorkerIpc => "worker_ipc",
        WorkerStopped => "worker_stopped",
    }
}

reason_words! {
    /// Hardware debug unit a set ran out of (-32031)
    DebugUnit {
        Breakpoint => "breakpoint_units_exhausted",
        Watchpoint => "watchpoint_units_exhausted",
    }
}

reason_words! {
    /// -32015 reason of target.resolve or attach the hub names itself
    DetectionWord {
        Cancelled => "cancelled",
        CatalogError => "catalog_error",
        MalformedReply => "malformed_reply",
        NotDetected => "not_detected",
        ProbeMismatch => "probe_mismatch",
        TargetMismatch => "target_mismatch",
        TransportMismatch => "transport_mismatch",
        WorkerBusy => "worker_busy",
        WorkerLost => "worker_lost",
        WorkerTimeout => "worker_timeout",
        WorkerUnavailable => "worker_unavailable",
    }
}

/// Why a probe observation or attach failed detection
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DetectionReason {
    Hub(DetectionWord),
    Worker(WorkerErrorCode),
}

impl DetectionReason {
    /// Contract word (`data.code`)
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hub(word) => word.as_str(),
            Self::Worker(code) => code.as_str(),
        }
    }
}

/// One row of the contract error table (reason, split condition)
///
/// Worker-word rows carry the worker code, hub class map picks the row
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorReason {
    ParseError,
    InvalidRequest,
    MethodNotFound,
    InvalidParams,
    InternalError,
    Setup {
        under: SetupCode,
        fault: SetupFault,
    },
    AmbiguousProbe {
        under: SetupCode,
    },
    WorkerLoss(WorkerErrorCode),
    NoController,
    NotAttached,
    StateRefusal(HubStateReason),
    WorkerRefused(WorkerErrorCode),
    UnknownTarget,
    NegotiationRequired,
    VersionIncompatible,
    ProbeHeld(ProbeHeldWord),
    Detection(DetectionReason),
    StaleGeneration,
    WorkerOutcomeUnknown(WorkerErrorCode),
    SessionRecovering,
    ProbeNeedsReplug,
    FlashGate(FlashGateReason),
    WorkerFlashGate,
    CapabilityUnavailable(CapabilityWord),
    WorkerUnavailable(WorkerErrorCode),
    AbortedBeforeCommand,
    AbortedMayHaveStarted,
    CancelledNotStarted,
    CancelledBytesWritten,
    DeadlineMayHaveRun,
    DeadlineNoBytesWritten,
    QueueFull,
    WorkerCrashed {
        word: WorkerCrashWord,
        changes_target: bool,
    },
    OriginRejected,
    FlashResetFailed,
    TargetLocked,
    AccessFault,
    UnitsExhausted(DebugUnit),
    /// Reserved for an access policy, not sent by a 1.0 opi-hub
    PolicyRefused,
}

// Member lists of the rows as name and required pairs
const NO_MEMBERS: &[(&str, bool)] = &[];
const DETAIL: &[(&str, bool)] = &[("detail", false)];
const WORKER_MEMBERS: &[(&str, bool)] = &[
    ("detail", false),
    ("address", false),
    ("completed_bytes", false),
];
const WORKER_FLASH_MEMBERS: &[(&str, bool)] = &[
    ("detail", false),
    ("address", false),
    ("completed_bytes", false),
    ("next_step", false),
    ("last_progress", false),
];
const CANDIDATES: &[(&str, bool)] = &[("candidates", true)];
const STOPPED: &[(&str, bool)] = &[
    ("stop", false),
    ("next_step", false),
    ("last_progress", false),
];
const STOPPED_BYTES: &[(&str, bool)] = &[
    ("completed_bytes", true),
    ("stop", false),
    ("next_step", false),
    ("last_progress", false),
];
const STOPPED_MAYBE_BYTES: &[(&str, bool)] = &[
    ("completed_bytes", false),
    ("stop", false),
    ("next_step", false),
    ("last_progress", false),
];
const CRASH_MEMBERS: &[(&str, bool)] = &[
    ("detail", false),
    ("next_step", false),
    ("last_progress", false),
];

impl ErrorReason {
    /// Code the row is sent under
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::ParseError => ErrorCode::ParseError,
            Self::InvalidRequest => ErrorCode::InvalidRequest,
            Self::MethodNotFound => ErrorCode::MethodNotFound,
            Self::InvalidParams => ErrorCode::InvalidParams,
            Self::InternalError => ErrorCode::InternalError,
            Self::Setup { under, .. } | Self::AmbiguousProbe { under } => match under {
                SetupCode::TransportLoss => ErrorCode::TransportLoss,
                SetupCode::DetectionFailed => ErrorCode::DetectionFailed,
            },
            Self::WorkerLoss(_) => ErrorCode::TransportLoss,
            Self::NoController => ErrorCode::NoController,
            Self::NotAttached | Self::StateRefusal(_) | Self::WorkerRefused(_) => {
                ErrorCode::InvalidState
            }
            Self::UnknownTarget => ErrorCode::UnknownTarget,
            Self::NegotiationRequired | Self::VersionIncompatible => ErrorCode::ProtocolMismatch,
            Self::ProbeHeld(_) | Self::Detection(_) => ErrorCode::DetectionFailed,
            Self::StaleGeneration | Self::WorkerOutcomeUnknown(_) => {
                ErrorCode::CommandOutcomeUnknown
            }
            Self::SessionRecovering => ErrorCode::TargetRecovering,
            Self::ProbeNeedsReplug => ErrorCode::TargetRecoveryFailed,
            Self::FlashGate(_) | Self::WorkerFlashGate => ErrorCode::FlashGateRejected,
            Self::CapabilityUnavailable(_) | Self::WorkerUnavailable(_) => {
                ErrorCode::CapabilityUnavailable
            }
            Self::AbortedBeforeCommand
            | Self::AbortedMayHaveStarted
            | Self::CancelledNotStarted
            | Self::CancelledBytesWritten => ErrorCode::OperationCancelled,
            Self::DeadlineMayHaveRun | Self::DeadlineNoBytesWritten => ErrorCode::OperationTimeout,
            Self::QueueFull => ErrorCode::QueueFull,
            Self::WorkerCrashed { .. } => ErrorCode::WorkerCrashed,
            Self::OriginRejected => ErrorCode::OriginRejected,
            Self::PolicyRefused => ErrorCode::Forbidden,
            Self::FlashResetFailed => ErrorCode::FlashResetFailed,
            Self::TargetLocked => ErrorCode::TargetLocked,
            Self::AccessFault => ErrorCode::AccessFault,
            Self::UnitsExhausted(_) => ErrorCode::DebugUnitsExhausted,
        }
    }

    /// Reason word (`data.code`)
    pub fn word(self) -> &'static str {
        match self {
            Self::ParseError => "parse_error",
            Self::InvalidRequest => "invalid_request",
            Self::MethodNotFound => "method_not_found",
            Self::InvalidParams => "invalid_params",
            Self::InternalError => "internal_error",
            Self::Setup { fault, .. } => fault.as_str(),
            Self::AmbiguousProbe { .. } => "ambiguous_probe",
            Self::WorkerLoss(code)
            | Self::WorkerRefused(code)
            | Self::WorkerOutcomeUnknown(code)
            | Self::WorkerUnavailable(code) => code.as_str(),
            Self::NoController => "no_controller",
            Self::NotAttached => WorkerErrorCode::NotAttached.as_str(),
            Self::StateRefusal(reason) => reason.as_str(),
            Self::UnknownTarget => "unknown_target",
            Self::NegotiationRequired => "negotiation_required",
            Self::VersionIncompatible => "version_incompatible",
            Self::ProbeHeld(word) => word.as_str(),
            Self::Detection(reason) => reason.as_str(),
            Self::StaleGeneration => "stale_generation",
            Self::SessionRecovering => "session_recovering",
            Self::ProbeNeedsReplug => "probe_needs_replug",
            Self::FlashGate(reason) => reason.as_str(),
            Self::WorkerFlashGate => WorkerErrorCode::FlashGateRejected.as_str(),
            Self::CapabilityUnavailable(word) => word.as_str(),
            Self::AbortedBeforeCommand | Self::AbortedMayHaveStarted => "aborted",
            Self::CancelledNotStarted | Self::CancelledBytesWritten => "cancelled",
            Self::DeadlineMayHaveRun | Self::DeadlineNoBytesWritten => "deadline_exceeded",
            Self::QueueFull => "queue_full",
            Self::WorkerCrashed { word, .. } => word.as_str(),
            Self::OriginRejected => "origin_rejected",
            Self::PolicyRefused => "policy_refused",
            Self::FlashResetFailed => "program_reset_failed",
            Self::TargetLocked => WorkerErrorCode::TargetLocked.as_str(),
            Self::AccessFault => WorkerErrorCode::AccessFault.as_str(),
            Self::UnitsExhausted(unit) => unit.as_str(),
        }
    }

    /// Next safe step
    pub const fn action(self) -> ErrorAction {
        match self {
            Self::ParseError
            | Self::InvalidRequest
            | Self::MethodNotFound
            | Self::InvalidParams
            | Self::AmbiguousProbe { .. }
            | Self::StateRefusal(
                HubStateReason::BreakpointNotSet
                | HubStateReason::ProbeInSession
                | HubStateReason::ProbeMismatch
                | HubStateReason::ReservationsExhausted
                | HubStateReason::RttChannelMissing
                | HubStateReason::RttNotSubscribed
                | HubStateReason::UnknownProbe
                | HubStateReason::UnknownSession
                | HubStateReason::WatchpointNotSet,
            )
            | Self::WorkerRefused(_)
            | Self::UnknownTarget
            | Self::NegotiationRequired
            | Self::ProbeHeld(ProbeHeldWord::ProbeInSession)
            | Self::AccessFault
            | Self::UnitsExhausted(_)
            | Self::FlashGate(
                FlashGateReason::EraseTokenMismatch
                | FlashGateReason::IdentityNotExact
                | FlashGateReason::NoTarget
                | FlashGateReason::QualificationStale,
            ) => ErrorAction::FixRequest,
            Self::FlashGate(FlashGateReason::UserFileCheckFailed) => ErrorAction::Confirm,
            Self::InternalError
            | Self::Detection(_)
            | Self::WorkerFlashGate
            | Self::CapabilityUnavailable(_)
            | Self::WorkerUnavailable(_)
            | Self::AbortedBeforeCommand
            | Self::CancelledNotStarted
            | Self::OriginRejected
            | Self::PolicyRefused
            | Self::TargetLocked
            | Self::StateRefusal(
                HubStateReason::NoOperationInFlight | HubStateReason::StaleReservation,
            ) => ErrorAction::Stop,
            Self::Setup { .. } | Self::VersionIncompatible => ErrorAction::FixSetup,
            Self::WorkerLoss(_) | Self::ProbeNeedsReplug => ErrorAction::ReplugProbe,
            Self::NoController => ErrorAction::AcquireControl,
            Self::NotAttached | Self::StateRefusal(HubStateReason::SessionDetached) => {
                ErrorAction::Reattach
            }
            Self::StaleGeneration
            | Self::WorkerOutcomeUnknown(_)
            | Self::AbortedMayHaveStarted
            | Self::CancelledBytesWritten
            | Self::DeadlineMayHaveRun
            | Self::FlashResetFailed => ErrorAction::CheckTarget,
            Self::SessionRecovering
            | Self::DeadlineNoBytesWritten
            | Self::QueueFull
            | Self::StateRefusal(
                HubStateReason::FlashInProgress
                | HubStateReason::ObserverReadInFlight
                | HubStateReason::OperationInFlight
                | HubStateReason::ProbeReleasing
                | HubStateReason::ProbeReserved
                | HubStateReason::StatusInFlight,
            )
            | Self::ProbeHeld(ProbeHeldWord::ProbeReleasing | ProbeHeldWord::ProbeReserved) => {
                ErrorAction::RetryLater
            }
            Self::WorkerCrashed { changes_target, .. } => {
                if changes_target {
                    ErrorAction::CheckTarget
                } else {
                    ErrorAction::Reattach
                }
            }
        }
    }

    /// How the row sets `target_state_uncertain`
    pub const fn uncertainty(self) -> UncertaintyRule {
        match self {
            Self::InternalError
            | Self::WorkerLoss(_)
            | Self::WorkerUnavailable(_)
            | Self::Detection(
                DetectionReason::Worker(_) | DetectionReason::Hub(DetectionWord::TransportMismatch),
            ) => UncertaintyRule::ByKnowledge,
            Self::StaleGeneration
            | Self::WorkerOutcomeUnknown(_)
            | Self::ProbeNeedsReplug
            | Self::AbortedMayHaveStarted
            | Self::CancelledBytesWritten
            | Self::DeadlineMayHaveRun
            | Self::WorkerCrashed { .. } => UncertaintyRule::True,
            Self::ParseError
            | Self::InvalidRequest
            | Self::MethodNotFound
            | Self::InvalidParams
            | Self::Setup { .. }
            | Self::AmbiguousProbe { .. }
            | Self::NoController
            | Self::NotAttached
            | Self::StateRefusal(_)
            | Self::WorkerRefused(_)
            | Self::UnknownTarget
            | Self::NegotiationRequired
            | Self::VersionIncompatible
            | Self::ProbeHeld(_)
            | Self::Detection(DetectionReason::Hub(_))
            | Self::SessionRecovering
            | Self::FlashGate(_)
            | Self::WorkerFlashGate
            | Self::CapabilityUnavailable(_)
            | Self::AbortedBeforeCommand
            | Self::CancelledNotStarted
            | Self::DeadlineNoBytesWritten
            | Self::QueueFull
            | Self::OriginRejected
            | Self::PolicyRefused
            | Self::FlashResetFailed
            | Self::TargetLocked
            | Self::AccessFault
            | Self::UnitsExhausted(_) => UncertaintyRule::False,
        }
    }

    /// Typed input that splits the reason, where it has two rows
    pub const fn condition(self) -> Option<ReasonCondition> {
        match self {
            Self::AbortedBeforeCommand => Some(ReasonCondition::BeforeCommand),
            Self::AbortedMayHaveStarted | Self::DeadlineMayHaveRun => {
                Some(ReasonCondition::MayHaveStarted)
            }
            Self::CancelledNotStarted => Some(ReasonCondition::NotStarted),
            Self::CancelledBytesWritten => Some(ReasonCondition::BytesWritten),
            Self::DeadlineNoBytesWritten => Some(ReasonCondition::NoBytesWritten),
            Self::WorkerCrashed {
                changes_target: true,
                ..
            } => Some(ReasonCondition::ChangesTarget),
            Self::WorkerCrashed {
                changes_target: false,
                ..
            } => Some(ReasonCondition::DoesNotChangeTarget),
            Self::ParseError
            | Self::InvalidRequest
            | Self::MethodNotFound
            | Self::InvalidParams
            | Self::InternalError
            | Self::Setup { .. }
            | Self::AmbiguousProbe { .. }
            | Self::WorkerLoss(_)
            | Self::NoController
            | Self::NotAttached
            | Self::StateRefusal(_)
            | Self::WorkerRefused(_)
            | Self::UnknownTarget
            | Self::NegotiationRequired
            | Self::VersionIncompatible
            | Self::ProbeHeld(_)
            | Self::Detection(_)
            | Self::StaleGeneration
            | Self::WorkerOutcomeUnknown(_)
            | Self::SessionRecovering
            | Self::ProbeNeedsReplug
            | Self::FlashGate(_)
            | Self::WorkerFlashGate
            | Self::CapabilityUnavailable(_)
            | Self::WorkerUnavailable(_)
            | Self::QueueFull
            | Self::OriginRejected
            | Self::PolicyRefused
            | Self::FlashResetFailed
            | Self::TargetLocked
            | Self::AccessFault
            | Self::UnitsExhausted(_) => None,
        }
    }

    /// Where the failure starts, where the row fixes it
    pub const fn origin(self) -> Option<ErrorOrigin> {
        match self {
            Self::ParseError
            | Self::InvalidRequest
            | Self::MethodNotFound
            | Self::InvalidParams
            | Self::UnknownTarget => Some(ErrorOrigin::Request),
            Self::NoController
            | Self::NegotiationRequired
            | Self::VersionIncompatible
            | Self::SessionRecovering
            | Self::FlashGate(_)
            | Self::QueueFull
            | Self::StateRefusal(
                HubStateReason::BreakpointNotSet
                | HubStateReason::FlashInProgress
                | HubStateReason::NoOperationInFlight
                | HubStateReason::ObserverReadInFlight
                | HubStateReason::OperationInFlight
                | HubStateReason::ProbeInSession
                | HubStateReason::ProbeReleasing
                | HubStateReason::ProbeReserved
                | HubStateReason::ReservationsExhausted
                | HubStateReason::RttNotSubscribed
                | HubStateReason::SessionDetached
                | HubStateReason::StaleReservation
                | HubStateReason::StatusInFlight
                | HubStateReason::UnknownProbe
                | HubStateReason::UnknownSession
                | HubStateReason::WatchpointNotSet,
            ) => Some(ErrorOrigin::Hub),
            Self::WorkerCrashed { .. } => Some(ErrorOrigin::Worker),
            Self::TargetLocked | Self::AccessFault => Some(ErrorOrigin::Target),
            Self::InternalError
            | Self::Setup { .. }
            | Self::AmbiguousProbe { .. }
            | Self::WorkerLoss(_)
            | Self::NotAttached
            | Self::WorkerRefused(_)
            | Self::ProbeHeld(_)
            | Self::Detection(_)
            | Self::StaleGeneration
            | Self::WorkerOutcomeUnknown(_)
            | Self::ProbeNeedsReplug
            | Self::WorkerFlashGate
            | Self::CapabilityUnavailable(_)
            | Self::WorkerUnavailable(_)
            | Self::AbortedBeforeCommand
            | Self::AbortedMayHaveStarted
            | Self::CancelledNotStarted
            | Self::CancelledBytesWritten
            | Self::DeadlineMayHaveRun
            | Self::DeadlineNoBytesWritten
            | Self::OriginRejected
            | Self::PolicyRefused
            | Self::FlashResetFailed
            | Self::UnitsExhausted(_)
            // Hub word that is also a worker word
            | Self::StateRefusal(HubStateReason::ProbeMismatch | HubStateReason::RttChannelMissing) => {
                None
            }
        }
    }

    /// Data members the row sends (name, required)
    pub fn members(self) -> &'static [(&'static str, bool)] {
        match self {
            Self::AmbiguousProbe { .. }
            | Self::Detection(DetectionReason::Hub(DetectionWord::TargetMismatch)) => CANDIDATES,
            Self::WorkerLoss(_) | Self::WorkerOutcomeUnknown(_) => WORKER_FLASH_MEMBERS,
            Self::NoController => &[("holder", false), ("since_ms", false), ("hold", false)],
            Self::NotAttached
            | Self::WorkerRefused(_)
            | Self::StateRefusal(HubStateReason::RttChannelMissing)
            | Self::WorkerUnavailable(_)
            | Self::TargetLocked
            | Self::AccessFault => WORKER_MEMBERS,
            Self::StateRefusal(HubStateReason::FlashInProgress) => &[
                ("sessions", true),
                ("cancelled", true),
                ("force_refused", false),
                ("not_held", false),
            ],
            Self::StateRefusal(HubStateReason::ProbeMismatch)
            | Self::Detection(
                DetectionReason::Worker(_)
                | DetectionReason::Hub(
                    DetectionWord::CatalogError
                    | DetectionWord::MalformedReply
                    | DetectionWord::NotDetected
                    | DetectionWord::ProbeMismatch
                    | DetectionWord::TransportMismatch
                    | DetectionWord::WorkerBusy
                    | DetectionWord::WorkerLost
                    | DetectionWord::WorkerTimeout
                    | DetectionWord::WorkerUnavailable,
                ),
            )
            | Self::WorkerFlashGate
            // Selector of a busy probe, cause of a driver fault
            | Self::Setup {
                fault: SetupFault::BusyDevice | SetupFault::Driver,
                ..
            }
            | Self::CapabilityUnavailable(CapabilityWord::NoFlashStep) => DETAIL,
            Self::ProbeNeedsReplug => &[("probe", true), ("detail", false)],
            Self::FlashGate(FlashGateReason::UserFileCheckFailed) => {
                &[("checks", true), ("check", true), ("detail", false)]
            }
            Self::AbortedBeforeCommand
            | Self::AbortedMayHaveStarted
            | Self::CancelledNotStarted
            | Self::DeadlineNoBytesWritten => STOPPED,
            Self::CancelledBytesWritten => STOPPED_BYTES,
            Self::DeadlineMayHaveRun => STOPPED_MAYBE_BYTES,
            Self::WorkerCrashed { .. } => CRASH_MEMBERS,
            Self::FlashResetFailed => &[("outcome", true), ("bytes_written", true), ("warnings", false)],
            Self::UnitsExhausted(DebugUnit::Breakpoint) => &[("limit", false)],
            Self::UnitsExhausted(DebugUnit::Watchpoint) => &[
                ("limit", false),
                ("detail", false),
                ("address", false),
                ("completed_bytes", false),
            ],
            Self::ParseError
            | Self::InvalidRequest
            | Self::MethodNotFound
            | Self::InvalidParams
            | Self::InternalError
            | Self::Setup { .. }
            | Self::StateRefusal(_)
            | Self::UnknownTarget
            | Self::NegotiationRequired
            | Self::VersionIncompatible
            | Self::ProbeHeld(_)
            | Self::Detection(DetectionReason::Hub(DetectionWord::Cancelled))
            | Self::StaleGeneration
            | Self::SessionRecovering
            | Self::FlashGate(_)
            | Self::CapabilityUnavailable(_)
            | Self::QueueFull
            | Self::OriginRejected
            | Self::PolicyRefused => NO_MEMBERS,
        }
    }

    /// Flag of this row (`by_knowledge` without knowledge reads uncertain)
    pub fn uncertain(self, knowledge: Option<bool>) -> bool {
        match self.uncertainty() {
            UncertaintyRule::False => false,
            UncertaintyRule::True => true,
            UncertaintyRule::ByKnowledge => knowledge.unwrap_or(true),
        }
    }

    /// Row data: code, action, flag and origin over caller members
    pub fn error_data(self, knowledge: Option<bool>, members: RpcErrorData) -> RpcErrorData {
        RpcErrorData {
            code: Some(self.word().into()),
            action: Some(self.action().into()),
            target_state_uncertain: Some(self.uncertain(knowledge)),
            origin: self.origin().map(Into::into),
            ..members
        }
    }
}

/// Cause of a -32019 mutation gate refusal (its `data.code`)
///
/// First failing check in this order (no target first)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationRefusal {
    NoTarget,
    IdentityNotExact,
    /// Target user file fails a static or identity check, not accepted
    UserFileCheckFailed,
    /// Sent by older hubs only, not by this one
    QualificationStale,
    EraseTokenMismatch,
}

/// Check a session target failed, in check order
///
/// User target file static checks, then the attach identity check
/// Closed: an unknown word in an acceptance is refused
/// Error data readers take `Lenient<UserFileCheck>`
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserFileCheck {
    AlgorithmOutsideRam,
    RegionsOverlap,
    SectorsDoNotTile,
}

impl UserFileCheck {
    pub const ALL: [UserFileCheck; 3] = [
        Self::AlgorithmOutsideRam,
        Self::RegionsOverlap,
        Self::SectorsDoNotTile,
    ];
}

/// Optional error data (contract members, others kept as received)
///
/// Contract object is open (candidates list rides without schema change)
/// Read tolerantly
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RpcErrorData {
    /// Stable machine reason within the numeric code
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_state_uncertain: Option<bool>,
    /// Start of the failing chunk of a faulted memory read or write
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    /// Bytes target accepted before that chunk
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_bytes: Option<u64>,
    /// Key holder of a -32011, when session has one
    ///
    /// Read strictly, as session controller is
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<ControlOwner>,
    /// When that holder took the key (Unix ms, display only)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<Lenient<ControlHold>>,
    /// Every failing check of a `user_file_check_failed` (check order)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checks: Option<Vec<Lenient<UserFileCheck>>>,
    /// First of those checks
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<Lenient<UserFileCheck>>,
    /// Last `flash.progress` received for the uncertain flash
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_progress: Option<FlashLastProgress>,
    /// Method to run again after the uncertain flash
    ///
    /// Open string, later hub may name another method
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    /// Probe selector a `probe_needs_replug` refusal names
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<String>,
    /// Next safe step (on every hub error)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<Lenient<ErrorAction>>,
    /// Where the failure was proven to start (absent: unknown)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Lenient<ErrorOrigin>>,
    /// Probe selectors or target names to choose from
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidates: Option<Value>,
    /// What a flash write did before its reset failed (-32028)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Lenient<FlashOutcome>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_written: Option<u64>,
    /// Warning lines of that write (-32028)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<String>>,
    /// Every member the contract does not name
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

impl RpcErrorData {
    /// Read error data, dropping only the members that do not parse
    ///
    /// The flag says a member was dropped
    /// None when the data is not an object
    pub fn read_lenient(raw: &Value) -> Option<(Self, bool)> {
        if let Ok(data) = Self::deserialize(raw) {
            return Some((data, false));
        }
        let members = raw.as_object()?;
        let kept: Map<String, Value> = members
            .iter()
            .filter(|(name, value)| {
                let alone = Map::from_iter([((*name).clone(), (*value).clone())]);
                Self::deserialize(&Value::Object(alone)).is_ok()
            })
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        let dropped = kept.len() < members.len();
        Self::deserialize(&Value::Object(kept))
            .ok()
            .map(|data| (data, dropped))
    }
}

/// Progress last forwarded before flash ended uncertain
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashLastProgress {
    pub stage: FlashProgressStage,
    pub bytes_done: u64,
    pub total_bytes: u64,
}
