//! opi-hub error replies, built from contract reason rows

use super::*;
use crate::sessions::{
    BreakpointRefusal, CapabilityRefusal, CodedError, ControlHolder, WatchpointRefusal,
    changes_target,
};
use opi_protocol::{
    CapabilityWord, DebugUnit, DetectionReason, DetectionWord, ErrorReason, FlashGateReason,
    FlashLastProgress, FlashOutcome, HubStateReason, Lenient, MutationRefusal, RpcErrorData,
    SetupCode, SetupFault, WorkerCrashWord, WorkerErrorCode,
};

/// Hub error: reason row, what the hub knows and the row members
#[derive(Debug, Clone, PartialEq)]
pub(super) struct HubError {
    pub(super) reason: ErrorReason,
    /// Target state uncertain, read only by a `by_knowledge` row
    pub(super) knowledge: Option<bool>,
    /// Context members (code, action, flag and origin come from the row)
    pub(super) members: RpcErrorData,
}

impl HubError {
    pub(super) fn new(reason: ErrorReason) -> Self {
        Self {
            reason,
            knowledge: None,
            members: RpcErrorData::default(),
        }
    }

    // Row whose flag the hub sets per call
    pub(super) fn knowing(reason: ErrorReason, uncertain: bool) -> Self {
        Self {
            knowledge: Some(uncertain),
            ..Self::new(reason)
        }
    }

    pub(super) fn with(mut self, members: impl FnOnce(&mut RpcErrorData)) -> Self {
        members(&mut self.members);
        self
    }

    pub(super) fn detail(self, detail: impl Into<String>) -> Self {
        self.with(|members| members.detail = Some(detail.into()))
    }

    // Member the contract leaves untyped in Rust (in the other map)
    pub(super) fn member(self, name: &str, value: Value) -> Self {
        self.with(|members| {
            members.other.insert(name.into(), value);
        })
    }
}

/// The error reply (the only place that writes `error.data`)
pub(super) fn error_reply(id: RpcId, message: impl Into<String>, error: HubError) -> RpcResponse {
    let mut response = RpcResponse::failure(id, error.reason.code().code(), "");
    response.error = Some(rpc_error(message, error));
    response
}

/// The error of a reply (also what a hub-built request gets back)
pub(super) fn rpc_error(message: impl Into<String>, error: HubError) -> RpcError {
    let CodedError { code, data } = coded_error(error);
    RpcError {
        code,
        message: message.into(),
        data: Some(encoded(&data)),
    }
}

/// Error data of a reply or refused event (row part from the row)
pub(super) fn error_data(error: HubError) -> RpcErrorData {
    error.reason.error_data(error.knowledge, error.members)
}

/// Code and data of an error (one row gives both, for event and reply)
pub(super) fn coded_error(error: HubError) -> CodedError {
    CodedError {
        code: error.reason.code().code(),
        data: error_data(error),
    }
}

/// Target state uncertain (the row's rule over what the hub knows)
pub(super) fn uncertain(error: &HubError) -> bool {
    error.reason.uncertain(error.knowledge)
}

/// Reply to a session refusal or fault (its text is the message)
pub(super) fn session_reply(id: RpcId, error: &SessionError, method: Method) -> RpcResponse {
    error_reply(id, error.to_string(), session_error(error, method))
}

/// Where a worker fault happened (attach keeps detection for refusals)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Command,
    Attach,
}

/// Row of a session refusal or fault
pub(super) fn session_error(error: &SessionError, method: Method) -> HubError {
    match error {
        SessionError::Discovery(error) => discovery_error(error, SetupCode::TransportLoss),
        SessionError::Lease { holder, .. } => no_controller(holder.as_ref()),
        SessionError::ObserverMutation(holder) => no_controller(Some(holder)),
        // Internal failure before any change
        SessionError::Coordination(CoordinationError::SessionIdUnavailable)
        | SessionError::SnapshotRequired
        | SessionError::EventSequence => internal(),
        // Refused before any change (each names its own reason)
        SessionError::Coordination(CoordinationError::AlreadyAttached) => {
            state_error(StateRefusal::ProbeInSession)
        }
        SessionError::Coordination(CoordinationError::Reserved) => {
            state_error(StateRefusal::ProbeReserved)
        }
        SessionError::Coordination(CoordinationError::Releasing) => {
            state_error(StateRefusal::ProbeReleasing)
        }
        SessionError::Coordination(CoordinationError::UnknownProbe) => {
            state_error(StateRefusal::UnknownProbe)
        }
        SessionError::Coordination(CoordinationError::StaleReservation) => {
            state_error(StateRefusal::StaleReservation)
        }
        SessionError::Coordination(CoordinationError::ReservationsExhausted) => {
            state_error(StateRefusal::ReservationsExhausted)
        }
        SessionError::UnknownSession => state_error(StateRefusal::UnknownSession),
        SessionError::OperationInFlight => state_error(StateRefusal::OperationInFlight),
        SessionError::StatusInFlight => state_error(StateRefusal::StatusInFlight),
        SessionError::ObserverReadInFlight => state_error(StateRefusal::ObserverReadInFlight),
        SessionError::NoOperationInFlight => state_error(StateRefusal::NoOperationInFlight),
        SessionError::SessionDetached { .. } => state_error(StateRefusal::SessionDetached),
        SessionError::TargetRecovering => state_error(StateRefusal::SessionRecovering),
        SessionError::Worker(worker) => worker_error(worker, Phase::Command, method),
        SessionError::ProbeNeedsReplug { probe, error } => {
            HubError::new(ErrorReason::ProbeNeedsReplug)
                .detail(error.as_str())
                .with(|members| members.probe = Some(probe.clone()))
        }
        SessionError::HubStopping | SessionError::ConnectionClosed => {
            HubError::new(ErrorReason::AbortedBeforeCommand)
        }
        SessionError::BusyWaitersFull => HubError::new(ErrorReason::QueueFull),
        SessionError::StaleGeneration => HubError::new(ErrorReason::StaleGeneration),
        SessionError::MutationRefused(cause) => {
            HubError::new(ErrorReason::FlashGate(match cause {
                MutationRefusal::NoTarget => FlashGateReason::NoTarget,
                MutationRefusal::IdentityNotExact => FlashGateReason::IdentityNotExact,
                MutationRefusal::UserFileCheckFailed => FlashGateReason::UserFileCheckFailed,
                MutationRefusal::QualificationStale => FlashGateReason::QualificationStale,
                MutationRefusal::EraseTokenMismatch => FlashGateReason::EraseTokenMismatch,
            }))
        }
        SessionError::UserFileCheckFailed(refusal) => {
            HubError::new(ErrorReason::FlashGate(FlashGateReason::UserFileCheckFailed))
                .detail(format!(
                    "{} {}",
                    refusal.detail,
                    match method {
                        Method::FlashVerify => user_file_verify_ways_on(),
                        _ => user_file_ways_on(),
                    }
                ))
                .with(|members| {
                    members.checks = Some(refusal.checks.iter().map(|&c| c.into()).collect());
                    members.check = refusal.checks.first().map(|&c| c.into());
                })
        }
        SessionError::CapabilityRefused(refusal) => {
            HubError::new(ErrorReason::CapabilityUnavailable(match refusal {
                CapabilityRefusal::SoftwareBreakpoints => CapabilityWord::SoftwareBreakpoints,
                CapabilityRefusal::Watchpoints => CapabilityWord::Watchpoints,
            }))
        }
        SessionError::NoFlashStep(_) => HubError::new(ErrorReason::CapabilityUnavailable(
            CapabilityWord::NoFlashStep,
        ))
        .detail(error.to_string()),
        SessionError::BreakpointRefused(BreakpointRefusal::BreakpointUnitsExhausted { limit }) => {
            units_exhausted(DebugUnit::Breakpoint, *limit)
        }
        SessionError::BreakpointRefused(BreakpointRefusal::BreakpointNotSet) => {
            HubError::new(ErrorReason::StateRefusal(HubStateReason::BreakpointNotSet))
        }
        SessionError::WatchpointRefused(WatchpointRefusal::WatchpointUnitsExhausted { limit }) => {
            units_exhausted(DebugUnit::Watchpoint, *limit)
        }
        SessionError::WatchpointRefused(WatchpointRefusal::WatchpointNotSet) => {
            HubError::new(ErrorReason::StateRefusal(HubStateReason::WatchpointNotSet))
        }
        SessionError::RttBlockMismatch(_) => HubError::new(ErrorReason::InvalidParams),
        SessionError::RttChannelMissing => state_error(StateRefusal::RttChannelMissing),
        SessionError::RttNotSubscribed => state_error(StateRefusal::RttNotSubscribed),
    }
}

// All opi-hub breakpoint or watchpoint units in use
fn units_exhausted(unit: DebugUnit, limit: u32) -> HubError {
    HubError::new(ErrorReason::UnitsExhausted(unit)).member("limit", json!(limit))
}

/// -32011 with the key holder, if the session has one
pub(super) fn no_controller(holder: Option<&ControlHolder>) -> HubError {
    HubError::new(ErrorReason::NoController).with(|members| {
        let holder_data = no_controller_data(holder);
        members.holder = holder_data.holder;
        members.since_ms = holder_data.since_ms;
        members.hold = holder_data.hold;
    })
}

/// Refusal the hub raises itself (target unchanged)
pub(super) fn state_error(reason: StateRefusal) -> HubError {
    HubError::new(reason.reason())
}

/// -32028 message (the contract's text, a test holds them equal)
pub(super) const RESET_FAILED_MESSAGE: &str =
    "The image was written but the reset after it failed.";

/// -32028: the image was written, the run reset after it failed
pub(super) fn reset_failed(outcome: FlashOutcome, bytes_written: u64) -> HubError {
    HubError::new(ErrorReason::FlashResetFailed).with(|members| {
        members.outcome = Some(Lenient::Known(outcome));
        members.bytes_written = Some(bytes_written);
    })
}

/// Probe discovery fault (selector matching several, or PC setup)
pub(super) fn discovery_error(error: &DiscoveryFailure, under: SetupCode) -> HubError {
    let setup = |fault| HubError::new(ErrorReason::Setup { under, fault });
    match error {
        DiscoveryFailure::AmbiguousSelection { candidates, .. } => {
            HubError::new(ErrorReason::AmbiguousProbe { under })
                .with(|members| members.candidates = Some(json!(candidates)))
        }
        DiscoveryFailure::NoDevice => setup(SetupFault::NoDevice),
        DiscoveryFailure::Permission(_) => setup(SetupFault::Permission),
        DiscoveryFailure::Busy(selector) => setup(SetupFault::BusyDevice).detail(selector.as_str()),
        DiscoveryFailure::Backend(cause) => setup(SetupFault::Driver).detail(cause.as_str()),
    }
}

/// -32015 reason the hub names itself (target untouched)
pub(super) fn detection(word: DetectionWord) -> HubError {
    HubError::knowing(ErrorReason::Detection(DetectionReason::Hub(word)), false)
}

/// The one -32015 `not_detected` refusal: probe-rs named no single listed
/// target (attach, `target.resolve` and any worker `target_not_detected`)
pub(super) fn not_detected(detail: &str) -> HubError {
    detection(DetectionWord::NotDetected).detail(format!("{detail}; name a target"))
}

/// Row of a worker fault in a command or an attach
pub(super) fn worker_error(error: &WorkerError, phase: Phase, method: Method) -> HubError {
    let attach = phase == Phase::Attach;
    let crashed = |word| ErrorReason::WorkerCrashed {
        word,
        changes_target: changes_target(method),
    };
    match error {
        WorkerError::Timeout => HubError::new(ErrorReason::DeadlineMayHaveRun),
        WorkerError::DeadlineStopped { completed_bytes: 0 } => {
            HubError::new(ErrorReason::DeadlineNoBytesWritten)
        }
        WorkerError::DeadlineStopped { completed_bytes } => {
            HubError::new(ErrorReason::DeadlineMayHaveRun)
                .with(|members| members.completed_bytes = Some(*completed_bytes))
        }
        WorkerError::Crashed => HubError::new(crashed(WorkerCrashWord::WorkerCrashed)),
        WorkerError::Stopped => HubError::new(crashed(WorkerCrashWord::WorkerStopped)),
        WorkerError::Malformed(detail) => {
            HubError::new(crashed(WorkerCrashWord::MalformedReply)).detail(detail.as_str())
        }
        WorkerError::Ipc(failure) => {
            HubError::new(crashed(WorkerCrashWord::WorkerIpc)).detail(failure.message())
        }
        // Attach refusals keep detection (no session made)
        WorkerError::Aborted | WorkerError::Cancelled | WorkerError::CancelledAfterWrite { .. }
            if attach =>
        {
            detection(DetectionWord::Cancelled)
        }
        WorkerError::QueueFull if attach => detection(DetectionWord::WorkerBusy),
        WorkerError::LineTooLong { .. } if attach => detection(DetectionWord::CatalogError),
        WorkerError::ProbeMismatch { message } if attach => {
            detection(DetectionWord::ProbeMismatch).detail(message.as_str())
        }
        // opi-hub catalog failed (only an unnamed attach makes it)
        WorkerError::Catalog { .. } if attach => {
            detection(DetectionWord::CatalogError).detail(error.to_string())
        }
        WorkerError::QueueFull => HubError::new(ErrorReason::QueueFull),
        // Aborted after the worker took the command
        WorkerError::Aborted => HubError::new(ErrorReason::AbortedMayHaveStarted),
        // Stopped at a safe point (nothing written)
        WorkerError::Cancelled | WorkerError::CancelledAfterWrite { completed_bytes: 0 } => {
            HubError::new(ErrorReason::CancelledNotStarted)
        }
        WorkerError::CancelledAfterWrite { completed_bytes } => {
            HubError::new(ErrorReason::CancelledBytesWritten)
                .with(|members| members.completed_bytes = Some(*completed_bytes))
        }
        // opi-hub own refusal (session unchanged)
        WorkerError::ProbeMismatch { message } => {
            HubError::new(ErrorReason::StateRefusal(HubStateReason::ProbeMismatch))
                .detail(message.as_str())
        }
        // opi-hub refused the line before sending, or a refused
        // watchpoint whose words are the message (no detail)
        WorkerError::LineTooLong { .. }
        | WorkerError::Typed {
            code: WorkerErrorCode::WatchpointRefused,
            ..
        } => HubError::new(ErrorReason::InvalidParams),
        // Start cutoff passed before the send (never started, both phases)
        WorkerError::Expired => state_error(StateRefusal::OperationInFlight),
        // Never made outside an attach
        WorkerError::Catalog { .. } => internal(),
        // probe-rs detection failure becomes not_detected
        // (worker word never sent)
        WorkerError::Typed {
            code: WorkerErrorCode::TargetNotDetected,
            message,
            ..
        } => not_detected(message),
        // Failed probe open touched no target (open_refusal answers it first)
        // Kept so every worker code maps to a contract word
        WorkerError::Typed {
            code: code @ (WorkerErrorCode::ProbeBusy | WorkerErrorCode::ProbeOpenFailed),
            message,
            ..
        } => typed_error(*code, TargetStateKnowledge::Known, phase).detail(message.as_str()),
        WorkerError::Typed {
            code,
            message,
            target_state_uncertain,
            ..
        } => typed_error(*code, *target_state_uncertain, phase).detail(message.as_str()),
        WorkerError::WriteFault {
            code,
            message,
            target_state_uncertain,
            address,
            completed_bytes,
        } => typed_error(*code, *target_state_uncertain, phase)
            .detail(message.as_str())
            .with(|members| {
                members.address = Some(*address);
                members.completed_bytes = Some(*completed_bytes);
            }),
        WorkerError::ReadFault {
            code,
            message,
            target_state_uncertain,
            address,
        } => typed_error(*code, *target_state_uncertain, phase)
            .detail(message.as_str())
            .with(|members| members.address = Some(*address)),
    }
}

// Row of a typed worker code (class and knowledge pick it)
fn typed_error(code: WorkerErrorCode, knowledge: TargetStateKnowledge, phase: Phase) -> HubError {
    let uncertain = knowledge.is_uncertain();
    let fault = typed_fault(code, knowledge);
    if let (TypedFault::Refused, Some(reason)) = (fault, own_code_reason(code)) {
        return HubError::new(reason);
    }
    match (fault, phase) {
        (TypedFault::Loss, Phase::Command | Phase::Attach) => {
            HubError::knowing(ErrorReason::WorkerLoss(code), uncertain)
        }
        (
            TypedFault::OutcomeUnknown | TypedFault::Refused | TypedFault::Unavailable,
            Phase::Attach,
        ) => HubError::knowing(
            ErrorReason::Detection(DetectionReason::Worker(code)),
            uncertain,
        ),
        (TypedFault::OutcomeUnknown, Phase::Command) => {
            HubError::new(ErrorReason::WorkerOutcomeUnknown(code))
        }
        (TypedFault::Unavailable, Phase::Command) => {
            HubError::knowing(ErrorReason::WorkerUnavailable(code), uncertain)
        }
        (TypedFault::Refused, Phase::Command) => HubError::new(match code {
            WorkerErrorCode::FlashGateRejected => ErrorReason::WorkerFlashGate,
            WorkerErrorCode::NotAttached => ErrorReason::NotAttached,
            refused => ErrorReason::WorkerRefused(refused),
        }),
    }
}

/// Worker code with its own code wherever it is known
pub(super) fn own_code_reason(code: WorkerErrorCode) -> Option<ErrorReason> {
    match code {
        WorkerErrorCode::TargetLocked => Some(ErrorReason::TargetLocked),
        WorkerErrorCode::AccessFault => Some(ErrorReason::AccessFault),
        WorkerErrorCode::WatchpointUnitsExhausted => {
            Some(ErrorReason::UnitsExhausted(DebugUnit::Watchpoint))
        }
        // Attach and resolve name the probe first (open_refusal)
        WorkerErrorCode::ProbeBusy => Some(ErrorReason::Setup {
            under: SetupCode::TransportLoss,
            fault: SetupFault::BusyDevice,
        }),
        WorkerErrorCode::ProbeOpenFailed => Some(ErrorReason::Setup {
            under: SetupCode::TransportLoss,
            fault: SetupFault::Driver,
        }),
        WorkerErrorCode::WatchpointRefused => Some(ErrorReason::InvalidParams),
        WorkerErrorCode::AlreadyAttached
        | WorkerErrorCode::AmbiguousMainFlash
        | WorkerErrorCode::BreakpointCleanupFailed
        | WorkerErrorCode::CoreNotHalted
        | WorkerErrorCode::CoreStateUnknown
        | WorkerErrorCode::FlashEraseFailed
        | WorkerErrorCode::FlashFailed
        | WorkerErrorCode::FlashGateRejected
        | WorkerErrorCode::ImageStagingFailed
        | WorkerErrorCode::InvalidDebugInfo
        | WorkerErrorCode::InvalidImageEncoding
        | WorkerErrorCode::InvalidWorkerState
        | WorkerErrorCode::NoDebugInfo
        | WorkerErrorCode::NotAttached
        | WorkerErrorCode::ProbeDisconnected
        | WorkerErrorCode::ProbeFailed
        | WorkerErrorCode::ProbeSelectionRequired
        | WorkerErrorCode::ReadFailed
        | WorkerErrorCode::RttAmbiguous
        | WorkerErrorCode::RttChannelMissing
        | WorkerErrorCode::RttCorrupted
        | WorkerErrorCode::RttNotAttached
        | WorkerErrorCode::RttNotFound
        | WorkerErrorCode::TargetAttachFailed
        | WorkerErrorCode::TargetLost
        | WorkerErrorCode::TargetNotDetected
        | WorkerErrorCode::TargetOperationFailed
        | WorkerErrorCode::TransportMismatch
        | WorkerErrorCode::TransportSelectFailed
        | WorkerErrorCode::TransportUnknown
        | WorkerErrorCode::UnsupportedAccessWidth
        | WorkerErrorCode::UnsupportedFlashRegion
        | WorkerErrorCode::UnsupportedOperation
        | WorkerErrorCode::UnsupportedSpeed
        | WorkerErrorCode::WatchpointCleanupFailed => None,
    }
}

/// Row of a resolve failure
pub(super) fn detection_error(reason: DetectionReason) -> ErrorReason {
    match reason {
        // Row only, resolve answers this code through not_detected first
        // Kept so the worker word is never published
        DetectionReason::Worker(WorkerErrorCode::TargetNotDetected) => {
            ErrorReason::Detection(DetectionReason::Hub(DetectionWord::NotDetected))
        }
        DetectionReason::Worker(code) => {
            own_code_reason(code).unwrap_or(ErrorReason::Detection(reason))
        }
        DetectionReason::Hub(_) => ErrorReason::Detection(reason),
    }
}

/// Add the members of an uncertain flash the worker took
pub(super) fn with_flash_members(
    error: HubError,
    method: Method,
    last: Option<&crate::sessions::long_op::Report>,
) -> HubError {
    error.with(|members| {
        members.next_step = Some(method.name().into());
        members.last_progress = last.map(|report| FlashLastProgress {
            stage: report.stage.clone(),
            bytes_done: report.bytes_done,
            total_bytes: report.total_bytes,
        });
    })
}

/// Add the cause of the hub stop that cut or cancelled a flash
pub(super) fn with_stop_cause(error: HubError, cause: &opi_protocol::HubStopCause) -> HubError {
    error.member("stop", encoded(cause))
}

/// -32602 for a wrong request (message says how)
pub(super) fn invalid_params(id: RpcId, message: impl Into<String>) -> RpcResponse {
    error_reply(id, message, HubError::new(ErrorReason::InvalidParams))
}

/// -32603 the hub's own failure (target untouched)
pub(super) fn internal() -> HubError {
    HubError::knowing(ErrorReason::InternalError, false)
}

/// -32603 before or outside any worker command (target untouched)
pub(super) fn internal_error(id: RpcId, message: impl Into<String>) -> RpcResponse {
    error_reply(id, message, internal())
}
