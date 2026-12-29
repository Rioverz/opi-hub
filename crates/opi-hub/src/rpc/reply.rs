//! Reply rendering, error codes and mapping, request param helpers

use super::*;
use crate::sessions::{CodeClass, ControlHolder, Disposition, code_class, disposition};
use opi_protocol::{
    Ack, ControlHold, DebugListRegistersResult, DebugLoadDebugInfoResult, DebugStackTraceResult,
    ErrorCode, ErrorReason, FlashResult, HubStateReason, MemoryBlock, OwnerKind, RegisterValue,
    RpcErrorData, RttWritten, WorkerDetachReason, WorkerErrorCode,
};

// Flash operation address and region of the request (for FlashResult)
// No address for an image, only the worker reply knows where it lies
pub(super) fn flash_affected(command: &WorkerCommand) -> (Option<u64>, Option<FlashRegion>) {
    match command {
        WorkerCommand::FlashProgram { .. } | WorkerCommand::FlashVerify { .. } => {
            (None, Some(FlashRegion::Main))
        }
        WorkerCommand::FlashErase { region, range, .. } => {
            (range.map(|range| range.start), Some(*region))
        }
        WorkerCommand::FlashEraseRange { address, .. } => (Some(*address), Some(FlashRegion::Main)),
        WorkerCommand::Hello { .. }
        | WorkerCommand::Attach { .. }
        | WorkerCommand::Detach
        | WorkerCommand::Halt { .. }
        | WorkerCommand::Run
        | WorkerCommand::Step
        | WorkerCommand::Reset
        | WorkerCommand::ResetHalt { .. }
        | WorkerCommand::ReadMemory { .. }
        | WorkerCommand::WriteMemory { .. }
        | WorkerCommand::ReadRegister { .. }
        | WorkerCommand::WriteRegister { .. }
        | WorkerCommand::ListRegisters
        | WorkerCommand::DescribeTarget
        | WorkerCommand::BreakpointSet { .. }
        | WorkerCommand::BreakpointClear { .. }
        | WorkerCommand::WatchpointSet { .. }
        | WorkerCommand::WatchpointClear { .. }
        | WorkerCommand::Cancel { .. }
        | WorkerCommand::Shutdown
        | WorkerCommand::Detect { .. }
        | WorkerCommand::Status
        | WorkerCommand::RttAttach { .. }
        | WorkerCommand::RttPoll { .. }
        | WorkerCommand::RttWrite { .. }
        | WorkerCommand::LoadDebugInfo { .. }
        | WorkerCommand::StackTrace { .. } => (None, None),
    }
}

// Frozen result for a worker reply (Ack for mutations)
// Reply the method cannot produce is a protocol fault
#[expect(
    clippy::too_many_lines,
    reason = "one exhaustive arm per method, so a new method cannot be missed"
)]
pub(super) fn render_reply(
    method: Method,
    operation_id: u64,
    reply: WorkerReply,
    affected: &(Option<u64>, Option<FlashRegion>),
) -> Result<Value, WorkerError> {
    let unexpected = |reply: &WorkerReply| {
        WorkerError::Malformed(format!("{}: unexpected reply {reply:?}", method.name()))
    };
    Ok(match method {
        Method::DebugHalt
        | Method::DebugRun
        | Method::DebugStep
        | Method::DebugReset
        | Method::DebugResetHalt
        | Method::DebugWriteRegister
        | Method::DebugWriteMemory
        | Method::DebugSetBreakpoint
        | Method::DebugClearBreakpoint
        | Method::DebugSetWatchpoint
        | Method::DebugClearWatchpoint => match reply {
            WorkerReply::Ack { .. } => encoded(&Ack {
                ok: true,
                operation_id,
            }),
            other => return Err(unexpected(&other)),
        },
        Method::DebugListRegisters => match reply {
            // Target description for GDB server only (no RPC method returns it)
            WorkerReply::TargetDescription {
                target_xml,
                memory_map_xml,
                registers,
            } => json!({
                "target_xml": target_xml,
                "memory_map_xml": memory_map_xml,
                "registers": registers,
            }),
            other => return Err(unexpected(&other)),
        },
        Method::DebugReadMemory => match reply {
            WorkerReply::Memory { address, data } => encoded(&MemoryBlock {
                address,
                data,
                truncated: false,
            }),
            other => return Err(unexpected(&other)),
        },
        Method::DebugReadRegister => match reply {
            WorkerReply::Register {
                name,
                value,
                available,
            } => encoded(&RegisterValue {
                name,
                value,
                available,
            }),
            other => return Err(unexpected(&other)),
        },
        Method::FlashProgram | Method::FlashVerify | Method::FlashErase => match reply {
            WorkerReply::FlashResult {
                bytes_written,
                outcome,
                lowest_address,
                warnings,
                ..
            } => encoded(&FlashResult {
                operation_id,
                outcome: outcome.into(),
                affected_address: lowest_address.or(affected.0),
                affected_region: affected.1.map(Into::into),
                warnings,
                bytes_written: Some(bytes_written),
            }),
            other => return Err(unexpected(&other)),
        },
        Method::DebugLoadDebugInfo => match reply {
            WorkerReply::DebugInfoLoaded { elf_bytes } => {
                encoded(&DebugLoadDebugInfoResult { elf_bytes })
            }
            other => return Err(unexpected(&other)),
        },
        Method::DebugStackTrace => match reply {
            WorkerReply::StackTrace { frames, truncated } => {
                encoded(&DebugStackTraceResult { frames, truncated })
            }
            other => return Err(unexpected(&other)),
        },
        Method::SessionDetach => match reply {
            WorkerReply::Detached {
                initial_state,
                resulting_state,
                reason,
                target_state_uncertain,
            } => detached(
                operation_id,
                initial_state,
                resulting_state,
                reason,
                target_state_uncertain,
            )?,
            other => return Err(unexpected(&other)),
        },
        Method::RttWrite => match reply {
            WorkerReply::RttWritten {
                channel,
                bytes_written,
            } => encoded(&RttWritten {
                channel,
                bytes_written,
            }),
            other => return Err(unexpected(&other)),
        },
        // Never reach a worker
        Method::HubStatus
        | Method::HubNegotiate
        | Method::HubStop
        | Method::HubDoctor
        | Method::ProbeList
        | Method::ProbeVtref
        | Method::ProbeTemperature
        | Method::TargetList
        | Method::TargetSearch
        | Method::TargetResolve
        | Method::SessionAttach
        | Method::SessionList
        | Method::SessionStatus
        | Method::SessionCapabilities
        | Method::SessionSubscribe
        | Method::SessionAcquireControl
        | Method::SessionReleaseControl
        | Method::SessionForceControl
        | Method::GdbInfo
        | Method::RttSubscribe
        | Method::RttUnsubscribe
        | Method::RttRead
        | Method::UploadCreate
        | Method::UploadAppend
        | Method::UploadDiscard
        | Method::SemihostingRead => return Err(unexpected(&reply)),
    })
}

// Detach result (only a core left running may lack a reason)
fn detached(
    operation_id: u64,
    initial_state: DetachState,
    resulting_state: DetachState,
    reason: Option<WorkerDetachReason>,
    target_state_uncertain: TargetStateKnowledge,
) -> Result<Value, WorkerError> {
    if reason.is_none() && resulting_state != DetachState::Running {
        return Err(WorkerError::Malformed(format!(
            "session.detach: no reason for a core left {resulting_state:?}"
        )));
    }
    Ok(detach_result(
        operation_id,
        initial_state,
        resulting_state,
        reason.map(Into::into),
        target_state_uncertain,
    ))
}

// Read each listed register in one worker operation
// Report refused read unavailable, worker fault fails the operation
pub(super) fn render_registers(
    worker: &HubWorker,
    names: Vec<String>,
) -> Result<Value, WorkerError> {
    let mut registers = Vec::with_capacity(names.len());
    for name in names {
        let reply = match worker.execute(WorkerCommand::ReadRegister { name: name.clone() }) {
            Ok(reply) => reply,
            // Swallow refusal only (loss, crash, deadline, protocol fault end it)
            Err(error) if command_loss(&error).is_none() => {
                registers.push(RegisterValue {
                    name,
                    value: 0,
                    available: false,
                });
                continue;
            }
            Err(error) => return Err(error),
        };
        registers.push(match reply {
            WorkerReply::Register {
                name,
                value,
                available,
            } => RegisterValue {
                name,
                value,
                available,
            },
            other => {
                return Err(WorkerError::Malformed(format!(
                    "debug.list_registers: unexpected reply {other:?}"
                )));
            }
        });
    }
    Ok(encoded(&DebugListRegistersResult { registers }))
}

pub(super) const INVALID_PARAMS: (i32, &str) = (
    ErrorCode::InvalidParams.code(),
    "Invalid method parameters.",
);
pub(super) const UNKNOWN_TARGET: (i32, &str) = (
    ErrorCode::UnknownTarget.code(),
    "The requested target is not in the catalog.",
);
pub(super) const DETECTION_FAILED: (i32, &str) = (
    ErrorCode::DetectionFailed.code(),
    "Target auto-detection failed.",
);
#[cfg(test)]
pub(super) const CAPABILITY_UNAVAILABLE: (i32, &str) = (
    ErrorCode::CapabilityUnavailable.code(),
    "The requested capability is unavailable on this target/probe.",
);
#[cfg(test)]
pub(super) const OPERATION_TIMEOUT: i32 = ErrorCode::OperationTimeout.code();

// Same data as a refused event carries
pub(super) fn no_controller_data(holder: Option<&ControlHolder>) -> RpcErrorData {
    RpcErrorData {
        holder: holder.map(|holder| wire_owner(&holder.owner)),
        since_ms: holder.map(|holder| holder.since_ms),
        hold: holder.map(|holder| control_hold(holder).into()),
        ..RpcErrorData::default()
    }
}

fn control_hold(holder: &ControlHolder) -> ControlHold {
    if holder.one_shot.is_some() {
        return ControlHold::OneShot;
    }
    match holder.owner.kind {
        OwnerKind::Rpc => ControlHold::Explicit,
        OwnerKind::Gdb => ControlHold::Gdb,
    }
}

// Last clause of ways on for every door (concat! takes literals)
macro_rules! last_check_clause {
    () => {
        "probe-rs then makes the last check, and the readback is the only check of what was written."
    };
}

/// Ways on after a user file check refusal (one sentence, every door)
pub(super) fn user_file_ways_on() -> &'static str {
    concat!(
        "Fix the target file and restart opi-hub, or accept these checks for this one erase or \
         program (accept_failed_checks naming the target and every failing check); ",
        last_check_clause!()
    )
}

/// Ways on after a user file check refusal of a verify (writes nothing)
pub(super) fn user_file_verify_ways_on() -> &'static str {
    "Fix the target file and restart opi-hub, or accept these checks for this one verify \
     (accept_failed_checks naming the target and every failing check)."
}

/// What checks an accepted user file write (doors that word the rest)
pub(crate) fn user_file_last_check() -> &'static str {
    last_check_clause!()
}

/// Reason of a refusal opi-hub raises itself (`data.code`, closed set)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StateRefusal {
    FlashInProgress,
    NoOperationInFlight,
    ObserverReadInFlight,
    OperationInFlight,
    ProbeInSession,
    ProbeReleasing,
    ProbeReserved,
    ReservationsExhausted,
    RttChannelMissing,
    RttNotSubscribed,
    SessionDetached,
    SessionRecovering,
    StaleReservation,
    StatusInFlight,
    UnknownProbe,
    UnknownSession,
}

impl StateRefusal {
    /// Every reason in wire-name order
    #[cfg(test)]
    pub(super) const ALL: [StateRefusal; 16] = [
        StateRefusal::FlashInProgress,
        StateRefusal::NoOperationInFlight,
        StateRefusal::ObserverReadInFlight,
        StateRefusal::OperationInFlight,
        StateRefusal::ProbeInSession,
        StateRefusal::ProbeReleasing,
        StateRefusal::ProbeReserved,
        StateRefusal::ReservationsExhausted,
        StateRefusal::RttChannelMissing,
        StateRefusal::RttNotSubscribed,
        StateRefusal::SessionDetached,
        StateRefusal::SessionRecovering,
        StateRefusal::StaleReservation,
        StateRefusal::StatusInFlight,
        StateRefusal::UnknownProbe,
        StateRefusal::UnknownSession,
    ];

    /// Wire name, the `data.code` string
    #[cfg(test)]
    pub(super) fn as_str(self) -> &'static str {
        self.reason().word()
    }

    /// Error code the reason is written under (-32012 or -32017)
    #[cfg(test)]
    pub(super) fn code(self) -> i32 {
        self.reason().code().code()
    }

    /// Reason row (-32012 opi-hub reason, or -32017 while recovering)
    pub(super) fn reason(self) -> ErrorReason {
        let state = |reason| ErrorReason::StateRefusal(reason);
        match self {
            StateRefusal::SessionRecovering => ErrorReason::SessionRecovering,
            StateRefusal::FlashInProgress => state(HubStateReason::FlashInProgress),
            StateRefusal::NoOperationInFlight => state(HubStateReason::NoOperationInFlight),
            StateRefusal::ObserverReadInFlight => state(HubStateReason::ObserverReadInFlight),
            StateRefusal::OperationInFlight => state(HubStateReason::OperationInFlight),
            StateRefusal::ProbeInSession => state(HubStateReason::ProbeInSession),
            StateRefusal::ProbeReleasing => state(HubStateReason::ProbeReleasing),
            StateRefusal::ProbeReserved => state(HubStateReason::ProbeReserved),
            StateRefusal::ReservationsExhausted => state(HubStateReason::ReservationsExhausted),
            StateRefusal::RttChannelMissing => state(HubStateReason::RttChannelMissing),
            StateRefusal::RttNotSubscribed => state(HubStateReason::RttNotSubscribed),
            StateRefusal::SessionDetached => state(HubStateReason::SessionDetached),
            StateRefusal::StaleReservation => state(HubStateReason::StaleReservation),
            StateRefusal::StatusInFlight => state(HubStateReason::StatusInFlight),
            StateRefusal::UnknownProbe => state(HubStateReason::UnknownProbe),
            StateRefusal::UnknownSession => state(HubStateReason::UnknownSession),
        }
    }
}

// Why accepted detach left core state unknown after worker fault
// Same classes worker_failure maps to codes
pub(super) fn detach_reason(error: &WorkerError) -> DetachResultReason {
    match error {
        WorkerError::Timeout | WorkerError::DeadlineStopped { .. } => {
            DetachResultReason::OperationTimeout
        }
        WorkerError::QueueFull => DetachResultReason::QueueFull,
        WorkerError::Aborted | WorkerError::Cancelled | WorkerError::CancelledAfterWrite { .. } => {
            DetachResultReason::OperationCancelled
        }
        WorkerError::Crashed
        | WorkerError::Stopped
        | WorkerError::Malformed(_)
        | WorkerError::Ipc(_) => DetachResultReason::WorkerCrashed,
        WorkerError::Typed {
            code,
            target_state_uncertain,
            ..
        }
        | WorkerError::WriteFault {
            code,
            target_state_uncertain,
            ..
        }
        | WorkerError::ReadFault {
            code,
            target_state_uncertain,
            ..
        } => match typed_fault(*code, *target_state_uncertain) {
            TypedFault::Loss => DetachResultReason::TransportLoss,
            TypedFault::OutcomeUnknown => DetachResultReason::CommandOutcomeUnknown,
            // Worker refused the release itself
            TypedFault::Refused | TypedFault::Unavailable => DetachResultReason::ReleaseStepFailed,
        },
        WorkerError::ProbeMismatch { .. }
        | WorkerError::Catalog { .. }
        | WorkerError::LineTooLong { .. }
        | WorkerError::Expired => DetachResultReason::ReleaseStepFailed,
    }
}

// Typed worker fault class
//   Loss: lost link or target (even if worker knows target state)
//   OutcomeUnknown: other fault leaving state uncertain
//   Refused: the rest
//   Unavailable: access width access port cannot do (before any access)
#[derive(Debug, Clone, Copy)]
pub(super) enum TypedFault {
    Loss,
    OutcomeUnknown,
    Refused,
    Unavailable,
}

pub(super) fn typed_fault(code: WorkerErrorCode, knowledge: TargetStateKnowledge) -> TypedFault {
    if code_class(code) == CodeClass::Unavailable {
        return TypedFault::Unavailable;
    }
    match disposition(code, knowledge) {
        Disposition::LinkLoss => TypedFault::Loss,
        Disposition::UnknownOutcome => TypedFault::OutcomeUnknown,
        Disposition::Keep => TypedFault::Refused,
    }
}

// Param member names per method from frozen contract (built once)
//   return: None for a method without params
pub(super) fn param_names(method: Method) -> Option<&'static [String]> {
    static NAMES: OnceLock<HashMap<Method, Option<Vec<String>>>> = OnceLock::new();
    let names = NAMES.get_or_init(|| {
        let contract = opi_protocol::frozen_openrpc();
        let methods = contract["methods"]
            .as_array()
            .expect("the contract lists its methods");
        methods
            .iter()
            .map(|entry| {
                let name = entry["name"].as_str().unwrap_or_default();
                let method = Method::from_name(name)
                    .unwrap_or_else(|| panic!("contract method {name} has no Method"));
                let members = entry["params"]
                    .as_array()
                    .and_then(|params| params.first())
                    .map(|params| {
                        params["schema"]["properties"]
                            .as_object()
                            .unwrap_or_else(|| panic!("{name} params list no properties"))
                            .keys()
                            .cloned()
                            .collect()
                    });
                (method, members)
            })
            .collect()
    });
    names
        .get(&method)
        .unwrap_or_else(|| panic!("{} is not in the contract", method.name()))
        .as_deref()
}

// Refuse param member contract does not list (before any is read)
pub(super) fn unlisted_params(method: Method, params: Option<&Value>) -> Option<String> {
    let params = params?;
    let Some(names) = param_names(method) else {
        return Some(format!("{} takes no params", method.name()));
    };
    let Some(members) = params.as_object() else {
        return Some(INVALID_PARAMS.1.to_owned());
    };
    members
        .keys()
        .find(|key| !names.contains(key))
        .map(|key| format!("unknown parameter {key}"))
}

// Required string param
//   return: -32602 reply if missing, null or not string (before worker)
pub(super) fn required_str(
    id: &RpcId,
    params: Option<&Value>,
    name: &str,
) -> Result<String, Box<RpcResponse>> {
    params
        .and_then(|value| value.get(name))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            Box::new(invalid_params(
                id.clone(),
                format!("{name} must be a string"),
            ))
        })
}

// Required param among enum wire names (else -32602 must be expected)
pub(super) fn required_enum<T: DeserializeOwned>(
    id: &RpcId,
    params: Option<&Value>,
    name: &str,
    expected: &str,
) -> Result<T, Box<RpcResponse>> {
    let value = required_str(id, params, name)?;
    serde_json::from_value(Value::String(value)).map_err(|_| {
        Box::new(invalid_params(
            id.clone(),
            format!("{name} must be {expected}"),
        ))
    })
}

// Boolean param, false when absent or null (another type never reads as absent)
pub(super) fn optional_bool(
    id: &RpcId,
    params: Option<&Value>,
    name: &str,
) -> Result<bool, Box<RpcResponse>> {
    match params.and_then(|params| params.get(name)) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(asked)) => Ok(*asked),
        Some(_) => Err(Box::new(invalid_params(
            id.clone(),
            format!("{name} must be a boolean"),
        ))),
    }
}

// Integer param (JSON integer fitting u64)
// Not string, float, negative, null or bool
pub(super) fn param_u64(params: Option<&Value>, name: &str) -> Option<u64> {
    params?.get(name)?.as_u64()
}

// debug.halt and debug.reset_halt timeout_ms range from contract
// Top is 5 s halt envelope less margin, so probe gives up first
pub(super) use opi_protocol::DEFAULT_HALT_TIMEOUT_MS;

// Probe halt wait (default when absent, None if not integer in range)
pub(super) fn halt_timeout_ms(params: Option<&Value>) -> Option<u64> {
    match params.and_then(|params| params.get("timeout_ms")) {
        None => Some(DEFAULT_HALT_TIMEOUT_MS),
        Some(value) => value
            .as_u64()
            .filter(|ms| *ms <= opi_protocol::max_halt_timeout_ms()),
    }
}

// Required integer param
//   return: -32602 reply if missing (before worker)
pub(super) fn required_u64(
    id: &RpcId,
    params: Option<&Value>,
    name: &str,
) -> Result<u64, Box<RpcResponse>> {
    param_u64(params, name).ok_or_else(|| {
        Box::new(invalid_params(
            id.clone(),
            format!("{name} must be a non-negative integer"),
        ))
    })
}

// Base64 bytes param (None when absent or not base64)
pub(super) fn param_bytes(params: Option<&Value>, name: &str) -> Option<Vec<u8>> {
    let encoded = params?.get(name)?.as_str()?;
    BASE64.decode(encoded).ok()
}

// Refuse zero decoded bytes (rtt.write and debug.write_memory)
pub(super) fn refuse_empty_data(id: &RpcId, data: &[u8]) -> Result<(), Box<RpcResponse>> {
    if data.is_empty() {
        return Err(Box::new(invalid_params(
            id.clone(),
            "data must be at least 1 byte",
        )));
    }
    Ok(())
}

pub(super) fn session_id(params: Option<&Value>) -> Option<SessionId> {
    params?.get("session_id")?.as_str()?.parse().ok()
}
