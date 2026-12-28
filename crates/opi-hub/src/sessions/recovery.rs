//! Session loss, reattach checks and rebuild after a lost worker

use super::*;

/// Why a rebuilt session is detached
///
/// Repeated attach of replacement worker did not match the session
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum ReattachFailure {
    /// No attach to repeat, or none repeated
    NotRepeated,
    /// Replacement worker failed to start
    WorkerStartFailed {
        error: String,
    },
    /// Restart budget spent
    ///
    /// Worker crash after this many crash rebuilds starts no replacement
    RestartBudgetSpent {
        rebuilds: u32,
    },
    /// Repeated attach failed on replacement worker
    WorkerFailed {
        error: String,
    },
    /// Repeated attach was the recovery open after a kill and it failed
    ///
    /// The probe may need a replug (no open until a probe list)
    ProbeNeedsReplug {
        probe: String,
        error: String,
    },
    WrongReply,
    TargetMismatch {
        requested: String,
        attached: String,
    },
    ProbeMismatch {
        selected: String,
        opened: Option<String>,
    },
    /// Repeated attach came up on other transport
    TransportChanged {
        expected: TargetTransport,
        attached: TargetTransport,
    },
    /// Same target and probe, other facts than at attach
    ///
    /// Comparator counts, limits or capabilities differ
    CapabilityMismatch {
        expected: Box<SessionFacts>,
        reported: Box<SessionFacts>,
    },
}

impl ReattachFailure {
    pub fn code(&self) -> SessionDetachedReason {
        match self {
            Self::NotRepeated | Self::WorkerFailed { .. } | Self::WrongReply => {
                SessionDetachedReason::ReattachFailed
            }
            Self::WorkerStartFailed { .. } | Self::RestartBudgetSpent { .. } => {
                SessionDetachedReason::WorkerStartFailed
            }
            Self::TargetMismatch { .. }
            | Self::ProbeMismatch { .. }
            | Self::TransportChanged { .. } => SessionDetachedReason::IdentityMismatch,
            Self::CapabilityMismatch { .. } => SessionDetachedReason::CapabilityMismatch,
            Self::ProbeNeedsReplug { .. } => SessionDetachedReason::ProbeNeedsReplug,
        }
    }
}

/// Rebuild plan after a loss
///
/// Probe for replacement worker, attach to repeat (if any), flash lost
/// Serial verdict for port of the rebuilt door
/// Old worker to stop before the replacement opens the probe
/// Loss cause, this try number (from 1) and the tries the session has
#[derive(Debug, Clone)]
pub struct RebuildPlan<W> {
    pub probe: ProbeRecord,
    pub attach: Option<WorkerCommand>,
    pub after_flash: bool,
    pub old: W,
    pub(crate) serial: ProbeSerial,
    pub(crate) cause: HubLoss,
    pub(crate) attempt: u32,
    pub(crate) attempts: u32,
}

/// Most re-attach tries a hub config may ask for
pub const MAX_REATTACH_TRIES: u32 = 5;

/// Wait between a failed re-attach try and the next one
///
/// Same as the RTT re-attach wait, outlasts a loose wire of about 1 s
pub(crate) const REATTACH_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// Re-attach try owed to a recovering session and when it is due
#[derive(Debug)]
pub(crate) struct ReattachRetry<W> {
    pub(super) plan: RebuildPlan<W>,
    pub(super) due: std::time::Instant,
}

/// Failed attach or status a later try may clear
///
/// Link loss, or no target found while the link is down
/// Timeout, crash, IPC or a wrong reply is final (no code)
pub(crate) fn tried_again(
    reattach: Option<&Result<WorkerReply, WorkerError>>,
    reported: Option<&Result<WorkerReply, WorkerError>>,
) -> bool {
    let retried = |error: &WorkerError, attach: bool| {
        matches!(error, WorkerError::Typed { code, .. }
        if code_class(*code) == CodeClass::Loss
            || (attach
                && matches!(
                    code,
                    WorkerErrorCode::TargetNotDetected | WorkerErrorCode::TargetAttachFailed
                )))
    };
    match (reattach, reported) {
        (Some(Err(error)), _) => retried(error, true),
        (Some(Ok(_)), Some(Err(error))) => retried(error, false),
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubLoss {
    ClientDisconnected,
    ProbeDisconnected,
    TargetLost,
    WorkerCrashed,
    OperationTimedOut,
    OperationCancelled,
    OutcomeUncertain,
}

/// Worker loss as seen by the exchange that found it
///
/// Generation at exchange start (loss found after a rebuild is stale)
/// After flash: exchange was a flash or the status after it
#[derive(Debug, Clone, Copy)]
pub(crate) struct SessionLoss {
    pub(super) generation: u64,
    pub(super) cause: HubLoss,
    pub(super) after_flash: bool,
}

impl SessionLoss {
    pub(crate) fn cause(&self) -> HubLoss {
        self.cause
    }
}

// Attach command of a rebuild, never with a reset (others as given)
// Tells a semihosting worker whether the client had the core running
fn rebuild_attach(mut attach: Option<WorkerCommand>, core_running: bool) -> Option<WorkerCommand> {
    if let Some(WorkerCommand::Attach {
        under_reset,
        semihosting,
        client_running,
        ..
    }) = attach.as_mut()
    {
        *under_reset = false;
        *client_running = *semihosting && core_running;
    }
    attach
}

// Check repeated attach against session attach, return its probe clock
// Target name always compared (repeated command carries it)
fn verify_reattach(
    attach: Option<&WorkerCommand>,
    probe: &ProbeRecord,
    facts: Option<&SessionFacts>,
    reattach: Option<Result<WorkerReply, WorkerError>>,
) -> Result<Option<u32>, ReattachFailure> {
    let Some(attach) = attach else {
        return Ok(None);
    };
    let WorkerCommand::Attach {
        target: requested, ..
    } = attach
    else {
        return Err(ReattachFailure::NotRepeated);
    };
    let reply = reattach
        .ok_or(ReattachFailure::NotRepeated)?
        .map_err(|error| ReattachFailure::WorkerFailed {
            error: error.to_string(),
        })?;
    let reported = SessionFacts::from_attached(attach, &reply);
    let clock = reported.as_ref().and_then(|reported| reported.speed_khz);
    let WorkerReply::Attached {
        target: attached,
        probe_serial,
        ..
    } = reply
    else {
        return Err(ReattachFailure::WrongReply);
    };
    if requested.as_deref() != Some(attached.as_str()) {
        return Err(ReattachFailure::TargetMismatch {
            requested: requested.clone().unwrap_or_default(),
            attached,
        });
    }
    // A serial-less probe record compares the serial first attach reported
    let selected = probe
        .serial
        .as_ref()
        .or_else(|| facts.and_then(|facts| facts.probe_serial.as_ref()));
    if let Some(selected) = selected
        && probe_serial.as_ref() != Some(selected)
    {
        return Err(ReattachFailure::ProbeMismatch {
            selected: selected.clone(),
            opened: probe_serial,
        });
    }
    // Require attach facts again exactly (but a count one side did not read)
    // Transport diff has own reason, other diff is capability mismatch
    if let (Some(expected), Some(reported)) = (facts, reported) {
        if reported.transport != expected.transport {
            return Err(ReattachFailure::TransportChanged {
                expected: expected.transport,
                attached: reported.transport,
            });
        }
        // Reported speed is not compared (probe-rs may lower it in a session)
        let compared = SessionFacts {
            speed_khz: expected.speed_khz,
            ..reported.clone()
        };
        if compared.with_unread_counts_of(expected) != *expected {
            return Err(ReattachFailure::CapabilityMismatch {
                expected: Box::new(expected.clone()),
                reported: Box::new(reported),
            });
        }
    }
    Ok(clock)
}

/// Session loss caused by a failed command
///
/// None for a typed refusal (core not halted, access fault): session kept
pub(crate) fn command_loss(error: &WorkerError) -> Option<HubLoss> {
    match error {
        WorkerError::Timeout => Some(HubLoss::OperationTimedOut),
        WorkerError::Typed {
            code,
            target_state_uncertain,
            ..
        } => recovery_reason(*code, *target_state_uncertain),
        // Write or read fault (typed failure with stop address)
        WorkerError::WriteFault {
            code,
            message,
            target_state_uncertain,
            ..
        }
        | WorkerError::ReadFault {
            code,
            message,
            target_state_uncertain,
            ..
        } => command_loss(&WorkerError::Typed {
            code: *code,
            message: message.clone(),
            target_state_uncertain: *target_state_uncertain,
            flash_unchanged: false,
            verify_effect: None,
        }),
        // Stopped before any write, or cleanly at a stop point (worker kept)
        WorkerError::ProbeMismatch { .. }
        | WorkerError::Catalog { .. }
        | WorkerError::Cancelled
        | WorkerError::DeadlineStopped { .. }
        | WorkerError::CancelledAfterWrite { .. }
        | WorkerError::LineTooLong { .. }
        | WorkerError::Expired => None,
        WorkerError::QueueFull => Some(HubLoss::OperationCancelled),
        WorkerError::Malformed(_)
        | WorkerError::Crashed
        | WorkerError::Ipc(_)
        | WorkerError::Stopped
        | WorkerError::Aborted => Some(HubLoss::WorkerCrashed),
    }
}

// What a worker code says about the session, before knowledge
// Every code listed, so a new code must be placed here to compile
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodeClass {
    Loss,
    RttGone,
    Unavailable,
    Refusal,
}

pub(crate) fn code_class(code: WorkerErrorCode) -> CodeClass {
    match code {
        WorkerErrorCode::TargetLost
        | WorkerErrorCode::ProbeFailed
        | WorkerErrorCode::ProbeDisconnected => CodeClass::Loss,
        WorkerErrorCode::RttNotAttached | WorkerErrorCode::RttCorrupted => CodeClass::RttGone,
        WorkerErrorCode::UnsupportedAccessWidth => CodeClass::Unavailable,
        WorkerErrorCode::AccessFault
        | WorkerErrorCode::AlreadyAttached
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
        | WorkerErrorCode::ProbeBusy
        | WorkerErrorCode::ProbeOpenFailed
        | WorkerErrorCode::ProbeSelectionRequired
        | WorkerErrorCode::ReadFailed
        | WorkerErrorCode::RttAmbiguous
        | WorkerErrorCode::RttChannelMissing
        | WorkerErrorCode::RttNotFound
        | WorkerErrorCode::TargetAttachFailed
        | WorkerErrorCode::TargetLocked
        | WorkerErrorCode::TargetNotDetected
        | WorkerErrorCode::TargetOperationFailed
        | WorkerErrorCode::TransportMismatch
        | WorkerErrorCode::TransportSelectFailed
        | WorkerErrorCode::TransportUnknown
        | WorkerErrorCode::UnsupportedFlashRegion
        | WorkerErrorCode::UnsupportedOperation
        | WorkerErrorCode::UnsupportedSpeed
        | WorkerErrorCode::WatchpointCleanupFailed
        | WorkerErrorCode::WatchpointRefused
        | WorkerErrorCode::WatchpointUnitsExhausted => CodeClass::Refusal,
    }
}

/// What opi-hub does with the session after a typed worker fault
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disposition {
    Keep,
    LinkLoss,
    UnknownOutcome,
}

pub(crate) fn disposition(code: WorkerErrorCode, knowledge: TargetStateKnowledge) -> Disposition {
    match (code_class(code), knowledge) {
        (CodeClass::Loss, TargetStateKnowledge::Known | TargetStateKnowledge::Uncertain) => {
            Disposition::LinkLoss
        }
        (
            CodeClass::RttGone | CodeClass::Unavailable | CodeClass::Refusal,
            TargetStateKnowledge::Uncertain,
        ) => Disposition::UnknownOutcome,
        (
            CodeClass::RttGone | CodeClass::Unavailable | CodeClass::Refusal,
            TargetStateKnowledge::Known,
        ) => Disposition::Keep,
    }
}

/// Recovery reason of a typed worker fault, uncertain wins
///
/// One table feeds the reply and the recovery reason
pub(crate) fn recovery_reason(
    code: WorkerErrorCode,
    knowledge: TargetStateKnowledge,
) -> Option<HubLoss> {
    match (knowledge, disposition(code, knowledge)) {
        (TargetStateKnowledge::Uncertain, Disposition::LinkLoss | Disposition::UnknownOutcome) => {
            Some(HubLoss::OutcomeUncertain)
        }
        (TargetStateKnowledge::Known, Disposition::LinkLoss) => Some(HubLoss::TargetLost),
        // Known never gives UnknownOutcome, its arm answers as Keep
        (TargetStateKnowledge::Uncertain, Disposition::Keep)
        | (TargetStateKnowledge::Known, Disposition::Keep | Disposition::UnknownOutcome) => None,
    }
}

/// RTT handle is gone or garbage after this code, any knowledge
pub(crate) fn ends_rtt_handle(code: WorkerErrorCode) -> bool {
    code_class(code) == CodeClass::RttGone
}

impl<W: SessionWorker> SessionHub<W> {
    /// Detach session whose replacement worker failed to start
    ///
    /// Never stays recovering with no worker
    pub(crate) fn abandon_rebuild(
        &mut self,
        session: SessionId,
        error: &WorkerError,
    ) -> Result<ReattachFailure, SessionError> {
        let runtime = self.runtime_mut(session)?;
        runtime.generation = runtime.generation.saturating_add(1);
        let reason = ReattachFailure::WorkerStartFailed {
            error: error.to_string(),
        };
        runtime.phase = SessionPhase::Detached(reason.clone());
        self.emit_state_change(session)?;
        Ok(reason)
    }

    pub(crate) fn begin_loss(
        &mut self,
        session: SessionId,
        loss: SessionLoss,
    ) -> Result<Option<RebuildPlan<W>>, SessionError> {
        let SessionLoss {
            generation,
            cause,
            after_flash,
        } = loss;
        if self.runtime(session)?.generation != generation {
            return Err(SessionError::StaleGeneration);
        }
        // Rebuild running or a try owed owns the outcome (no second one)
        if matches!(self.runtime(session)?.phase, SessionPhase::Recovering) {
            return Ok(None);
        }
        // Cancel queued and in-flight operations (none completes)
        let mut taken = self.coordinator.clear_queue(session)?;
        taken.extend(self.runtime_mut(session)?.slot.take_command());
        for operation in taken {
            self.leases.end_one_shot(session, operation.operation_id);
            self.emit(
                session,
                SessionEventKind::OperationCancelled {
                    operation_id: operation.operation_id,
                    kind: operation.kind,
                    origin: operation.origin,
                    duration_ms: None,
                    stop: None,
                },
            )?;
        }
        // Drop lease of this session only (owner keeps other sessions)
        if let Some(owner) = self.leases.owner(session) {
            self.leases.remove(session);
            self.emit(
                session,
                SessionEventKind::ControlChanged {
                    from: Some(self.client_ref(owner)),
                    to: None,
                    reason: None,
                    how: opi_protocol::ControlHow::Loss,
                },
            )?;
        }
        // opi-hub stops, session closes next (no rebuild)
        if self.stop_mark() == StopMark::Committed {
            return Ok(None);
        }
        match cause {
            HubLoss::ClientDisconnected | HubLoss::OperationCancelled => {
                self.emit(session, SessionEventKind::Recovery { cause })?;
                Ok(None)
            }
            _ => {
                // Close GDB endpoint (kept when the worker is kept)
                self.gdb_endpoints.remove(&session);
                self.gdb_withheld.remove(&session);
                if cause == HubLoss::WorkerCrashed
                    && let Some(budget) = self.crash_rebuilds
                {
                    let runtime = self.runtime_mut(session)?;
                    if runtime.crash_rebuilds >= budget {
                        // Bump generation (in-flight command token goes stale)
                        runtime.generation = runtime.generation.saturating_add(1);
                        let reason = ReattachFailure::RestartBudgetSpent {
                            rebuilds: runtime.crash_rebuilds,
                        };
                        // Same detach line as a failed rebuild
                        super::flow::log_detached(session, &reason);
                        runtime.phase = SessionPhase::Detached(reason);
                        self.emit(session, SessionEventKind::Recovery { cause })?;
                        self.emit_state_change(session)?;
                        return Ok(None);
                    }
                    runtime.crash_rebuilds += 1;
                }
                let runtime = self.runtime_mut(session)?;
                runtime.phase = SessionPhase::Recovering;
                // Lost worker may have run the core
                runtime.rtt.forget_halt();
                // Nobody knows what a lost flash did to the core
                if after_flash {
                    runtime.forget_exit();
                }
                self.emit(session, SessionEventKind::Recovery { cause })?;
                self.emit_state_change(session)?;
                let runtime = self.runtime(session)?;
                let running = !after_flash && runtime.execution == CoreExecution::Running;
                Ok(Some(RebuildPlan {
                    probe: runtime.probe.clone(),
                    attach: rebuild_attach(runtime.attach.clone(), running),
                    after_flash,
                    old: runtime.worker.clone(),
                    serial: runtime.probe_serial.clone(),
                    cause,
                    attempt: 1,
                    attempts: self.reattach_tries,
                }))
            }
        }
    }

    /// Owe the session the next try after a failed one
    ///
    /// Caller stopped the failed replacement (opi-hub lock free)
    ///   return: false when the session must end now (no try left,
    ///   committed stop, or a probe marked for a replug)
    pub(crate) fn retry_later(
        &mut self,
        session: SessionId,
        plan: RebuildPlan<W>,
    ) -> Result<bool, SessionError> {
        let probe = &self.runtime(session)?.probe.selector;
        let replug = self.probe_marks.needs_replug(probe).is_some();
        if plan.attempt >= plan.attempts || replug || self.stop_mark() == StopMark::Committed {
            return Ok(false);
        }
        let plan = RebuildPlan {
            attempt: plan.attempt + 1,
            ..plan
        };
        self.runtime_mut(session)?.reattach_retry = Some(ReattachRetry {
            plan,
            due: std::time::Instant::now() + REATTACH_RETRY_INTERVAL,
        });
        Ok(true)
    }

    /// Take the owed try once due (none while the hub stops)
    pub(crate) fn take_due_retry(
        &mut self,
        session: SessionId,
    ) -> Result<Option<RebuildPlan<W>>, SessionError> {
        if self.stop_mark() != StopMark::Open {
            return Ok(None);
        }
        let retry = &mut self.runtime_mut(session)?.reattach_retry;
        if retry
            .as_ref()
            .is_some_and(|retry| std::time::Instant::now() >= retry.due)
        {
            return Ok(retry.take().map(|retry| retry.plan));
        }
        Ok(None)
    }

    /// Install replacement worker and connect or detach the session
    ///
    ///   reattach: repeated attach reply, None when nothing to repeat
    ///   reported: status reply after it (connected only if both match)
    ///   `after_flash`: lost flash, so a reported halt has unknown reason
    ///   door: bound door address and fallback flag, recorded if connected
    ///   withheld: door withheld for a held fixed port, recorded if connected
    ///   return: detach reason (None when connected) and recorded door id
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is one result of the rebuild the flow hands in"
    )]
    pub(crate) fn finish_rebuild(
        &mut self,
        session: SessionId,
        replacement: W,
        reattach: Option<Result<WorkerReply, WorkerError>>,
        mut reported: Option<Result<WorkerReply, WorkerError>>,
        after_flash: bool,
        door: Option<(SocketAddr, bool)>,
        withheld: Option<GdbDoorWithheld>,
    ) -> Result<(Option<ReattachFailure>, Option<u64>), SessionError> {
        let replacement_generation = replacement.generation();
        let watchpoints_may_stay = matches!(
            reattach,
            Some(Ok(WorkerReply::Attached {
                watchpoints_may_stay: true,
                ..
            }))
        );
        let verified = {
            let runtime = self.runtime_mut(session)?;
            runtime.generation = runtime
                .generation
                .saturating_add(1)
                .max(replacement_generation);
            runtime.worker = replacement;
            // New worker has no last block to clear at its next reset
            runtime.rtt.rebuilt();
            verify_reattach(
                runtime.attach.as_ref(),
                &runtime.probe,
                runtime.facts.as_ref(),
                reattach,
            )
        };
        let console = reported.as_mut().and_then(take_semihosting);
        // Detach when status loses replacement (no second rebuild)
        let (verified, reported) = match (verified, reported.map(status_of)) {
            (Ok(_), Some(Err(error))) => (
                Err(ReattachFailure::WorkerFailed {
                    error: error.to_string(),
                }),
                None,
            ),
            (verified, status) => (verified, status.and_then(Result::ok).flatten()),
        };
        // Failed open of a probe a kill marked names the replug
        let verified = match verified {
            Err(ReattachFailure::WorkerFailed { .. }) => {
                let probe = &self.runtime(session)?.probe.selector;
                match self.probe_marks.needs_replug(probe) {
                    Some(error) => Err(ReattachFailure::ProbeNeedsReplug {
                        probe: probe.clone(),
                        error,
                    }),
                    None => verified,
                }
            }
            verified => verified,
        };
        let detached = verified.as_ref().err().cloned();
        let (phase, clock) = match verified {
            Ok(clock) => (SessionPhase::Connected, clock),
            Err(reason) => (SessionPhase::Detached(reason), None),
        };
        let state = phase.state();
        let runtime = self.runtime_mut(session)?;
        runtime.phase = phase;
        // Take clock of the rebuilt worker, as its supervisor read it
        if state == SessionState::Connected
            && let Some(facts) = runtime.facts.as_mut()
        {
            facts.speed_khz = clock;
        }
        // Set core state from the hot re-attach or status
        // Lost flash leaves halt reason unknown (probe-rs may reset first)
        if state == SessionState::Connected {
            let reported = reported.map(|reported| {
                if after_flash {
                    reported.halted_for(StopReason::Unknown)
                } else {
                    reported
                }
            });
            let rebuilt = CoreExecution::attached(
                rebuild_attach(runtime.attach.clone(), false).as_ref(),
                reported,
            );
            runtime.core_rebuilt(rebuilt, after_flash);
            // Lost command may have run the core (hub cannot know)
            runtime.not_run_since_reset = false;
        }
        // Reset poll and RTT run
        runtime.poll_due = false;
        runtime.rtt.end_run();
        // Forget comparators the new attach dropped
        // Kept after a failed clear, so a client can still clear its own
        if !watchpoints_may_stay {
            runtime.watchpoints.clear();
        }
        runtime.breakpoints.clear();
        // Text and exit of the first status, not after a lost flash
        if let Some(report) = console.filter(|_| state == SessionState::Connected && !after_flash) {
            self.push_semihosting(session, &report);
        }
        // Door recorded last, so the one state change carries it
        let recorded = door
            .filter(|_| state == SessionState::Connected)
            .map(|(address, fallback)| self.open_gdb_door(session, address, fallback));
        if let Some(withheld) = withheld.filter(|_| state == SessionState::Connected) {
            self.withhold_gdb_door(session, withheld);
        }
        if let Err(error) = self.emit_state_change(session) {
            // Close endpoint nobody serves
            if let Some(id) = recorded {
                self.close_gdb_endpoint(session, id);
            }
            return Err(error);
        }
        Ok((detached, recorded))
    }
}
