//! Worker operation start and finish

use opi_protocol::{
    ImageFormat, Lenient, OPERATION_VALUE_BYTES, OperationSummary, RttScan, UserFileAcceptance,
};

use super::*;

/// Halted poll due this close to its interval (half a status tick)
///
/// Ticks keep their grid, so the one at the full interval can land a
/// hair before it and would push the halted poll a whole tick late
pub(crate) const HALTED_DUE_SLACK: Duration = Duration::from_millis(50);

/// Mutating request data past the gate (erase token, acceptance)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MutationGrant {
    pub(crate) erase_token: Option<EraseToken>,
    pub(crate) acceptance: Option<UserFileAcceptance>,
}

// User file whose failing checks an acceptance passed (for the log line)
struct AcceptedUserFile {
    target: String,
    refusal: UserFileRefusal,
}

impl<W: SessionWorker> SessionHub<W> {
    #[cfg(test)]
    pub(crate) fn begin_command(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
        kind: Method,
        command: &WorkerCommand,
    ) -> Result<PendingCommand<W>, SessionError> {
        self.begin_authorized_command(session, credential, kind, command, None, None)
    }

    /// Start command (erase needs token naming session target and region)
    ///
    /// `image_bytes` is the staged image length a flash program reports
    pub(crate) fn begin_authorized_command(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
        kind: Method,
        command: &WorkerCommand,
        grant: Option<&MutationGrant>,
        image_bytes: Option<u64>,
    ) -> Result<PendingCommand<W>, SessionError> {
        self.check_not_stopping()?;
        // Nothing reaches a rebuilding session, detach included
        // Detach closes it without its worker
        if self.is_recovering(session)? {
            return Err(SessionError::TargetRecovering);
        }
        // Refuse before queueing (waiting try takes no id, emits nothing)
        if self.runtime(session)?.slot.holds_status() {
            return Err(SessionError::StatusInFlight);
        }
        // Final subscribe attach past the scan edge has the next turn
        let final_turn = self
            .runtime(session)?
            .rtt
            .final_turn(std::time::Instant::now());
        if final_turn && kind != Method::RttSubscribe {
            return Err(SessionError::OperationInFlight);
        }
        // Observer read needs free slot no controller waits for, no due poll
        // Controller command waits for observer read (not refused)
        let observer_read = self.is_observer_read(session, credential, command);
        if observer_read {
            let runtime = self.runtime(session)?;
            // A final turn goes before waiting commands and a due poll
            if runtime.slot.holds_command() || runtime.commands_waiting > 0 && !final_turn {
                return Err(SessionError::OperationInFlight);
            }
            if runtime.poll_pending() && !final_turn {
                return Err(SessionError::StatusInFlight);
            }
        } else if self.leases.write_access(session, credential).may_write()
            && self.observer_read_in_flight(session)?
        {
            return Err(SessionError::ObserverReadInFlight);
        }
        let policy = command_policy(command);
        let accepted = if observer_read {
            None
        } else {
            self.write_check(session, credential, kind, command, grant)?
        };
        let owned = self.check_breakpoint(session, command)?;
        // A reset may leave the core at its reset (set if it halts there)
        let owned = owned.or(resets_core(command).then_some(OwnedChange::AtReset));
        let summary = issued_summary(command, image_bytes);
        let operation_id = if observer_read {
            self.enqueue_operation(session, credential, kind, policy, summary)?
        } else {
            self.queue_operation_with(session, credential, kind, policy, summary)?
        };
        // Withdraw command that cannot start now (else issued for wrong caller)
        let started = match self.start_next(session) {
            Ok(Some(operation)) => Ok(operation),
            Ok(None) => Err(SessionError::NoOperationInFlight),
            Err(error) => Err(error),
        };
        let operation = match started {
            Ok(operation) => operation,
            Err(error) => {
                self.leases.end_one_shot(session, operation_id);
                self.coordinator.withdraw_queued(session, operation_id)?;
                return Err(error);
            }
        };
        debug_assert_eq!(operation.operation_id, operation_id);
        if let Some(accepted) = accepted {
            self.log_acceptance(session, credential, kind, &accepted);
        }
        let runtime = self.runtime_mut(session)?;
        // Handle may point at garbage after it (whatever the outcome)
        let ends_handle = command.ends_rtt_handle();
        if ends_handle {
            runtime.rtt.handle_ended(command);
        }
        // A run or reset starts a new run: the last exit is not its exit
        // Mark cleared whatever the outcome (a reset halt sets it again)
        let moves_core = ends_handle || matches!(command, WorkerCommand::Run | WorkerCommand::Step);
        if moves_core {
            runtime.command_moves_core(policy.effect.reads_status());
        }
        // One drain before command (due mark or owed catch-up)
        // None before halt (it drains after) or command ending handle
        let due = !observer_read && std::mem::take(&mut runtime.rtt.drain_due);
        let owes = !observer_read && runtime.rtt.owes_catch_up(runtime.generation);
        let rtt_due = (due || owes) && !ends_handle && policy.rtt_after != RttAfter::CatchUp;
        let cancel_asked = runtime
            .slot
            .cancel_asked()
            .cloned()
            .ok_or(SessionError::NoOperationInFlight)?;
        let flash_step = runtime
            .facts
            .as_ref()
            .and_then(|facts| facts.flash_steps().of(command));
        Ok(PendingCommand {
            operation_id,
            generation: runtime.generation,
            worker: runtime.worker.clone(),
            owned,
            reads_status: policy.effect.reads_status(),
            is_halt: matches!(command, WorkerCommand::Halt { .. }),
            keeps_flashed: matches!(command, WorkerCommand::FlashVerify { .. }),
            rtt_after: policy.rtt_after,
            rtt_due,
            waited: false,
            cancel_asked,
            flash_step,
            acked: Vec::new(),
            console: None,
            moves_core,
        })
    }

    /// Refusals of a write before it queues (none of them waits)
    ///
    /// Unknown, recovering or detached session, gate, other hold, flash step
    /// Flash job checks here before it stages an image
    pub(crate) fn check_session_write(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
        kind: Method,
        command: &WorkerCommand,
        grant: Option<&MutationGrant>,
    ) -> Result<(), SessionError> {
        self.write_check(session, credential, kind, command, grant)
            .map(|_| ())
    }

    // Write refusals, returning the user file an acceptance passed
    fn write_check(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
        kind: Method,
        command: &WorkerCommand,
        grant: Option<&MutationGrant>,
    ) -> Result<Option<AcceptedUserFile>, SessionError> {
        self.check_recovering(session, kind)?;
        let accepted = if command_policy(command).destructive {
            self.check_mutation(session, command, grant)?
        } else {
            None
        };
        if let WriteAccess::Refused(hold) = self.leases.write_access(session, credential) {
            return Err(self.refuse_observer(session, credential, kind, hold));
        }
        self.refuse_detached(session)?;
        self.check_flash_step(session, command)?;
        Ok(accepted)
    }

    // One opi-hub log line per accepted request, at issue
    fn log_acceptance(
        &self,
        session: SessionId,
        credential: &ConnectionCredential,
        kind: Method,
        accepted: &AcceptedUserFile,
    ) {
        let connection = credential.connection_id();
        let client = self
            .labels
            .get(&connection)
            .cloned()
            .unwrap_or_else(|| connection.value().to_string());
        let checks: Vec<String> = accepted
            .refusal
            .checks
            .iter()
            .copied()
            .map(super::flow::wire_word)
            .collect();
        let file = accepted.refusal.path.display().to_string();
        crate::lifecycle::hub_log(&format!(
            "user file check accepted: session {session} client {client} target {} checks {} file {} method {}",
            accepted.target,
            checks.join(","),
            file,
            kind.name()
        ));
    }

    // Session is rebuilding (its old worker is being stopped)
    fn is_recovering(&self, session: SessionId) -> Result<bool, SessionError> {
        Ok(matches!(
            self.runtime(session)?.phase,
            SessionPhase::Recovering
        ))
    }

    // Refuse a write while a rebuild runs
    // Detach passes, execute_detach closes the recovering session itself
    fn check_recovering(&self, session: SessionId, kind: Method) -> Result<(), SessionError> {
        if self.is_recovering(session)? && kind != Method::SessionDetach {
            return Err(SessionError::TargetRecovering);
        }
        Ok(())
    }

    // Refuse flash on a session with no idle to time it by
    // Runs before an image is staged or the command queues
    fn check_flash_step(
        &self,
        session: SessionId,
        command: &WorkerCommand,
    ) -> Result<(), SessionError> {
        if !command.is_flash() {
            return Ok(());
        }
        let runtime = self.runtime(session)?;
        let step = runtime
            .facts
            .as_ref()
            .and_then(|facts| facts.flash_steps().of(command));
        if runtime.worker.deadlines().flash_idle_for(step).is_none() {
            return Err(SessionError::NoFlashStep(session));
        }
        Ok(())
    }

    // Check break or watchpoint request, lease and detach refused before
    // Refuse untyped probe-rs fails (over count, unset clear), re-set ok
    fn check_breakpoint(
        &mut self,
        session: SessionId,
        command: &WorkerCommand,
    ) -> Result<Option<OwnedChange>, SessionError> {
        self.runtime(session)?;
        if !command_policy(command).owned_change {
            return Ok(None);
        }
        let runtime = self.runtime(session)?;
        match command {
            WorkerCommand::BreakpointSet {
                kind: BreakpointKind::Software,
                ..
            } => Err(SessionError::CapabilityRefused(
                CapabilityRefusal::SoftwareBreakpoints,
            )),
            WorkerCommand::WatchpointSet { address, .. }
            | WorkerCommand::WatchpointClear { address } => {
                // Unknown count passes (probe-rs answers)
                let units = runtime
                    .facts
                    .as_ref()
                    .map_or(Some(0), |facts| facts.watchpoint_count);
                if units == Some(0) {
                    return Err(SessionError::CapabilityRefused(
                        CapabilityRefusal::Watchpoints,
                    ));
                }
                let owned = runtime.watchpoints.contains_key(address);
                let WorkerCommand::WatchpointSet { access, length, .. } = command else {
                    if !owned {
                        return Err(SessionError::WatchpointRefused(
                            WatchpointRefusal::WatchpointNotSet,
                        ));
                    }
                    return Ok(Some(OwnedChange::WatchpointClear(*address)));
                };
                if let Some(limit) = units
                    && !owned
                    && runtime.watchpoints.len() >= limit as usize
                {
                    return Err(SessionError::WatchpointRefused(
                        WatchpointRefusal::WatchpointUnitsExhausted { limit },
                    ));
                }
                Ok(Some(OwnedChange::WatchpointSet(*address, *access, *length)))
            }
            WorkerCommand::BreakpointSet { address, .. } => {
                // Unknown count passes (probe-rs answers)
                let units = runtime
                    .facts
                    .as_ref()
                    .map_or(Some(0), |facts| facts.hardware_breakpoint_count);
                let owned = runtime.breakpoints.len();
                if let Some(limit) = units
                    && !runtime.breakpoints.contains(address)
                    && owned >= limit as usize
                {
                    return Err(SessionError::BreakpointRefused(
                        BreakpointRefusal::BreakpointUnitsExhausted { limit },
                    ));
                }
                Ok(Some(OwnedChange::BreakpointSet(*address)))
            }
            WorkerCommand::BreakpointClear { address } => {
                if !runtime.breakpoints.contains(address) {
                    return Err(SessionError::BreakpointRefused(
                        BreakpointRefusal::BreakpointNotSet,
                    ));
                }
                Ok(Some(OwnedChange::BreakpointClear(*address)))
            }
            _ => Ok(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn breakpoints(&self, session: SessionId) -> Result<Vec<u64>, SessionError> {
        Ok(self.runtime(session)?.breakpoints.iter().copied().collect())
    }

    pub(crate) fn watchpoints(&self, session: SessionId) -> Result<Vec<u64>, SessionError> {
        Ok(self.runtime(session)?.watchpoints.keys().copied().collect())
    }

    /// Watchpoints that matched at the last halt, in the order they were
    /// set, each with its access (one the session no longer has is left out)
    pub(crate) fn matched_watchpoints(
        &self,
        session: SessionId,
    ) -> Result<Vec<(u64, WatchAccess)>, SessionError> {
        let runtime = self.runtime(session)?;
        Ok(runtime
            .matched_watchpoints
            .iter()
            .filter_map(|address| {
                let (access, _) = runtime.watchpoints.get(address)?;
                Some((*address, *access))
            })
            .collect())
    }

    /// Keep the watchpoints a status, halt or step reply says matched
    pub(crate) fn note_matched_watchpoints(
        &mut self,
        session: SessionId,
        matched: Vec<u64>,
    ) -> Result<(), SessionError> {
        let runtime = self.runtime_mut(session)?;
        runtime.matched_watchpoints = runtime.still_set(matched);
        Ok(())
    }

    /// End command
    ///
    /// Changed core execution on success emits one state event after result
    pub(crate) fn complete_command(
        &mut self,
        session: SessionId,
        pending: PendingCommand<W>,
        outcome: CommandOutcome,
    ) -> Result<(), SessionError> {
        self.complete_command_with(session, pending, outcome, None, None)
    }

    /// End command with worker answer in the success result
    #[expect(
        clippy::needless_pass_by_value,
        reason = "a token completes once: completing it takes it"
    )]
    pub(super) fn complete_command_with(
        &mut self,
        session: SessionId,
        pending: PendingCommand<W>,
        mut outcome: CommandOutcome,
        mut answer: Option<OperationSummary>,
        matched: Option<Vec<u64>>,
    ) -> Result<(), SessionError> {
        let moves_core = pending.moves_core;
        if pending.is_halt
            && let CommandOutcome::Succeeded(Some(execution)) = &mut outcome
        {
            *execution = self.runtime(session)?.execution.after_halt(*execution);
            if let (CoreExecution::Halted { stop_reason }, Some(answer)) = (*execution, &mut answer)
            {
                answer.stop_reason = Some(stop_reason.into());
            }
        }
        // The summary names the first match the session still has
        if let Some(answer) = &mut answer
            && matches!(
                answer.stop_reason,
                Some(Lenient::Known(opi_protocol::StopReason::Watchpoint))
            )
        {
            let runtime = self.runtime(session)?;
            answer.watchpoint_address = matched
                .as_ref()
                .and_then(|matched| runtime.still_set(matched.clone()).first().copied());
        }
        // Use opi-hub generation (replacement supervisor restarts count at 1)
        self.complete_in_flight_with(session, pending.generation, &outcome, answer)?;
        // A verify that ran code cleared the exit already (verify_ran)
        let flashed = pending.reads_status
            && !pending.keeps_flashed
            && matches!(
                outcome,
                CommandOutcome::Succeeded(_) | CommandOutcome::FinishedWithError(..)
            );
        if flashed {
            self.runtime_mut(session)?.forget_exit();
        }
        let (owned, execution) = match outcome {
            CommandOutcome::Succeeded(execution)
            | CommandOutcome::FinishedWithError(execution, _) => (pending.owned, execution),
            CommandOutcome::Refused(_) | CommandOutcome::Cancelled(_) => (None, None),
        };
        if let Some(owned) = owned {
            let runtime = self.runtime_mut(session)?;
            match owned {
                OwnedChange::BreakpointSet(address) => {
                    runtime.breakpoints.insert(address);
                }
                OwnedChange::BreakpointClear(address) => {
                    runtime.breakpoints.remove(&address);
                }
                OwnedChange::WatchpointSet(address, access, length) => {
                    runtime.watchpoints.insert(address, (access, length));
                }
                OwnedChange::WatchpointClear(address) => {
                    runtime.watchpoints.remove(&address);
                }
                OwnedChange::AtReset => {
                    runtime.not_run_since_reset = matches!(
                        execution,
                        Some(CoreExecution::Halted {
                            stop_reason: StopReason::Reset
                        })
                    );
                }
            }
        }
        if let Some(execution) = execution {
            // The core moved, as OpenOCD keeps a halt reason until it does
            // New matches first, so the state event names them
            let runtime = self.runtime_mut(session)?;
            let named = runtime.named_watchpoint();
            runtime.matched_watchpoints = runtime.still_set(matched.unwrap_or_default());
            // A halt at another watchpoint is a change, as the event names it
            let renamed = runtime.execution == execution && runtime.named_watchpoint() != named;
            // A command that ran the core and halts at the same stop is a new halt
            let same_stop = moves_core
                && runtime.execution == execution
                && matches!(execution, CoreExecution::Halted { .. });
            self.set_execution(session, execution)?;
            if renamed || same_stop {
                self.emit_state_change(session)?;
            }
            if same_stop {
                let event_seq = self.last_event_seq();
                self.runtime_mut(session)?.rtt.halted(event_seq);
            }
        } else if let Some(matched) = matched {
            self.note_matched_watchpoints(session, matched)?;
        }
        Ok(())
    }

    /// Claim worker slot for one status exchange
    ///
    /// None (skip) unless connected, lease held, slot idle, no command waits
    /// Slot then refuses commands until status finishes
    pub(crate) fn begin_status(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
    ) -> Result<Option<PendingStatus<W>>, SessionError> {
        self.check_not_stopping()?;
        let controls = self.leases.require(session, credential).is_ok();
        let runtime = self.runtime_mut(session)?;
        if !controls {
            return Ok(None);
        }
        Ok(runtime.claim_status())
    }

    /// Claim slot for opi-hub periodic poll (as [`Self::begin_status`])
    ///
    /// While core runs or is locked up (finds outside resets)
    /// Halted core once per halted poll interval (none when unset)
    /// No lease needed (uncontrolled sessions polled too)
    pub(crate) fn begin_poll(
        &mut self,
        session: SessionId,
    ) -> Result<Option<PendingStatus<W>>, SessionError> {
        // No poll starts while the hub stops
        if self.stop_mark() != StopMark::Open {
            return Ok(None);
        }
        let observer_read = self.observer_read_in_flight(session)?;
        let halted_poll = self.halted_poll;
        // A new halt tries its first known block at once
        // (probe-rs reads RTT right after a halt)
        let first_try = halted_poll.is_some()
            && self.halted_tries_open(session)?
            && self.runtime(session)?.rtt.first_halted_try_owed();
        let runtime = self.runtime_mut(session)?;
        // Drain since last tick (cleared once this tick ends)
        let drained = runtime.rtt.drain_finished;
        let halted = matches!(runtime.execution, CoreExecution::Halted { .. });
        let now = std::time::Instant::now();
        let halted_due = match (halted, halted_poll, runtime.halted_polled_at) {
            (false, ..) => {
                runtime.halted_polled_at = None;
                false
            }
            (true, Some(every), Some(at)) => {
                now.duration_since(at).saturating_add(HALTED_DUE_SLACK) >= every
            }
            // First tick that sees the halt starts the interval
            (true, Some(_), None) => {
                runtime.halted_polled_at = Some(now);
                false
            }
            (true, None, _) => false,
        };
        if halted && !halted_due && !first_try {
            runtime.poll_due = false;
            runtime.rtt.drain_finished = false;
            runtime.tick_yielded = false;
            return Ok(None);
        }
        let starved =
            (runtime.slot.holds_command() && !observer_read) || runtime.commands_waiting > 0;
        // Waiting observer read goes first (once in a row, poll not due)
        let yields =
            runtime.observer_reads_waiting > 0 && !runtime.poll_due && !runtime.tick_yielded;
        let claimed = if yields { None } else { runtime.claim_status() };
        if yields || claimed.is_some() {
            runtime.tick_yielded = yields;
        }
        if halted && claimed.is_some() {
            runtime.halted_polled_at = Some(now);
        }
        // Keep poll due only for observer read (else cleared with the skip)
        if claimed.is_none() {
            runtime.poll_due = observer_read;
            // Controller command then drains first (none since last tick)
            // Never on halted core (a halt starts a drain run instead)
            if starved && runtime.rtt.subscribed() && !drained && !halted {
                runtime.rtt.drain_due = true;
            }
        }
        // Due poll retries are the same tick (flag kept)
        if !runtime.poll_due {
            runtime.rtt.drain_finished = false;
        }
        Ok(claimed)
    }

    /// Claim slot for back-to-back RTT drain (no lease needed)
    ///
    /// Inner error says why no drain runs (poll thread picks its wait)
    pub(crate) fn begin_next_drain(
        &mut self,
        session: SessionId,
    ) -> Result<Result<PendingStatus<W>, NextDrain>, SessionError> {
        if self.stop_mark() != StopMark::Open {
            return Ok(Err(NextDrain::Ended));
        }
        Ok(self.runtime_mut(session)?.claim_drain())
    }

    /// Free slot after back-to-back drain and apply it
    ///
    /// Loss returned for caller to recover
    pub(crate) fn finish_next_drain(
        &mut self,
        session: SessionId,
        pending: &PendingStatus<W>,
        drained: Option<&RttDrained>,
    ) -> Result<Option<HubLoss>, SessionError> {
        let runtime = self.runtime_mut(session)?;
        runtime.slot.release_status();
        let Some(drained) = drained else {
            // Nothing to drain ends the run
            runtime.rtt.end_run();
            return Ok(None);
        };
        self.finish_rtt(session, pending.generation, drained, false)
    }

    /// Halt that waited owes one catch-up drain
    pub(crate) fn owe_catch_up(&mut self, session: SessionId) -> Result<(), SessionError> {
        let runtime = self.runtime_mut(session)?;
        // Nothing owed without RTT handle
        if runtime.rtt.attached(runtime.generation) {
            runtime.rtt.catch_up_owed = Some(runtime.generation);
        }
        Ok(())
    }

    /// Halt that waited left its catch-up for a halted tick
    pub(crate) fn catch_up_owed(&self, session: SessionId) -> Result<bool, SessionError> {
        let runtime = self.runtime(session)?;
        Ok(runtime.rtt.owes_catch_up(runtime.generation))
    }

    /// RTT drain for held slot (catch up drains one channel once)
    pub(crate) fn rtt_plan(
        &mut self,
        session: SessionId,
        catch_up: bool,
    ) -> Result<Option<RttDrainPlan>, SessionError> {
        let runtime = self.runtime_mut(session)?;
        let generation = runtime.generation;
        // Halted core without a handle gets exact tries only, never a scan
        let halted = matches!(runtime.execution, CoreExecution::Halted { .. });
        if !catch_up && halted && !runtime.rtt.attached(generation) {
            let (plan, line) = runtime.rtt.plan_halted(generation);
            if let Some(line) = line {
                self.rtt_log(session, &line);
            }
            return Ok(plan);
        }
        Ok(if catch_up {
            // Catch-up drain also serves due mark and owed catch-up
            runtime.rtt.drain_due = false;
            runtime.rtt.catch_up_owed = None;
            // Core not run since its reset wrote nothing new
            if runtime.not_run_since_reset {
                return Ok(None);
            }
            runtime.rtt.plan_one(generation)
        } else {
            // Full drain also serves owed catch-up
            runtime.rtt.catch_up_owed = None;
            let regions = ram_regions(runtime.facts.as_ref());
            runtime
                .rtt
                .plan(generation, std::time::Instant::now(), regions)
        })
    }

    /// Apply RTT drain outcome (loss returned for caller to recover)
    ///
    /// Drain of an older worker generation changes nothing
    /// Tick or back-to-back drain (not catch up) marks a drain since tick
    pub(crate) fn finish_rtt(
        &mut self,
        session: SessionId,
        generation: u64,
        drained: &RttDrained,
        catch_up: bool,
    ) -> Result<Option<HubLoss>, SessionError> {
        let runtime = self.runtime_mut(session)?;
        if runtime.generation != generation {
            return Ok(None);
        }
        if !catch_up {
            runtime.rtt.drain_finished = true;
        }
        let regions = ram_regions(runtime.facts.as_ref());
        let run = runtime.rtt.in_run();
        let had_handle = runtime.rtt.attached(generation);
        let summary = runtime
            .rtt
            .applied(generation, drained, std::time::Instant::now(), regions);
        // Catch-up polls one channel, it proves nothing about the others
        if !catch_up {
            runtime.rtt.drained_at_halt(drained);
        }
        // A run goes on past a one-channel catch-up
        // and past a retry attach on a halted core (ticks skip it)
        let goes_on = match drained {
            RttDrained::Polled { error: None, .. } => catch_up,
            RttDrained::Attached {
                scan: RttScan::Exact { .. },
                result: Ok(_),
                ..
            } => matches!(runtime.execution, CoreExecution::Halted { .. }),
            RttDrained::Polled { .. } | RttDrained::Attached { .. } => false,
        };
        // An attach that set the handle on a halted core reads the backlog
        let found = !had_handle && runtime.rtt.attached(generation);
        let halted = matches!(runtime.execution, CoreExecution::Halted { .. });
        if (run && goes_on) || (found && halted) {
            runtime.rtt.start_run();
        }
        if let Some(line) = summary {
            self.rtt_log(session, &line);
        }
        let error = match drained {
            RttDrained::Attached {
                result: Err(error), ..
            }
            | RttDrained::Polled {
                error: Some(error), ..
            } => Some(error),
            RttDrained::Attached { result: Ok(_), .. } | RttDrained::Polled { error: None, .. } => {
                None
            }
        };
        Ok(error.and_then(command_loss))
    }

    /// Drop RTT handle on a refusal saying block is gone
    ///
    /// Refusal of an older worker generation changes nothing
    pub(crate) fn rtt_refused(&mut self, session: SessionId, generation: u64, error: &WorkerError) {
        if let Ok(runtime) = self.runtime_mut(session)
            && runtime.generation == generation
        {
            runtime.rtt.refused(error);
        }
    }

    /// Command is a read sent without the lease
    pub(crate) fn is_observer_read(
        &self,
        session: SessionId,
        credential: &ConnectionCredential,
        command: &WorkerCommand,
    ) -> bool {
        command_policy(command).lease_free_read && self.leases.require(session, credential).is_err()
    }

    // In-flight operation is a read by a client not holding the lease
    fn observer_read_in_flight(&self, session: SessionId) -> Result<bool, SessionError> {
        let owner = self.leases.owner(session);
        Ok(self
            .runtime(session)?
            .slot
            .command()
            .is_some_and(|operation| operation.lease_free_read && operation.owner != owner))
    }

    /// Free slot and apply status report
    ///
    /// Execution change emits one state change, refusal changes nothing
    /// Loss returned for caller to recover (as command loss)
    #[cfg(test)]
    pub(crate) fn finish_status(
        &mut self,
        session: SessionId,
        pending: &PendingStatus<W>,
        reported: Result<Option<CoreExecution>, WorkerError>,
    ) -> Result<Option<HubLoss>, SessionError> {
        let reported = reported.map(|execution| {
            execution.map(|execution| StatusReport {
                execution,
                reset_seen: false,
                watchpoints: Vec::new(),
            })
        });
        self.finish_status_report(session, pending, reported, &Rearmed::default())
    }

    /// Free slot after status exchange and apply report with its re-arm
    ///
    /// Loss of status or re-arm returned for caller to recover
    pub(crate) fn finish_status_report(
        &mut self,
        session: SessionId,
        pending: &PendingStatus<W>,
        reported: Result<Option<StatusReport>, WorkerError>,
        rearmed: &Rearmed,
    ) -> Result<Option<HubLoss>, SessionError> {
        let runtime = self.runtime_mut(session)?;
        runtime.slot.release_status();
        if pending.generation != runtime.generation {
            return Ok(None);
        }
        // Rebuild clears the sets and raises the epoch anyway
        if let Some(loss) = rearmed.lost.as_ref().and_then(command_loss) {
            return Ok(Some(loss));
        }
        match reported {
            // Matches first, so the state change they go with names them
            Ok(Some(report)) if report.reset_seen => {
                self.note_matched_watchpoints(session, report.watchpoints)?;
                self.apply_reset(session, report.execution, &rearmed.refused)?;
                Ok(None)
            }
            Ok(Some(report)) => {
                self.note_matched_watchpoints(session, report.watchpoints)?;
                self.apply_status(session, report.execution)?;
                Ok(None)
            }
            Ok(None) => Ok(None),
            Err(error) => Ok(command_loss(&error)),
        }
    }

    /// Apply reset the hub did not command (one state change)
    ///
    /// Epoch rises, RTT handle dropped, refused comparators leave sets
    pub(super) fn apply_reset(
        &mut self,
        session: SessionId,
        reported: CoreExecution,
        refused: &[Refused],
    ) -> Result<(), SessionError> {
        let runtime = self.runtime_mut(session)?;
        runtime.external_resets += 1;
        runtime.rtt.drop_handle();
        // Before the console report of this reply (its exit is newer)
        runtime.forget_exit();
        for refused in refused {
            let unit = match refused.unit {
                Comparator::Breakpoint => {
                    runtime.breakpoints.remove(&refused.address);
                    "breakpoint"
                }
                Comparator::Watchpoint => {
                    runtime.watchpoints.remove(&refused.address);
                    "watchpoint"
                }
            };
            crate::lifecycle::hub_log(&format!(
                "session {session}: {unit} {:#x} not set again after a reset: {}",
                refused.address, refused.error
            ));
        }
        // Set here, not by after_status (it keeps the old halt reason)
        runtime.execution = match reported {
            CoreExecution::Halted { .. } => CoreExecution::Halted {
                stop_reason: StopReason::Reset,
            },
            CoreExecution::Running | CoreExecution::LockedUp | CoreExecution::Unknown => reported,
        };
        // Firmware may have run since this reset (hub cannot know)
        runtime.not_run_since_reset = false;
        runtime.rtt.core_ran();
        let halted = matches!(runtime.execution, CoreExecution::Halted { .. });
        self.emit_state_change(session)?;
        if halted {
            let event_seq = self.last_event_seq();
            self.runtime_mut(session)?.rtt.halted(event_seq);
        }
        Ok(())
    }

    /// Core last known halted
    pub(crate) fn halted(&self, session: SessionId) -> Result<bool, SessionError> {
        Ok(matches!(
            self.runtime(session)?.execution,
            CoreExecution::Halted { .. }
        ))
    }

    /// Halted tick tries (not at a hub reset, nor after all tries missed)
    pub(crate) fn halted_attach_wanted(&self, session: SessionId) -> Result<bool, SessionError> {
        Ok(self.halted_tries_open(session)? && self.runtime(session)?.rtt.halted_due())
    }

    // Halted tries can run (core ran since a reset, RTT tries open)
    fn halted_tries_open(&self, session: SessionId) -> Result<bool, SessionError> {
        let runtime = self.runtime(session)?;
        Ok(!runtime.not_run_since_reset && runtime.rtt.halted_tries_open(runtime.generation))
    }

    /// Comparators to set again after a reset, each set in address order
    pub(crate) fn rearm_commands(
        &self,
        session: SessionId,
    ) -> Result<Vec<(Comparator, u64, WorkerCommand)>, SessionError> {
        let runtime = self.runtime(session)?;
        let breakpoints = runtime.breakpoints.iter().map(|&address| {
            let command = WorkerCommand::BreakpointSet {
                address,
                kind: BreakpointKind::Hardware,
            };
            (Comparator::Breakpoint, address, command)
        });
        let watchpoints = runtime
            .watchpoints
            .iter()
            .map(|(&address, &(access, length))| {
                let command = WorkerCommand::WatchpointSet {
                    address,
                    length,
                    access,
                };
                (Comparator::Watchpoint, address, command)
            });
        Ok(breakpoints.chain(watchpoints).collect())
    }

    /// Apply status reply (execution change emits one state change)
    pub(crate) fn apply_status(
        &mut self,
        session: SessionId,
        reported: CoreExecution,
    ) -> Result<(), SessionError> {
        let runtime = self.runtime_mut(session)?;
        let execution = runtime.execution.after_status(reported);
        if !matches!(execution, CoreExecution::Halted { .. }) {
            runtime.not_run_since_reset = false;
        }
        self.set_execution(session, execution)
    }

    // Set core execution (a change emits one state event)
    // A new halt keeps the number of that event and starts a drain run
    fn set_execution(
        &mut self,
        session: SessionId,
        execution: CoreExecution,
    ) -> Result<(), SessionError> {
        let runtime = self.runtime_mut(session)?;
        let before = std::mem::replace(&mut runtime.execution, execution);
        if before == execution {
            return Ok(());
        }
        self.emit_state_change(session)?;
        let event_seq = self.last_event_seq();
        let runtime = self.runtime_mut(session)?;
        if newly_halted(before, execution) {
            runtime.rtt.halted(event_seq);
        } else if matches!(execution, CoreExecution::Halted { .. }) {
            runtime.rtt.halt_told_again(event_seq);
        } else {
            runtime.rtt.core_ran();
        }
        Ok(())
    }

    /// Controller commands waiting for session slot
    pub(crate) fn commands_waiting(&self, session: SessionId) -> Result<usize, SessionError> {
        Ok(self.runtime(session)?.commands_waiting)
    }

    /// Count one controller command in or out of slot wait
    ///
    /// Steps of one, never below 0, each waiter clears only its own
    /// Above 0 status exchange skips (waiting command never overtaken)
    pub(crate) fn set_command_waiting(
        &mut self,
        session: SessionId,
        waiting: bool,
    ) -> Result<(), SessionError> {
        step_waiting(&mut self.runtime_mut(session)?.commands_waiting, waiting);
        Ok(())
    }

    /// Count one observer read in or out of slot wait
    ///
    /// Steps of one, never below 0, each waiter clears only its own
    /// Above 0 RTT drain skips and the status poll yields once
    pub(crate) fn set_observer_read_waiting(
        &mut self,
        session: SessionId,
        waiting: bool,
    ) -> Result<(), SessionError> {
        step_waiting(
            &mut self.runtime_mut(session)?.observer_reads_waiting,
            waiting,
        );
        Ok(())
    }

    /// Requests with a start cutoff waiting behind a running command
    pub(crate) fn busy_waits(&self, session: SessionId) -> Result<usize, SessionError> {
        Ok(self.runtime(session)?.busy_waits)
    }

    /// Count one busy wait in or out (steps of one, never below 0)
    pub(crate) fn set_busy_waiting(
        &mut self,
        session: SessionId,
        waiting: bool,
    ) -> Result<(), SessionError> {
        step_waiting(&mut self.runtime_mut(session)?.busy_waits, waiting);
        Ok(())
    }

    /// Observer reads waiting for session slot
    #[cfg(test)]
    pub(crate) fn observer_reads_waiting(&self, session: SessionId) -> Result<usize, SessionError> {
        Ok(self.runtime(session)?.observer_reads_waiting)
    }

    /// Session target probe-rs name and user file failures (gate key)
    ///
    /// None with no target, an unknown session or no failure
    pub(crate) fn user_file_refusal_of(
        &self,
        session: SessionId,
    ) -> Option<(String, UserFileRefusal)> {
        let runtime = self.runtime(session).ok()?;
        let target = runtime.target.as_ref()?;
        let refusal = self.user_file_refusal_for(runtime)?;
        Some((target.probe_rs_target.clone(), refusal.clone()))
    }

    // Failures by lower-cased probe-rs name (gate and doors)
    fn user_file_refusal_for(&self, session: &Runtime<W>) -> Option<&UserFileRefusal> {
        let target = session.target.as_ref()?;
        let key = target.probe_rs_target.to_ascii_lowercase();
        self.user_file_refusals.get(&key)
    }

    // Check persistent mutation, refusal names first failing check
    // Special regions and protection stay with worker region policy
    fn check_mutation(
        &self,
        session: SessionId,
        command: &WorkerCommand,
        grant: Option<&MutationGrant>,
    ) -> Result<Option<AcceptedUserFile>, SessionError> {
        use MutationRefusal::{EraseTokenMismatch, IdentityNotExact, NoTarget};
        let refused = |cause| Err(SessionError::MutationRefused(cause));
        let runtime = self.runtime(session)?;
        let Some(target) = runtime.target.as_ref() else {
            return refused(NoTarget);
        };
        // Require resolved or explicit identity (fails closed)
        if !matches!(
            target.identity_confidence,
            Some(IdentityConfidence::Resolved | IdentityConfidence::Explicit)
        ) {
            return refused(IdentityNotExact);
        }
        // Failing user file needs acceptance of target and every check
        let accepted = match self.user_file_refusal_for(runtime) {
            None => None,
            Some(refusal) => {
                let acceptance = grant.and_then(|grant| grant.acceptance.as_ref());
                let passes = acceptance.is_some_and(|acceptance| {
                    acceptance.target == target.probe_rs_target
                        && refusal
                            .checks
                            .iter()
                            .all(|check| acceptance.checks.contains(check))
                });
                let refusal = refusal.clone();
                if !passes {
                    return Err(SessionError::UserFileCheckFailed(Box::new(refusal)));
                }
                Some(AcceptedUserFile {
                    target: target.probe_rs_target.clone(),
                    refusal,
                })
            }
        };
        // Match erase token to target, region, range and unverified identity,
        // and for a full or chip erase to the region list and sequence flag
        let erase_token = grant.and_then(|grant| grant.erase_token.as_ref());
        let full = || {
            let facts = runtime.facts.as_ref();
            let regions = facts.map_or_else(Vec::new, |facts| facts.erase_all_regions.clone());
            let sequence = facts.is_some_and(|facts| facts.erase_sequence);
            EraseToken::for_full_erase(target, regions, sequence)
        };
        let expected = match command {
            command if command.erases_chip() => Some(full()),
            WorkerCommand::FlashErase { region, range, .. } => Some(EraseToken {
                range: *range,
                ..EraseToken::for_target(target, *region)
            }),
            _ => None,
        };
        let authorized = expected.is_none() || erase_token == expected.as_ref();
        if !authorized {
            return refused(EraseTokenMismatch);
        }
        Ok(accepted)
    }
}

// Core goes from running or locked up to halted
fn newly_halted(before: CoreExecution, after: CoreExecution) -> bool {
    !matches!(before, CoreExecution::Halted { .. }) && matches!(after, CoreExecution::Halted { .. })
}

// Step a wait count by one (never below 0)
fn step_waiting(count: &mut usize, waiting: bool) {
    *count = if waiting {
        *count + 1
    } else {
        count.saturating_sub(1)
    };
}

// Issued event summary (arguments a feed reader needs, never the image)
//   image_bytes: staged image length of a flash program
fn issued_summary(command: &WorkerCommand, image_bytes: Option<u64>) -> Option<OperationSummary> {
    match command {
        WorkerCommand::FlashProgram {
            format,
            base_address,
            ..
        }
        | WorkerCommand::FlashVerify {
            format,
            base_address,
            ..
        } => Some(OperationSummary {
            image_bytes,
            base_address: base_address.filter(|_| *format == ImageFormat::Raw),
            format: Some((*format).into()),
            ..OperationSummary::default()
        }),
        WorkerCommand::FlashErase { region, range, .. } => Some(OperationSummary {
            region: Some((*region).into()),
            address: range.map(|range| range.start),
            length: range.map(|range| range.end.saturating_sub(range.start)),
            ..OperationSummary::default()
        }),
        // GDB range erase is always of main flash
        WorkerCommand::FlashEraseRange { address, length } => Some(OperationSummary {
            region: Some(opi_protocol::FlashRegion::Main.into()),
            address: Some(*address),
            length: Some(*length),
            ..OperationSummary::default()
        }),
        WorkerCommand::ReadMemory {
            address,
            length,
            access_width,
        } => Some(OperationSummary {
            address: Some(*address),
            length: u64::try_from(*length).ok(),
            access_width: access_width.map(Lenient::Known),
            ..OperationSummary::default()
        }),
        WorkerCommand::WriteMemory {
            address,
            data,
            access_width,
        } => Some(OperationSummary {
            address: Some(*address),
            length: u64::try_from(data.len()).ok(),
            access_width: access_width.map(Lenient::Known),
            data: (data.len() <= OPERATION_VALUE_BYTES).then(|| data.clone()),
            ..OperationSummary::default()
        }),
        WorkerCommand::ReadRegister { name } => Some(OperationSummary {
            register: Some(name.clone()),
            ..OperationSummary::default()
        }),
        WorkerCommand::WriteRegister { name, value } => Some(OperationSummary {
            register: Some(name.clone()),
            value: Some(*value),
            ..OperationSummary::default()
        }),
        WorkerCommand::BreakpointSet { address, kind } => Some(OperationSummary {
            address: Some(*address),
            breakpoint_kind: Some((*kind).into()),
            ..OperationSummary::default()
        }),
        WorkerCommand::WatchpointSet {
            address, access, ..
        } => Some(OperationSummary {
            address: Some(*address),
            access: Some((*access).into()),
            ..OperationSummary::default()
        }),
        WorkerCommand::BreakpointClear { address } | WorkerCommand::WatchpointClear { address } => {
            Some(OperationSummary {
                address: Some(*address),
                ..OperationSummary::default()
            })
        }
        WorkerCommand::Hello { .. }
        | WorkerCommand::Attach { .. }
        | WorkerCommand::Detach
        | WorkerCommand::Halt { .. }
        | WorkerCommand::Run
        | WorkerCommand::Step
        | WorkerCommand::Reset
        | WorkerCommand::ResetHalt { .. }
        | WorkerCommand::ListRegisters
        | WorkerCommand::DescribeTarget
        | WorkerCommand::Cancel { .. }
        | WorkerCommand::Shutdown
        | WorkerCommand::Detect { .. }
        | WorkerCommand::Status
        | WorkerCommand::RttAttach { .. }
        | WorkerCommand::RttPoll { .. }
        | WorkerCommand::RttWrite { .. }
        | WorkerCommand::LoadDebugInfo { .. }
        | WorkerCommand::StackTrace { .. } => None,
    }
}

/// Comparator kind of a re-arm refusal
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Comparator {
    Breakpoint,
    Watchpoint,
}

/// Comparator set the worker refused after a reset
#[derive(Debug)]
pub(crate) struct Refused {
    pub(crate) unit: Comparator,
    pub(crate) address: u64,
    pub(crate) error: WorkerError,
}

/// Outcome of setting comparators again after a reset
#[derive(Debug, Default)]
pub(crate) struct Rearmed {
    pub(crate) refused: Vec<Refused>,
    /// Loss that stopped the re-arm
    pub(crate) lost: Option<WorkerError>,
}
