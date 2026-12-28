//! Session internals (phase, worker slot, pending commands)

use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use super::*;

// Session Phase (wire state and detached reason derive from it)
#[derive(Debug)]
pub(super) enum SessionPhase {
    Connected,
    Recovering,
    Detached(ReattachFailure),
}

impl SessionPhase {
    pub(super) fn state(&self) -> SessionState {
        match self {
            Self::Connected => SessionState::Connected,
            Self::Recovering => SessionState::Recovering,
            Self::Detached(_) => SessionState::Detached,
        }
    }

    pub(super) fn failure(&self) -> Option<&ReattachFailure> {
        match self {
            Self::Detached(failure) => Some(failure),
            Self::Connected | Self::Recovering => None,
        }
    }
}

// Worker Slot (idle, one command or one status exchange, never two)
// Commands and observer reads wait for status, status claims only idle
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "one slot per session, its command moved in and out once"
)]
pub(super) enum WorkerSlot {
    Idle,
    /// Command in flight, disconnect cancel flag (see long op), issue time
    Command(QueuedOperation, Arc<AtomicBool>, Instant),
    Status,
}

impl WorkerSlot {
    pub(super) fn command(&self) -> Option<&QueuedOperation> {
        match self {
            Self::Command(operation, ..) => Some(operation),
            Self::Idle | Self::Status => None,
        }
    }

    pub(super) fn cancel_asked(&self) -> Option<&Arc<AtomicBool>> {
        match self {
            Self::Command(_, asked, _) => Some(asked),
            Self::Idle | Self::Status => None,
        }
    }

    pub(super) fn command_started(&self) -> Option<Instant> {
        match self {
            Self::Command(.., started) => Some(*started),
            Self::Idle | Self::Status => None,
        }
    }

    pub(super) fn holds_command(&self) -> bool {
        self.command().is_some()
    }

    pub(super) fn holds_status(&self) -> bool {
        match self {
            Self::Status => true,
            Self::Idle | Self::Command(..) => false,
        }
    }

    // Take command, leave slot idle (status exchange stays)
    pub(super) fn take_command(&mut self) -> Option<QueuedOperation> {
        match std::mem::replace(self, Self::Idle) {
            Self::Command(operation, ..) => Some(operation),
            held @ (Self::Idle | Self::Status) => {
                *self = held;
                None
            }
        }
    }

    // Free status exchange slot (command stays)
    pub(super) fn release_status(&mut self) {
        match self {
            Self::Status => *self = Self::Idle,
            Self::Idle | Self::Command(..) => {}
        }
    }
}

#[derive(Debug)]
pub(super) struct Runtime<W> {
    pub(super) probe: ProbeRecord,
    // Fixed at attach (kept by rebuilt worker)
    pub(super) target: Option<TargetIdentity>,
    // First worker attach (repeated by replacement, None if never attached)
    pub(super) attach: Option<WorkerCommand>,
    // Facts frozen at first attach (replacement must report same)
    pub(super) facts: Option<SessionFacts>,
    // Attach operation id (first operation, in attach result)
    pub(super) attach_operation_id: u64,
    pub(super) worker: W,
    pub(super) generation: u64,
    pub(super) phase: SessionPhase,
    pub(super) execution: CoreExecution,
    // Hub left the core at its reset, not run since (nothing new in RTT)
    // Set only from the hub's own reset reply, never from a poll
    pub(super) not_run_since_reset: bool,
    // Hardware breakpoints and watchpoints set by session (not by lease)
    // Kept on takeover, none after rebuild (attach clears comparators)
    pub(super) breakpoints: BTreeSet<u64>,
    // Access and length kept so a reset can set each again
    pub(super) watchpoints: BTreeMap<u64, (WatchAccess, u32)>,
    // Watchpoints that matched at the last halt (a command that moved
    // the core empties it)
    pub(super) matched_watchpoints: Vec<u64>,
    pub(super) observers: HashSet<ConnectionId>,
    pub(super) slot: WorkerSlot,
    // Waiting controller commands (block new status and observer reads)
    pub(super) commands_waiting: usize,
    // Waiting observer reads (block RTT drains, the tick yields once)
    pub(super) observer_reads_waiting: usize,
    // Requests with a start cutoff waiting behind a running command
    pub(super) busy_waits: usize,
    // Last tick yielded to a waiting observer read (next one claims)
    pub(super) tick_yielded: bool,
    // Poll found observer read in slot (observer reads wait until poll runs)
    pub(super) poll_due: bool,
    // Worker crash rebuilds (never reset, counts against restart budget)
    pub(super) crash_rebuilds: u32,
    // Resets opi-hub did not command (never reset)
    pub(super) external_resets: u64,
    // Last halted status poll (None while not halted)
    pub(super) halted_polled_at: Option<Instant>,
    // Serial verdict of the claim (rebuilt door takes the same port rule)
    pub(super) probe_serial: ProbeSerial,
    pub(super) rtt: RttSession,
    // Re-attach try owed after a failed one (session stays recovering)
    pub(super) reattach_retry: Option<ReattachRetry<W>>,
    // Present when the first attach asked for semihosting
    pub(super) semihosting: Option<SemihostingConsole>,
}

/// Semihosting console of a session (lives as long as the session)
///
/// Feed run key is the stream ([`stream_key`]), never an RTT epoch
#[derive(Debug)]
pub(crate) struct SemihostingConsole {
    pub(super) feed: Arc<RttFeed>,
    pub(super) unsupported: u64,
    pub(super) exit: Option<SemihostingExit>,
    // Calls served since the last poll (next poll runs at once)
    pub(super) repoll: bool,
}

impl SemihostingConsole {
    // Console of an attach that asked for it (None otherwise)
    pub(super) fn of_attach(attach: Option<&WorkerCommand>) -> Option<Self> {
        matches!(
            attach,
            Some(WorkerCommand::Attach {
                semihosting: true,
                ..
            })
        )
        .then(|| Self {
            feed: Arc::new(RttFeed::new()),
            unsupported: 0,
            exit: None,
            repoll: false,
        })
    }
}

/// Feed run key of a stream
pub(crate) fn stream_key(stream: SemihostingStream) -> u64 {
    match stream {
        SemihostingStream::Stdout => 0,
        SemihostingStream::Stderr => 1,
    }
}

/// Stream of a feed run key (only `stream_key` writes keys)
pub(crate) fn key_stream(key: u64) -> SemihostingStream {
    if key == stream_key(SemihostingStream::Stderr) {
        SemihostingStream::Stderr
    } else {
        SemihostingStream::Stdout
    }
}

impl<W> Runtime<W> {
    // End RTT and console feeds (wakes waiting reads)
    pub(super) fn end_feeds(&self) {
        self.rtt.end();
        if let Some(console) = &self.semihosting {
            console.feed.end();
        }
    }

    // Command runs the core: halt record and reset mark cleared
    pub(super) fn command_moves_core(&mut self, reads_status: bool) {
        self.rtt.core_ran();
        self.not_run_since_reset = false;
        // A refused flash keeps the exit, so a flash clears it at its end
        if !reads_status {
            self.forget_exit();
        }
    }

    // Told semihosting exit no longer describes the core
    pub(super) fn forget_exit(&mut self) {
        if let Some(console) = self.semihosting.as_mut() {
            console.exit = None;
        }
    }

    // Core state read by a replacement worker (lost flash keeps no exit)
    pub(super) fn core_rebuilt(&mut self, rebuilt: CoreExecution, after_flash: bool) {
        // Core still halted on the exit told before the loss, which a run,
        // step or reset lost on its way ended
        // The new worker cannot see it there, so the hub keeps it
        let on_exit = !after_flash
            && self
                .semihosting
                .as_ref()
                .is_some_and(|console| console.exit.is_some())
            && matches!(
                (self.execution, rebuilt),
                (
                    CoreExecution::Halted {
                        stop_reason: StopReason::SemihostingExit
                    },
                    CoreExecution::Halted { .. }
                )
            );
        if !on_exit {
            self.execution = rebuilt;
            self.forget_exit();
        }
    }
}

/// Status exchange claimed on worker slot
#[derive(Debug)]
pub(crate) struct PendingStatus<W> {
    pub(super) generation: u64,
    pub(crate) worker: W,
}

impl<W> PendingStatus<W> {
    /// Loss as this exchange found it
    pub(crate) fn loss(&self, cause: HubLoss) -> SessionLoss {
        SessionLoss {
            generation: self.generation,
            cause,
            after_flash: false,
        }
    }
}

impl<W> Runtime<W> {
    /// First watchpoint that matched at the last halt and is still set
    ///
    /// Status, the state event and the halt or step summary name this one
    pub(super) fn named_watchpoint(&self) -> Option<u64> {
        self.matched_watchpoints
            .iter()
            .find(|address| self.watchpoints.contains_key(address))
            .copied()
    }

    /// Matched watchpoints the session still has, in the order given
    pub(super) fn still_set(&self, matched: Vec<u64>) -> Vec<u64> {
        matched
            .into_iter()
            .filter(|address| self.watchpoints.contains_key(address))
            .collect()
    }

    /// Target epoch (rebuilds plus resets the hub did not command)
    pub(super) fn target_epoch(&self) -> u64 {
        self.generation.saturating_add(self.external_resets)
    }

    /// Under-reset session whose hot re-attach failed
    pub(super) fn reset_hint(&self) -> bool {
        let reattach_failed = self
            .phase
            .failure()
            .is_some_and(|failure| failure.code() == SessionDetachedReason::ReattachFailed);
        let under_reset = matches!(
            self.attach,
            Some(WorkerCommand::Attach {
                under_reset: true,
                ..
            })
        );
        reattach_failed && under_reset
    }

    /// Err(SessionDetached), with the hint, when detached
    pub(super) fn refuse_detached(&self) -> Result<(), SessionError> {
        if self.phase.state() == SessionState::Detached {
            return Err(SessionError::SessionDetached {
                under_reset_hint: self.reset_hint(),
            });
        }
        Ok(())
    }
}

impl<W: Clone> Runtime<W> {
    /// Claim worker slot for status exchange
    ///
    /// Only when connected and nothing holds or waits for slot
    pub(super) fn claim_status(&mut self) -> Option<PendingStatus<W>> {
        if self.phase.state() != SessionState::Connected || self.slot_taken() {
            return None;
        }
        self.slot = WorkerSlot::Status;
        self.poll_due = false;
        Some(self.pending_status())
    }

    /// Claim worker slot for back-to-back RTT drain
    ///
    /// Only in a run with a subscriber while connected
    /// Also on a halted core, so the run reads its backlog
    /// Never on a core not run since its reset (nothing new to read)
    /// Polls a live handle only (attach waits for the tick)
    /// Never clears a due poll (tick goes first)
    pub(super) fn claim_drain(&mut self) -> Result<PendingStatus<W>, NextDrain> {
        if !self.rtt.in_run()
            || !self.rtt.subscribed()
            || !self.rtt.attached(self.generation)
            || self.phase.state() != SessionState::Connected
            || self.not_run_since_reset
        {
            return Err(NextDrain::Ended);
        }
        if self.poll_due {
            return Err(NextDrain::TickDue);
        }
        if self.slot_taken() || self.observer_reads_waiting > 0 {
            return Err(NextDrain::Refused);
        }
        self.slot = WorkerSlot::Status;
        Ok(self.pending_status())
    }

    // Slot held or a controller command waits for it
    fn slot_taken(&self) -> bool {
        self.slot.holds_command() || self.slot.holds_status() || self.commands_waiting > 0
    }

    fn pending_status(&self) -> PendingStatus<W> {
        PendingStatus {
            generation: self.generation,
            worker: self.worker.clone(),
        }
    }

    // Due poll makes observer reads wait (only while poll would claim)
    pub(super) fn poll_pending(&self) -> bool {
        self.poll_due
            && self.phase.state() == SessionState::Connected
            && !matches!(self.execution, CoreExecution::Halted { .. })
    }
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts of one command, not one state"
)]
#[derive(Debug)]
pub(crate) struct PendingCommand<W> {
    pub(crate) operation_id: u64,
    pub(super) generation: u64,
    pub(crate) worker: W,
    pub(super) owned: Option<OwnedChange>,
    // Read effect with status after reply
    pub(super) reads_status: bool,
    // Halt answer goes through after_halt (may keep the held reason)
    pub(super) is_halt: bool,
    // Verify writes nothing, so the ELF RTT block and header stay
    pub(super) keeps_flashed: bool,
    // RTT step after command (halt drain or write handle drop)
    pub(super) rtt_after: RttAfter,
    // One RTT drain before command (due mark or owed catch-up)
    pub(super) rtt_due: bool,
    // Refused at least once before it began (no drain before or after)
    pub(super) waited: bool,
    // Set when disconnect asks to cancel
    pub(super) cancel_asked: Arc<AtomicBool>,
    // Non-alias NVM flash step from attach (flash idle adds a margin)
    pub(super) flash_step: Option<Duration>,
    // Watchpoints a halt, step or reset reply says matched
    pub(super) acked: Vec<u64>,
    // Console report a halt reply carries
    pub(super) console: Option<SemihostingReport>,
    // Command ran the core (a halted end is a new halt)
    pub(super) moves_core: bool,
}

impl<W> PendingCommand<W> {
    /// Keep the watchpoints a halt, step or reset reply says matched, and
    /// the console report of a halt
    pub(crate) fn keep_acked(&mut self, replied: &Result<WorkerReply, WorkerError>) {
        if let Ok(WorkerReply::Ack {
            watchpoints,
            semihosting,
            ..
        }) = replied
        {
            self.acked.clone_from(watchpoints);
            self.console.clone_from(semihosting);
        }
    }

    /// Worker generation command was sent on
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Loss as this command found it
    pub(crate) fn loss(&self, cause: HubLoss) -> SessionLoss {
        SessionLoss {
            generation: self.generation,
            cause,
            after_flash: self.reads_status,
        }
    }
}

/// Reply code and data from one reason row (hub or worker error)
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CodedError {
    pub(crate) code: i32,
    pub(crate) data: opi_protocol::RpcErrorData,
}

/// Command outcome (success, opi-hub error, refusal or cancel)
///
/// Refusal and cancel apply nothing
/// Refusal carries worker error (result event and reply use same value)
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CommandOutcome {
    Succeeded(Option<CoreExecution>),
    /// Finished, then the hub failed the call (state as Succeeded)
    FinishedWithError(Option<CoreExecution>, Box<CodedError>),
    Refused(WorkerError),
    /// Stopped at a safe or stop point (stop error, None for a flash)
    Cancelled(Option<WorkerError>),
}
