//! Sessions: attach, command, status, rebuild (worker calls opi-hub free)

use opi_protocol::{FALLBACK_ERASE_WARNING, RttReadBytes, VerifyEffect};

use super::*;

/// opi-hub access for a flow (locked inside with only, workers free)
pub(crate) trait HubAccess<W: SessionWorker> {
    /// Run closure on opi-hub (under its lock, released on return)
    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<W>) -> R) -> R;
    /// One discovery (no hub borrow held)
    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure>;
    /// Reserve probe for attach (nothing else opens it)
    ///
    /// An access may do more in the same lock hold, and wait after it
    fn reserve(&mut self, probe: &ProbeRecord) -> Result<ProbeReservation, SessionError> {
        self.with(|h| h.reserve(probe))
    }
    /// Start worker (no hub borrow held)
    fn start(&mut self, probe: &ProbeRecord) -> Result<W, WorkerError>;
    /// Start the replacement of a crash rebuild (never the cold budget)
    fn start_rebuild(&mut self, probe: &ProbeRecord) -> Result<W, WorkerError> {
        self.start(probe)
    }
    /// Slot wait before refusal (status exchange or observer read)
    fn wait_deadlines(&self) -> WaitDeadlines;
    /// GDB door a rebuild binds (sessions never name the GDB server)
    type Door: RebuildDoor;
    /// Bind door of rebuilt session (no hub borrow held, None binds none)
    fn bind_door(
        &mut self,
        _session: SessionId,
        _probe: &ProbeRecord,
        _serial: &ProbeSerial,
    ) -> Option<Self::Door> {
        None
    }
    /// Serve door after the rebuild hold (`recorded` is its endpoint id)
    ///
    /// Unrecorded door is dropped, its listener closes
    fn serve_door(&mut self, _session: SessionId, _door: Self::Door, _recorded: Option<u64>) {}
    /// Test hold before slot-freeing section of a flash (none by default)
    #[cfg(test)]
    fn hold_flash_section(&mut self) {}
}

/// Door bound for a rebuild
pub(crate) trait RebuildDoor {
    /// Bound address and port fallback flag (None when bind failed)
    fn opened(&self) -> Option<(SocketAddr, bool)>;
    /// Withheld door (fixed port held by another account)
    fn withheld(&self) -> Option<opi_protocol::GdbDoorWithheld> {
        None
    }
}

/// No door (test access that binds none)
#[cfg(test)]
pub(crate) enum NoDoor {}

#[cfg(test)]
impl RebuildDoor for NoDoor {
    fn opened(&self) -> Option<(SocketAddr, bool)> {
        match *self {}
    }
}

/// Worker slot wait (zero refuses at once)
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WaitDeadlines {
    pub(crate) status: Duration,
    pub(crate) read: Duration,
}

// opi-hub time per session command besides worker
// Blocking thread hand-off is timed apart as sched_us
#[derive(Debug, Default)]
pub(crate) struct CommandTiming {
    // opi-hub lock before queueing
    pub(crate) lock: Duration,
    // Whole worker wait (queue, IPC, execution)
    pub(crate) wait: Duration,
    // Controller commands already waiting for slot on arrival
    pub(crate) waiting: usize,
    // Worker requests this command queued (its own thread)
    pub(crate) exchanges: u64,
}

// Rebuild Outcome
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RebuildOutcome {
    // Replacement reported (session took its report, connected)
    Rebuilt,
    // Replacement reported (session took its report, detached)
    Detached,
    // Session could not take replacement
    Failed,
    // No replacement worker started
    StartFailed,
    // Session closed during rebuild
    Closed,
    // Try failed, the next one owed (session stays recovering)
    Retrying,
}

impl RebuildOutcome {
    /// Outcome word of the rebuild and recover lines
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Rebuilt => "rebuilt",
            Self::Detached => "detached",
            Self::Failed => "failed",
            Self::StartFailed => "start-failed",
            Self::Closed => "closed",
            Self::Retrying => "try-failed",
        }
    }
}

// Rebuild timing (replacement start, repeated attach)
#[derive(Debug, Default)]
pub(crate) struct RebuildTiming {
    pub(crate) start: Duration,
    pub(crate) reattach: Duration,
}

/// Flow step result (any rebuild it ran wrote its own lines)
pub(crate) type Recovered = Result<(), SessionError>;

/// Timing line per session rebuild (`OPI_HUB_TIMING=1`)
///
/// Cause, worker start time, reattach time and outcome
pub(crate) fn rebuild_line(
    at_unix_ms: u128,
    cause: HubLoss,
    timing: &RebuildTiming,
    total: Duration,
    outcome: RebuildOutcome,
) -> String {
    format!(
        "TIMING hub-rebuild at_unix_ms={at_unix_ms} cause={cause:?} start_us={} reattach_us={} total_us={} outcome={}",
        timing.start.as_micros(),
        timing.reattach.as_micros(),
        total.as_micros(),
        outcome.word()
    )
}

// Worker exchange whose failure lost a session
#[derive(Debug, Clone, Copy)]
pub(crate) enum LossExchange {
    Command,
    PostFlashStatus,
}

impl LossExchange {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Command => "command",
            Self::PostFlashStatus => "post-flash status",
        }
    }
}

// Loss line (timing on or off): session, exchange, worker error
// Every variant named, so a new one must be placed here
pub(crate) fn loss_line(session: SessionId, exchange: LossExchange, error: &WorkerError) -> String {
    let detail = match error {
        WorkerError::Timeout => "timeout".to_owned(),
        WorkerError::Typed { code, message, .. }
        | WorkerError::WriteFault { code, message, .. }
        | WorkerError::ReadFault { code, message, .. } => {
            format!("{}: {message}", code.as_str())
        }
        WorkerError::QueueFull
        | WorkerError::Malformed(_)
        | WorkerError::Crashed
        | WorkerError::Ipc(_)
        | WorkerError::Stopped
        | WorkerError::Aborted
        // Never a loss (command_loss), named to stay exhaustive
        | WorkerError::ProbeMismatch { .. }
        | WorkerError::Catalog { .. }
        | WorkerError::Cancelled
        | WorkerError::DeadlineStopped { .. }
        | WorkerError::CancelledAfterWrite { .. }
        | WorkerError::LineTooLong { .. }
        | WorkerError::Expired => error.to_string(),
    };
    format!(
        "loss: session {session}: {} failed: {detail}",
        exchange.word()
    )
}

// Recover line (timing on or off): rebuild outcome and its time
pub(crate) fn recover_line(session: SessionId, outcome: RebuildOutcome, total: Duration) -> String {
    format!(
        "recover: session {session}: {} in {} ms",
        outcome.word(),
        total.as_millis()
    )
}

/// Attach failure of a claimed probe
#[derive(Debug)]
pub(crate) enum AttachFailure {
    /// No worker started or caller exchange failed
    Worker(WorkerError),
    /// Caller cancelled before install
    Cancelled,
    /// opi-hub refused install
    Install(SessionError),
}

/// Claimed probe serial (unique within its discovery or not)
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProbeSerial {
    Unique(String),
    Missing,
    /// Another probe in same discovery reports this serial
    Shared,
}

/// Select named probe from one discovery and reserve it
pub(crate) fn claim_probe<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    name: &str,
) -> Result<(ProbeRecord, ProbeReservation, ProbeSerial), SessionError> {
    let (probe, serial) = select_with_serial(hub, name)?;
    let reservation = hub.reserve(&probe)?;
    Ok((probe, reservation, serial))
}

// Select named probe from one discovery (with its serial status)
fn select_with_serial<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    name: &str,
) -> Result<(ProbeRecord, ProbeSerial), SessionError> {
    let probes = hub.discover()?;
    let serials: Vec<Option<String>> = probes.iter().map(|probe| probe.serial.clone()).collect();
    let probe = select_probe(probes, name)?;
    let serial = serial_of(&serials, &probe);
    Ok((probe, serial))
}

// Probe serial against the serials of its discovery
fn serial_of(serials: &[Option<String>], probe: &ProbeRecord) -> ProbeSerial {
    match &probe.serial {
        None => ProbeSerial::Missing,
        Some(serial)
            if serials
                .iter()
                .flatten()
                .filter(|other| *other == serial)
                .count()
                > 1 =>
        {
            ProbeSerial::Shared
        }
        Some(serial) => ProbeSerial::Unique(serial.clone()),
    }
}

/// Watcher claim result (probe reserved, or its session joined)
#[allow(
    clippy::large_enum_variant,
    reason = "one value per claim, moved once into the attach"
)]
pub(crate) enum Claim<T> {
    Reserved(ProbeRecord, ProbeReservation, ProbeSerial),
    Joined(T),
}

/// Claim probe for attach without key (join existing session)
///
/// Join runs in one hold with the session instead of refusal
/// Session closed between refusal and hold keeps the refusal
pub(crate) fn claim_or_join<W: SessionWorker, T>(
    hub: &mut impl HubAccess<W>,
    name: &str,
    join: impl FnOnce(&mut SessionHub<W>, SessionId) -> T,
) -> Result<Claim<T>, SessionError> {
    let (probe, serial) = select_with_serial(hub, name)?;
    match hub.reserve(&probe) {
        Ok(reservation) => Ok(Claim::Reserved(probe, reservation, serial)),
        Err(SessionError::Coordination(CoordinationError::AlreadyAttached)) => hub
            .with(|h| {
                let session = h.coordinator.session_for_probe(&probe.selector)?;
                Some(join(h, session))
            })
            .map(Claim::Joined)
            .ok_or(CoordinationError::AlreadyAttached.into()),
        Err(error) => Err(error),
    }
}

/// Attach claimed probe (start worker, exchange opi-hub free, install)
///
/// One hold: cancel check, install, caller result (e.g. GDB endpoint)
/// Failure: worker shut down opi-hub free, then untaken reservation freed
/// Credential controls when hold is set, else observes
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one step of the attach the two callers drive differently"
)]
pub(crate) fn attach_claimed<W: SessionWorker, T>(
    hub: &mut impl HubAccess<W>,
    reservation: &mut Option<ProbeReservation>,
    probe: ProbeRecord,
    credential: &ConnectionCredential,
    exchange: impl FnOnce(&W) -> Result<Attachment, WorkerError>,
    cancelled: impl FnOnce() -> bool,
    installed: impl FnOnce(&mut SessionHub<W>, SessionId) -> T,
    hold: bool,
) -> Result<(SessionId, T), AttachFailure> {
    // Detect open just failed recovery (no further open)
    if let Some(refusal) = hub.with(|h| h.needs_replug(&probe.selector)) {
        release(hub, reservation);
        return Err(AttachFailure::Install(refusal));
    }
    let worker = match hub.start(&probe) {
        Ok(worker) => worker,
        Err(error) => {
            release(hub, reservation);
            return Err(AttachFailure::Worker(error));
        }
    };
    let exchanged = exchange(&worker);
    let tagged = worker.clone();
    // Check, install, build result in one hold (no cancel or detach between)
    let finished = hub.with(|h| {
        if cancelled() {
            return Err((AttachFailure::Cancelled, worker));
        }
        let attachment = match exchanged {
            Ok(attachment) => attachment,
            Err(error) => return Err((AttachFailure::Worker(error), worker)),
        };
        let taken = reservation.take().expect("held until installed");
        match h.install_reserved(taken, probe, attachment, worker, credential, hold) {
            Ok(session) => Ok((session, installed(h, session))),
            Err((error, worker)) => Err((AttachFailure::Install(error), worker)),
        }
    });
    let (session, built) = finished.map_err(|(failure, worker)| {
        let _ = shut_down_closing(hub, &worker);
        release(hub, reservation);
        failure
    })?;
    // Tag outside the hub lock (timing line write)
    tagged.tag_session(session);
    Ok((session, built))
}

// End reservation no install took
fn release<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    reservation: &mut Option<ProbeReservation>,
) {
    if let Some(held) = reservation.take() {
        hub.with(|h| h.release_probe(held));
    }
}

// Slot recheck interval while waiting for status exchange
pub(crate) const STATUS_WAIT_POLL: Duration = Duration::from_millis(5);

// Busy waits per session (next refused queue_full)
pub(crate) const BUSY_WAIT_CAP: usize = 16;

// Begin command, waiting for busy slot up to status or read deadline
// Wait on a running command only with start cutoff (BUSY_WAIT_CAP)
#[allow(
    clippy::too_many_arguments,
    reason = "mutation grant and image length go beside the command"
)]
pub(crate) fn begin_waiting<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    credential: &ConnectionCredential,
    kind: Method,
    command: &WorkerCommand,
    grant: Option<&MutationGrant>,
    image_bytes: Option<u64>,
    timing: &mut CommandTiming,
) -> Result<PendingCommand<W>, SessionError> {
    begin_waiting_until(
        hub,
        session,
        credential,
        kind,
        command,
        grant,
        image_bytes,
        timing,
        None,
    )
}

// As begin_waiting, refused operation_in_flight once cutoff passes
// Cutoff checked each turn, raised wait count then cleared
#[allow(
    clippy::too_many_arguments,
    reason = "mutation grant, image length and start cutoff go beside the command"
)]
pub(crate) fn begin_waiting_until<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    credential: &ConnectionCredential,
    kind: Method,
    command: &WorkerCommand,
    grant: Option<&MutationGrant>,
    image_bytes: Option<u64>,
    timing: &mut CommandTiming,
    cutoff: Option<std::time::Instant>,
) -> Result<PendingCommand<W>, SessionError> {
    let started = std::time::Instant::now();
    let deadlines = hub.wait_deadlines();
    let status_deadline = started + deadlines.status;
    // Count this wait raised (controller or not, kept across lease change)
    let mut raised: Option<bool> = None;
    // Waiter holds busy wait
    let mut busy = false;
    let mut first = true;
    loop {
        let locking = std::time::Instant::now();
        // One turn per lock hold (None means wait and retry)
        let turn = hub.with(|h| {
            timing.lock = locking.elapsed();
            if std::mem::take(&mut first)
                && let Ok(ahead) = h.commands_waiting(session)
            {
                timing.waiting = ahead;
            }
            let counted = !h.is_observer_read(session, credential, command);
            // Read class of the session, at its probe clock once it has a worker
            let read_deadline =
                started + h.session_read_deadline(session).unwrap_or(deadlines.read);
            if let Err(error) = wait_ended(h, cutoff, credential) {
                leave_wait(h, session, raised, busy);
                return Err(error);
            }
            let begun =
                h.begin_authorized_command(session, credential, kind, command, grant, image_bytes);
            let now = std::time::Instant::now();
            let mut busy_wait = false;
            let waits = match begun {
                Err(SessionError::StatusInFlight) => now < status_deadline,
                Err(SessionError::ObserverReadInFlight) => now < read_deadline,
                // A scan step is a memory read: wait it out as one
                Err(SessionError::OperationInFlight) => {
                    let rtt = h.rtt_final_turn(session, kind, now)
                        || counted && now < read_deadline && h.rtt_step_in_flight(session, now);
                    // Wait behind running command only with cutoff
                    busy_wait = !rtt && cutoff.is_some();
                    rtt || busy_wait
                }
                Ok(_)
                | Err(
                    SessionError::Discovery(_)
                    | SessionError::Coordination(_)
                    | SessionError::Lease { .. }
                    | SessionError::Worker(_)
                    | SessionError::UnknownSession
                    | SessionError::ObserverMutation(_)
                    | SessionError::SnapshotRequired
                    | SessionError::EventSequence
                    | SessionError::NoOperationInFlight
                    | SessionError::StaleGeneration
                    | SessionError::SessionDetached { .. }
                    | SessionError::TargetRecovering
                    | SessionError::MutationRefused(_)
                    | SessionError::UserFileCheckFailed(_)
                    | SessionError::BreakpointRefused(_)
                    | SessionError::WatchpointRefused(_)
                    | SessionError::CapabilityRefused(_)
                    | SessionError::NoFlashStep(_)
                    | SessionError::RttBlockMismatch(_)
                    | SessionError::RttChannelMissing
                    | SessionError::RttNotSubscribed
                    | SessionError::HubStopping
                    | SessionError::ConnectionClosed
                    | SessionError::BusyWaitersFull
                    | SessionError::ProbeNeedsReplug { .. },
                ) => false,
            };
            if busy_wait && !busy {
                if h.busy_waits(session)? >= BUSY_WAIT_CAP {
                    leave_wait(h, session, raised, false);
                    return Err(SessionError::BusyWaitersFull);
                }
                h.set_busy_waiting(session, true)?;
                busy = true;
            }
            if waits {
                if raised.is_none() {
                    set_waiting(h, session, counted, true)?;
                    raised = Some(counted);
                }
                return Ok(None);
            }
            leave_wait(h, session, raised, busy);
            begun.map(Some)
        });
        log_if_closed(&turn, credential.connection_id(), kind);
        match turn? {
            Some(mut pending) => {
                pending.waited = raised.is_some();
                return due_drain(hub, session, pending);
            }
            None => std::thread::sleep(STATUS_WAIT_POLL),
        }
    }
}

// Step controller wait count (nothing overtakes) or observer count
// Observer count apart: drains skip it, the tick yields once
fn set_waiting<W: SessionWorker>(
    h: &mut SessionHub<W>,
    session: SessionId,
    controller: bool,
    waiting: bool,
) -> Result<(), SessionError> {
    if controller {
        h.set_command_waiting(session, waiting)
    } else {
        h.set_observer_read_waiting(session, waiting)
    }
}

// End wait on passed cutoff or closed caller
fn wait_ended<W: SessionWorker>(
    h: &SessionHub<W>,
    cutoff: Option<std::time::Instant>,
    credential: &ConnectionCredential,
) -> Result<(), SessionError> {
    if crate::worker::start_expired(cutoff, std::time::Instant::now()) {
        return Err(SessionError::OperationInFlight);
    }
    h.refuse_closed(credential.connection_id())
}

// Clear counts this waiter raised (fails only for gone session)
fn leave_wait<W: SessionWorker>(
    h: &mut SessionHub<W>,
    session: SessionId,
    raised: Option<bool>,
    busy: bool,
) {
    if let Some(counted) = raised {
        let _ = set_waiting(h, session, counted, false);
    }
    if busy {
        let _ = h.set_busy_waiting(session, false);
    }
}

// Due RTT drain on claimed slot before its command
// Skipped after slot wait (call bound), loss leaves command unsent
fn due_drain<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    pending: PendingCommand<W>,
) -> Result<PendingCommand<W>, SessionError> {
    if !pending.rtt_due || pending.waited {
        return Ok(pending);
    }
    let Some(drained) = rtt_drain(hub, session, &pending.worker, true) else {
        return Ok(pending);
    };
    let generation = pending.generation;
    match hub.with(|h| h.finish_rtt(session, generation, &drained, true))? {
        Some(cause) => {
            recover(hub, session, pending.loss(cause))?;
            Err(SessionError::StaleGeneration)
        }
        None => Ok(pending),
    }
}

// Plan and run one RTT drain on a held slot (None when nothing to drain)
fn rtt_drain<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    worker: &W,
    catch_up: bool,
) -> Option<RttDrained> {
    let plan = hub.with(|h| h.rtt_plan(session, catch_up)).ok()??;
    Some(drain_rtt(worker, plan))
}

// Send drain commands outside opi-hub lock (bytes go to rings)
// Polls stop at first error or spent byte budget
fn drain_rtt<W: SessionWorker>(worker: &W, plan: RttDrainPlan) -> RttDrained {
    let (epoch, feeds) = match plan {
        RttDrainPlan::Attach { scan, pass } => {
            let result = rtt_attach_reply(worker.execute(WorkerCommand::RttAttach { scan }));
            return RttDrained::Attached { scan, pass, result };
        }
        RttDrainPlan::Poll { epoch, feeds } => (epoch, feeds),
        RttDrainPlan::One {
            epoch,
            channel,
            feed,
        } => (epoch, vec![(channel, feed)]),
    };
    let mut left = RTT_DRAIN_BYTES_PER_TICK;
    let (mut drained, mut dropped) = (0, 0);
    for (channel, feed) in feeds {
        // No budget left (worker refuses a 0-byte poll)
        let Ok(max_bytes) = RttReadBytes::new(left) else {
            break;
        };
        let error = match worker.execute(WorkerCommand::RttPoll { channel, max_bytes }) {
            Ok(WorkerReply::RttData { data, lost, .. }) => {
                left = left.saturating_sub(data.len());
                drained += data.len() as u64;
                dropped += feed.push(epoch, lost, &data);
                continue;
            }
            Ok(other) => WorkerError::Malformed(format!("rtt_poll: unexpected reply {other:?}")),
            Err(error) => error,
        };
        return RttDrained::Polled {
            drained,
            dropped,
            error: Some(error),
        };
    }
    RttDrained::Polled {
        drained,
        dropped,
        error: None,
    }
}

/// Whether a flash restarted the core (post-flash status meaning)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlashRestart {
    /// Not a flash, or core as the flash left it (status as read)
    NotRestarted,
    /// Flash did not restart the core and the worker says it sits at a
    /// reset halt probe-rs reported Ok, with nothing run after
    ResetHalted,
    /// Program finished and its run reset happened (status is new state)
    Restarted,
    /// Erase left core as it was (status is its state)
    CoreKept,
    /// Program asked to run, not restarted (status is its state)
    RunMissed,
    /// Verify that did not run the flash algorithm (status is its state)
    VerifyKept,
    /// Verify that ran the algorithm or failed (status is its state)
    ///
    /// The RTT handle ends after it, as target RAM may be overwritten
    VerifyRan,
}

/// Whether a command is a program asked to run after its write
pub(crate) fn asks_run(command: &WorkerCommand) -> bool {
    matches!(
        command,
        WorkerCommand::FlashProgram {
            reset: opi_protocol::ResetAfterProgram::Run,
            ..
        }
    )
}

impl FlashRestart {
    /// What the method and worker reply say
    ///
    /// Only a flash result can say restarted
    /// A reply that says the core sits at its reset halt comes first
    /// An erase kept the core when its flash result has no fallback warning
    /// A program asked to run that did not restart missed its run
    /// A verify kept the core when its reply says so, it stopped at its
    /// safe point or it was never sent
    pub(crate) fn of(
        method: Method,
        run_reset: bool,
        replied: &Result<WorkerReply, WorkerError>,
    ) -> Self {
        if method == Method::FlashVerify {
            let kept = verify_kept(replied);
            return if kept {
                Self::VerifyKept
            } else {
                Self::VerifyRan
            };
        }
        let erase = method == Method::FlashErase;
        match replied {
            Ok(WorkerReply::FlashResult {
                restarted: true, ..
            }) => Self::Restarted,
            Ok(WorkerReply::FlashResult {
                restarted: false,
                reset_halted: true,
                ..
            }) => Self::ResetHalted,
            Ok(WorkerReply::FlashResult {
                restarted: false,
                warnings,
                ..
            }) if erase && !warnings.iter().any(|line| line == FALLBACK_ERASE_WARNING) => {
                Self::CoreKept
            }
            Ok(WorkerReply::FlashResult {
                restarted: false, ..
            }) if method == Method::FlashProgram && run_reset => Self::RunMissed,
            Ok(
                WorkerReply::FlashResult {
                    restarted: false, ..
                }
                | WorkerReply::Ready { .. }
                | WorkerReply::Attached { .. }
                | WorkerReply::Detached { .. }
                | WorkerReply::Memory { .. }
                | WorkerReply::Ack { .. }
                | WorkerReply::Register { .. }
                | WorkerReply::RegisterList { .. }
                | WorkerReply::TargetDescription { .. }
                | WorkerReply::FlashProgress { .. }
                | WorkerReply::Cancelled { .. }
                | WorkerReply::CancelAck { .. }
                | WorkerReply::Shutdown
                | WorkerReply::Error { .. }
                | WorkerReply::Detected { .. }
                | WorkerReply::Status { .. }
                | WorkerReply::WriteFault { .. }
                | WorkerReply::ReadFault { .. }
                | WorkerReply::RttAttached { .. }
                | WorkerReply::RttData { .. }
                | WorkerReply::RttWritten { .. }
                | WorkerReply::DebugInfoLoaded { .. }
                | WorkerReply::StackTrace { .. },
            )
            | Err(_) => Self::NotRestarted,
        }
    }
}

/// RTT block of the ELF a flash command programmed (none clears)
/// and whether the flash cleared the old block header
///
/// Applied after any flash command, kept across worker rebuilds
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct FlashedBlock(pub(crate) Option<u64>, pub(crate) bool);

impl FlashedBlock {
    /// What the worker reply says (only an ELF program result has one)
    pub(crate) fn of(replied: &Result<WorkerReply, WorkerError>) -> Self {
        if let Ok(WorkerReply::FlashResult {
            rtt_control_block,
            outcome,
            ..
        }) = replied
        {
            let cleared = matches!(
                outcome,
                opi_protocol::FlashOutcome::Programmed | opi_protocol::FlashOutcome::Verified
            );
            return Self(*rtt_control_block, cleared);
        }
        Self(None, false)
    }
}

/// End command on worker result
///
/// Success records core state, refusal or cancel leaves session as was
/// Loss recovers session
/// Restart says whether a flash status is new firmware state
/// Flashed sets or clears the ELF RTT block after a flash command
pub(crate) fn end_command<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    pending: PendingCommand<W>,
    result: Result<Option<CoreExecution>, &WorkerError>,
    answer: Option<opi_protocol::OperationSummary>,
    restart: FlashRestart,
    flashed: FlashedBlock,
) -> Recovered {
    end_command_taking(
        hub, session, pending, result, answer, restart, flashed, None, None,
    )
    .0
}

/// `end_command` that also takes the stop cause of flash `take`
///
/// Cause taken in the section that frees the slot, `raised` is hub error
#[allow(
    clippy::too_many_arguments,
    reason = "end_command's seven steps plus the flash whose stop cause the section takes and opi-hub's error"
)]
pub(crate) fn end_command_taking<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    mut pending: PendingCommand<W>,
    result: Result<Option<CoreExecution>, &WorkerError>,
    answer: Option<opi_protocol::OperationSummary>,
    restart: FlashRestart,
    flashed: FlashedBlock,
    take: Option<u64>,
    raised: Option<Box<CodedError>>,
) -> (Recovered, Option<HubStopCause>) {
    // A flash refused at its start cutoff never ran (block and status kept)
    let expired = matches!(result, Err(WorkerError::Expired));
    if !expired {
        flash_effects(hub, session, &mut pending, restart, flashed);
    }
    let outcome = match result {
        Ok(execution) => match raised {
            Some(error) => CommandOutcome::FinishedWithError(execution, error),
            None => CommandOutcome::Succeeded(execution),
        },
        Err(WorkerError::Cancelled) => CommandOutcome::Cancelled(None),
        // Stopped at a stop point (worker and session kept)
        Err(
            error @ (WorkerError::DeadlineStopped { .. } | WorkerError::CancelledAfterWrite { .. }),
        ) => CommandOutcome::Cancelled(Some(error.clone())),
        Err(error) => match command_loss(error) {
            Some(cause) => {
                crate::lifecycle::hub_log(&loss_line(session, LossExchange::Command, error));
                return recover_taking(hub, session, pending.loss(cause), take);
            }
            None => CommandOutcome::Refused(error.clone()),
        },
    };
    // Read status on held slot after flash (nothing runs between)
    // Reply stands regardless (status loss recovered after, as for poll)
    let mut console = pending.console.take();
    // Halt, step or reset reply names the matched ones, a status again
    let acked = std::mem::take(&mut pending.acked);
    let mut matched = (!acked.is_empty()).then_some(acked);
    let read_status = pending.reads_status && !expired;
    let mut reset = None;
    let reported = read_status.then(|| {
        let read = read_after_flash(hub, session, &pending.worker, &outcome, restart);
        (console, reset) = (read.console, read.reset);
        matched = read.matched.or(matched.take());
        read.reported
    });
    let status_loss = status_loss(session, &pending, reported.as_ref());
    // One RTT drain on held slot after halt that ran (owed if it waited)
    let catch_up =
        pending.rtt_after == RttAfter::CatchUp && matches!(outcome, CommandOutcome::Succeeded(_));
    let owes = catch_up && pending.waited;
    let caught_up = (catch_up && !owes)
        .then(|| rtt_drain(hub, session, &pending.worker, true))
        .flatten();
    // RTT write refusal that may end handle
    let refused = match &outcome {
        CommandOutcome::Refused(error) if pending.rtt_after == RttAfter::DropOnRefusal => {
            Some(error.clone())
        }
        CommandOutcome::Succeeded(_)
        | CommandOutcome::FinishedWithError(..)
        | CommandOutcome::Refused(_)
        | CommandOutcome::Cancelled(_) => None,
    };
    let generation = pending.generation;
    let after_flash = pending.reads_status;
    // A verify that only read merges the read as a poll does
    let held = (restart == FlashRestart::VerifyKept)
        .then(|| hub.with(|h| h.runtime(session).map(|runtime| runtime.execution).ok()))
        .flatten();
    let (outcome, reported) = with_status(outcome, reported, restart, held, reset.is_some());
    // At its reset only when the flash reply says so (set if halted)
    if after_flash && restart == FlashRestart::ResetHalted {
        pending.owned = Some(OwnedChange::AtReset);
    }
    let (completed, taken) = free_taking(hub, session, take, |h| {
        if let Some(error) = &refused {
            h.rtt_refused(session, generation, error);
        }
        h.complete_command_with(session, pending, outcome, answer, matched)?;
        if let Some(Ok(Some(reported))) = reported {
            apply_flash_status(h, session, reported, reset.as_deref())?;
        }
        if let Some(report) = console {
            h.push_semihosting(session, &report);
        }
        if owes {
            h.owe_catch_up(session)?;
        }
        match &caught_up {
            Some(drained) => h.finish_rtt(session, generation, drained, true),
            None => Ok(None),
        }
    });
    let rtt_loss = completed
        .as_ref()
        .ok()
        .copied()
        .flatten()
        .map(|cause| SessionLoss {
            generation,
            cause,
            after_flash,
        });
    let completed = completed.map(|_| ());
    // Status loss line only when its rebuild starts (RTT loss has none)
    let loss = match (status_loss, rtt_loss) {
        (Some((loss, line)), _) => Some((loss, Some(line))),
        (None, rtt) => rtt.map(|loss| (loss, None)),
    };
    if let Some((loss, line)) = loss
        && completed.is_ok()
    {
        if let Some(line) = line {
            crate::lifecycle::hub_log(&line);
        }
        // Reply stands, the rebuild wrote its own lines
        let _ = recover(hub, session, loss);
    }
    (completed, taken)
}

// Run body where a flash frees its slot, taking its stop cause
// Waits with hub dropped while an open stop decision holds the flash
fn free_taking<W: SessionWorker, R>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    take: Option<u64>,
    body: impl FnOnce(&mut SessionHub<W>) -> R,
) -> (R, Option<HubStopCause>) {
    let Some(operation) = take else {
        return (hub.with(body), None);
    };
    let mut body = Some(body);
    loop {
        #[cfg(test)]
        hub.hold_flash_section();
        let ran = hub.with(|h| {
            if h.holds_for_stop(session, operation) {
                return None;
            }
            let taken = h.take_stop_cause(session, operation);
            body.take().map(|body| (body(h), taken))
        });
        if let Some(ran) = ran {
            return ran;
        }
        std::thread::sleep(STATUS_WAIT_POLL);
    }
}

// Flash sets or clears the ELF RTT block (also when worker is lost)
// A verify that may have run the flash algorithm ends the handle
// A kept erase wrote the core back, so its halt is not a new one
fn flash_effects<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    pending: &mut PendingCommand<W>,
    restart: FlashRestart,
    flashed: FlashedBlock,
) {
    if pending.reads_status && !pending.keeps_flashed {
        note_flashed(hub, session, restart, flashed);
    }
    if restart == FlashRestart::VerifyRan {
        pending.moves_core = true;
        let _ = hub.with(|h| h.verify_ran(session));
    }
    if restart == FlashRestart::CoreKept {
        pending.moves_core = false;
    }
}

// A program that missed its run reset cleared no old header
fn note_flashed<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    restart: FlashRestart,
    flashed: FlashedBlock,
) {
    let cleared = flashed.1 && restart != FlashRestart::RunMissed;
    let _ = hub.with(|h| h.rtt_flashed(session, FlashedBlock(flashed.0, cleared)));
}

/// Status read after a flash
struct FlashStatus {
    reported: Result<Option<CoreExecution>, WorkerError>,
    /// Watchpoints that matched (none when the read gave no state)
    matched: Option<Vec<u64>>,
    console: Option<SemihostingReport>,
    /// Comparators refused after the reset this read saw (none saw none)
    reset: Option<Vec<Refused>>,
}

// Whether a flash left the core alone, so its status can show a reset
fn left_core_alone(outcome: &CommandOutcome, restart: FlashRestart) -> bool {
    restart == FlashRestart::VerifyKept
        || (restart != FlashRestart::VerifyRan
            && matches!(
                outcome,
                CommandOutcome::Refused(_) | CommandOutcome::Cancelled(_)
            ))
}

// Status read on held slot after a flash (nothing runs between)
// A reset it sees on a core left alone rearms, as after a poll
fn read_after_flash<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    worker: &W,
    outcome: &CommandOutcome,
    restart: FlashRestart,
) -> FlashStatus {
    let mut reply = worker.execute(WorkerCommand::Status);
    let console = take_semihosting(&mut reply);
    let report = status_report(reply);
    let reset = left_core_alone(outcome, restart)
        && matches!(&report, Ok(Some(report)) if report.reset_seen);
    // A session gone meanwhile has none to set, the caller ends its command
    let rearmed = if reset {
        rearm(hub, session, worker).unwrap_or_default()
    } else {
        Rearmed::default()
    };
    let (reported, matched) = match rearmed.lost.map_or(report, Err) {
        Ok(Some(report)) => (Ok(Some(report.execution)), Some(report.watchpoints)),
        Ok(None) => (Ok(None), None),
        Err(error) => (Err(error), None),
    };
    FlashStatus {
        reported,
        matched,
        console,
        reset: reset.then_some(rearmed.refused),
    }
}

// Core state read after a flash, with the reset it saw (none is as read)
fn apply_flash_status<W: SessionWorker>(
    h: &mut SessionHub<W>,
    session: SessionId,
    reported: CoreExecution,
    reset: Option<&[Refused]>,
) -> Result<(), SessionError> {
    match reset {
        Some(refused) => h.apply_reset(session, reported, refused),
        None => h.apply_status(session, reported),
    }
}

// Loss of the post-flash status read and its loss line
// Line built here, written only if the rebuild starts
fn status_loss<W: SessionWorker>(
    session: SessionId,
    pending: &PendingCommand<W>,
    reported: Option<&Result<Option<CoreExecution>, WorkerError>>,
) -> Option<(SessionLoss, String)> {
    let Some(Err(error)) = reported else {
        return None;
    };
    let cause = command_loss(error)?;
    Some((
        pending.loss(cause),
        loss_line(session, LossExchange::PostFlashStatus, error),
    ))
}

// Recover from command or status loss, session connects or detaches
// Replacement repeats attach and status outside opi-hub lock
pub(crate) fn recover<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    loss: SessionLoss,
) -> Recovered {
    recover_taking(hub, session, loss, None).0
}

// Finished command state from status read, refusal or cancel kept
// Reset only from the flash reply, never from the halt reason
// A verify that ran code keeps the status as read, with its halt reason
// One that only read keeps a held reason such as reset, as a poll does
fn with_status(
    outcome: CommandOutcome,
    reported: Option<Result<Option<CoreExecution>, WorkerError>>,
    restart: FlashRestart,
    held: Option<CoreExecution>,
    reset_seen: bool,
) -> (
    CommandOutcome,
    Option<Result<Option<CoreExecution>, WorkerError>>,
) {
    // The caller applies a reset the read saw, as a poll does
    if reset_seen {
        return (outcome, reported);
    }
    let after = |reported: CoreExecution| match restart {
        FlashRestart::NotRestarted
        | FlashRestart::Restarted
        | FlashRestart::CoreKept
        | FlashRestart::RunMissed
        | FlashRestart::VerifyRan => reported,
        FlashRestart::VerifyKept => held.map_or(reported, |held| held.after_status(reported)),
        FlashRestart::ResetHalted => reported.halted_for(StopReason::Reset),
    };
    match (outcome, reported) {
        (CommandOutcome::Succeeded(_), Some(Ok(Some(reported)))) => {
            (CommandOutcome::Succeeded(Some(after(reported))), None)
        }
        (CommandOutcome::FinishedWithError(_, error), Some(Ok(Some(reported)))) => (
            CommandOutcome::FinishedWithError(Some(after(reported)), error),
            None,
        ),
        (
            outcome @ (CommandOutcome::Succeeded(_)
            | CommandOutcome::FinishedWithError(..)
            | CommandOutcome::Refused(_)
            | CommandOutcome::Cancelled(_)),
            reported,
        ) => (outcome, reported),
    }
}

// Recover, taking stop cause of flash take as loss frees its slot
fn recover_taking<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    loss: SessionLoss,
    take: Option<u64>,
) -> (Recovered, Option<HubStopCause>) {
    // Detached session wakes its RTT reads
    let ((plan, door_closed, spent), taken) = free_taking(hub, session, take, |h| {
        let open = h.gdb_endpoint(session).is_some();
        let was_detached = h.is_detached(session).unwrap_or(true);
        let plan = h.begin_loss(session, loss);
        h.rtt_end_if_detached(session);
        // Spent budget detaches here with the live worker still running
        let spent = (!was_detached && h.is_detached(session).unwrap_or(false))
            .then(|| {
                h.runtime(session)
                    .ok()
                    .map(|runtime| runtime.worker.clone())
            })
            .flatten();
        (plan, open && h.gdb_endpoint(session).is_none(), spent)
    });
    if let Some(worker) = spent {
        stop_then_release(hub, session, Some(worker));
    }
    if door_closed {
        crate::lifecycle::hub_log(&format!(
            "gdb: session {session}: door closed: {}",
            wire_word(loss.cause())
        ));
    }
    let plan = match plan {
        Ok(Some(plan)) => plan,
        Ok(None) => return (Ok(()), taken),
        Err(error) => return (Err(error), taken),
    };
    let result = timed_try(hub, session, loss.cause(), |hub, timing| {
        rebuild(hub, session, &plan, timing)
    });
    (result, taken)
}

// One rebuild try with its recover and timing lines
fn timed_try<W: SessionWorker, H: HubAccess<W>>(
    hub: &mut H,
    session: SessionId,
    cause: HubLoss,
    run: impl FnOnce(&mut H, &mut RebuildTiming) -> (Result<(), SessionError>, RebuildOutcome),
) -> Result<(), SessionError> {
    let started = std::time::Instant::now();
    let mut timing = RebuildTiming::default();
    let (result, outcome) = run(hub, &mut timing);
    hub.with(|h| {
        h.rtt_end_if_detached(session);
        // A detach during the try left the probe held for its end
        h.end_release(session, ReleasePart::TryEnd);
    });
    let total = started.elapsed();
    crate::lifecycle::hub_log(&recover_line(session, outcome, total));
    if opi_protocol::timing_enabled() {
        crate::lifecycle::hub_log(&rebuild_line(
            opi_protocol::timing_clock_ms(),
            cause,
            &timing,
            total,
            outcome,
        ));
    }
    result
}

/// Run the re-attach try a recovering session owes, once due
///
/// Status poll thread runs it, opi-hub lock free for worker waits
///   return: true when a try ran
pub(crate) fn retry_reattach<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
) -> Result<bool, SessionError> {
    let Some(plan) = hub.with(|h| h.take_due_retry(session))? else {
        return Ok(false);
    };
    crate::lifecycle::hub_log(&format!(
        "rebuild: session {session} try {} of {}",
        plan.attempt, plan.attempts
    ));
    let cause = plan.cause;
    timed_try(hub, session, cause, |hub, timing| {
        reattach_try(hub, session, &plan, timing)
    })?;
    Ok(true)
}

fn rebuild<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    plan: &RebuildPlan<W>,
    timing: &mut RebuildTiming,
) -> (Result<(), SessionError>, RebuildOutcome) {
    // Old worker releases the probe before the replacement opens it
    // opi-hub lock free, session stays recovering, stop line says how
    let _ = shut_down_closing(hub, &plan.old);
    reattach_try(hub, session, plan, timing)
}

// Start a replacement and repeat the attach, then wait or finish
// A failed try with tries left stops its replacement and waits
fn reattach_try<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    plan: &RebuildPlan<W>,
    timing: &mut RebuildTiming,
) -> (Result<(), SessionError>, RebuildOutcome) {
    // Detach during start ends rebuild quietly (command keeps its own loss)
    let starting = std::time::Instant::now();
    let started = hub.start_rebuild(&plan.probe);
    timing.start = starting.elapsed();
    let replacement = match started {
        Ok(worker) => worker,
        Err(failure) => {
            // A start failure is always tried again while tries are left
            if plan.attempt < plan.attempts
                && let Some(ended) = wait_retry(hub, session, plan, &failure)
            {
                return ended;
            }
            let abandoned = hub.with(|h| {
                if !h.session_exists(session) {
                    return None;
                }
                Some(h.abandon_rebuild(session, &failure))
            });
            let Some(abandoned) = abandoned else {
                return (Ok(()), RebuildOutcome::Closed);
            };
            let error = match abandoned {
                Ok(reason) => {
                    log_detached(session, &reason);
                    // Old worker stopped above so only the claim goes
                    stop_then_release(hub, session, None);
                    failure.into()
                }
                Err(error) => error,
            };
            return (Err(error), RebuildOutcome::StartFailed);
        }
    };
    let reattaching = std::time::Instant::now();
    let (reattach, reported) = repeat_attach(&replacement, plan.attach.clone());
    let tagged = replacement.clone();
    timing.reattach = reattaching.elapsed();
    // Failed try with tries left stops its replacement before the wait
    let failed = match (&reattach, &reported) {
        (Some(Err(error)), _) | (Some(Ok(_)), Some(Err(error))) => Some(error),
        _ => None,
    };
    if plan.attempt < plan.attempts
        && tried_again(reattach.as_ref(), reported.as_ref())
        && let Some(error) = failed
    {
        let _ = shut_down_closing(hub, &replacement);
        if let Some(ended) = wait_retry(hub, session, plan, error) {
            return ended;
        }
    }
    // Door bound opi-hub free, only after an attach answered
    let door = matches!(reattach, Some(Ok(_)))
        .then(|| hub.bind_door(session, &plan.probe, &plan.serial))
        .flatten();
    let opened = door.as_ref().and_then(RebuildDoor::opened);
    let withheld = door.as_ref().and_then(RebuildDoor::withheld);
    // Closed session returns replacement (stopped with opi-hub free)
    // Door not served below is dropped unrecorded (listener closes)
    let finished = hub.with(|h| {
        if !h.session_exists(session) {
            return Err(replacement);
        }
        Ok(h.finish_rebuild(
            session,
            replacement,
            reattach,
            reported,
            plan.after_flash,
            opened,
            withheld,
        ))
    });
    match finished {
        Err(replacement) => {
            let _ = shut_down_closing(hub, &replacement);
            (Ok(()), RebuildOutcome::Closed)
        }
        Ok(Ok((None, recorded))) => {
            // Tag outside the hub lock (timing line write)
            tagged.tag_session(session);
            if let Some(door) = door {
                hub.serve_door(session, door, recorded);
            }
            (Ok(()), RebuildOutcome::Rebuilt)
        }
        Ok(Ok((Some(reason), _))) => {
            log_detached(session, &reason);
            // Phase set by finish_rebuild above, so the hint reads it
            let hint = hub.with(|h| h.runtime(session).is_ok_and(Runtime::reset_hint));
            if hint {
                crate::lifecycle::hub_log(&format!("rebuild: {session}: {UNDER_RESET_HINT}"));
            }
            stop_then_release(hub, session, Some(tagged));
            (Ok(()), RebuildOutcome::Detached)
        }
        Ok(Err(error)) => (Err(error), RebuildOutcome::Failed),
    }
}

// Owe the next try after a failed one (replacement already stopped)
//   return: None when the session must end with this try
fn wait_retry<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    plan: &RebuildPlan<W>,
    error: &WorkerError,
) -> Option<(Result<(), SessionError>, RebuildOutcome)> {
    match hub.with(|h| h.retry_later(session, plan.clone())) {
        Ok(true) => {
            crate::lifecycle::hub_log(&format!(
                "rebuild: session {session} try {} of {} failed: {error}, next try in {} ms",
                plan.attempt,
                plan.attempts,
                REATTACH_RETRY_INTERVAL.as_millis()
            ));
            Some((Ok(()), RebuildOutcome::Retrying))
        }
        Ok(false) => None,
        // Session closed during the try
        Err(_) => Some((Ok(()), RebuildOutcome::Closed)),
    }
}

// Stop the worker of a detached session then free its probe claim
// opi-hub lock free for the stop so the claim stays until it returns
fn stop_then_release<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    worker: Option<W>,
) {
    if let Some(worker) = worker {
        drop(shut_down_closing(hub, &worker));
    }
    hub.with(|h| h.release_detached(session));
}

/// Stop a closed session's worker, then end its release hold
///
/// opi-hub lock free on call (hold ends even when the stop failed)
pub(crate) fn stop_closing<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    closing: Closing<W>,
) -> Result<(), WorkerError> {
    let Closing { session, worker } = closing;
    let result = shut_down_closing(hub, &worker);
    hub.with(|h| h.end_release(session, ReleasePart::Stop));
    result
}

/// Stop a worker outside the slots, reachable by a hub stop until it returns
///
/// opi-hub lock free on call (taken twice, briefly, around the stop)
pub(crate) fn shut_down_closing<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    worker: &W,
) -> Result<(), WorkerError> {
    let key = hub.with(|h| h.enter_closing(worker.clone()));
    let result = worker.shutdown();
    hub.with(|h| h.leave_closing(key));
    result
}

// Enum value as its wire word (loss causes, user file checks)
pub(crate) fn wire_word<T: Serialize + Debug>(value: T) -> String {
    serde_json::to_value(&value)
        .ok()
        .and_then(|word| word.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{value:?}"))
}

// Detached reason on the hub log (every detach by a worker loss)
pub(super) fn log_detached(session: SessionId, reason: &ReattachFailure) {
    let reason = serde_json::to_string(reason)
        .unwrap_or_else(|error| format!("unwritable reason ({error})"));
    crate::lifecycle::hub_log(&format!("rebuild: session {session} detached {reason}"));
}

// Replacement repeated attach and (on success) status
type Exchange = Option<Result<WorkerReply, WorkerError>>;
fn repeat_attach<W: SessionWorker>(
    worker: &W,
    attach: Option<WorkerCommand>,
) -> (Exchange, Exchange) {
    let reattach = attach.map(|command| worker.execute(command));
    let reported = reattach
        .as_ref()
        .filter(|reply| reply.is_ok())
        .map(|_| worker.execute(WorkerCommand::Status));
    (reattach, reported)
}

/// Status exchange (caller holds lease, worker slot free)
pub(crate) fn exchange_status<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    credential: &ConnectionCredential,
) -> Recovered {
    match hub.with(|h| h.begin_status(session, credential))? {
        Some(pending) => finish_exchange(hub, session, &pending, TickDrain::Skip),
        None => Ok(()),
    }
}

/// Poll a core (any controller, busy slot skipped)
///
/// Halted tick drains owed catch-up (a drain run reads the rest)
/// or attaches when a halted attach is wanted
pub(crate) fn exchange_poll<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
) -> Recovered {
    // An owed re-attach try runs first (the session has no worker)
    if retry_reattach(hub, session)? {
        return Ok(());
    }
    let claimed = hub.with(|h| {
        let pending = h.begin_poll(session)?;
        let plan = !h.halted(session)? || h.halted_attach_wanted(session)?;
        Ok::<_, SessionError>((pending, plan, h.catch_up_owed(session)?))
    })?;
    let drain = match claimed {
        (_, true, _) => TickDrain::Plan,
        (_, false, true) => TickDrain::CatchUp,
        (_, false, false) => TickDrain::Skip,
    };
    match claimed {
        (Some(pending), ..) => finish_exchange(hub, session, &pending, drain),
        (None, ..) => Ok(()),
    }
}

// RTT drain after status (tick plan, owed catch-up or none)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TickDrain {
    Plan,
    CatchUp,
    Skip,
}

// Set session comparators again on held slot, outside lock
// Restores what was set (no lease, operation id or client policy)
fn rearm<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    worker: &W,
) -> Result<Rearmed, SessionError> {
    let mut rearmed = Rearmed::default();
    for (unit, address, command) in hub.with(|h| h.rearm_commands(session))? {
        match worker.execute(command) {
            Ok(_) => {}
            Err(error) if command_loss(&error).is_some() => {
                rearmed.lost = Some(error);
                break;
            }
            Err(error) => rearmed.refused.push(Refused {
                unit,
                address,
                error,
            }),
        }
    }
    Ok(rearmed)
}

/// Back-to-back RTT drain outcome (poll thread picks its next wait)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NextDrain {
    /// One capped drain ran (worker loss recovered first)
    Ran,
    /// Slot held or waited for (run goes on)
    Refused,
    /// Poll kept due by an observer read (tick runs next)
    TickDue,
    /// No run, no subscriber, no handle or nothing to drain
    Ended,
}

/// One capped RTT drain while a drain run is on
///
/// Worker loss recovers the session as the tick drain does
pub(crate) fn exchange_next_drain<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
) -> Result<NextDrain, SessionError> {
    let pending = match hub.with(|h| h.begin_next_drain(session))? {
        Ok(pending) => pending,
        Err(next) => return Ok(next),
    };
    let drained = rtt_drain(hub, session, &pending.worker, false);
    let finished = hub.with(|h| h.finish_next_drain(session, &pending, drained.as_ref()))?;
    match (finished, drained) {
        (Some(cause), _) => recover(hub, session, pending.loss(cause)).map(|()| NextDrain::Ran),
        (None, Some(_)) => Ok(NextDrain::Ran),
        (None, None) => Ok(NextDrain::Ended),
    }
}

// Status exchange on claimed slot outside lock (loss as command loss)
// Tick drains RTT on same slot (holder status never), reset rearms
fn finish_exchange<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    pending: &PendingStatus<W>,
    drain: TickDrain,
) -> Recovered {
    let mut reply = pending.worker.execute(WorkerCommand::Status);
    let console = take_semihosting(&mut reply);
    let reported = status_report(reply);
    let lost = matches!(&reported, Err(error) if command_loss(error).is_some());
    let reset = matches!(&reported, Ok(Some(report)) if report.reset_seen);
    let rearmed = if reset {
        rearm(hub, session, &pending.worker)?
    } else {
        Rearmed::default()
    };
    let catch_up = drain == TickDrain::CatchUp;
    let drained = (drain != TickDrain::Skip && !lost && !reset)
        .then(|| rtt_drain(hub, session, &pending.worker, catch_up))
        .flatten();
    let finished = hub.with(|h| {
        // Report after status: an outside reset clears the exit before it
        let status = h.finish_status_report(session, pending, reported, &rearmed);
        if let Some(report) = console {
            h.push_semihosting(session, &report);
        }
        let status = status?;
        let rtt = match &drained {
            Some(drained) => h.finish_rtt(session, pending.generation, drained, catch_up)?,
            None => None,
        };
        Ok(status.or(rtt))
    });
    match finished {
        Ok(Some(cause)) => recover(hub, session, pending.loss(cause)),
        Ok(None) => Ok(()),
        Err(error) => Err(error),
    }
}

// A reply that does not say what the verify did counts as ran
// Never sent or stopped at the safe point ran nothing
fn verify_kept(replied: &Result<WorkerReply, WorkerError>) -> bool {
    match replied {
        Ok(reply) => reply.verify_kept(),
        Err(WorkerError::Typed { verify_effect, .. }) => *verify_effect == Some(VerifyEffect::None),
        Err(
            WorkerError::Cancelled
            | WorkerError::DeadlineStopped { .. }
            | WorkerError::QueueFull
            | WorkerError::LineTooLong { .. }
            | WorkerError::Expired,
        ) => true,
        Err(_) => false,
    }
}
