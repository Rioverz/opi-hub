//! Flash progress, idle clock and disconnect cancel (no total limit)
//! Memory reads and writes take that cancel on a class deadline

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

// Idle clock and forward rule live in opi-protocol (shared with worker)
use opi_protocol::{
    CutFlash, CutProbe, FlashLastProgress, FlashProgressStage, FlashStage, HubStopCause, IdleClock,
    TargetStateKnowledge, WorkerCommand, WorkerErrorCode, WorkerReply,
};

use super::*;
use crate::worker::Watch;

/// Disconnect cancel (one cancel line at most, ack due within core class)
#[derive(Debug, Clone, PartialEq, Eq)]
struct CancelClock {
    ack: Duration,
    sent: bool,
    ack_until: Option<Instant>,
}

impl CancelClock {
    fn new(ack: Duration) -> Self {
        Self {
            ack,
            sent: false,
            ack_until: None,
        }
    }

    /// Request cancel
    ///
    ///   return: true only first time (send line, start ack deadline)
    fn request(&mut self, now: Instant) -> bool {
        if self.sent {
            return false;
        }
        self.sent = true;
        self.ack_until = Some(now + self.ack);
        true
    }

    fn acked(&mut self) {
        self.ack_until = None;
    }

    /// Unanswered cancel timeout of the flash
    fn deadline(&self) -> Option<Instant> {
        self.ack_until
    }
}

/// Client-visible stage of a report (fill is worker-only)
pub(crate) fn forwarded(stage: FlashStage) -> Option<FlashProgressStage> {
    match stage {
        FlashStage::Fill => None,
        FlashStage::Compare => Some(FlashProgressStage::Compare),
        FlashStage::Erase => Some(FlashProgressStage::Erase),
        FlashStage::Program => Some(FlashProgressStage::Program),
        FlashStage::Verify => Some(FlashProgressStage::Verify),
    }
}

/// Client-visible flash report
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) stage: FlashProgressStage,
    pub(crate) bytes_done: u64,
    pub(crate) total_bytes: u64,
}

impl From<&Report> for FlashLastProgress {
    fn from(report: &Report) -> Self {
        Self {
            stage: report.stage.clone(),
            bytes_done: report.bytes_done,
            total_bytes: report.total_bytes,
        }
    }
}

// Delivery to waiting thread (in worker order)
enum Delivery {
    Report(Report),
    /// Cancel answer (will stop at safe point)
    Answer(bool),
    Done(Result<WorkerReply, WorkerError>),
}

// Command deadline of a watch (both run from send)
enum Clock {
    // Flash idle clock (forward progress moves it)
    Idle { idle: Duration, clock: IdleClock },
    // Memory command class deadline
    Fixed { class: Duration, until: Instant },
}

impl Clock {
    fn start(&mut self, sent: Instant) {
        match self {
            Self::Idle { idle, clock } => *clock = IdleClock::new(sent, *idle),
            Self::Fixed { class, until } => *until = sent + *class,
        }
    }

    fn deadline(&self) -> Instant {
        match self {
            Self::Idle { clock, .. } => clock.deadline(),
            Self::Fixed { until, .. } => *until,
        }
    }
}

// Command Watch (deadline, cancel on supervisor thread, waiter channel)
struct CommandWatch {
    // Reset at send (runs from hand-over until then)
    clock: Clock,
    // Set by disconnect under opi-hub lock (cancel in flight of)
    asked: Arc<AtomicBool>,
    cancel: CancelClock,
    deliveries: mpsc::Sender<Delivery>,
}

impl CommandWatch {
    // Flash on its idle clock
    fn new(
        idle: Duration,
        core: Duration,
        asked: Arc<AtomicBool>,
        deliveries: mpsc::Sender<Delivery>,
    ) -> Self {
        Self::with_clock(
            Clock::Idle {
                idle,
                clock: IdleClock::new(Instant::now(), idle),
            },
            core,
            asked,
            deliveries,
        )
    }

    // Memory command on its class deadline
    fn fixed(
        class: Duration,
        core: Duration,
        asked: Arc<AtomicBool>,
        deliveries: mpsc::Sender<Delivery>,
    ) -> Self {
        Self::with_clock(
            Clock::Fixed {
                class,
                until: Instant::now() + class,
            },
            core,
            asked,
            deliveries,
        )
    }

    fn with_clock(
        clock: Clock,
        core: Duration,
        asked: Arc<AtomicBool>,
        deliveries: mpsc::Sender<Delivery>,
    ) -> Self {
        Self {
            clock,
            asked,
            cancel: CancelClock::new(core),
            deliveries,
        }
    }
}

impl Watch for CommandWatch {
    fn start(&mut self, sent: Instant) {
        self.clock.start(sent);
    }

    fn next(&self) -> Instant {
        let deadline = self.clock.deadline();
        self.cancel
            .deadline()
            .map_or(deadline, |ack| ack.min(deadline))
    }

    fn report(&mut self, reply: &WorkerReply, now: Instant) {
        // List every kind (new interim kind fails to compile here)
        let (stage, bytes_done, total_bytes) = match *reply {
            WorkerReply::FlashProgress {
                stage,
                bytes_done,
                total_bytes,
            } => (stage, bytes_done, total_bytes),
            WorkerReply::Ready { .. }
            | WorkerReply::Ack { .. }
            | WorkerReply::Attached { .. }
            | WorkerReply::Detached { .. }
            | WorkerReply::Memory { .. }
            | WorkerReply::Register { .. }
            | WorkerReply::RegisterList { .. }
            | WorkerReply::TargetDescription { .. }
            | WorkerReply::FlashResult { .. }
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
            | WorkerReply::StackTrace { .. } => return,
        };
        if let Clock::Idle { clock, .. } = &mut self.clock {
            clock.report(stage, bytes_done, now);
        }
        if let Some(stage) = forwarded(stage) {
            let _ = self.deliveries.send(Delivery::Report(Report {
                stage,
                bytes_done,
                total_bytes,
            }));
        }
    }

    fn cancel(&mut self, now: Instant) -> bool {
        self.asked.load(Ordering::Acquire) && self.cancel.request(now)
    }

    fn acked(&mut self) {
        self.cancel.acked();
    }

    fn answered(&mut self, will_stop: bool) {
        let _ = self.deliveries.send(Delivery::Answer(will_stop));
    }

    fn finish(self: Box<Self>, result: Result<WorkerReply, WorkerError>) {
        let _ = self.deliveries.send(Delivery::Done(result));
    }
}

/// Deadlines a stop decision waits with (largest core of asked flashes)
///
/// Order-free, so the session walk order never picks it
pub(crate) fn stop_deadlines(
    asked: impl IntoIterator<Item = opi_protocol::CommandDeadlines>,
) -> Option<opi_protocol::CommandDeadlines> {
    asked.into_iter().max_by_key(|deadlines| deadlines.core)
}

/// Run in-flight command on its worker, reply only for test driver
#[cfg(test)]
pub(crate) fn run_command<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    pending: &PendingCommand<W>,
    command: WorkerCommand,
) -> Result<WorkerReply, WorkerError> {
    run_flash_command(hub, session, pending, command, None).0
}

/// Flash a stop decision asked to cancel
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AskedFlash {
    pub(crate) session: SessionId,
    pub(crate) operation_id: u64,
}

/// Cancel answer of a flash and the stop decision it was given to
///
/// None when no decision was open, as for a disconnect cancel
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CancelAnswer {
    operation_id: u64,
    will_stop: bool,
    decision: Option<u64>,
}

/// Stop decision begun
#[derive(Debug, Clone)]
pub(crate) struct StopAsked {
    pub(crate) id: u64,
    pub(crate) flashes: Vec<AskedFlash>,
    /// Worker deadlines of the asked flashes (None when none asked)
    pub(crate) deadlines: Option<opi_protocol::CommandDeadlines>,
}

/// One session at a hub stop
#[derive(Debug, Clone)]
pub(crate) struct StopSlot<W> {
    pub(crate) session: SessionId,
    pub(crate) worker: W,
    /// Slot holds a command or a status exchange
    pub(crate) busy: bool,
    /// Flash that answered will stop (ends at its safe point)
    pub(crate) cancelled: Option<AskedFlash>,
    /// Flash or erase the slot runs (None for any other command)
    pub(crate) flash: Option<SlotFlash>,
}

/// Flash a stop slot runs, its last report, probe and target
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SlotFlash {
    pub(crate) method: Method,
    pub(crate) last: Option<Report>,
    pub(crate) selector: String,
    pub(crate) serial: Option<String>,
    /// probe-rs target name
    pub(crate) target: Option<String>,
}

impl SlotFlash {
    pub(crate) fn last_progress(&self) -> Option<FlashLastProgress> {
        self.last.as_ref().map(FlashLastProgress::from)
    }
}

/// Why a flash-uncertain record was kept
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FlashRecordKind {
    /// A forced stop cut it (a file without `kind` reads as this)
    #[default]
    Stop,
    /// Failed with the target state unknown
    Failed,
    /// Handed to the worker, not settled (the hub ended first)
    Unsettled,
}

/// Flash the next opi-hub must report flash-uncertain (state file)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FlashUncertainRecord {
    pub(crate) selector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) serial: Option<String>,
    /// probe-rs target name (a record without one matches no attach)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target: Option<String>,
    /// Unix ms of stop cut, flash start or uncertain mark
    pub(crate) at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_progress: Option<FlashLastProgress>,
    #[serde(default)]
    pub(crate) kind: FlashRecordKind,
    /// Stop cause (a `stop` record only)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<HubStopCause>,
}

/// Probe and target a record is kept for (target lower case)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct FlashRecordKey {
    pub(crate) selector: String,
    pub(crate) target: Option<String>,
}

impl FlashRecordKey {
    pub(crate) fn of(record: &FlashUncertainRecord) -> Self {
        Self {
            selector: record.selector.clone(),
            target: record
                .target
                .as_ref()
                .map(|target| target.to_ascii_lowercase()),
        }
    }

    /// Same selector and target, case ignored (None matches only None)
    pub(crate) fn matches(&self, record: &FlashUncertainRecord) -> bool {
        record.selector == self.selector
            && match (&self.target, &record.target) {
                (Some(key), Some(target)) => target.eq_ignore_ascii_case(key),
                (None, None) => true,
                _ => false,
            }
    }
}

/// How a flash with an in-flight record ended
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FlashSettle {
    Clean,
    Uncertain {
        at_ms: u64,
        last_progress: Option<FlashLastProgress>,
    },
}

/// Flash-uncertain state file contents
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FlashRecordFile {
    pub(crate) records: Vec<FlashUncertainRecord>,
}

/// Where an asked flash stands
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CancelState {
    /// No longer in flight
    Ended,
    Unanswered,
    /// Stops at its safe point (nothing written)
    WillStop,
    /// Past its safe point (or just ended, reply follows)
    WillNotStop,
}

/// What waiting thread saw of its flash, outlives rebuild
///
/// A watched read or write leaves it empty
#[derive(Debug, Default)]
pub(crate) struct FlashTrail {
    /// Worker supervisor took flash command
    pub(crate) handed: bool,
    /// Last report recorded as session event
    pub(crate) last: Option<Report>,
}

/// Run in-flight command on its worker, with its flash trail
///
/// Flash watched, each forwarded report recorded (short hub hold each)
/// Memory command watched for its cancel, other commands plain exchange
/// Expired past start cutoff, aborted will stop flash ends cancelled
pub(crate) fn run_flash_command<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    pending: &PendingCommand<W>,
    command: WorkerCommand,
    cutoff: Option<Instant>,
) -> (Result<WorkerReply, WorkerError>, FlashTrail) {
    let flash = command.is_flash();
    let (result, mut trail) = run_watched(hub, session, pending, command, cutoff);
    // Driver refused it at its cutoff: nothing was handed over
    if result == Err(WorkerError::Expired) {
        trail.handed = false;
    }
    // Flash worker had ruled out writing (nothing written)
    let ruled_out = flash
        && result == Err(WorkerError::Aborted)
        && hub.with(|h| h.cancel_answer(session, pending.operation_id)) == Some(true);
    if ruled_out {
        return (Err(WorkerError::Cancelled), trail);
    }
    (result, trail)
}

// Run command, flash or memory command watched with its cancel answer
// Flash also with its reports, refused past its cutoff
fn run_watched<W: SessionWorker>(
    hub: &mut impl HubAccess<W>,
    session: SessionId,
    pending: &PendingCommand<W>,
    command: WorkerCommand,
    cutoff: Option<Instant>,
) -> (Result<WorkerReply, WorkerError>, FlashTrail) {
    let mut trail = FlashTrail::default();
    if crate::worker::start_expired(cutoff, Instant::now()) {
        return (Err(WorkerError::Expired), trail);
    }
    if !command.stops_on_cancel() {
        return (pending.worker.execute_by(command, cutoff), trail);
    }
    let deadlines = pending.worker.deadlines();
    let asked = Arc::clone(&pending.cancel_asked);
    // Only a flash answer is kept (the hub stop waits for those alone)
    let flash = command.is_flash();
    let (deliveries, received) = mpsc::channel();
    let watch = if command.is_flash() {
        // Begin refuses a session with no step first (so never seen here)
        let Some(idle) = deadlines.flash_idle_for(pending.flash_step) else {
            return (Err(no_flash_step()), trail);
        };
        CommandWatch::new(idle, deadlines.core, asked, deliveries)
    } else {
        let class = deadlines.for_command(&command);
        CommandWatch::fixed(class, deadlines.core, asked, deliveries)
    };
    if let Err(error) = pending
        .worker
        .execute_watched_by(command, Box::new(watch), cutoff)
    {
        return (Err(error), trail);
    }
    // The trail is a flash fact (a read or write never marks uncertain)
    trail.handed = flash;
    loop {
        match received.recv() {
            Ok(Delivery::Report(report)) => {
                if hub.with(|h| {
                    h.record_progress(session, pending.generation, pending.operation_id, &report)
                }) {
                    trail.last = Some(report);
                }
            }
            Ok(Delivery::Done(result)) => return (result, trail),
            Ok(Delivery::Answer(will_stop)) if flash => hub.with(|h| {
                h.record_cancel_answer(session, pending.operation_id, will_stop);
            }),
            Ok(Delivery::Answer(_)) => {}
            Err(_) => return (Err(WorkerError::Stopped), trail),
        }
    }
}

// Flash with no idle to time it by (worker answers it the same way)
fn no_flash_step() -> WorkerError {
    WorkerError::Typed {
        code: WorkerErrorCode::UnsupportedOperation,
        message: "no flash step reported; flash refused".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}

impl<W: SessionWorker> SessionHub<W> {
    /// Stop in-flight command of connection at safe point (on disconnect)
    ///
    /// Seize never asks, does not wait
    /// Only a watched command gets a cancel line (flash, memory command)
    pub(crate) fn cancel_in_flight_of(
        &self,
        session: SessionId,
        connection: ConnectionId,
    ) -> Result<(), SessionError> {
        let runtime = self.runtime(session)?;
        if let (Some(operation), Some(asked)) =
            (runtime.slot.command(), runtime.slot.cancel_asked())
            && operation.owner == Some(connection)
        {
            asked.store(true, Ordering::Release);
            runtime.worker.cancel();
        }
        Ok(())
    }

    /// Stop mark now
    pub(crate) fn stop_mark(&self) -> StopMark {
        self.stop_mark
    }

    /// Refuse new commands, status and attach while opi-hub stops
    pub(crate) fn check_not_stopping(&self) -> Result<(), SessionError> {
        match self.stop_mark {
            StopMark::Open => Ok(()),
            StopMark::Deciding(_) | StopMark::Committed => Err(SessionError::HubStopping),
        }
    }

    /// Take a place in the stop queue
    ///
    ///   return: place in arrival order, later its decision id
    pub(crate) fn queue_stop(&mut self) -> u64 {
        let place = self.next_stop_decision;
        self.next_stop_decision += 1;
        self.stop_queue.push_back(place);
        place
    }

    /// Start stop decision `place`, ask every flash in flight to cancel
    ///
    /// Begins on a mark handed to `place`, or open mark with `place` first
    /// Cancels as disconnect does (any owner), never waits under hub lock
    ///   return: decision id and asked flashes, None when not its turn
    pub(crate) fn begin_stop_at(&mut self, place: u64) -> Option<StopAsked> {
        let turn = match self.stop_mark {
            StopMark::Deciding(handed) => handed == place,
            StopMark::Open => self.stop_queue.front() == Some(&place),
            StopMark::Committed => false,
        };
        if !turn {
            return None;
        }
        self.stop_queue.retain(|waiting| *waiting != place);
        let id = place;
        self.stop_mark = StopMark::Deciding(id);
        let mut asked = Vec::new();
        let mut walked = Vec::new();
        for (session, runtime) in &self.sessions {
            if let (Some(operation), Some(flag)) =
                (runtime.slot.command(), runtime.slot.cancel_asked())
                && matches!(
                    operation.kind,
                    Method::FlashProgram | Method::FlashVerify | Method::FlashErase
                )
                && self
                    .will_stop_for(*session, operation.operation_id)
                    .is_none()
            {
                flag.store(true, Ordering::Release);
                runtime.worker.cancel();
                walked.push(runtime.worker.deadlines());
                asked.push(AskedFlash {
                    session: *session,
                    operation_id: operation.operation_id,
                });
            }
        }
        asked.sort_by_key(|flash| flash.session);
        Some(StopAsked {
            id,
            flashes: asked,
            deadlines: stop_deadlines(walked),
        })
    }

    /// Where an asked flash stands now
    pub(crate) fn cancel_state(&self, flash: AskedFlash) -> CancelState {
        let in_flight = self.sessions.get(&flash.session).is_some_and(|runtime| {
            runtime
                .slot
                .command()
                .is_some_and(|operation| operation.operation_id == flash.operation_id)
        });
        if !in_flight {
            return CancelState::Ended;
        }
        match self.cancel_answer(flash.session, flash.operation_id) {
            None => CancelState::Unanswered,
            Some(true) => CancelState::WillStop,
            Some(false) => CancelState::WillNotStop,
        }
    }

    /// End stop decision `id`, returning the will stop flashes it takes over
    ///
    /// Commit stops hub, takes over will stop flashes earlier decisions left
    /// Refusal hands on only a mark it set (first waiting call, else open)
    pub(crate) fn end_stop(&mut self, id: u64, commit: bool) -> Vec<AskedFlash> {
        if self.stop_mark == StopMark::Deciding(id) {
            self.stop_mark = if commit {
                StopMark::Committed
            } else {
                self.next_stop_mark()
            };
        }
        if commit {
            self.take_over_cancelled(id)
        } else {
            Vec::new()
        }
    }

    /// Leave the stop queue (every exit of a stop call)
    ///
    /// A mark still handed to `place` passes on as a refusal does
    pub(crate) fn leave_stop_queue(&mut self, place: u64) {
        self.stop_queue.retain(|waiting| *waiting != place);
        if self.stop_mark == StopMark::Deciding(place) {
            self.stop_mark = self.next_stop_mark();
        }
    }

    // Mark a refusal leaves: handed to the first waiting call, else open
    fn next_stop_mark(&self) -> StopMark {
        self.stop_queue
            .front()
            .map_or(StopMark::Open, |place| StopMark::Deciding(*place))
    }

    /// Add a worker stopping outside the slots (its key)
    ///
    /// Past the stop decision it is hub-stopped at once
    pub(crate) fn enter_closing(&mut self, worker: W) -> u64 {
        if self.committed_cause.is_some() {
            worker.hub_stop();
        }
        let key = self.next_closing;
        self.next_closing += 1;
        self.closing.push((key, worker));
        key
    }

    pub(crate) fn leave_closing(&mut self, key: u64) {
        self.closing.retain(|(held, _)| *held != key);
    }

    /// Workers stopping outside the slots
    pub(crate) fn closing_workers(&self) -> Vec<W> {
        self.closing
            .iter()
            .map(|(_, worker)| worker.clone())
            .collect()
    }

    /// Each session a hub stop ends, its worker and what its slot holds
    pub(crate) fn stop_slots(&self) -> Vec<StopSlot<W>> {
        let mut slots: Vec<_> = self
            .sessions
            .iter()
            // A record had its worker stopped at its detach
            .filter(|(session, _)| !self.is_record(**session))
            .map(|(session, runtime)| {
                let cancelled = runtime.slot.command().and_then(|operation| {
                    let id = operation.operation_id;
                    (self.cancel_answer(*session, id) == Some(true)).then_some(AskedFlash {
                        session: *session,
                        operation_id: id,
                    })
                });
                StopSlot {
                    session: *session,
                    worker: runtime.worker.clone(),
                    busy: runtime.slot.holds_command() || runtime.slot.holds_status(),
                    cancelled,
                    flash: self.slot_flash(*session),
                }
            })
            .collect();
        slots.sort_by_key(|slot| slot.session);
        slots
    }

    /// Flash or erase `session` runs now, with its last report
    pub(crate) fn slot_flash(&self, session: SessionId) -> Option<SlotFlash> {
        let runtime = self.sessions.get(&session)?;
        let operation = runtime.slot.command()?;
        // A verify changes no flash, so it is not a cut flash
        if !matches!(operation.kind, Method::FlashProgram | Method::FlashErase) {
            return None;
        }
        Some(SlotFlash {
            method: operation.kind,
            last: self.last_report(session, runtime.generation, operation.operation_id),
            selector: runtime.probe.selector.clone(),
            serial: runtime.probe.serial.clone(),
            target: runtime
                .target
                .as_ref()
                .map(|target| target.probe_rs_target.clone()),
        })
    }

    /// Command the worker of `session` runs now, any method (None when idle)
    pub(crate) fn slot_command(&self, session: SessionId) -> Option<&QueuedOperation> {
        self.sessions.get(&session)?.slot.command()
    }

    /// Flash a forced stop names in `cutting` (None once it ended)
    pub(crate) fn cut_flash(&self, flash: AskedFlash) -> Option<CutFlash> {
        let running = self.slot_flash(flash.session)?;
        let current = self.sessions.get(&flash.session)?.slot.command()?;
        if current.operation_id != flash.operation_id {
            return None;
        }
        Some(CutFlash {
            session_id: flash.session,
            last_progress: running.last_progress(),
            probe: CutProbe {
                selector: running.selector,
                serial: running.serial,
            },
            target: running.target,
        })
    }

    /// Slot of `session` holds nothing (true once session is gone)
    pub(crate) fn slot_idle(&self, session: SessionId) -> bool {
        self.sessions
            .get(&session)
            .is_none_or(|runtime| !runtime.slot.holds_command() && !runtime.slot.holds_status())
    }

    /// Record the cancel answer of a flash
    ///
    /// Belongs to the decision open now, a will stop keeps its decision
    pub(crate) fn record_cancel_answer(
        &mut self,
        session: SessionId,
        operation_id: u64,
        will_stop: bool,
    ) {
        #[cfg(test)]
        if let Some(dropped) = self.dropped_cancel_answers.as_mut() {
            *dropped += 1;
            return;
        }
        // A late answer for a closed session would outlive it
        if !self.sessions.contains_key(&session) {
            return;
        }
        let decision = match self.stop_mark {
            // A mark handed on but not begun has no decision yet
            StopMark::Deciding(id) if !self.stop_queue.contains(&id) => Some(id),
            StopMark::Deciding(_) | StopMark::Open | StopMark::Committed => None,
        };
        let decision = self.will_stop_for(session, operation_id).or(decision);
        self.cancel_answers.insert(
            session,
            CancelAnswer {
                operation_id,
                will_stop,
                decision,
            },
        );
    }

    /// Drop every later flash cancel answer
    #[cfg(test)]
    pub(crate) fn drop_cancel_answers(&mut self) {
        self.dropped_cancel_answers = Some(0);
    }

    /// Cancel answers dropped since armed
    #[cfg(test)]
    pub(crate) fn dropped_cancel_answers(&self) -> u32 {
        self.dropped_cancel_answers.unwrap_or(0)
    }

    /// Cancel answer of flash `operation_id` (None before any)
    pub(crate) fn cancel_answer(&self, session: SessionId, operation_id: u64) -> Option<bool> {
        self.cancel_answers
            .get(&session)
            .filter(|answer| answer.operation_id == operation_id)
            .map(|answer| answer.will_stop)
    }

    // Decision that got the will stop of a flash (None when none)
    fn will_stop_for(&self, session: SessionId, operation_id: u64) -> Option<u64> {
        self.cancel_answers
            .get(&session)
            .filter(|answer| answer.operation_id == operation_id && answer.will_stop)
            .and_then(|answer| answer.decision)
    }

    /// Flash waits before freeing its slot: the open decision counts it
    ///
    /// Will stop given to that decision, or to no decision (disconnect)
    pub(crate) fn holds_for_stop(&self, session: SessionId, operation_id: u64) -> bool {
        let StopMark::Deciding(id) = self.stop_mark else {
            return false;
        };
        self.cancel_answer(session, operation_id) == Some(true)
            && self
                .will_stop_for(session, operation_id)
                .is_none_or(|decision| decision == id)
    }

    /// Move will stop flashes earlier decisions left in a slot to `id`
    ///
    /// Only a decision that goes ahead takes them over (its cause, its lines)
    fn take_over_cancelled(&mut self, id: u64) -> Vec<AskedFlash> {
        let mut taken: Vec<AskedFlash> = self
            .sessions
            .iter()
            .filter_map(|(session, runtime)| {
                let operation_id = runtime.slot.command()?.operation_id;
                let decision = self.will_stop_for(*session, operation_id)?;
                (decision != id).then_some(AskedFlash {
                    session: *session,
                    operation_id,
                })
            })
            .collect();
        for flash in &taken {
            if let Some(answer) = self.cancel_answers.get_mut(&flash.session) {
                answer.decision = Some(id);
            }
        }
        taken.sort_by_key(|flash| flash.session);
        taken
    }

    /// Record flash report as session event
    ///
    /// Drops report of earlier generation or operation no longer in flight
    ///   return: true when recorded
    pub(crate) fn record_progress(
        &mut self,
        session: SessionId,
        generation: u64,
        operation_id: u64,
        report: &Report,
    ) -> bool {
        let current = self.runtime(session).is_ok_and(|runtime| {
            runtime.generation == generation
                && runtime
                    .slot
                    .command()
                    .is_some_and(|operation| operation.operation_id == operation_id)
        });
        if current {
            self.keep_last_report(session, generation, operation_id, report.clone());
            self.record(
                session,
                generation,
                SessionEventKind::FlashProgress {
                    operation_id,
                    stage: report.stage.clone(),
                    bytes_done: report.bytes_done,
                    total_bytes: report.total_bytes,
                },
            );
        }
        current
    }
}

#[cfg(test)]
mod tests;
