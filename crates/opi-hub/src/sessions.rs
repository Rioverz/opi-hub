#![allow(
    clippy::wildcard_imports,
    reason = "sessions is one module split into files; its children share the root's names through globs"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Debug;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use opi_protocol::OwnerKind;
use opi_protocol::{
    BreakpointKind, DetachResultReason, GdbDoorWithheld, HubStopCause, IdentityConfidence, Method,
    MutationRefusal, SemihostingExit, SemihostingReport, SemihostingStream, StopReason,
    TargetIdentity, TargetStateKnowledge, TargetTransport, WatchAccess, WorkerCapabilities,
    WorkerCommand, WorkerErrorCode, WorkerReply, WorkerRunState,
};
use opi_spawn::WorkerProgram;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ownership::{Hold, WriteAccess};
use crate::worker::ProbeMarks;
use crate::{
    ClientRef, ConnectionCredential, ConnectionId, ConnectionState, CoordinationError,
    DiscoveryFailure, LeaseError, LeaseTable, ProbeCoordinator, ProbeRecord, ProbeReservation,
    QueuedOperation, ReleasePart, SessionId, SupervisorConfig, WorkerError, WorkerSupervisor,
};
use long_op::{AskedFlash, CancelAnswer};

#[cfg(any(test, feature = "test-support"))]
mod scripted;
#[cfg(any(test, feature = "test-support"))]
mod tape;
#[cfg(any(test, feature = "test-support"))]
pub use rtt::RTT_DRAIN_BYTES_PER_TICK;
#[cfg(test)]
pub(crate) use scripted::ScriptedAttach;
#[cfg(any(test, feature = "test-support"))]
pub use scripted::{ScriptedDiscoverySource, ScriptedWorker, ScriptedWorkerFactory};
#[cfg(any(test, feature = "test-support"))]
pub(crate) use tape::{TapeWorker, TapeWorkerFactory};

mod control;
mod discovery;
mod events;
mod flow;
pub(crate) mod long_op;
mod operation;
mod policy;
mod queue;
mod recovery;
mod rtt;
mod runtime;
mod state;

pub(crate) use control::ControlHolder;
pub(crate) use control::{GdbEndpoint, GdbEntry};
pub use discovery::DiscoverySource;
pub(crate) use discovery::{
    SessionWorker, SessionWorkerFactory, SupervisorWorkerFactory, WorkerDiscoverySource,
    select_probe,
};
use events::*;
pub(crate) use events::{
    Delivery, EventSink, MAX_EVENTS_PER_POLL, Missed, OverflowNotice, SessionEvent,
    SessionEventKind, Subscription,
};
#[cfg(test)]
pub(crate) use events::{MAX_OVERFLOW_SESSIONS, MissedInSession};
#[cfg(test)]
pub(crate) use flow::recover;

/// Close without worker command: operation id, worker to stop, why
pub(crate) type ClosedWithout<W> = (u64, Option<Closing<W>>, DetachResultReason);

/// Worker of a closed session, still to be stopped
///
/// `stop_closing` stops it, its return ends the release hold if any
#[derive(Debug)]
#[must_use = "the worker runs on until stop_closing stops it"]
pub(crate) struct Closing<W> {
    session: SessionId,
    worker: W,
}

#[cfg(test)]
pub(crate) use flow::shut_down_closing;
pub(crate) use flow::stop_closing;
pub(crate) use flow::wire_word;
pub(crate) use flow::{
    AttachFailure, Claim, CommandTiming, FlashRestart, FlashedBlock, HubAccess, NextDrain,
    ProbeSerial, RebuildDoor, STATUS_WAIT_POLL, WaitDeadlines, asks_run, attach_claimed,
    begin_waiting, begin_waiting_until, claim_or_join, claim_probe, end_command,
    end_command_taking, exchange_next_drain, exchange_poll, exchange_status,
};
#[cfg(test)]
pub(crate) use flow::{NoDoor, RebuildOutcome, RebuildTiming, rebuild_line};
pub(crate) use operation::MutationGrant;
use operation::{Rearmed, Refused};
pub(crate) use opi_protocol::EraseToken;
#[cfg(test)]
pub(crate) use policy::command_policy;
use policy::*;
pub(crate) use policy::{changes_target, execution_effect};
pub use recovery::MAX_REATTACH_TRIES;
use recovery::*;
pub(crate) use recovery::{
    CodeClass, Disposition, HubLoss, ReattachFailure, RebuildPlan, SessionLoss, code_class,
    command_loss, disposition,
};
#[cfg(not(any(test, feature = "test-support")))]
use rtt::RTT_DRAIN_BYTES_PER_TICK;
use rtt::{
    RttAnswered, RttAttachResult, RttDrainPlan, RttDrained, RttRunAnswer, RttSession, RttTry,
    ram_regions, rtt_attach_reply,
};
pub(crate) use rtt::{
    RttFeed, RttLogLine, RttNextAttach, RttRing, RttSubscribe, RttWindow, incomplete_tail,
    subscribe_rtt,
};
use runtime::*;
pub(crate) use runtime::{
    CodedError, CommandOutcome, PendingCommand, PendingStatus, key_stream, stream_key,
};
pub use state::MAX_CLIENT_LABEL_BYTES;
pub(crate) use state::MAX_FORCE_REASON_BYTES;
use state::*;
pub(crate) use state::{
    Attachment, CoreExecution, SessionFacts, SessionSnapshot, SessionState, SessionStatus,
    execution_of, status_of,
};

// Way back for an under-reset session whose hot re-attach failed
// (refusal and hub log); a rebuild never resets the target
const UNDER_RESET_HINT: &str = "the automatic re-attach after the worker was lost ran without reset and failed, so attach again under reset";

// What the SessionDetached refusal tells the user to do
fn detached_action(under_reset_hint: bool) -> &'static str {
    if under_reset_hint {
        UNDER_RESET_HINT
    } else {
        "attach again"
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error(transparent)]
    Discovery(#[from] DiscoveryFailure),
    #[error(transparent)]
    Coordination(#[from] CoordinationError),
    /// Lease refusal (with holder at refusal time)
    #[error("{error}")]
    Lease {
        #[source]
        error: LeaseError,
        holder: Option<ControlHolder>,
    },
    #[error(transparent)]
    Worker(#[from] WorkerError),
    #[error("unknown session")]
    UnknownSession,
    #[error("observer cannot mutate the session")]
    ObserverMutation(ControlHolder),
    #[error("subscription snapshot has not been delivered")]
    SnapshotRequired,
    #[error("event sequence is not contiguous")]
    EventSequence,
    #[error("an operation is already in flight")]
    OperationInFlight,
    #[error("a status exchange is in flight")]
    StatusInFlight,
    #[error("an observer's read is in flight")]
    ObserverReadInFlight,
    #[error("no operation is in flight")]
    NoOperationInFlight,
    #[error("stale worker generation")]
    StaleGeneration,
    /// Hint only for an under-reset session whose hot re-attach failed
    #[error("session is detached; {}", detached_action(*.under_reset_hint))]
    SessionDetached { under_reset_hint: bool },
    /// Rebuild running (old worker stopped, replacement not in yet)
    #[error("Debug-link recovery is in progress.")]
    TargetRecovering,
    #[error("A destructive flash op was refused by policy.")]
    MutationRefused(MutationRefusal),
    /// User file of session target fails static checks, not accepted
    #[error("A destructive flash op was refused by policy.")]
    UserFileCheckFailed(Box<UserFileRefusal>),
    #[error("breakpoint request refused: {0:?}")]
    BreakpointRefused(BreakpointRefusal),
    #[error("watchpoint request refused: {0:?}")]
    WatchpointRefused(WatchpointRefusal),
    #[error("capability unavailable on this session: {0:?}")]
    CapabilityRefused(CapabilityRefusal),
    /// Flash on a session whose worker reported no flash step
    #[error("session {0} reports no flash step; flash refused")]
    NoFlashStep(SessionId),
    #[error("{0}")]
    RttBlockMismatch(RttBlockRefusal),
    #[error("the RTT control block does not list this up channel")]
    RttChannelMissing,
    #[error("this connection is not subscribed to this RTT channel")]
    RttNotSubscribed,
    /// opi-hub is stopping, command refused before it ran (may be sent again)
    #[error("opi-hub is stopping; command not run")]
    HubStopping,
    /// Caller connection had closed (it gains no hub state)
    #[error("the connection had closed")]
    ConnectionClosed,
    /// Refused before it waited, busy waits at cap (may be sent again)
    #[error("too many calls wait for this session's running command")]
    BusyWaitersFull,
    /// Recovery open after a worker kill failed (no open until a probe list)
    #[error("probe {probe} may need a replug: {error}")]
    ProbeNeedsReplug { probe: String, error: String },
}

/// Capability the session facts do not grant (refused before worker)
///
/// Software breakpoints: never safe to plant by memory write
/// Watchpoints: refused when the core reports no watchpoint unit
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityRefusal {
    SoftwareBreakpoints,
    Watchpoints,
}

/// Breakpoint refusal before worker (comparators full or address not set)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum BreakpointRefusal {
    BreakpointUnitsExhausted { limit: u32 },
    BreakpointNotSet,
}

/// Watchpoint refusal before worker (units full or address not set)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum WatchpointRefusal {
    WatchpointUnitsExhausted { limit: u32 },
    WatchpointNotSet,
}

/// RTT block a refused subscribe asked for and the one the session uses
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttBlockRefusal {
    /// Scan the refused subscribe asked for (`Ram` when `control_block` was absent)
    pub asked: opi_protocol::RttScan,
    /// Scan the session records (its first subscriber's)
    pub held: opi_protocol::RttScan,
    /// Address this generation's handle found (None: not found yet)
    pub found: Option<u64>,
}

impl std::fmt::Display for RttBlockRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "control_block {} differs from the RTT block of this session: {}",
            scan_text(self.asked, true),
            scan_text(self.held, false)
        )?;
        // An exact block is its own address; a scan names what it found
        if matches!(self.held, opi_protocol::RttScan::Exact { .. }) {
            return Ok(());
        }
        match self.found {
            Some(address) => write!(f, ", found at {address:#010x}"),
            None => f.write_str(", not found yet"),
        }
    }
}

// Scan words of an RTT block refusal (asked: a RAM scan was control_block absent)
fn scan_text(scan: opi_protocol::RttScan, asked: bool) -> String {
    match scan {
        opi_protocol::RttScan::Ram if asked => "absent (RAM scan)".to_owned(),
        opi_protocol::RttScan::Ram => "RAM scan".to_owned(),
        opi_protocol::RttScan::Range(range) => {
            format!("range {:#010x}..{:#010x}", range.start(), range.end())
        }
        opi_protocol::RttScan::Exact { address } => format!("exact {address:#010x}"),
    }
}

/// Owned resource a command changes on success
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnedChange {
    BreakpointSet(u64),
    BreakpointClear(u64),
    WatchpointSet(u64, WatchAccess),
    WatchpointClear(u64),
    /// Core left at its reset (reset halt, flash not restarted)
    AtReset,
}

#[derive(Debug)]
pub struct SessionHub<W: SessionWorker> {
    coordinator: ProbeCoordinator,
    leases: LeaseTable,
    sessions: HashMap<SessionId, Runtime<W>>,
    events: Vec<SessionEvent>,
    /// Read position per subscribed connection (events all read are dropped)
    read_positions: HashMap<ConnectionId, ReadPosition>,
    /// Connection display label (latest client id sent)
    labels: HashMap<ConnectionId, String>,
    /// Open GDB endpoint per session
    gdb_endpoints: HashMap<SessionId, GdbEndpoint>,
    /// Withheld GDB door per session (fixed port another account holds)
    gdb_withheld: HashMap<SessionId, GdbDoorWithheld>,
    /// opi-hub time of last uncertain flash per session in Unix ms
    ///
    /// Kept through rebuild, cleared by verified program
    flash_uncertain: HashMap<SessionId, u64>,
    /// GDB client connections (every other is RPC)
    gdb_clients: HashSet<ConnectionId>,
    next_gdb_endpoint: u64,
    next_subscription: u64,
    next_event_seq: u64,
    next_operation_id: u64,
    /// Crash rebuilds per session (supervisor max restarts)
    ///
    /// None (test hub) rebuilds every crash
    crash_rebuilds: Option<u32>,
    /// Re-attach tries per loss (1: the one try, no retry)
    reattach_tries: u32,
    /// Optional extra destination of each recorded event
    event_sink: Option<Box<dyn EventSink>>,
    /// Status poll interval of a halted core (None polls no halted core)
    halted_poll: Option<Duration>,
    /// opi-hub stop mark (refuses new commands once not open)
    stop_mark: StopMark,
    next_stop_decision: u64,
    /// Stop calls waiting for the mark in arrival order (decision ids)
    stop_queue: VecDeque<u64>,
    /// Cancel answer per session flash, with the decision it belongs to
    cancel_answers: HashMap<SessionId, CancelAnswer>,
    /// Cancel answers dropped since armed (None while not armed)
    #[cfg(test)]
    dropped_cancel_answers: Option<u32>,
    /// Probes a worker kill may have wedged (shared with the workers)
    probe_marks: ProbeMarks,
    /// Last flash report per session (generation, operation id)
    ///
    /// Read only for the same generation and command (else ignored)
    flash_reports: HashMap<SessionId, (u64, u64, long_op::Report)>,
    /// Stop cause per flash a stop cancelled or cut (operation id)
    ///
    /// Taken by the reply of that flash
    stop_causes: HashMap<SessionId, (u64, HubStopCause)>,
    /// Cause of the committed stop (stage 1 lines and records)
    committed_cause: Option<HubStopCause>,
    /// Decision time of a stop a call committed (its stop line)
    call_decision: Option<Duration>,
    /// Workers stopping outside the slots, by key (a hub stop reaches them)
    closing: Vec<(u64, W)>,
    next_closing: u64,
    /// Flash-uncertain records of the state file, one per probe and target
    flash_records: Vec<long_op::FlashUncertainRecord>,
    /// Probe and target pairs whose record an attach logged in this hub life
    records_logged: HashSet<long_op::FlashRecordKey>,
    /// Connections disconnected while a job of theirs may still run
    closed: HashSet<ConnectionId>,
    /// Failing user target files by lower-cased target name (gate refuses)
    user_file_refusals: BTreeMap<String, UserFileRefusal>,
}

/// Failing static checks of one user target file (gate refusal data)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserFileRefusal {
    /// Every failing check (check order)
    pub(crate) checks: Vec<opi_protocol::UserFileCheck>,
    /// Each failure text, joined
    pub(crate) detail: String,
    pub(crate) path: PathBuf,
}

/// opi-hub stop mark
///
/// Deciding refuses new commands and attaches, rebuilds still run
/// Committed also stops rebuilds (the hub stops)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopMark {
    Open,
    /// One stop decision runs (its id)
    Deciding(u64),
    Committed,
}

impl<W: SessionWorker> SessionHub<W> {
    pub fn new() -> Self {
        Self {
            coordinator: ProbeCoordinator::default(),
            leases: LeaseTable::default(),
            sessions: HashMap::new(),
            events: Vec::new(),
            read_positions: HashMap::new(),
            labels: HashMap::new(),
            gdb_endpoints: HashMap::new(),
            gdb_withheld: HashMap::new(),
            flash_uncertain: HashMap::new(),
            gdb_clients: HashSet::new(),
            next_gdb_endpoint: 1,
            next_subscription: 1,
            next_event_seq: 1,
            next_operation_id: 1,
            crash_rebuilds: None,
            reattach_tries: 1,
            event_sink: None,
            halted_poll: None,
            stop_mark: StopMark::Open,
            next_stop_decision: 1,
            stop_queue: VecDeque::new(),
            cancel_answers: HashMap::new(),
            #[cfg(test)]
            dropped_cancel_answers: None,
            probe_marks: ProbeMarks::default(),
            flash_reports: HashMap::new(),
            stop_causes: HashMap::new(),
            committed_cause: None,
            call_decision: None,
            closing: Vec::new(),
            next_closing: 1,
            flash_records: Vec::new(),
            records_logged: HashSet::new(),
            closed: HashSet::new(),
            user_file_refusals: BTreeMap::new(),
        }
    }

    /// Read probe marks from `marks` (the store the workers report to)
    #[must_use]
    pub(crate) fn with_probe_marks(mut self, marks: ProbeMarks) -> Self {
        self.probe_marks = marks;
        self
    }

    /// Probe list saw `probes` (a failed recovery gets one more open)
    pub(crate) fn probes_listed(&self, probes: &[String]) {
        self.probe_marks.listed(probes);
    }

    /// Error of a failed recovery open of `probe` (None when it may open)
    pub(crate) fn needs_replug(&self, probe: &str) -> Option<SessionError> {
        self.probe_marks
            .needs_replug(probe)
            .map(|error| SessionError::ProbeNeedsReplug {
                probe: probe.to_owned(),
                error,
            })
    }

    /// Refuse flash on targets with failing user file, unless accepted
    #[must_use]
    pub(crate) fn with_user_file_refusals(
        mut self,
        map: BTreeMap<String, UserFileRefusal>,
    ) -> Self {
        self.user_file_refusals = map;
        self
    }

    /// Set crash rebuild budget
    ///
    ///   budget: rebuilds before first worker crash loss detaches session
    #[must_use]
    pub(crate) fn with_crash_rebuilds(mut self, budget: u32) -> Self {
        self.crash_rebuilds = Some(budget);
        self
    }

    /// Set re-attach tries per loss (1 to `MAX_REATTACH_TRIES`)
    pub(crate) fn set_reattach_tries(&mut self, tries: u32) {
        self.reattach_tries = tries;
    }

    /// Send every later event and each session end to a sink
    pub(crate) fn set_event_sink(&mut self, sink: Box<dyn EventSink>) {
        self.event_sink = Some(sink);
    }

    /// Poll a halted core once per interval (set by the rpc poller)
    pub(crate) fn set_halted_poll(&mut self, every: Duration) {
        self.halted_poll = Some(every);
    }

    /// Replace session id source (tests, before any session exists)
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_session_ids(mut self, ids: Box<dyn crate::SessionIdSource>) -> Self {
        self.set_session_ids(ids);
        self
    }

    /// Session id source for a hub with no sessions yet
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn set_session_ids(&mut self, ids: Box<dyn crate::coordinator::SessionIdSource>) {
        debug_assert!(self.sessions.is_empty());
        self.coordinator = ProbeCoordinator::with_ids(ids);
    }

    /// Refuse a connection marked closed (it gains no hub state)
    fn refuse_closed(&self, connection: ConnectionId) -> Result<(), SessionError> {
        if self.closed.contains(&connection) {
            return Err(SessionError::ConnectionClosed);
        }
        Ok(())
    }

    /// Number of connections marked closed
    #[cfg(test)]
    pub(crate) fn closed_connections(&self) -> usize {
        self.closed.len()
    }

    /// Probes held by a session or reservation (discovery leaves unopened)
    pub fn held_selectors(&self) -> Vec<String> {
        self.coordinator.held_selectors()
    }

    // Install attached worker as new session of its probe
    //   hold: credential owns it, else session is Free with it as observer
    fn install(
        &mut self,
        session: SessionId,
        probe: ProbeRecord,
        attachment: Attachment,
        worker: W,
        credential: &ConnectionCredential,
        hold: bool,
    ) -> SessionId {
        let Attachment {
            target,
            command: attach,
            facts,
            reported,
        } = attachment;
        let generation = worker.generation();
        let attach_operation_id = self.next_operation_id;
        self.next_operation_id += 1;
        let mut observers = HashSet::new();
        if hold {
            // Force lease (new session has no owner to refuse)
            self.leases
                .force(session, credential, crate::unix_time_ms());
        } else {
            observers.insert(credential.connection_id());
        }
        let mut execution = CoreExecution::after_attach(attach.as_ref());
        if let Some(reported) = reported {
            execution = execution.after_status(reported);
        }
        let semihosting = SemihostingConsole::of_attach(attach.as_ref());
        self.sessions.insert(
            session,
            Runtime {
                probe,
                target,
                attach,
                facts,
                attach_operation_id,
                worker,
                generation,
                phase: SessionPhase::Connected,
                execution,
                not_run_since_reset: matches!(
                    execution,
                    CoreExecution::Halted {
                        stop_reason: StopReason::Reset
                    }
                ),
                breakpoints: BTreeSet::new(),
                watchpoints: BTreeMap::new(),
                observers,
                slot: WorkerSlot::Idle,
                commands_waiting: 0,
                observer_reads_waiting: 0,
                busy_waits: 0,
                tick_yielded: false,
                poll_due: false,
                crash_rebuilds: 0,
                external_resets: 0,
                halted_polled_at: None,
                probe_serial: ProbeSerial::Missing,
                rtt: RttSession::default(),
                semihosting,
                reattach_retry: None,
            },
        );
        if hold {
            self.record(
                session,
                generation,
                SessionEventKind::ControlChanged {
                    from: None,
                    to: Some(self.client_ref(credential.connection_id())),
                    reason: None,
                    how: opi_protocol::ControlHow::Acquire,
                },
            );
        }
        session
    }

    /// Reserve a discovered probe for one standalone operation
    ///
    /// Held under canonical selector, no session, worker or lease
    /// Fails while probe has a session or reservation (under any name)
    /// opi-hub state only (worker that opens it finds out if probe is gone)
    pub fn reserve(&mut self, probe: &ProbeRecord) -> Result<ProbeReservation, SessionError> {
        // No open of a probe whose recovery failed (until a probe list)
        if let Some(refusal) = self.needs_replug(&probe.selector) {
            return Err(refusal);
        }
        Ok(self.coordinator.reserve(&probe.selector)?)
    }

    /// End a reservation
    ///
    ///   return: false (no change) when it no longer holds its probe
    pub fn release_probe(&mut self, reservation: ProbeReservation) -> bool {
        self.coordinator.release(reservation)
    }

    #[cfg(test)]
    pub(crate) fn reservations(&self) -> usize {
        self.coordinator.reservations()
    }

    /// Install reserved worker as new session (one step, probe never free)
    ///
    /// Rebuilt worker repeats the attach command
    /// Credential controls when hold is set, else only observes
    /// On failure: worker returned to stop outside opi-hub, reservation freed
    pub fn install_reserved(
        &mut self,
        reservation: ProbeReservation,
        probe: ProbeRecord,
        attachment: Attachment,
        worker: W,
        credential: &ConnectionCredential,
        hold: bool,
    ) -> Result<SessionId, (SessionError, W)> {
        if self.stop_mark != StopMark::Open {
            self.coordinator.release(reservation);
            return Err((SessionError::HubStopping, worker));
        }
        if probe.selector != reservation.selector() {
            self.coordinator.release(reservation);
            return Err((CoordinationError::StaleReservation.into(), worker));
        }
        match self.coordinator.attach_reserved(reservation) {
            Ok(session) => {
                self.end_records_on(&probe.selector);
                Ok(self.install(session, probe, attachment, worker, credential, hold))
            }
            Err(error) => Err((error.into(), worker)),
        }
    }

    // New session on the probe ends its records (workers already stopped)
    fn end_records_on(&mut self, selector: &str) {
        let records: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(session, runtime)| {
                runtime.probe.selector == selector && self.is_record(**session)
            })
            .map(|(session, _)| *session)
            .collect();
        for session in records {
            drop(self.close_session(session));
        }
    }

    pub fn is_detached(&self, session: SessionId) -> Result<bool, SessionError> {
        Ok(self.runtime(session)?.phase.state() == SessionState::Detached)
    }

    /// Err(SessionDetached) when the session is detached
    pub(crate) fn refuse_detached(&self, session: SessionId) -> Result<(), SessionError> {
        self.runtime(session)?.refuse_detached()
    }

    // Detached session whose probe claim is gone (read-only record)
    fn is_record(&self, session: SessionId) -> bool {
        self.runtime(session).is_ok_and(|runtime| {
            runtime.phase.state() == SessionState::Detached
                && !self.holds_claim(session, &runtime.probe.selector)
        })
    }

    // Probe claim still names this session
    fn holds_claim(&self, session: SessionId, selector: &str) -> bool {
        self.coordinator.session_for_probe(selector) == Some(session)
    }

    // Free the probe of a detached session once its worker is stopped
    // Only while the probe claim still names this session
    fn release_detached(&mut self, session: SessionId) -> bool {
        let Ok(runtime) = self.runtime(session) else {
            return false;
        };
        let selector = runtime.probe.selector.clone();
        if runtime.phase.state() != SessionState::Detached || !self.holds_claim(session, &selector)
        {
            return false;
        }
        self.coordinator.remove_session(&selector);
        true
    }

    /// Detach reason (None while not detached)
    #[cfg(test)]
    pub(crate) fn detach_reason(
        &self,
        session: SessionId,
    ) -> Result<Option<ReattachFailure>, SessionError> {
        Ok(self.runtime(session)?.phase.failure().cloned())
    }

    /// Close a detached or recovering session without worker command
    ///
    /// Controller, or anyone while Free (session.detach with no worker)
    /// None while connected (caller sends worker its detach)
    /// A record returns no worker (stopped at its detach)
    ///   return: operation id, worker to stop, why core state is unknown
    pub(crate) fn close_without_worker(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
    ) -> Result<Option<ClosedWithout<W>>, SessionError> {
        let runtime = self.runtime(session)?;
        let reason = match &runtime.phase {
            SessionPhase::Connected => return Ok(None),
            SessionPhase::Detached(_) => DetachResultReason::ReattachFailed,
            SessionPhase::Recovering => DetachResultReason::SessionRecovering,
        };
        // No retry waiting while recovering: a try (and replacement) runs
        let try_in_flight =
            matches!(runtime.phase, SessionPhase::Recovering) && runtime.reattach_retry.is_none();
        if let WriteAccess::Refused(hold) = self.leases.write_access(session, credential) {
            return Err(self.refuse_observer(session, credential, Method::SessionDetach, hold));
        }
        let operation_id = self.next_operation_id;
        self.next_operation_id += 1;
        let record = self.is_record(session);
        let worker = self.close_holding(session, Some(try_in_flight))?;
        let closing = Closing { session, worker };
        Ok(Some((operation_id, (!record).then_some(closing), reason)))
    }

    /// Remove session from coordinator, leases and list (frees probe)
    ///
    /// Worker returned to stop outside opi-hub
    /// Last event (detached, no reason) tells subscribers it closed
    pub fn close_session(&mut self, session: SessionId) -> Result<W, SessionError> {
        self.close_holding(session, None)
    }

    /// Close a session whose worker still runs (`stop_closing` stops it)
    ///
    /// Probe freed if the worker let go of it (`released`)
    /// Else the claim turns into a release hold, `stop_closing` ends it
    pub(crate) fn close_releasing(
        &mut self,
        session: SessionId,
        released: bool,
    ) -> Result<Closing<W>, SessionError> {
        let worker = self.close_holding(session, (!released).then_some(false))?;
        Ok(Closing { session, worker })
    }

    /// One stop a closed session's release hold waits for returned
    pub(crate) fn end_release(&mut self, session: SessionId, part: ReleasePart) {
        if self.coordinator.end_release(session, part) {
            crate::lifecycle::hub_log(&format!("session {session}: probe released"));
        }
    }

    /// Release hold of a closed session still keeps its probe
    pub(crate) fn release_held(&self, session: SessionId) -> bool {
        self.coordinator.release_of(session).is_some()
    }

    // Close a session, its claim freed or (Some) turned into a hold
    // Some(true): the hold also waits for the rebuild try in flight
    fn close_holding(&mut self, session: SessionId, hold: Option<bool>) -> Result<W, SessionError> {
        let runtime = self.runtime(session)?;
        let generation = runtime.generation;
        // Build last status (detached, no reason, no stored closed phase)
        let mut status = self.snapshot_of(session, runtime).status();
        status.state = SessionState::Detached;
        status.detached_reason = None;
        // Drop GDB endpoint with session
        status.gdb_address = None;
        status.gdb_port_fallback = false;
        status.gdb_door_withheld = None;
        // Probe stays in use under a hold, or if another holder has it
        let claimed = self.holds_claim(session, &status.probe_selector);
        status.probe_in_use &= hold.is_some() || !claimed;
        // Record while lease still names controller
        self.record(
            session,
            generation,
            SessionEventKind::StateChanged {
                status: Box::new(status),
            },
        );
        let runtime = self
            .sessions
            .remove(&session)
            .ok_or(SessionError::UnknownSession)?;
        runtime.end_feeds();
        // A record holds no claim (the probe may hold a new session)
        if self.holds_claim(session, &runtime.probe.selector) {
            match hold {
                Some(try_end) => {
                    self.coordinator
                        .begin_release(&runtime.probe.selector, session, try_end);
                }
                None => {
                    self.coordinator.remove_session(&runtime.probe.selector);
                }
            }
        }
        self.leases.remove(session);
        self.gdb_endpoints.remove(&session);
        self.gdb_withheld.remove(&session);
        self.flash_uncertain.remove(&session);
        self.flash_reports.remove(&session);
        self.stop_causes.remove(&session);
        self.cancel_answers.remove(&session);
        if let Some(sink) = &mut self.event_sink {
            sink.closed(session);
        }
        Ok(runtime.worker)
    }

    /// Close every session (opi-hub stop)
    ///
    ///   return: workers to stop outside opi-hub
    pub fn close_all_sessions(&mut self) -> Vec<(SessionId, W)> {
        let sessions: Vec<SessionId> = self.sessions.keys().copied().collect();
        sessions
            .into_iter()
            .filter_map(|session| {
                let worker = self.close_session(session).ok()?;
                Some((session, worker))
            })
            .collect()
    }

    pub fn snapshots(&self) -> Vec<SessionSnapshot> {
        let mut snapshots: Vec<_> = self
            .sessions
            .iter()
            .map(|(session, runtime)| self.snapshot_of(*session, runtime))
            .collect();
        snapshots.sort_by_key(|snapshot| snapshot.session_id);
        snapshots
    }

    fn snapshot_of(&self, session: SessionId, runtime: &Runtime<W>) -> SessionSnapshot {
        let mut observers: Vec<_> = runtime.observers.iter().map(|id| id.value()).collect();
        observers.sort_unstable();
        SessionSnapshot {
            session_id: session,
            attach_operation_id: runtime.attach_operation_id,
            detached_reason: runtime.phase.failure().map(ReattachFailure::code),
            facts: runtime.facts.clone(),
            probe_selector: runtime.probe.selector.clone(),
            probe_in_use: self.held_selectors().contains(&runtime.probe.selector),
            probe_kind: runtime.probe.kind(),
            target: runtime.target.clone(),
            controller: self
                .leases
                .owner(session)
                .map(|owner| self.client_ref(owner)),
            observers,
            state: runtime.phase.state(),
            execution: runtime.execution,
            breakpoints: runtime.breakpoints.iter().copied().collect(),
            worker_generation: runtime.generation,
            target_epoch: runtime.target_epoch(),
            event_seq: self.last_event_seq(),
            gdb_address: self
                .gdb_endpoints
                .get(&session)
                .map(|endpoint| endpoint.address),
            gdb_port_fallback: self
                .gdb_endpoints
                .get(&session)
                .is_some_and(|endpoint| endpoint.port_fallback),
            gdb_door_withheld: self.gdb_withheld.get(&session).cloned(),
            flash_uncertain_since_ms: self.flash_uncertain.get(&session).copied(),
        }
    }

    /// Mark session after uncertain flash worker received
    ///
    /// No event, rebuild state changes carry mark
    /// Later uncertain flash moves time forward
    pub(crate) fn mark_flash_uncertain(
        &mut self,
        session: SessionId,
        at_ms: u64,
    ) -> Result<(), SessionError> {
        self.runtime(session)?;
        self.flash_uncertain.insert(session, at_ms);
        Ok(())
    }

    /// Clear mark after verified program
    ///
    /// One state change only when mark was set
    pub(crate) fn clear_flash_uncertain(&mut self, session: SessionId) -> Result<(), SessionError> {
        self.runtime(session)?;
        if self.flash_uncertain.remove(&session).is_some() {
            self.emit_flash_mark_change(session)?;
        }
        Ok(())
    }

    /// Keep the last report of flash `operation_id` (one per session)
    pub(crate) fn keep_last_report(
        &mut self,
        session: SessionId,
        generation: u64,
        operation_id: u64,
        report: long_op::Report,
    ) {
        self.flash_reports
            .insert(session, (generation, operation_id, report));
    }

    /// Last report of flash `operation_id` in worker `generation`
    pub(crate) fn last_report(
        &self,
        session: SessionId,
        generation: u64,
        operation_id: u64,
    ) -> Option<long_op::Report> {
        self.flash_reports
            .get(&session)
            .filter(|(kept, operation, _)| *kept == generation && *operation == operation_id)
            .map(|(_, _, report)| report.clone())
    }

    /// Give each of `flashes` the cause of the stop that hit it
    pub(crate) fn note_stop_cause(&mut self, flashes: &[AskedFlash], cause: &HubStopCause) {
        for flash in flashes {
            self.stop_causes
                .insert(flash.session, (flash.operation_id, cause.clone()));
        }
    }

    /// Stop cause of flash `operation_id` (taken, so given once)
    pub(crate) fn take_stop_cause(
        &mut self,
        session: SessionId,
        operation_id: u64,
    ) -> Option<HubStopCause> {
        match self.stop_causes.get(&session) {
            Some((noted, _)) if *noted == operation_id => {
                self.stop_causes.remove(&session).map(|(_, cause)| cause)
            }
            _ => None,
        }
    }

    /// Stop causes noted and not yet taken
    #[cfg(test)]
    pub(crate) fn noted_stop_causes(&self) -> usize {
        self.stop_causes.len()
    }

    pub(crate) fn set_committed_cause(
        &mut self,
        cause: HubStopCause,
        call_decision: Option<Duration>,
    ) {
        self.committed_cause = Some(cause);
        self.call_decision = call_decision;
    }

    pub(crate) fn committed_cause(&self) -> Option<HubStopCause> {
        self.committed_cause.clone()
    }

    pub(crate) fn call_decision(&self) -> Option<Duration> {
        self.call_decision
    }

    /// Records the state file held at opi-hub start
    pub(crate) fn set_flash_records(&mut self, records: Vec<long_op::FlashUncertainRecord>) {
        self.flash_records = records;
    }

    /// Every record now (written whole to the state file)
    pub(crate) fn flash_records(&self) -> Vec<long_op::FlashUncertainRecord> {
        self.flash_records.clone()
    }

    /// Add records, each replacing one on the same probe and target
    pub(crate) fn add_flash_records(&mut self, records: Vec<long_op::FlashUncertainRecord>) {
        for record in records {
            let key = long_op::FlashRecordKey::of(&record);
            self.flash_records.retain(|kept| !key.matches(kept));
            self.records_logged.remove(&key);
            self.flash_records.push(record);
        }
    }

    /// Keep an `unsettled` record for the flash `session` runs now
    ///
    ///   return: its key, None with no target or a kept record (older wins)
    pub(crate) fn begin_flash_record(
        &mut self,
        session: SessionId,
        at_ms: u64,
    ) -> Option<long_op::FlashRecordKey> {
        let flash = self.slot_flash(session)?;
        flash.target.as_ref()?;
        let record = long_op::FlashUncertainRecord {
            last_progress: None,
            kind: long_op::FlashRecordKind::Unsettled,
            reason: None,
            at_ms,
            selector: flash.selector,
            serial: flash.serial,
            target: flash.target,
        };
        let key = long_op::FlashRecordKey::of(&record);
        if self.flash_records.iter().any(|kept| key.matches(kept)) {
            return None;
        }
        self.flash_records.push(record);
        Some(key)
    }

    /// Settle the `unsettled` record on `key` as its flash ended
    ///
    /// Clean end removes it, uncertain end marks it `failed`
    /// Another kind (a stop record) is left as it is
    ///   return: true when the records changed (state file to rewrite)
    pub(crate) fn settle_flash_record(
        &mut self,
        key: &long_op::FlashRecordKey,
        settle: long_op::FlashSettle,
    ) -> bool {
        let Some(index) = self.flash_records.iter().position(|record| {
            key.matches(record) && record.kind == long_op::FlashRecordKind::Unsettled
        }) else {
            return false;
        };
        match settle {
            long_op::FlashSettle::Clean => {
                self.flash_records.remove(index);
                self.records_logged.remove(key);
            }
            long_op::FlashSettle::Uncertain {
                at_ms,
                last_progress,
            } => {
                let record = &mut self.flash_records[index];
                record.kind = long_op::FlashRecordKind::Failed;
                record.at_ms = at_ms;
                record.last_progress = last_progress;
            }
        }
        true
    }

    /// Mark `session` flash-uncertain from a record on its probe and target
    ///
    ///   return: the record when this hub has not logged it yet
    pub(crate) fn mark_from_record(
        &mut self,
        session: SessionId,
    ) -> Option<long_op::FlashUncertainRecord> {
        let index = self.record_of(session)?;
        let record = &self.flash_records[index];
        self.flash_uncertain.entry(session).or_insert(record.at_ms);
        self.records_logged
            .insert(long_op::FlashRecordKey::of(record))
            .then(|| record.clone())
    }

    /// Drop the record on the probe and target of the session
    ///
    ///   return: true when one was dropped (state file to rewrite)
    pub(crate) fn drop_flash_record(&mut self, session: SessionId) -> bool {
        let Some(index) = self.record_of(session) else {
            return false;
        };
        let record = self.flash_records.remove(index);
        self.records_logged
            .remove(&long_op::FlashRecordKey::of(&record));
        true
    }

    // Record on selector and target of the session (case ignored)
    fn record_of(&self, session: SessionId) -> Option<usize> {
        let runtime = self.sessions.get(&session)?;
        let key = long_op::FlashRecordKey {
            selector: runtime.probe.selector.clone(),
            target: Some(
                runtime
                    .target
                    .as_ref()?
                    .probe_rs_target
                    .to_ascii_lowercase(),
            ),
        };
        self.flash_records
            .iter()
            .position(|record| key.matches(record))
    }

    pub(crate) fn session_exists(&self, session: SessionId) -> bool {
        self.sessions.contains_key(&session)
    }

    #[cfg(test)]
    pub(crate) fn worker_of(&self, session: SessionId) -> Result<W, SessionError> {
        Ok(self.runtime(session)?.worker.clone())
    }

    #[cfg(test)]
    pub fn generation(&self, session: SessionId) -> Result<u64, SessionError> {
        let runtime = self.runtime(session)?;
        Ok(runtime.generation.max(runtime.worker.generation()))
    }

    #[cfg(test)]
    pub(crate) fn queued_len(&mut self, session: SessionId) -> Result<usize, SessionError> {
        let mut count = 0;
        let mut drained = Vec::new();
        while let Some(operation) = self.coordinator.pop_owned(session)? {
            count += 1;
            drained.push(operation);
        }
        for operation in drained {
            self.coordinator.enqueue_owned(session, operation)?;
        }
        Ok(count)
    }

    fn runtime(&self, session: SessionId) -> Result<&Runtime<W>, SessionError> {
        self.sessions
            .get(&session)
            .ok_or(SessionError::UnknownSession)
    }

    fn runtime_mut(&mut self, session: SessionId) -> Result<&mut Runtime<W>, SessionError> {
        self.sessions
            .get_mut(&session)
            .ok_or(SessionError::UnknownSession)
    }
}

/// Log line for a call refused because its connection had closed
pub(crate) fn closed_line(connection: ConnectionId, method: Method) -> String {
    format!(
        "opi-hub: connection {}: {} refused, its connection had closed",
        connection.value(),
        method.name()
    )
}

/// Write the closed line when a call was refused as closed
pub(crate) fn log_if_closed<T>(
    result: &Result<T, SessionError>,
    connection: ConnectionId,
    method: Method,
) {
    if let Err(SessionError::ConnectionClosed) = result {
        crate::lifecycle::hub_log(&closed_line(connection, method));
    }
}

#[cfg(test)]
mod log_lines_tests;
#[cfg(test)]
pub(crate) mod test_driver;
#[cfg(test)]
mod tests;
