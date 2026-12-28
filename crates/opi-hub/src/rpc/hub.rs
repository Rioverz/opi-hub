//! opi-hub methods (status, shutdown, negotiate, doctor)

use opi_protocol::{
    CutFlash, ForceRefusal, HostOs, HubStatusResult, HubStopCause, HubStopResult,
    HubStoppingParams, Lenient, LogHealth, LogSink, ProbeAccess, ProbeIdentity, SinkStopReason,
    StopAuthority, StopCaller, StoppedSink,
};

use super::doctor_text;
use super::*;
use crate::ConnectionId;
use crate::action_log::{ActionLine, Authority, Event, Outcome};
use crate::lifecycle::{LineKind, hub_log, token_matches};
use crate::sessions::long_op::{
    AskedFlash, CancelState, FlashRecordFile, FlashRecordKind, FlashUncertainRecord, SlotFlash,
    StopAsked, StopSlot,
};
use crate::sessions::{STATUS_WAIT_POLL, StopMark};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

impl RpcState {
    // Stop notice once a stop committed (None before)
    pub(crate) fn stop_notice(&self) -> Option<Arc<HubStoppingParams>> {
        self.stopping.borrow().clone()
    }

    // Open GDB client (stop notice stage waits for it)
    pub(crate) fn gdb_open(&self) -> Counted {
        Counted::take(&self.gdb_open)
    }

    // hub.status reply (typed result as client reads it)
    pub(super) fn hub_status_reply(&self, id: RpcId) -> RpcResponse {
        RpcResponse::success(id, encoded(&self.hub_status()))
    }

    // hub.stop reply after the stop decision (blocking job)
    // Success carries closed session count, cut flashes if forced
    pub(super) fn hub_stop_reply(&self, id: RpcId, ask: StopAsk) -> RpcResponse {
        let forced = matches!(ask, StopAsk::Call { force: true, .. });
        match decide_stop(self, ask) {
            StopDecision::Committed { cutting, .. } => {
                self.shutdown_result(id, forced.then_some(cutting))
            }
            // An earlier forced reply named them
            StopDecision::AlreadyStopping => self.shutdown_result(id, forced.then(Vec::new)),
            StopDecision::Refused {
                started,
                cancelled,
                not_held,
            } => flash_in_progress(id, &started, &cancelled, not_held.as_deref()),
        }
    }

    fn shutdown_result(&self, id: RpcId, cutting: Option<Vec<CutFlash>>) -> RpcResponse {
        let sessions = u64::try_from(self.lock().hub.snapshots().len()).unwrap_or(u64::MAX);
        RpcResponse::success(id, encoded(&HubStopResult { sessions, cutting }))
    }

    pub(super) fn operator_token_matches(&self, sent: &str) -> bool {
        self.operator_token
            .as_ref()
            .is_some_and(|token| token.matches(sent))
    }

    // Forced call with a wrong token (or any, on a hub with none)
    // Audited, refused before any flash is asked to cancel
    pub(super) fn wrong_operator_token(&self, id: RpcId, caller: ConnectionId) -> RpcResponse {
        let ask = StopAsk::Call {
            force: true,
            caller,
            operator: false,
        };
        let cause = stop_cause(&self.lock().hub, ask, StopAuthority::None);
        hub_log(&decision_line("refused", &cause));
        invalid_params(id, "operator_token is not this opi-hub's operator token")
    }

    // Raise stop for hub.stop (idempotent)
    pub(super) fn request_stop(&self) {
        self.stop.send_replace(true);
    }

    pub(super) fn hub_status(&self) -> HubStatusResult {
        let facts = &self.facts;
        let endpoint = facts
            .endpoint
            .lock()
            .unwrap()
            .map_or_else(String::new, |address| format!("wss://{address}"));
        // opi-hub log stops on rollover failure only
        // Session files stop on rollover failure only (a failed delete is skipped)
        let logging = self.hub_log.map(|log| {
            let mut stopped_sinks = Vec::new();
            if log.stopped() {
                stopped_sinks.push(StoppedSink {
                    sink: LogSink::Hub,
                    reason: SinkStopReason::RotationFailed,
                });
            }
            if let Some(reason) = self.session_logs.as_ref().and_then(|logs| logs.stopped()) {
                stopped_sinks.push(StoppedSink {
                    sink: LogSink::Session,
                    reason,
                });
            }
            if stopped_sinks.is_empty() {
                LogHealth::Ok { stopped_sinks }
            } else {
                LogHealth::Degraded { stopped_sinks }
            }
        });
        HubStatusResult {
            api_version: RPC_API_VERSION.to_owned(),
            hub_version: HUB_VERSION.to_owned(),
            pid: u64::from(std::process::id()),
            uptime_ms: u64::try_from(facts.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            endpoint,
            discovery_path: facts.discovery_path.to_string_lossy().into_owned(),
            log_dir: facts.log_dir.to_string_lossy().into_owned(),
            logging,
        }
    }

    // Open session files beside log and start writer (gets every event)
    pub(super) fn install_session_logs(
        &mut self,
        log: &HubLog,
        free_space: fn(&Path) -> std::io::Result<u64>,
    ) {
        use crate::lifecycle::{SESSION_LOG_QUEUE_BYTES, SessionLogWriter, SessionLogs};
        let logs = Arc::new(SessionLogs::beside(log, free_space));
        let writer = Arc::new(SessionLogWriter::start(logs, SESSION_LOG_QUEUE_BYTES));
        let sink = SessionFileSink(Arc::clone(&writer), Arc::clone(&self.log_values));
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .hub
            .set_event_sink(Box::new(sink));
        let _ = self.failure.session_logs.set(Arc::clone(&writer));
        self.session_logs = Some(writer);
        self.apply_session_sizes();
    }

    // Give installed session files the builder sizes (none yet, no-op)
    pub(super) fn apply_session_sizes(&self) {
        if let Some(writer) = &self.session_logs {
            writer.set_sizes(self.session_sizes);
        }
    }

    // Drain queued session file lines and closes off runtime (if any)
    pub(super) async fn drain_session_logs(&self) {
        let (writer, actions) = (self.session_logs.clone(), self.actions().clone());
        let drained = tokio::task::spawn_blocking(move || {
            let flushes = flush_logs_before_exit(
                writer.as_deref(),
                &actions,
                crate::lifecycle::SESSION_LOG_EXIT_WAIT,
            );
            if let (Some(writer), (Some(flush), _)) = (&writer, flushes)
                && flush.ended
            {
                writer.drain();
            }
            flushes
        })
        .await;
        match drained {
            Ok(flushes) => log_flushes(flushes),
            Err(error) => crate::lifecycle::hub_log(&format!(
                "stop: the session files were not drained ({error})"
            )),
        }
    }
}

/// opi-hub operator token (never printed)
#[derive(Clone)]
pub(crate) struct OperatorToken(Arc<str>);

impl OperatorToken {
    pub(crate) fn new(token: String) -> Self {
        Self(token.into())
    }

    fn matches(&self, sent: &str) -> bool {
        token_matches(self.0.as_bytes(), sent.as_bytes())
    }
}

impl std::fmt::Debug for OperatorToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OperatorToken(..)")
    }
}

/// Who asks for a hub stop
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopAsk {
    /// `hub.stop` (force aborts a flash past its safe point)
    ///
    /// Operator: the call sent the operator token of this hub with force
    Call {
        force: bool,
        caller: ConnectionId,
        operator: bool,
    },
    /// Ctrl-C or a direct stop (waits for a flash past its safe point)
    Signal,
}

/// Stop decision outcome
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StopDecision {
    /// opi-hub stops, flashes past their safe point listed
    ///
    /// Cutting: those still running at the decision (forced call)
    Committed {
        started: Vec<AskedFlash>,
        cutting: Vec<CutFlash>,
    },
    /// Call refused, flash past its safe point (mark open again)
    ///
    /// Not held: Some when a forced call was refused, not holder
    Refused {
        started: Vec<SessionId>,
        cancelled: Vec<SessionId>,
        not_held: Option<Vec<SessionId>>,
    },
    /// Another decision committed the stop first
    AlreadyStopping,
}

/// Decide a hub stop (both entries, one decision at a time)
///
/// Cancel every flash, wait up to core class from arrival for answers
/// Unanswered flash counts as past its safe point (never cut unforced)
pub(crate) fn decide_stop(state: &RpcState, ask: StopAsk) -> StopDecision {
    let entered = std::time::Instant::now();
    let place = StopPlace {
        state,
        place: state.lock().hub.queue_stop(),
    };
    let Some(asked) = take_stop_turn(state, ask, place.place) else {
        let took = entered.elapsed();
        hub_log(&decided_line(took, took, Duration::ZERO, 0));
        return StopDecision::AlreadyStopping;
    };
    let queued = entered.elapsed();
    let core = asked
        .deadlines
        .map_or(Duration::ZERO, |deadlines| deadlines.core);
    let answers = wait_flash_answers(state, &asked.flashes, entered + core);
    // Last read, holder check and the end under one guard
    // (a takeover cannot fall between them)
    let mut guard = state.lock();
    let decided = entered.elapsed();
    let hub = &mut guard.hub;
    let started: Vec<AskedFlash> = asked
        .flashes
        .iter()
        .copied()
        .filter(|flash| started_flash(hub, *flash))
        .collect();
    // From the recorded answer, a flash that will stop may have ended
    let mut cancelled: Vec<AskedFlash> = asked
        .flashes
        .iter()
        .copied()
        .filter(|flash| hub.cancel_answer(flash.session, flash.operation_id) == Some(true))
        .collect();
    let not_held = match ask {
        StopAsk::Call {
            force: true,
            caller,
            operator: false,
        } => unheld_sessions(hub, &started, caller),
        StopAsk::Call { .. } | StopAsk::Signal => Vec::new(),
    };
    let (refuse, authority) = match ask {
        StopAsk::Signal => (false, StopAuthority::None),
        StopAsk::Call {
            force: true,
            operator: true,
            ..
        } => (false, StopAuthority::Operator),
        StopAsk::Call { force: true, .. } if !started.is_empty() && not_held.is_empty() => {
            (false, StopAuthority::Holder)
        }
        StopAsk::Call { force, .. } => (
            !started.is_empty() && (!force || !not_held.is_empty()),
            StopAuthority::None,
        ),
    };
    let cause = stop_cause(hub, ask, authority);
    // Stop going ahead also takes will-stop flashes still in slots
    cancelled.extend(hub.end_stop(asked.id, !refuse));
    // Each flash the stop hits carries its cause in its reply
    hub.note_stop_cause(&cancelled, &cause);
    let mut lines = vec![
        decision_line(if refuse { "refused" } else { "committed" }, &cause),
        decided_line(decided, queued, answers, asked.flashes.len()),
    ];
    lines.extend(note_lines(&cancelled, "cancelled"));
    if refuse {
        lines.extend(note_lines(&started, "kept"));
        drop(guard);
        for line in &lines {
            hub_log(line);
        }
        let forced = matches!(ask, StopAsk::Call { force: true, .. });
        return StopDecision::Refused {
            started: started.iter().map(|flash| flash.session).collect(),
            cancelled: cancelled.iter().map(|flash| flash.session).collect(),
            not_held: (forced && !not_held.is_empty()).then_some(not_held),
        };
    }
    // A call cuts what started, a signal waits for it
    let cutting = if matches!(ask, StopAsk::Call { .. }) {
        hub.note_stop_cause(&started, &cause);
        cut_flashes(hub, &started)
    } else {
        Vec::new()
    };
    let call_decision = matches!(ask, StopAsk::Call { .. }).then_some(decided);
    commit_stop_cause(state, hub, cause, call_decision);
    drop(guard);
    for line in &lines {
        hub_log(line);
    }
    state.actions().send(stop_line(ask, authority, &cutting));
    StopDecision::Committed { started, cutting }
}

// Action line of a committed stop, its authority and cut sessions
fn stop_line(ask: StopAsk, authority: StopAuthority, cutting: &[CutFlash]) -> ActionLine {
    let mut line = match ask {
        StopAsk::Signal => ActionLine::new(Event::HubStop, Outcome::Done),
        StopAsk::Call { .. } => ActionLine::call(Event::HubStop, Outcome::Done, Method::HubStop),
    };
    line.authority = Some(match (ask, authority) {
        (StopAsk::Signal, _) => Authority::Signal,
        (_, StopAuthority::Operator) => Authority::Operator,
        (_, StopAuthority::Holder) => Authority::Holder,
        (_, StopAuthority::None) => Authority::None,
    });
    line.cut = cutting
        .iter()
        .map(|flash| flash.session_id.to_string())
        .collect();
    line
}

// Place of a stop call in the stop queue, left on every exit
struct StopPlace<'a> {
    state: &'a RpcState,
    place: u64,
}

impl Drop for StopPlace<'_> {
    fn drop(&mut self) {
        // Never panic (may run while unwinding)
        let Ok(mut inner) = self.state.inner.lock() else {
            self.state
                .failure
                .report("a stop call found the opi-hub lock poisoned");
            return;
        };
        inner.hub.leave_stop_queue(self.place);
    }
}

// Wait for stop turn in arrival order (one decision at a time)
//   return: None once another decision committed the stop
fn take_stop_turn(state: &RpcState, ask: StopAsk, place: u64) -> Option<StopAsked> {
    loop {
        let mark = {
            let hub = &mut state.lock().hub;
            if let Some(asked) = hub.begin_stop_at(place) {
                return Some(asked);
            }
            hub.stop_mark()
        };
        // Wait while another decision runs or an earlier call waits
        // Sleep without hub lock (a decision is bounded by its core class)
        if mark == StopMark::Committed {
            audit_already_stopping(state, ask);
            return None;
        }
        std::thread::sleep(STATUS_WAIT_POLL);
    }
}

// Wait until the end time for every flash to answer will stop or end
// Will not stop that ends in the wait just ended (not counted)
//   return: time waited
fn wait_flash_answers(
    state: &RpcState,
    flashes: &[AskedFlash],
    until: std::time::Instant,
) -> Duration {
    let from = std::time::Instant::now();
    loop {
        let open = {
            let hub = &state.lock().hub;
            flashes.iter().any(|flash| started_flash(hub, *flash))
        };
        if !open || std::time::Instant::now() >= until {
            return from.elapsed();
        }
        std::thread::sleep(STATUS_WAIT_POLL);
    }
}

// Store committed cause and queue stop notice (under one guard)
// Every client hears it before any reply or event after the commit
fn commit_stop_cause(
    state: &RpcState,
    hub: &mut SessionHub<HubWorker>,
    cause: HubStopCause,
    call_decision: Option<Duration>,
) {
    let sessions = hub
        .snapshots()
        .into_iter()
        .map(|snapshot| snapshot.session_id)
        .collect();
    let notice = HubStoppingParams {
        stop: cause.clone(),
        sessions,
    };
    state.stopping.send_replace(Some(Arc::new(notice)));
    hub.set_committed_cause(cause, call_decision);
}

// A forced call after the stop committed names its caller too
fn audit_already_stopping(state: &RpcState, ask: StopAsk) {
    let StopAsk::Call {
        force: true,
        operator,
        ..
    } = ask
    else {
        return;
    };
    let authority = if operator {
        StopAuthority::Operator
    } else {
        StopAuthority::None
    };
    let cause = stop_cause(&state.lock().hub, ask, authority);
    hub_log(&decision_line("already stopping", &cause));
}

// Flash past its safe point (will not stop, or not answered)
fn started_flash(hub: &SessionHub<HubWorker>, flash: AskedFlash) -> bool {
    matches!(
        hub.cancel_state(flash),
        CancelState::Unanswered | CancelState::WillNotStop
    )
}

// Started sessions whose control the caller does not hold
fn unheld_sessions(
    hub: &SessionHub<HubWorker>,
    started: &[AskedFlash],
    caller: ConnectionId,
) -> Vec<SessionId> {
    started
        .iter()
        .filter(|flash| !hub.holds_control(flash.session, caller))
        .map(|flash| flash.session)
        .collect()
}

// Flashes a forced stop names in its cutting list (still running)
fn cut_flashes(hub: &SessionHub<HubWorker>, started: &[AskedFlash]) -> Vec<CutFlash> {
    started
        .iter()
        .filter_map(|flash| hub.cut_flash(*flash))
        .collect()
}

// The one cause builder (token check, decision, signal)
fn stop_cause(hub: &SessionHub<HubWorker>, ask: StopAsk, authority: StopAuthority) -> HubStopCause {
    match ask {
        StopAsk::Call { force, caller, .. } => {
            let client = hub.client_ref(caller);
            HubStopCause {
                forced: force,
                caller: StopCaller::Connection {
                    connection_id: client.connection_id,
                    client_id: client.client_id,
                },
                authority,
            }
        }
        StopAsk::Signal => signal_cause(),
    }
}

fn signal_cause() -> HubStopCause {
    HubStopCause {
        forced: false,
        caller: StopCaller::Signal,
        authority: StopAuthority::None,
    }
}

// Audit first line of a stop decision (also a record reason)
pub(super) fn decision_line(verdict: &str, cause: &HubStopCause) -> String {
    format!("stop: {verdict} {cause}")
}

// Audit line of the time a stop decision took, queue and answers
fn decided_line(decided: Duration, queued: Duration, answers: Duration, asked: usize) -> String {
    format!(
        "stop: decided in {} ms (queued {} ms, flash answers {} ms, {asked} asked)",
        decided.as_millis(),
        queued.as_millis(),
        answers.as_millis()
    )
}

// Audit line of one session a stop hit
fn session_line(session: SessionId, what: &str, uncertain: bool) -> String {
    format!("stop: session {session}: {what} uncertain={uncertain}")
}

fn note_lines<'a>(flashes: &'a [AskedFlash], what: &'a str) -> impl Iterator<Item = String> + 'a {
    flashes
        .iter()
        .map(move |flash| session_line(flash.session, what, false))
}

// Audit line of a flash stage 1 cuts (probe, target, last progress)
fn cut_line(session: SessionId, flash: &SlotFlash) -> String {
    let progress = flash.last_progress().map_or_else(
        || "-".to_owned(),
        |last| {
            format!(
                "{} {}/{}",
                last.stage.as_str(),
                last.bytes_done,
                last.total_bytes
            )
        },
    );
    format!(
        "{} probe={} target={} last_progress={progress}",
        session_line(session, "cut", true),
        flash.selector,
        flash.target.as_deref().unwrap_or("-"),
    )
}

/// Write every flash-uncertain record to the state file
///
/// The one writer: its lock, then a short opi-hub lock for the snapshot
/// (never the other way), so the last rename has the newest set
pub(super) fn save_records(state: &RpcState) -> std::io::Result<()> {
    let Some(path) = state.record_file.as_deref() else {
        return Ok(());
    };
    let _writer = state
        .record_writer
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let file = FlashRecordFile {
        records: state.lock().hub.flash_records(),
    };
    let mut bytes = serde_json::to_vec_pretty(&file).map_err(std::io::Error::from)?;
    bytes.push(b'\n');
    if let Some(folder) = path.parent() {
        crate::lifecycle::create_private_dir(folder)?;
    }
    crate::lifecycle::write_private_atomic(
        path,
        &bytes,
        crate::lifecycle::Temporary::Fixed,
        crate::lifecycle::Durability::Synced,
    )
}

/// Records of the state file at `path` (missing, unreadable or bad: none)
pub(super) fn load_flash_records(
    path: &Path,
    found: crate::lifecycle::FolderFound,
) -> Vec<FlashUncertainRecord> {
    let read = match crate::lifecycle::read_guarded(path, found) {
        Ok(bytes) => {
            serde_json::from_slice::<FlashRecordFile>(&bytes).map_err(|error| error.to_string())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => Err(error.to_string()),
    };
    read.unwrap_or_else(|error| {
        hub_log(&format!(
            "flash-uncertain records at {} not read, none used: {error}",
            path.display()
        ));
        FlashRecordFile::default()
    })
    .records
}

// Refused hub.stop (cancelled commands never ran, may be resent)
//   not_held: sessions a forced non-holder call does not hold
fn flash_in_progress(
    id: RpcId,
    started: &[SessionId],
    cancelled: &[SessionId],
    not_held: Option<&[SessionId]>,
) -> RpcResponse {
    let named: Vec<String> = started
        .iter()
        .map(|session| format!("session {session}: flash in progress"))
        .collect();
    let mut error = state_error(StateRefusal::FlashInProgress)
        .member("sessions", json!(started))
        .member("cancelled", json!(cancelled));
    if let Some(not_held) = not_held {
        error = error
            .member("force_refused", encoded(&ForceRefusal::NotHolder))
            .member("not_held", json!(not_held));
    }
    error_reply(id, named.join("; "), error)
}

/// Flush action log then session files, both inside one wait
pub(crate) fn flush_logs_before_exit(
    session: Option<&crate::lifecycle::SessionLogWriter>,
    actions: &crate::action_log::ActionLog,
    wait: Duration,
) -> (Option<crate::lifecycle::Flush>, crate::lifecycle::Flush) {
    let now = std::time::Instant::now();
    let deadline = now.checked_add(wait).unwrap_or(now);
    let actions = actions.flush_until(deadline);
    let session = session.map(|writer| {
        writer.flush_before_exit(deadline.saturating_duration_since(std::time::Instant::now()))
    });
    (session, actions)
}

/// Log lines of both writers a stop or exit could not write
pub(crate) fn log_flushes(
    (session, actions): (Option<crate::lifecycle::Flush>, crate::lifecycle::Flush),
) {
    if let Some(session) = session {
        log_lost_lines(session, "session-file");
    }
    log_lost_lines(actions, "action log");
}

/// Log lines a stop or exit could not write in time
pub(crate) fn log_lost_lines(flush: crate::lifecycle::Flush, what: &str) {
    if flush.ended {
        return;
    }
    let wait = crate::lifecycle::SESSION_LOG_EXIT_WAIT.as_secs();
    crate::lifecycle::hub_log(&if flush.left == 0 {
        format!("stop: the {what} writer did not end within {wait} s; queued lines are lost")
    } else {
        format!(
            "stop: {} {what} lines not written within {wait} s; they are lost",
            flush.left
        )
    });
}

// Session file event sink (subscriber line plus read-fold facts)
// Memory and register values only when flag set
#[derive(Debug)]
struct SessionFileSink(Arc<crate::lifecycle::SessionLogWriter>, Arc<AtomicBool>);

impl EventSink for SessionFileSink {
    fn recorded(&mut self, event: &SessionEvent) {
        let values = self.1.load(Ordering::Relaxed);
        // Take line kind before clearing values (keeps real read data)
        let kind = line_kind(event);
        let cleared = if values { None } else { without_values(event) };
        let rendered = serde_json::to_string(&notification(cleared.as_ref().unwrap_or(event)));
        match rendered {
            Ok(line) => self.0.line(
                event.session_id,
                event.event_seq,
                event.time_ms,
                line,
                kind,
                values,
            ),
            Err(error) => crate::lifecycle::hub_log(&format!(
                "session log: cannot render event {} of {} ({error})",
                event.event_seq, event.session_id
            )),
        }
    }

    fn closed(&mut self, session: SessionId) {
        self.0.close(session);
    }

    fn rtt_logged(
        &mut self,
        session: SessionId,
        event_seq: u64,
        line: &crate::sessions::RttLogLine,
    ) {
        self.0.rtt_line(session, event_seq, line);
    }
}

// Operation effect on session file read folding
// Log-file table, not session policy (see command_policy)
enum ReadEffect {
    Read,
    // Log next read of every address in full
    Resets,
    None,
}

fn read_effect(kind: Method) -> ReadEffect {
    match kind {
        Method::DebugReadMemory => ReadEffect::Read,
        Method::DebugWriteMemory
        | Method::RttWrite
        | Method::DebugWriteRegister
        | Method::FlashProgram
        | Method::FlashVerify
        | Method::FlashErase
        | Method::DebugReset
        | Method::DebugResetHalt
        | Method::DebugRun
        | Method::DebugStep => ReadEffect::Resets,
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
        | Method::SessionDetach
        | Method::SessionList
        | Method::SessionStatus
        | Method::SessionCapabilities
        | Method::SessionSubscribe
        | Method::SessionAcquireControl
        | Method::SessionReleaseControl
        | Method::SessionForceControl
        | Method::DebugHalt
        | Method::DebugListRegisters
        | Method::DebugReadRegister
        | Method::DebugSetBreakpoint
        | Method::DebugClearBreakpoint
        | Method::DebugSetWatchpoint
        | Method::DebugClearWatchpoint
        | Method::GdbInfo
        | Method::RttSubscribe
        | Method::RttUnsubscribe
        | Method::RttRead
        | Method::SemihostingRead
        | Method::DebugLoadDebugInfo
        | Method::DebugStackTrace
        | Method::UploadCreate
        | Method::UploadAppend
        | Method::UploadDiscard => ReadEffect::None,
    }
}

// Event facts for session file read folding (LineKind::Other for rest)
pub(super) fn line_kind(event: &SessionEvent) -> LineKind {
    match &event.kind {
        SessionEventKind::OperationIssued {
            operation_id,
            kind,
            origin,
            summary,
        } => match read_effect(*kind) {
            ReadEffect::Read => {
                let read = summary
                    .as_ref()
                    .and_then(|summary| Some((summary.address?, summary.length?)));
                let Some((address, length)) = read else {
                    return LineKind::Other;
                };
                LineKind::ReadIssued {
                    operation_id: *operation_id,
                    address,
                    length,
                    access_width: summary
                        .as_ref()
                        .and_then(|summary| summary.access_width.as_ref())
                        .and_then(Lenient::known)
                        .copied(),
                    origin: encoded(&origin.as_ref().map(wire_origin)),
                }
            }
            ReadEffect::Resets => LineKind::Resets,
            ReadEffect::None => LineKind::Other,
        },
        SessionEventKind::OperationResult {
            operation_id,
            kind,
            refusal: None,
            summary,
            duration_ms,
            ..
        } if matches!(read_effect(*kind), ReadEffect::Read) => LineKind::ReadResult {
            operation_id: *operation_id,
            data: summary.as_ref().and_then(|summary| summary.data.clone()),
            duration_ms: *duration_ms,
        },
        SessionEventKind::Recovery { .. } => LineKind::Resets,
        SessionEventKind::StateChanged { status }
        | SessionEventKind::FlashMarkChanged { status } => {
            let status = wire_status(status);
            LineKind::State {
                target: status.target.map(Box::new),
                probe: status.probe.map(Box::new),
            }
        }
        SessionEventKind::OperationResult { .. }
        | SessionEventKind::OperationCancelled { .. }
        | SessionEventKind::OperationRefused { .. }
        | SessionEventKind::ControlChanged { .. }
        | SessionEventKind::FlashProgress { .. } => LineKind::Other,
    }
}

// Event copy without memory data or register value
//   return: None for event without summary (carries none)
fn without_values(event: &SessionEvent) -> Option<SessionEvent> {
    match &event.kind {
        SessionEventKind::OperationIssued {
            summary: Some(_), ..
        }
        | SessionEventKind::OperationResult {
            summary: Some(_), ..
        } => {}
        SessionEventKind::OperationIssued { summary: None, .. }
        | SessionEventKind::OperationResult { summary: None, .. }
        | SessionEventKind::OperationCancelled { .. }
        | SessionEventKind::OperationRefused { .. }
        | SessionEventKind::ControlChanged { .. }
        | SessionEventKind::StateChanged { .. }
        | SessionEventKind::FlashMarkChanged { .. }
        | SessionEventKind::Recovery { .. }
        | SessionEventKind::FlashProgress { .. } => return None,
    }
    let mut event = event.clone();
    if let SessionEventKind::OperationIssued {
        summary: Some(summary),
        ..
    }
    | SessionEventKind::OperationResult {
        summary: Some(summary),
        ..
    } = &mut event.kind
    {
        summary.data = None;
        summary.value = None;
    }
    Some(event)
}

// hub.negotiate (client API version vs opi-hub, accept marks connection)
pub(super) fn negotiate(
    state: &RpcState,
    request: RpcRequest,
    negotiation: &mut Negotiation,
) -> Dispatched {
    // Unparsed params not accepted, no -32602 (frozen rule)
    let params = request.params.as_ref();
    let params = params.and_then(|params| HubNegotiateParams::deserialize(params).ok());
    let version = params
        .as_ref()
        .map_or("", |params| &params.client_api_version);
    let reply = HubNegotiateResult::for_client(version)
        .with_budgets(&state.budgets)
        .with_start_within();
    *negotiation = match (&params, reply.accepted) {
        (Some(_), true) => Negotiation::Accepted,
        (Some(_), false) => Negotiation::Refused,
        // Unparsed params say nothing about a version
        (None, _) => Negotiation::None,
    };
    RpcResponse::success(request.id, encoded(&reply)).into()
}

// Findings of listed probes: free ones or a held first one, then each denied one
fn probe_findings(probes: &[ProbeIdentity], host: HostOs) -> Vec<(&'static str, String)> {
    let held = |probe: &ProbeIdentity| probe.session_id.is_some() || probe.attaching;
    let free: Vec<&str> = probes
        .iter()
        .filter(|probe| probe.is_free())
        .map(|probe| probe.selector.as_str())
        .collect();
    let mut findings = Vec::new();
    if !free.is_empty() {
        findings.push((
            "ok",
            format!(
                "{} probe(s) available: {}. A program that has claimed a probe's USB interface shows only when the hub opens that probe.",
                free.len(),
                free.join(", ")
            ),
        ));
    } else if probes.first().is_some_and(held) {
        findings.push(("busy_device", doctor_text::HELD_ADVICE.to_owned()));
    }
    // One finding per selector, none if a free or held probe shares it
    let denied = |probe: &ProbeIdentity| !held(probe) && probe.access == ProbeAccess::Denied.into();
    let mut named: Vec<&str> = Vec::new();
    for probe in probes {
        let selector = probe.selector.as_str();
        let mut twins = probes.iter().filter(|twin| twin.selector == selector);
        if !named.contains(&selector) && twins.all(denied) {
            named.push(selector);
        }
    }
    findings.extend(doctor_text::denied(named.into_iter(), host));
    findings
}

// hub.doctor findings (first one decides, denied probes follow)
pub(super) fn doctor(state: &RpcState, id: RpcId, params: Option<&Value>) -> RpcResponse {
    if params.is_some() {
        return invalid_params(id, "hub.doctor takes no params");
    }
    let host = HostOs::current();
    let findings = match discover_timed(state) {
        Ok(probes) if probes.is_empty() => {
            vec![("no_device", doctor_text::NO_DEVICE_ADVICE.to_owned())]
        }
        Ok(probes) => {
            let holds = state.lock().hub.probe_holds();
            probe_findings(&identities(probes, &holds, host), host)
        }
        Err(error) => vec![doctor_text::finding(&error, host)],
    };
    let findings: Vec<Value> = findings
        .into_iter()
        .map(|(kind, message)| json!({"kind": kind, "message": message}))
        .collect();
    let mut result = json!({"findings": findings});
    if let Some((path, unwritten, first)) = state.actions().doctor_view() {
        result["action_log"] = json!({
            "path": path.to_string_lossy(),
            "unwritten": unwritten,
            "first_unwritten_at_ms": first,
        });
    }
    RpcResponse::success(id, result)
}

impl RpcState {
    // Stop stage 1: abort every busy slot but a flash that will stop
    // Cut cold starts and discoveries, record cut flashes for next hub
    pub(super) fn abort_for_stop(&self) -> Vec<StopSlot<HubWorker>> {
        self.cold.stop();
        let (slots, closing, cause) = {
            let hub = &self.lock().hub;
            (
                hub.stop_slots(),
                hub.closing_workers(),
                hub.committed_cause(),
            )
        };
        let cut = |slot: &StopSlot<HubWorker>| slot.busy && slot.cancelled.is_none();
        let at_ms = crate::unix_time_ms();
        let records: Vec<FlashUncertainRecord> = slots
            .iter()
            .filter(|slot| cut(slot))
            .filter_map(|slot| slot.flash.as_ref())
            .map(|flash| FlashUncertainRecord {
                selector: flash.selector.clone(),
                serial: flash.serial.clone(),
                target: flash.target.clone(),
                at_ms,
                last_progress: flash.last_progress(),
                kind: FlashRecordKind::Stop,
                reason: Some(cause.clone().unwrap_or_else(signal_cause)),
            })
            .collect();
        if !records.is_empty() {
            self.lock().hub.add_flash_records(records);
            // The stop must stay bounded, so the abort still runs
            if let Err(error) = save_records(self) {
                hub_log(&format!(
                    "stop: flash-uncertain record not written: {error}"
                ));
            }
        }
        for slot in slots.iter().filter(|slot| cut(slot)) {
            slot.worker.hub_stop();
            slot.worker.abort();
            hub_log(&match &slot.flash {
                Some(flash) => cut_line(slot.session, flash),
                None => session_line(slot.session, "aborted", false),
            });
        }
        for worker in closing {
            worker.hub_stop();
            worker.abort();
            hub_log(&format!(
                "stop: closing worker generation {} aborted",
                worker.generation()
            ));
        }
        slots
    }
}

// Run a stop stage off the async threads (None if it panicked)
pub(super) async fn blocking<T: Send + 'static>(
    state: &RpcState,
    run: impl FnOnce(&RpcState) -> T + Send + 'static,
) -> Option<T> {
    let state = state.clone();
    tokio::task::spawn_blocking(move || run(&state)).await.ok()
}

// Stop decision of a stop no call decided (Ctrl-C or direct)
//   return: flashes past their safe point to wait for
pub(super) fn decide_as_signal(state: &RpcState) -> Vec<AskedFlash> {
    if state.lock().hub.stop_mark() == StopMark::Committed {
        return Vec::new();
    }
    match decide_stop(state, StopAsk::Signal) {
        StopDecision::Committed { started, .. } => started,
        StopDecision::Refused { .. } | StopDecision::AlreadyStopping => Vec::new(),
    }
}

// Wait for each flash past its safe point to end (no total)
// Each flash keeps its own idle deadline
pub(super) fn wait_started_flashes(state: &RpcState, flashes: &[AskedFlash]) {
    for flash in flashes {
        crate::lifecycle::hub_log(&format!(
            "stop: session {}: flash past its safe point; waiting for it to end",
            flash.session
        ));
    }
    while !flashes
        .iter()
        .all(|flash| state.lock().hub.cancel_state(*flash) == CancelState::Ended)
    {
        std::thread::sleep(STATUS_WAIT_POLL);
    }
}

// Stop stage 2: stop every worker in parallel
// Abort a will-stop flash past its cancel end (counts as stopped)
pub(super) fn stop_workers(state: &RpcState, slots: &[StopSlot<HubWorker>]) {
    std::thread::scope(|scope| {
        for slot in slots {
            scope.spawn(move || stop_session_worker(state, slot));
        }
    });
}

// Stop one session worker (stages 1a and 2)
fn stop_session_worker(state: &RpcState, slot: &StopSlot<HubWorker>) {
    slot.worker.hub_stop();
    if let Some(flash) = slot.cancelled {
        let until = std::time::Instant::now() + state.bounds.cancel_end();
        while state.lock().hub.cancel_state(flash) != CancelState::Ended {
            if std::time::Instant::now() >= until {
                slot.worker.abort();
                break;
            }
            std::thread::sleep(STATUS_WAIT_POLL);
        }
    }
    match slot.worker.shutdown() {
        Ok(()) | Err(WorkerError::Stopped | WorkerError::Aborted) => {}
        Err(error) => crate::lifecycle::hub_log(&format!(
            "stop: session {}: the worker did not stop on its Shutdown ({error})",
            slot.session
        )),
    }
}

// Stop stage 3: wait until each busy slot is idle (its job ended)
pub(super) fn wait_slots_idle(
    state: &RpcState,
    slots: &[StopSlot<HubWorker>],
    until: std::time::Instant,
) {
    loop {
        let waiting: Vec<String> = {
            let hub = &state.lock().hub;
            slots
                .iter()
                .filter(|slot| slot.busy && !hub.slot_idle(slot.session))
                .map(|slot| slot.session.to_string())
                .collect()
        };
        if waiting.is_empty() {
            return;
        }
        if std::time::Instant::now() >= until {
            crate::lifecycle::hub_log(&format!(
                "stop: commands still running past the reply wait: {}",
                waiting.join(", ")
            ));
            return;
        }
        std::thread::sleep(STATUS_WAIT_POLL);
    }
}

// One open thing the stop waits for (+1 now, -1 on drop)
pub(crate) struct Counted(Arc<AtomicUsize>);

impl Counted {
    pub(super) fn take(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

// Wait until the count is 0 or the until time
//   return: count still open
pub(super) fn wait_count(counter: &AtomicUsize, until: std::time::Instant) -> usize {
    loop {
        let open = counter.load(Ordering::Acquire);
        if open == 0 || std::time::Instant::now() >= until {
            return open;
        }
        std::thread::sleep(STATUS_WAIT_POLL);
    }
}

// Stop stage 6: wait until job and RTT read replies are delivered
pub(super) fn wait_replies_owed(state: &RpcState, until: std::time::Instant) {
    let owed = wait_count(&state.replies_owed, until);
    if owed != 0 {
        crate::lifecycle::hub_log(&format!(
            "stop: {owed} replies not delivered within the reply wait; their connections close"
        ));
    }
}

// Time of each stop stage, for the one stop line
pub(super) struct StopStages {
    last: std::time::Instant,
    stages: Vec<(&'static str, Duration, Option<String>)>,
}

impl Default for StopStages {
    fn default() -> Self {
        Self {
            last: std::time::Instant::now(),
            stages: Vec::new(),
        }
    }
}

impl StopStages {
    pub(super) fn mark(&mut self, stage: &'static str) {
        self.mark_noted(stage, None);
    }

    // Stage with a note in brackets after its time
    pub(super) fn mark_with(&mut self, stage: &'static str, note: String) {
        self.mark_noted(stage, Some(note));
    }

    // Stage timed elsewhere (a call decided the stop), next times from now
    pub(super) fn mark_given(&mut self, stage: &'static str, took: Duration, note: String) {
        self.stages.push((stage, took, Some(note)));
        self.last = std::time::Instant::now();
    }

    fn mark_noted(&mut self, stage: &'static str, note: Option<String>) {
        let now = std::time::Instant::now();
        self.stages.push((stage, now - self.last, note));
        self.last = now;
    }

    pub(super) fn line(&self) -> String {
        let stages: Vec<String> = self
            .stages
            .iter()
            .map(|(stage, took, note)| match note {
                Some(note) => format!("{stage} {} ms ({note})", took.as_millis()),
                None => format!("{stage} {} ms", took.as_millis()),
            })
            .collect();
        format!("stop: {}", stages.join(", "))
    }
}
