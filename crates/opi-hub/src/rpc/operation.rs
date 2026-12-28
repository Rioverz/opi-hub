//! RPC worker operations (render, timing, status poll, session access)

use opi_protocol::{FlashLastProgress, OPERATION_VALUE_BYTES, OperationSummary};

use super::*;
use crate::action_log::{ActionLine, Event, Outcome};
use crate::sessions::long_op::{FlashRecordKey, FlashSettle};
pub(super) use crate::sessions::{CommandTiming, begin_waiting_until};
use crate::sessions::{
    FlashRestart, FlashedBlock, HubAccess, NextDrain, ProbeSerial, STATUS_WAIT_POLL, WaitDeadlines,
    end_command_taking, exchange_next_drain, exchange_poll, exchange_status,
};
#[cfg(test)]
pub(super) use crate::sessions::{RebuildOutcome, RebuildTiming, rebuild_line};

/// Running session status poll interval
///
/// `OpenOCD` default, kept after trying 10 to 100 ms on hardware
/// A shorter interval did not report a halt sooner and cost probe time
pub const STATUS_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// Halted session status poll interval
///
/// Finds a reset from outside opi-hub while the core is halted
/// One exchange a second keeps a halted probe almost idle
pub const HALTED_STATUS_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

// Poll thread (runs until stopped, sender dropped or poll ends)
#[derive(Debug)]
pub(super) struct PollThread {
    stop: std::sync::mpsc::Sender<()>,
    pub(super) thread: std::thread::JoinHandle<()>,
}

impl PollThread {
    // Run poll on own thread, waiting what it returns, until None or stop
    fn spawn(
        first: std::time::Duration,
        mut poll: impl FnMut() -> Option<std::time::Duration> + Send + 'static,
    ) -> std::io::Result<Self> {
        let (stop, stopping) = std::sync::mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("opi-hub-status-poll".into())
            .spawn(move || {
                let mut wait = first;
                while stopping.recv_timeout(wait) == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                {
                    match poll() {
                        Some(next) => wait = next,
                        None => break,
                    }
                }
            })?;
        Ok(Self { stop, thread })
    }
}

// Session poll threads (entry dropped only once its thread ended)
pub(super) type SessionPolls = Arc<Mutex<HashMap<SessionId, PollThread>>>;

fn lock_polls(sessions: &SessionPolls) -> MutexGuard<'_, HashMap<SessionId, PollThread>> {
    sessions.lock().unwrap_or_else(PoisonError::into_inner)
}

// Status poll starter and one poll thread per session
#[derive(Debug)]
pub(super) struct StatusPoller {
    pub(super) starter: PollThread,
    pub(super) sessions: SessionPolls,
}

impl StatusPoller {
    pub(super) fn start(state: RpcState, interval: std::time::Duration) -> std::io::Result<Self> {
        let listed = state.clone();
        Self::spawn_sessions(
            interval,
            move || polled_session_ids(&listed),
            move |session, next_tick: &mut std::time::Instant| {
                poll_session(&state, session, interval, next_tick)
            },
        )
    }

    // Starter thread starts poll thread per listed session
    //   poll: gets its next tick, returns None once its session is gone
    pub(super) fn spawn_sessions(
        interval: std::time::Duration,
        mut list: impl FnMut() -> Vec<SessionId> + Send + 'static,
        poll: impl Fn(SessionId, &mut std::time::Instant) -> Option<std::time::Duration>
        + Clone
        + Send
        + 'static,
    ) -> std::io::Result<Self> {
        let sessions = SessionPolls::default();
        let started = Arc::clone(&sessions);
        let mut unpolled = Unpolled::default();
        let mut poller = Self::spawn(interval, move || {
            start_polls(&started, list(), interval, &poll, &mut unpolled);
        })?;
        poller.sessions = sessions;
        Ok(poller)
    }

    // Run poll every interval on own thread (no session threads)
    pub(super) fn spawn(
        interval: std::time::Duration,
        mut poll: impl FnMut() + Send + 'static,
    ) -> std::io::Result<Self> {
        let starter = PollThread::spawn(interval, move || {
            poll();
            Some(interval)
        })?;
        Ok(Self {
            starter,
            sessions: SessionPolls::default(),
        })
    }

    // Tell every poll thread to stop (no join, never waits)
    pub(super) fn signal_stop(&self) {
        let _ = self.starter.stop.send(());
        for polled in lock_polls(&self.sessions).values() {
            let _ = polled.stop.send(());
        }
    }

    // Join off async threads (waits for exchanges in progress)
    // Starter first so no thread starts after session threads stop
    pub(super) async fn shutdown(self) {
        let _ = self.starter.stop.send(());
        let _ = tokio::task::spawn_blocking(move || {
            let _ = self.starter.thread.join();
            let polls = std::mem::take(&mut *lock_polls(&self.sessions));
            for polled in polls.values() {
                let _ = polled.stop.send(());
            }
            for polled in polls.into_values() {
                let _ = polled.thread.join();
            }
        })
        .await;
    }
}

// Listed sessions without poll thread (dropped once no longer listed)
#[derive(Default)]
struct Unpolled {
    unstarted: HashSet<SessionId>,
    panicked: HashSet<SessionId>,
}

// Start poll thread per listed session without one, join ended ones
// Log a failed start once and retry, never restart a panicked poll
fn start_polls(
    sessions: &SessionPolls,
    listed: Vec<SessionId>,
    interval: std::time::Duration,
    poll: &(
         impl Fn(SessionId, &mut std::time::Instant) -> Option<std::time::Duration>
         + Clone
         + Send
         + 'static
     ),
    unpolled: &mut Unpolled,
) {
    let mut polls = lock_polls(sessions);
    for (session, polled) in polls.extract_if(|_, polled| polled.thread.is_finished()) {
        if polled.thread.join().is_err() && unpolled.panicked.insert(session) {
            crate::lifecycle::hub_log(&format!(
                "opi-hub: status poll of {session}: stopped after a panic"
            ));
        }
    }
    unpolled
        .unstarted
        .retain(|session| listed.contains(session));
    unpolled.panicked.retain(|session| listed.contains(session));
    for session in listed {
        if unpolled.panicked.contains(&session) {
            continue;
        }
        let std::collections::hash_map::Entry::Vacant(slot) = polls.entry(session) else {
            continue;
        };
        let poll = poll.clone();
        let mut next_tick = std::time::Instant::now() + interval;
        match PollThread::spawn(interval, move || poll(session, &mut next_tick)) {
            Ok(polled) => {
                unpolled.unstarted.remove(&session);
                slot.insert(polled);
            }
            Err(error) => {
                if unpolled.unstarted.insert(session) {
                    crate::lifecycle::hub_log(&format!(
                        "opi-hub: status poll of {session}: thread not started: {error}"
                    ));
                }
            }
        }
    }
}

// Timing line per session command (soak latency, OPI_HUB_TIMING=1)
// Worker line with request id splits wait_us into queue and exchange
pub(super) fn timing_line(
    at_unix_ms: u128,
    method: &str,
    class: opi_protocol::DeadlineClass,
    sched: std::time::Duration,
    timing: &CommandTiming,
    total: std::time::Duration,
    response: &RpcResponse,
) -> String {
    let outcome = response
        .error
        .as_ref()
        .map_or_else(|| "ok".to_owned(), |error| error.code.to_string());
    format!(
        "TIMING hub-rpc at_unix_ms={at_unix_ms} method={method} class={class} sched_us={} lock_us={} wait_us={} total_us={} waiting={} exchanges={} outcome={outcome}",
        sched.as_micros(),
        timing.lock.as_micros(),
        timing.wait.as_micros(),
        total.as_micros(),
        timing.waiting,
        timing.exchanges
    )
}

// Timing line per reserve that waited (OPI_HUB_TIMING=1)
// None when no earlier voltage read ran
pub(super) fn reserve_wait_line(
    at_unix_ms: u128,
    waited: std::time::Duration,
    earlier: EarlierReads,
) -> Option<String> {
    let outcome = match earlier {
        EarlierReads::NoneRunning => return None,
        EarlierReads::Ended => "done",
        EarlierReads::StillRunning => "timed_out",
    };
    Some(format!(
        "TIMING hub-reserve-wait at_unix_ms={at_unix_ms} waited_us={} outcome={outcome}",
        waited.as_micros()
    ))
}

// Who took a probe's reservation (method None: a claim outside an RPC method)
#[derive(Debug, Clone, Copy)]
pub(super) struct ClaimHolder {
    method: Option<Method>,
    since: std::time::Instant,
}

// Line for a claim refused because another claim holds the probe
// Refused method None: only tests and the test driver reserve without a label
pub(super) fn reserved_refusal_line(
    refused: Option<Method>,
    selector: &str,
    holder: Option<&ClaimHolder>,
    now: std::time::Instant,
) -> String {
    let refused = refused.map_or("claim", Method::name);
    let held = match holder {
        Some(ClaimHolder {
            method: Some(method),
            since,
        }) => format!(
            "held by {} for {} ms",
            method.name(),
            now.saturating_duration_since(*since).as_millis()
        ),
        _ => "held by an unknown holder".to_owned(),
    };
    format!("opi-hub: {refused} of {selector} refused (probe_reserved): {held}")
}

// Run command on session worker and render reply in frozen shape
//   return: rendered reply and core execution state set by success
pub(super) fn run_and_render(
    worker: &HubWorker,
    method: Method,
    operation_id: u64,
    command: WorkerCommand,
    affected: &(Option<u64>, Option<FlashRegion>),
    cutoff: Option<std::time::Instant>,
) -> (Result<Value, WorkerError>, Option<crate::CoreExecution>) {
    let effect = execution_effect(&command);
    render_replied(
        worker,
        method,
        operation_id,
        |reply| execution_of(effect, reply),
        worker.execute_by(command, cutoff),
        affected,
    )
}

// Render worker reply as run_and_render does
fn render_replied(
    worker: &HubWorker,
    method: Method,
    operation_id: u64,
    execution_of: impl FnOnce(&WorkerReply) -> Option<crate::CoreExecution>,
    replied: Result<WorkerReply, WorkerError>,
    affected: &(Option<u64>, Option<FlashRegion>),
) -> (Result<Value, WorkerError>, Option<crate::CoreExecution>) {
    let mut execution = None;
    let rendered = replied.and_then(|reply| {
        execution = execution_of(&reply);
        match reply {
            WorkerReply::RegisterList { registers } => render_registers(worker, registers),
            reply => render_reply(method, operation_id, reply, affected),
        }
    });
    (rendered, execution)
}

// Connection and method of a worker-backed request (from dispatch)
#[derive(Clone, Copy)]
pub(super) struct Caller<'a> {
    pub(super) state: &'a RpcState,
    pub(super) credential: &'a ConnectionCredential,
    pub(super) method: Method,
    // Start cutoff from the request start_within_ms (none when absent)
    pub(super) cutoff: Option<std::time::Instant>,
}

// Worker command from checked params, or -32602 before session read
pub(super) type Parsed = Result<WorkerCommand, Box<RpcResponse>>;
pub(super) type Parse = fn(&RpcId, Option<&Value>) -> Parsed;

// Session command job off async threads (never stalls other connections)
// Waits up to command deadline, a loss starts a replacement worker
struct CommandJob {
    state: RpcState,
    credential: ConnectionCredential,
    // Operation kind subscribers see
    method: Method,
    id: RpcId,
    session: SessionId,
    command: WorkerCommand,
    grant: Option<MutationGrant>,
    // Dispatch time (for timing line)
    received: std::time::Instant,
    cutoff: Option<std::time::Instant>,
}

impl CommandJob {
    fn run(self) -> RpcResponse {
        execute_worker(
            &self.state,
            &self.credential,
            self.method,
            self.id,
            self.session,
            self.command,
            self.grant.as_ref(),
            self.received,
            self.cutoff,
            None,
            None,
        )
    }
}

// Session call as its blocking job gets it (owned caller copies)
pub(super) struct JobCall {
    pub(super) state: RpcState,
    pub(super) credential: ConnectionCredential,
    pub(super) method: Method,
    pub(super) id: RpcId,
    pub(super) session: SessionId,
    // Dispatch time (for timing line)
    pub(super) received: std::time::Instant,
    pub(super) cutoff: Option<std::time::Instant>,
}

// Blocking job of session call with params already checked
// Missing session_id answers -32602 here, no job started
pub(super) fn session_job(
    caller: Caller<'_>,
    id: RpcId,
    params: Option<&Value>,
    run: impl FnOnce(JobCall) -> RpcResponse + Send + 'static,
) -> Dispatched {
    let Some(session) = session_id(params) else {
        return invalid_params(id, "session_id required").into();
    };
    let call = JobCall {
        state: caller.state.clone(),
        credential: caller.credential.clone(),
        method: caller.method,
        id: id.clone(),
        session,
        received: std::time::Instant::now(),
        cutoff: caller.cutoff,
    };
    Dispatched::Blocking {
        id,
        job: Box::new(move || Blocked::Reply(run(call))),
    }
}

// Refuses a request past its start cutoff, before params or lease
pub(super) fn start_refusal(caller: Caller<'_>, id: &RpcId) -> Option<Dispatched> {
    crate::worker::start_expired(caller.cutoff, std::time::Instant::now())
        .then(|| session_reply(id.clone(), &SessionError::OperationInFlight, caller.method).into())
}

pub(super) fn worker_command(caller: Caller<'_>, request: RpcRequest, parse: Parse) -> Dispatched {
    authorized_worker_command(caller, request, |id, params| Ok((parse(id, params)?, None)))
}

// worker_command plus mutation grant (erase token, acceptance)
pub(super) fn authorized_worker_command(
    caller: Caller<'_>,
    request: RpcRequest,
    parse: impl FnOnce(
        &RpcId,
        Option<&Value>,
    ) -> Result<(WorkerCommand, Option<MutationGrant>), Box<RpcResponse>>,
) -> Dispatched {
    if let Some(refused) = start_refusal(caller, &request.id) {
        return refused;
    }
    let (id, params) = (request.id, request.params.as_ref());
    // Check method params first, then session
    let (command, grant) = match parse(&id, params) {
        Ok(parsed) => parsed,
        Err(refused) => return (*refused).into(),
    };
    let Some(session) = session_id(params) else {
        return invalid_params(id, "session_id required").into();
    };
    if let Some(refused) = over_session_block(caller.state, &id, session, &command) {
        return refused.into();
    }
    let job = CommandJob {
        state: caller.state.clone(),
        credential: caller.credential.clone(),
        method: caller.method,
        id: id.clone(),
        session,
        command,
        grant,
        received: std::time::Instant::now(),
        cutoff: caller.cutoff,
    };
    Dispatched::Blocking {
        id,
        job: Box::new(move || Blocked::Reply(job.run())),
    }
}

// Cortex-M Thumb bit, cleared for breakpoints (comparator lacks it)
// Set and clear at half-word address, as OpenOCD and pyOCD do
const THUMB_BIT: u64 = 1;

// Breakpoint address without Thumb bit unless facts say not Cortex-M
// No lock for other commands
fn thumb_cleared(
    state: &RpcState,
    session: SessionId,
    mut command: WorkerCommand,
) -> WorkerCommand {
    if let WorkerCommand::BreakpointSet { address, .. } | WorkerCommand::BreakpointClear { address } =
        &mut command
        && state
            .lock()
            .hub
            .snapshots()
            .into_iter()
            .find(|snapshot| snapshot.session_id == session)
            .and_then(|snapshot| snapshot.facts)
            .is_none_or(|facts| facts.cortex_m)
    {
        *address &= !THUMB_BIT;
    }
    command
}

// Memory block above session limit (no lock for other commands)
// Unknown session passes (command reports its own error)
fn over_session_block(
    state: &RpcState,
    id: &RpcId,
    session: SessionId,
    command: &WorkerCommand,
) -> Option<RpcResponse> {
    let (size, what) = if let WorkerCommand::ReadMemory { length, .. } = command {
        (*length, "length")
    } else if let WorkerCommand::WriteMemory { data, .. } = command {
        (data.len(), "data")
    } else {
        return None;
    };
    let limit = state
        .lock()
        .hub
        .snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .map(|snapshot| super::session::memory_block_limit(&snapshot))?;
    (size > limit).then(|| {
        invalid_params(
            id.clone(),
            format!("{what} must be at most {limit} bytes for this session"),
        )
    })
}

// Mutation grant and image length go beside the command (not in it)
//   keep: staged file worker keeps mapped once loaded
#[allow(clippy::too_many_arguments)]
pub(super) fn execute_worker(
    state: &RpcState,
    credential: &ConnectionCredential,
    method: Method,
    id: RpcId,
    session: SessionId,
    command: WorkerCommand,
    grant: Option<&MutationGrant>,
    received: std::time::Instant,
    cutoff: Option<std::time::Instant>,
    image_bytes: Option<u64>,
    keep: Option<super::flash::StagedImage>,
) -> RpcResponse {
    // Drop requests an earlier call on this pooled thread left
    // That call wrote no hub-rpc line
    let _ = crate::worker::take_exchanges();
    let started = std::time::Instant::now();
    let class = crate::CommandDeadlines::class_of(&command);
    let mut timing = CommandTiming::default();
    let response = execute_worker_inner(
        state,
        credential,
        method,
        id,
        session,
        command,
        grant,
        image_bytes,
        &mut timing,
        cutoff,
        keep,
    );
    timing.exchanges = crate::worker::take_exchanges();
    if opi_protocol::timing_enabled() {
        crate::lifecycle::hub_log(&timing_line(
            opi_protocol::timing_clock_ms(),
            method.name(),
            class,
            started.duration_since(received),
            &timing,
            received.elapsed(),
            &response,
        ));
    }
    response
}

// Mutation grant, image length and start cutoff go beside the command
#[allow(clippy::too_many_arguments)]
#[expect(
    clippy::too_many_lines,
    reason = "one call from its gate to its reply, its action line included"
)]
pub(super) fn execute_worker_inner(
    state: &RpcState,
    credential: &ConnectionCredential,
    method: Method,
    id: RpcId,
    session: SessionId,
    command: WorkerCommand,
    grant: Option<&MutationGrant>,
    image_bytes: Option<u64>,
    timing: &mut CommandTiming,
    cutoff: Option<std::time::Instant>,
    keep: Option<super::flash::StagedImage>,
) -> RpcResponse {
    if matches!(command, WorkerCommand::Detach) {
        let since = std::time::Instant::now();
        let reply = execute_detach(&mut { state }, credential, id, session, timing, cutoff);
        super::session::wait_released(state, session, since);
        state
            .actions()
            .send(super::session::detach_line(session, &reply));
        return reply;
    }
    let command = thumb_cleared(state, session, command);
    let affected = flash_affected(&command);
    let flashing = command.is_flash();
    let erase_all = matches!(
        command,
        WorkerCommand::FlashErase {
            erase_all: true,
            ..
        }
    );
    let mut hub = state;
    let prepared = begin_waiting_until(
        &mut hub,
        session,
        credential,
        method,
        &command,
        grant,
        image_bytes,
        timing,
        cutoff,
    );
    let mut pending = match prepared {
        Ok(pending) => pending,
        Err(error) => {
            let reply = session_reply(id, &error, method);
            if flashing {
                let refused = Outcome::Refused;
                send_flash_line(state, method, session, &reply, refused, false, erase_all);
            }
            return reply;
        }
    };
    let operation_id = pending.operation_id;
    // A verify changes no flash, so it writes no record
    let key = if command.is_flash() && method != Method::FlashVerify {
        begin_record(state, session)
    } else {
        None
    };
    let waiting = std::time::Instant::now();
    let effect = execution_effect(&command);
    let run_reset = crate::sessions::asks_run(&command);
    let generation = pending.worker.generation();
    let (replied, trail) =
        crate::sessions::long_op::run_flash_command(&mut hub, session, &pending, command, cutoff);
    // Loaded file goes to its worker while slot is held
    // Any other end drops it here (worker refused, or was stopped first)
    if let (Some(file), Ok(WorkerReply::DebugInfoLoaded { .. })) = (keep, &replied) {
        pending.worker.keep_file(Box::new(file), generation);
    }
    let answer = replied.as_ref().ok().and_then(answer_of);
    // One rule for mark and members, flash worker took, state unknown
    // A verify writes nothing, so it never marks the flash uncertain
    // Not when the worker says no flash changed (the core may have)
    let uncertain = trail.handed
        && method != Method::FlashVerify
        && replied.as_ref().is_err_and(|error| {
            !flash_unchanged(error)
                && super::errors::uncertain(&worker_error(error, Phase::Command, method))
        });
    let marked_at = uncertain.then(crate::unix_time_ms);
    if let Some(at_ms) = marked_at {
        // Before end, so rebuild state changes carry mark
        // Only refusal is closed session, reply keeps its members
        let _ = hub.with(|h| h.mark_flash_uncertain(session, at_ms));
    }
    // Only a program clears the mark, a verify may cover part of the flash
    let verified = method == Method::FlashProgram
        && matches!(
            replied,
            Ok(WorkerReply::FlashResult {
                outcome: opi_protocol::FlashOutcome::Verified,
                ..
            })
        );
    let restart = FlashRestart::of(method, run_reset, &replied);
    let flashed = FlashedBlock::of(&replied);
    let raised = reset_failure(run_reset, &replied);
    pending.keep_acked(&replied);
    let (rendered, execution) = render_replied(
        &pending.worker,
        method,
        operation_id,
        |reply| execution_of(effect, reply),
        replied,
        &affected,
    );
    timing.wait = waiting.elapsed();
    let result = rendered.as_ref().map(|_| execution);
    let (ended, taken) = end_command_taking(
        &mut hub,
        session,
        pending,
        result,
        answer,
        restart,
        flashed,
        trail.handed.then_some(operation_id),
        raised.clone().map(|error| Box::new(coded_error(error))),
    );
    #[cfg(test)]
    state.run_flash_reply_hold();
    let settle = match marked_at {
        Some(at_ms) => FlashSettle::Uncertain {
            at_ms,
            last_progress: trail.last.as_ref().map(FlashLastProgress::from),
        },
        None => FlashSettle::Clean,
    };
    let cleared = verified && ended.is_ok() && rendered.is_ok();
    let recorded = names_record(key.as_ref(), &rendered);
    settle_records(state, session, key, settle, cleared);
    let members = |error| {
        if uncertain {
            with_flash_members(error, method, trail.last.as_ref())
        } else {
            error
        }
    };
    let reply = reply_of(id, method, ended, rendered, raised, taken, members);
    if flashing {
        let failed = if uncertain {
            Outcome::Unknown
        } else {
            Outcome::Failed
        };
        send_flash_line(state, method, session, &reply, failed, recorded, erase_all);
    }
    reply
}

// The worker says the failed command changed no flash
fn flash_unchanged(error: &WorkerError) -> bool {
    matches!(
        error,
        WorkerError::Typed {
            flash_unchanged: true,
            ..
        }
    )
}

// Whether a flash action line names its record
// A flash refused at its start cutoff started nothing, names none
pub(super) fn names_record(
    key: Option<&FlashRecordKey>,
    ending: &Result<Value, WorkerError>,
) -> bool {
    key.is_some() && !matches!(ending, Err(WorkerError::Expired))
}

// Action line of a flash call, its record file when one was kept
pub(super) fn send_flash_line(
    state: &RpcState,
    method: Method,
    session: SessionId,
    reply: &RpcResponse,
    failed: Outcome,
    recorded: bool,
    erase_all: bool,
) {
    let event = match method {
        Method::FlashProgram => Event::FlashProgram,
        Method::FlashVerify => Event::FlashVerify,
        _ => Event::FlashErase,
    };
    let mut line = ActionLine::replied(event, method, reply, failed).session(session);
    if recorded {
        line.flash_record = Some(opi_protocol::FLASH_UNCERTAIN_FILE.to_owned());
    }
    line.erase_all = erase_all;
    state.actions().send(line);
}

// Reply of success, hub error or the error that ended the call
//   members: adds those of an uncertain flash the worker took
fn reply_of(
    id: RpcId,
    method: Method,
    ended: Result<(), SessionError>,
    rendered: Result<Value, WorkerError>,
    raised: Option<HubError>,
    taken: Option<opi_protocol::HubStopCause>,
    members: impl FnOnce(HubError) -> HubError,
) -> RpcResponse {
    // Only a flash error carries the cause its slot section took
    let with_cause = |error| match taken {
        Some(cause) => with_stop_cause(error, &cause),
        None => error,
    };
    let failure = match (ended, rendered) {
        (Err(failure), _) => failure,
        (Ok(()), Ok(result)) => {
            return match raised {
                Some(error) => error_reply(id, RESET_FAILED_MESSAGE, with_cause(error)),
                None => RpcResponse::success(id, result),
            };
        }
        (Ok(()), Err(error)) => error.into(),
    };
    let error = members(session_error(&failure, method));
    error_reply(id, failure.to_string(), with_cause(error))
}

// -32028 when a program asked to run reports no restart after write
pub(super) fn reset_failure(
    run_reset: bool,
    replied: &Result<WorkerReply, WorkerError>,
) -> Option<HubError> {
    let (
        true,
        Ok(WorkerReply::FlashResult {
            outcome,
            bytes_written,
            restarted: false,
            warnings,
            ..
        }),
    ) = (run_reset, replied)
    else {
        return None;
    };
    match outcome {
        opi_protocol::FlashOutcome::Verified | opi_protocol::FlashOutcome::Programmed => {
            Some(reset_failed(*outcome, *bytes_written).with(|members| {
                members.warnings = (!warnings.is_empty()).then(|| warnings.clone());
            }))
        }
        opi_protocol::FlashOutcome::VerifyFailed | opi_protocol::FlashOutcome::Erased => None,
    }
}

// Write in-flight record of this flash before the worker can take it
// None without target or with a record already there
fn begin_record(state: &RpcState, session: SessionId) -> Option<FlashRecordKey> {
    let key = state.with_hub(|h| h.begin_flash_record(session, crate::unix_time_ms()))?;
    if let Err(error) = save_records(state) {
        crate::lifecycle::hub_log(&format!(
            "session {session}: flash-uncertain record not written durably ({error}); this flash may be unrecorded"
        ));
    }
    Some(key)
}

// Settle in-flight record of the flash on every end
// A verified program also clears mark and record of probe and target
fn settle_records(
    state: &RpcState,
    session: SessionId,
    key: Option<FlashRecordKey>,
    settle: FlashSettle,
    verified: bool,
) {
    // Not a flash: no record and no mark, so no hub lock
    if key.is_none() && !verified {
        return;
    }
    let changed = state.with_hub(|h| {
        let settled = key.is_some_and(|key| h.settle_flash_record(&key, settle));
        // Only refusal is closed session, nothing left to clear
        let dropped = verified && {
            let _ = h.clear_flash_uncertain(session);
            h.drop_flash_record(session)
        };
        settled || dropped
    });
    if changed && let Err(error) = save_records(state) {
        crate::lifecycle::hub_log(&format!(
            "session {session}: flash-uncertain record not updated durably ({error})"
        ));
    }
}

// Result event summary of worker answer
// Flash outcome, short reads, register value or stop reason
fn answer_of(reply: &WorkerReply) -> Option<OperationSummary> {
    match reply {
        WorkerReply::FlashResult {
            bytes_written,
            outcome,
            ..
        } => Some(OperationSummary {
            outcome: Some((*outcome).into()),
            bytes_written: Some(*bytes_written),
            ..OperationSummary::default()
        }),
        WorkerReply::Memory { data, .. } => {
            (data.len() <= OPERATION_VALUE_BYTES).then(|| OperationSummary {
                data: Some(data.clone()),
                ..OperationSummary::default()
            })
        }
        // The session names the matched watchpoint when it completes
        WorkerReply::Ack { stop_reason, .. } => stop_reason.map(|reason| OperationSummary {
            stop_reason: Some(reason.into()),
            ..OperationSummary::default()
        }),
        WorkerReply::Register {
            value, available, ..
        } => available.then(|| OperationSummary {
            value: Some(*value),
            ..OperationSummary::default()
        }),
        WorkerReply::Ready { .. }
        | WorkerReply::Attached { .. }
        | WorkerReply::Detached { .. }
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
        | WorkerReply::StackTrace { .. } => None,
    }
}

// opi-hub access for RPC (session lock held only inside with)
// Worker start without lock, commands wait for slot up to deadlines
impl HubAccess<HubWorker> for &RpcState {
    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<HubWorker>) -> R) -> R {
        f(&mut self.lock().hub)
    }

    #[cfg(test)]
    fn hold_flash_section(&mut self) {
        self.run_flash_section_hold();
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        discover_timed(self)
    }

    // Reserve, record its holder and mark voltage reads in one lock hold
    // A reserved refusal logs the holder on record (line after unlock)
    // Then wait unlocked for earlier reads (one opener per probe)
    fn reserve(&mut self, probe: &ProbeRecord) -> Result<ProbeReservation, SessionError> {
        let (reservation, mark) = {
            let mut hub = self.lock();
            let now = std::time::Instant::now();
            let reserved = hub.hub.reserve(probe);
            if let Err(error @ SessionError::Coordination(CoordinationError::Reserved)) = reserved {
                let holder = hub.claim_holders.get(&probe.selector);
                let line = reserved_refusal_line(self.claim_method, &probe.selector, holder, now);
                drop(hub);
                crate::lifecycle::hub_log(&line);
                return Err(error);
            }
            let reservation = reserved?;
            let holder = ClaimHolder {
                method: self.claim_method,
                since: now,
            };
            hub.claim_holders.insert(probe.selector.clone(), holder);
            (reservation, self.voltage_reads.mark(&hub))
        };
        // Bound is one discovery child deadline (a read gets what is left of it)
        // A later read skips the reserved probe
        let started = std::time::Instant::now();
        let earlier = self.voltage_reads.wait_before(mark, self.voltage_wait);
        if earlier == EarlierReads::StillRunning {
            crate::lifecycle::hub_log(&format!(
                "opi-hub: claim of {}: a voltage read still running after {:?}; opening anyway",
                probe.selector, self.voltage_wait
            ));
        }
        if opi_protocol::timing_enabled()
            && let Some(line) =
                reserve_wait_line(opi_protocol::timing_clock_ms(), started.elapsed(), earlier)
        {
            crate::lifecycle::hub_log(&line);
        }
        Ok(reservation)
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<HubWorker, WorkerError> {
        self.workers.clone().start(probe)
    }

    fn start_rebuild(&mut self, probe: &ProbeRecord) -> Result<HubWorker, WorkerError> {
        self.workers.clone().start_warm(probe)
    }

    fn wait_deadlines(&self) -> WaitDeadlines {
        self.workers.wait_deadlines()
    }

    type Door = BoundDoor;

    // Fixed port waited for (old listener drops it one wake after loss)
    fn bind_door(
        &mut self,
        _session: SessionId,
        probe: &ProbeRecord,
        serial: &ProbeSerial,
    ) -> Option<BoundDoor> {
        Some(BoundDoor::bind(
            self,
            probe,
            serial,
            crate::gdb::GDB_PORT_RELEASE_WAIT,
        ))
    }

    fn serve_door(&mut self, session: SessionId, door: BoundDoor, recorded: Option<u64>) {
        door.finish(self, session, recorded, true);
    }
}

// Ask session worker for status if caller holds lease and slot is free
// Caller then answers from what hub knows
pub(super) fn refresh_status(
    state: &RpcState,
    credential: &ConnectionCredential,
    session: SessionId,
) {
    let _ = exchange_status(&mut { state }, session, credential);
}

fn session_ids(state: &RpcState) -> Vec<SessionId> {
    state
        .lock()
        .hub
        .snapshots()
        .into_iter()
        .map(|snapshot| snapshot.session_id)
        .collect()
}

// Sessions the poller lists, halted cadence set before any first tick
// (starter thread, so a poisoned lock meets its exit action)
fn polled_session_ids(state: &RpcState) -> Vec<SessionId> {
    state.with_hub(|hub| hub.set_halted_poll(HALTED_STATUS_POLL_INTERVAL));
    session_ids(state)
}

// Refresh every session (exchange only where caller holds lease)
pub(super) fn refresh_controlled(state: &RpcState, credential: &ConnectionCredential) {
    for session in session_ids(state) {
        refresh_status(state, credential, session);
    }
}

// Poll session core when tick due, else drain RTT (busy slot skipped)
//   return: next wait, None once opi-hub no longer has session
pub(super) fn poll_session<W: SessionWorker>(
    mut hub: impl HubAccess<W>,
    session: SessionId,
    interval: std::time::Duration,
    next_tick: &mut std::time::Instant,
) -> Option<std::time::Duration> {
    if !hub.with(|h| h.session_exists(session)) {
        return None;
    }
    let started = std::time::Instant::now();
    if started >= *next_tick {
        let _ = exchange_poll(&mut hub, session);
        // Next tick on the schedule (a late wake restarts it)
        let scheduled = *next_tick + interval;
        *next_tick = if scheduled > started {
            scheduled
        } else {
            started + interval
        };
        // Served semihosting calls: the next tick is now (no new sleep)
        if hub.with(|h| h.take_repoll(session)) {
            *next_tick = started;
        }
        // Drain claim picks the wait (stop read before it)
        return Some(std::time::Duration::ZERO);
    }
    match exchange_next_drain(&mut hub, session) {
        Ok(NextDrain::Ran) => Some(std::time::Duration::ZERO),
        Ok(NextDrain::Refused) => Some(STATUS_WAIT_POLL),
        Ok(NextDrain::TickDue) => {
            *next_tick = std::time::Instant::now();
            Some(STATUS_WAIT_POLL)
        }
        Ok(NextDrain::Ended) | Err(_) => {
            Some(next_tick.saturating_duration_since(std::time::Instant::now()))
        }
    }
}
