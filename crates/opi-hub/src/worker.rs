use std::cell::Cell;
use std::io::{BufRead, BufReader, Read};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use opi_protocol::{
    CommandDeadlines, CommandEnvelope, DeadlineClass, EnvelopeHeader, IPC_LINE_READ_LIMIT,
    IpcLineError, MAX_IPC_LINE_BYTES, ReplyEnvelope, SessionId, TargetStateKnowledge, VerifyEffect,
    WORKER_IPC_VERSION, WorkerCommand, WorkerErrorCode, WorkerReply, ipc_line,
};
use opi_spawn::{Ended, SESSION_WORKER_PRIORITY, WorkerPriority, WorkerProcess, WorkerProgram};
use thiserror::Error;

use crate::{DiscoveryFailure, ProbeRecord};

mod cold_start;
mod driver;
mod marks;
mod stopping;
mod voltage;

pub use cold_start::COLD_START_BUDGET;
pub(crate) use cold_start::ColdStarts;
use driver::Driver;
#[cfg(test)]
pub(crate) use marks::ProbeMark;
pub(crate) use marks::{KillPath, ProbeMarks};
pub(crate) use stopping::CancelWaits;
use stopping::{Asker, StopWhy, Stopper};
pub use voltage::{VoltageFailure, voltage_via_worker};
// Refusal text cap for store and replies (1 KiB, cut at char boundary)
// Not measured, above one-line probe-rs errors, worker line cap 1 MiB
pub(crate) const MAX_REFUSAL_MESSAGE_BYTES: usize = 1024;
#[cfg(test)]
pub(crate) use opi_protocol::CUT_MARKER;
static NEXT_REQUEST: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub program: WorkerProgram,
    pub queue_capacity: usize,
    pub startup_timeout: Duration,
    pub deadlines: CommandDeadlines,
    pub max_restarts: u32,
    /// Discovery child deadline
    ///
    /// Also bounds attach wait for voltage reads in flight (not a class)
    pub discovery_deadline: Duration,
}

impl SupervisorConfig {
    pub const QUEUE_CAPACITY: usize = 16;
    pub const MAX_RESTARTS: u32 = 2;
    pub const DISCOVERY_DEADLINE: Duration = Duration::from_secs(5);
}

// Command variant name (for timing line)
fn command_name(command: &WorkerCommand) -> &'static str {
    command.name()
}

// Timing line word for failed exchange
fn error_word(error: &WorkerError) -> String {
    let debug = format!("{error:?}");
    debug
        .split(['(', ' ', '{'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

// Exchange timing line for soak latency report (OPI_HUB_TIMING=1)
// Queue depth and wait, exchange time against deadline, outcome, tail
fn timing_line(
    timing: &ExchangeTiming,
    command: &WorkerCommand,
    result: &Result<WorkerReply, WorkerError>,
) -> String {
    let outcome = match result {
        Ok(_) => "ok".to_owned(),
        Err(error) => error_word(error),
    };
    // Tail (RTT bytes, up channels, core state, code, knowledge, no text)
    let tail = match result {
        Ok(WorkerReply::RttData { data, .. }) => format!(" bytes={}", data.len()),
        Ok(WorkerReply::RttAttached { up_channels, .. }) => {
            let mut numbers: Vec<u32> = up_channels.iter().map(|up| up.number).collect();
            numbers.sort_unstable();
            let listed: Vec<String> = numbers.iter().map(u32::to_string).collect();
            format!(" up_channels={}", listed.join(","))
        }
        Ok(WorkerReply::Status { run_state, .. }) => serde_json::to_value(run_state)
            .ok()
            .and_then(|state| state.as_str().map(|state| format!(" run_state={state}")))
            .unwrap_or_default(),
        Err(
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
            },
        ) => format!(
            " code={} target_state_uncertain={}",
            code.as_str(),
            target_state_uncertain.is_uncertain()
        ),
        Ok(
            WorkerReply::Ready { .. }
            | WorkerReply::Ack { .. }
            | WorkerReply::Attached { .. }
            | WorkerReply::Detached { .. }
            | WorkerReply::Memory { .. }
            | WorkerReply::Register { .. }
            | WorkerReply::RegisterList { .. }
            | WorkerReply::TargetDescription { .. }
            | WorkerReply::FlashProgress { .. }
            | WorkerReply::FlashResult { .. }
            | WorkerReply::Cancelled { .. }
            | WorkerReply::CancelAck { .. }
            | WorkerReply::Shutdown
            | WorkerReply::Error { .. }
            | WorkerReply::Detected { .. }
            | WorkerReply::WriteFault { .. }
            | WorkerReply::ReadFault { .. }
            | WorkerReply::RttWritten { .. }
            | WorkerReply::DebugInfoLoaded { .. }
            | WorkerReply::StackTrace { .. },
        )
        | Err(
            WorkerError::QueueFull
            | WorkerError::Timeout
            | WorkerError::Malformed(_)
            | WorkerError::Crashed
            | WorkerError::ProbeMismatch { .. }
            | WorkerError::Catalog { .. }
            | WorkerError::Ipc(_)
            | WorkerError::Stopped
            | WorkerError::Aborted
            | WorkerError::Cancelled
            | WorkerError::DeadlineStopped { .. }
            | WorkerError::CancelledAfterWrite { .. }
            | WorkerError::LineTooLong { .. }
            | WorkerError::Expired,
        ) => String::new(),
    };
    format!(
        "TIMING hub-worker at_unix_ms={} request_id={} command={} class={} queue_depth={} queue_us={} exchange_us={} deadline_ms={} outcome={outcome}{tail}",
        timing.at_unix_ms,
        timing.request_id,
        command_name(command),
        CommandDeadlines::class_of(command),
        timing.depth,
        timing.queue_wait.as_micros(),
        timing.exchange.as_micros(),
        timing.deadline.as_millis()
    )
}

// Timing of one exchange (queue and exchange time against its deadline)
struct ExchangeTiming {
    at_unix_ms: u128,
    request_id: u64,
    depth: usize,
    queue_wait: Duration,
    exchange: Duration,
    deadline: Duration,
}

// Worker start timing (process start, then startup exchange)
#[derive(Debug, Default)]
struct SpawnTiming {
    start: Duration,
    hello: Duration,
}

// Worker Restart Outcome
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestartOutcome {
    // Replacement running
    Ok,
    // Replacement did not start
    Failed,
    // Restart budget spent (nothing started)
    Exhausted,
}

// How a stopped worker ended
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    // Answered Shutdown and exited in the bound
    Released,
    // Exited in the bound without an answer
    Exited,
    // Still running at the bound (killed and reaped)
    Killed,
}

impl Stop {
    fn word(self) -> &'static str {
        match self {
            Stop::Released => "released",
            Stop::Exited => "exited",
            Stop::Killed => "killed",
        }
    }
}

// How the old worker ended before a restart
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    Stopped(Stop),
    // Killed without Shutdown (worker cannot answer)
    Terminated,
}

// Why a session worker line is written
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkerEvent {
    // Worker tagged with its session (attach or rebuild)
    Start,
    // Tagged worker replaced in place by the supervisor
    Restart,
}

impl WorkerEvent {
    fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Restart => "restart",
        }
    }
}

// Session worker timing line (OPI_HUB_TIMING=1)
// Ties session to its worker pid and names the spawn priority class
pub(crate) fn session_worker_line(
    at_unix_ms: u128,
    session: SessionId,
    pid: u32,
    generation: u64,
    event: WorkerEvent,
    priority: WorkerPriority,
) -> String {
    format!(
        "TIMING hub-session-worker at_unix_ms={at_unix_ms} session={session} pid={pid} generation={generation} event={} priority={}",
        event.as_str(),
        priority.as_str()
    )
}

// Session start line (timing on or off)
// Keys session to its worker pid at first tag and each restart
pub(crate) fn start_line(session: SessionId, pid: u32) -> String {
    format!("start: session {session}: worker pid {pid}")
}

// Restart timing line (OPI_HUB_TIMING=1)
// Generation, cause, kill_us for the whole old worker end, outcome
#[allow(clippy::too_many_arguments)]
fn restart_line(
    at_unix_ms: u128,
    generation: u64,
    cause: &WorkerError,
    kill: Duration,
    spawn: &SpawnTiming,
    total: Duration,
    outcome: RestartOutcome,
    ending: Ending,
) -> String {
    let outcome = match outcome {
        RestartOutcome::Ok => "ok",
        RestartOutcome::Failed => "failed",
        RestartOutcome::Exhausted => "exhausted",
    };
    let stop = match ending {
        Ending::Stopped(stop) => stop.word(),
        Ending::Terminated => "terminated",
    };
    format!(
        "TIMING hub-worker-restart at_unix_ms={at_unix_ms} generation={generation} cause={} kill_us={} spawn_us={} hello_us={} total_us={} outcome={outcome} stop={stop}",
        error_word(cause),
        kill.as_micros(),
        spawn.start.as_micros(),
        spawn.hello.as_micros(),
        total.as_micros()
    )
}

/// Worker IPC failure (I/O kind kept when an I/O error caused it)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcFailure {
    kind: Option<std::io::ErrorKind>,
    message: String,
}

impl IpcFailure {
    pub(crate) fn io(error: &std::io::Error) -> Self {
        Self {
            kind: Some(error.kind()),
            message: error.to_string(),
        }
    }

    pub(crate) fn text(message: impl Into<String>) -> Self {
        Self {
            kind: None,
            message: message.into(),
        }
    }

    /// I/O error kind, none when no I/O error caused it
    pub fn kind(&self) -> Option<std::io::ErrorKind> {
        self.kind
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for IpcFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<&str> for IpcFailure {
    fn from(message: &str) -> Self {
        Self::text(message)
    }
}

impl From<String> for IpcFailure {
    fn from(message: String) -> Self {
        Self::text(message)
    }
}

// A watchpoint refusal is in the user's words, sent as they are
fn typed_text(code: WorkerErrorCode, message: &str) -> String {
    match code {
        WorkerErrorCode::WatchpointRefused => message.to_owned(),
        code => format!("worker returned {}: {message}", code.as_str()),
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WorkerError {
    #[error("worker queue is full")]
    QueueFull,
    #[error("worker request timed out")]
    Timeout,
    #[error("worker emitted malformed reply: {0}")]
    Malformed(String),
    #[error("worker exited before replying")]
    Crashed,
    #[error("{}", typed_text(*code, message))]
    Typed {
        code: WorkerErrorCode,
        message: String,
        target_state_uncertain: TargetStateKnowledge,
        /// The worker says the command changed no flash (old worker: false)
        flash_unchanged: bool,
        /// What a verify did, as the worker says (None: it does not say)
        verify_effect: Option<VerifyEffect>,
    },
    /// Worker opened another probe than selected (hub-made code)
    #[error("worker returned probe_mismatch: {message}")]
    ProbeMismatch { message: String },
    /// target.list failed in an unnamed attach (hub-made, never sent)
    #[error("target.list failed: {message}")]
    Catalog { message: String },
    #[error("worker IPC failed: {0}")]
    Ipc(IpcFailure),
    #[error(
        "worker returned {} at {address:#x} after {completed_bytes} bytes: {message}",
        code.as_str()
    )]
    WriteFault {
        code: WorkerErrorCode,
        message: String,
        target_state_uncertain: TargetStateKnowledge,
        address: u64,
        completed_bytes: u64,
    },
    #[error("worker returned {} at {address:#x}: {message}", code.as_str())]
    ReadFault {
        code: WorkerErrorCode,
        message: String,
        target_state_uncertain: TargetStateKnowledge,
        address: u64,
    },
    #[error("supervisor is stopped")]
    Stopped,
    #[error("worker request was aborted")]
    Aborted,
    /// Flash stopped at safe point on opi-hub cancel (nothing written)
    #[error("worker cancelled the request at its safe point")]
    Cancelled,
    /// Command stopped at its stop point after its deadline (worker kept)
    #[error("worker stopped the request at its stop point after its deadline")]
    DeadlineStopped { completed_bytes: u64 },
    /// Memory command cancelled at a chunk end (bytes a write completed)
    #[error("worker cancelled the memory command after {completed_bytes} bytes")]
    CancelledAfterWrite { completed_bytes: u64 },
    /// opi-hub refused a command line over the IPC cap (nothing sent)
    #[error(
        "worker command line is {bytes} bytes, over the {MAX_IPC_LINE_BYTES}-byte IPC line cap"
    )]
    LineTooLong { bytes: usize },
    /// opi-hub refused the command at its start cutoff (nothing sent)
    #[error("worker command start deadline passed before it was sent")]
    Expired,
}

/// Whether a start cutoff has passed (at the exact cutoff, expired)
pub(crate) fn start_expired(cutoff: Option<Instant>, now: Instant) -> bool {
    cutoff.is_some_and(|cutoff| now >= cutoff)
}

/// Watched command exchange hooks
///
/// Rule set by caller (sessions long op), exchange only waits and reports
/// Runs on supervisor thread (never takes the hub lock)
pub trait Watch: Send {
    /// Command sent (deadline runs from here)
    fn start(&mut self, sent: Instant);
    /// Exchange wait end
    fn next(&self) -> Instant;
    /// Interim reply read past
    fn report(&mut self, reply: &WorkerReply, now: Instant);
    /// Send cancel line now (asked after send and every read or wake)
    fn cancel(&mut self, now: Instant) -> bool;
    /// Worker answered cancel line
    fn acked(&mut self);
    /// Cancel answer, whether worker stops at its safe point (before acked)
    fn answered(&mut self, will_stop: bool) {
        let _ = will_stop;
    }
    /// Command result (after every report)
    fn finish(self: Box<Self>, result: Result<WorkerReply, WorkerError>);
}

// Result destination (blocked caller or watch)
enum Respond {
    Plain(mpsc::Sender<Result<WorkerReply, WorkerError>>),
    Watched(Box<dyn Watch>),
}

impl Respond {
    fn send(self, result: Result<WorkerReply, WorkerError>) {
        match self {
            Self::Plain(response) => {
                let _ = response.send(result);
            }
            Self::Watched(watch) => watch.finish(result),
        }
    }
}

enum Request {
    Command {
        command: WorkerCommand,
        timeout: Duration,
        response: Respond,
        // Hand-over time (for timing line)
        queued: Instant,
        // Commands ahead in channel at hand-over
        depth: usize,
        // Start cutoff (driver refuses the command at or past it)
        cutoff: Option<Instant>,
    },
    Shutdown {
        response: mpsc::Sender<Result<(), WorkerError>>,
    },
    // File mapped by worker process of that generation
    Keep {
        file: Box<dyn Send>,
        generation: u64,
        // Wakes keeper when dropped (after file, also when unread)
        done: mpsc::Sender<()>,
    },
}

// Driver input (worker line, or wake to ask watch about cancel)
pub(crate) enum Input {
    Line(Result<String, WorkerError>),
    Cancel,
    // Supervisor abort with the waits its stop takes
    Abort(CancelWaits),
}

type LineSender = mpsc::Sender<Input>;
// Worker stdout channel per generation
type Interrupt = Arc<Mutex<Option<(u64, LineSender)>>>;

#[derive(Debug)]
struct Inner {
    sender: mpsc::SyncSender<Request>,
    generation: Arc<AtomicU64>,
    // Current worker stdout channel (abort and cancel wake waiting driver)
    interrupt: Interrupt,
    // Commands sent, not yet taken by driver
    queued: Arc<AtomicUsize>,
    tag: Arc<WorkerTag>,
    clock: Arc<ProbeClock>,
}

// Current worker pid and the session it serves once tagged
#[derive(Debug, Default)]
struct WorkerTag {
    pid: AtomicU32,
    session: OnceLock<SessionId>,
}

// Probe clock of the last attach reply and the deadlines it scales
#[derive(Debug)]
struct ProbeClock {
    base: CommandDeadlines,
    // kHz, 0 for none
    khz: AtomicU32,
    // Set once the hub stops this worker
    hub_stop: AtomicBool,
}

impl ProbeClock {
    fn new(base: CommandDeadlines) -> Self {
        Self {
            base,
            khz: AtomicU32::new(0),
            hub_stop: AtomicBool::new(false),
        }
    }

    // Clock of the last attach reply (none before one)
    fn get(&self) -> Option<u32> {
        Some(self.khz.load(Ordering::Acquire)).filter(|&speed| speed > 0)
    }

    fn set(&self, khz: Option<u32>) {
        self.khz.store(khz.unwrap_or_default(), Ordering::Release);
    }

    // Base deadlines scaled to the clock
    fn deadlines(&self) -> CommandDeadlines {
        self.base.at_clock(self.get())
    }

    // Stop waits at the clock (computed at each use)
    fn waits(&self) -> CancelWaits {
        CancelWaits::of(self.deadlines(), self.get())
    }

    // Whether the hub has stopped this worker
    fn hub_stopped(&self) -> bool {
        self.hub_stop.load(Ordering::Acquire)
    }

    // Deadlines and waits a stop takes (unscaled once the hub stops it)
    fn stop_waits(&self) -> (CommandDeadlines, CancelWaits) {
        if self.hub_stopped() {
            (self.base, CancelWaits::of(self.base, None))
        } else {
            (self.deadlines(), self.waits())
        }
    }
}

thread_local! {
    // Worker requests queued from this thread since last take
    // One RPC command runs on one blocking thread
    static EXCHANGES: Cell<u64> = const { Cell::new(0) };
}

// Take and reset worker requests this thread queued
pub(crate) fn take_exchanges() -> u64 {
    EXCHANGES.take()
}

// Full driver queue policy (wait for room or refuse at once)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WhenFull {
    Wait,
    Refuse,
}

impl Inner {
    // Hand command to driver (wait for room or not)
    fn send_command(
        &self,
        command: WorkerCommand,
        timeout: Duration,
        response: Respond,
        when_full: WhenFull,
        cutoff: Option<Instant>,
    ) -> Result<(), WorkerError> {
        let depth = self.queued.fetch_add(1, Ordering::AcqRel);
        let request = Request::Command {
            command,
            timeout,
            response,
            queued: Instant::now(),
            depth,
            cutoff,
        };
        let sent = match when_full {
            WhenFull::Wait => self.sender.send(request).map_err(|_| WorkerError::Stopped),
            WhenFull::Refuse => self.sender.try_send(request).map_err(|error| match error {
                mpsc::TrySendError::Full(_) => WorkerError::QueueFull,
                mpsc::TrySendError::Disconnected(_) => WorkerError::Stopped,
            }),
        };
        if sent.is_ok() {
            EXCHANGES.set(EXCHANGES.get() + 1);
        } else {
            self.queued.fetch_sub(1, Ordering::AcqRel);
        }
        sent
    }
}

#[derive(Debug, Clone)]
pub struct WorkerSupervisor {
    inner: Arc<Inner>,
}

impl WorkerSupervisor {
    pub fn start(config: SupervisorConfig) -> Result<Self, WorkerError> {
        Self::start_holding(config, None, None)
    }

    /// Start a worker for `probe` that reports its kills to `marks`
    ///
    /// With `cold`, the first Hello of a cold build waits its budget
    pub(crate) fn start_marked(
        config: SupervisorConfig,
        marks: ProbeMarks,
        probe: &str,
        cold: Option<&Arc<ColdStarts>>,
    ) -> Result<Self, WorkerError> {
        Self::start_holding(
            config,
            Some(HeldProbe {
                marks,
                probe: probe.to_owned(),
            }),
            cold.cloned(),
        )
    }

    fn start_holding(
        config: SupervisorConfig,
        held: Option<HeldProbe>,
        cold: Option<Arc<ColdStarts>>,
    ) -> Result<Self, WorkerError> {
        let (sender, receiver) = mpsc::sync_channel(config.queue_capacity);
        let generation = Arc::new(AtomicU64::new(1));
        let interrupt = Arc::new(Mutex::new(None));
        let queued = Arc::new(AtomicUsize::new(0));
        let tag = Arc::new(WorkerTag::default());
        let clock = Arc::new(ProbeClock::new(config.deadlines));
        let driver = Driver::new(
            config,
            held,
            Arc::clone(&generation),
            Arc::clone(&interrupt),
            Arc::clone(&queued),
            Arc::clone(&tag),
            Arc::clone(&clock),
        );
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("opi-worker-supervisor".into())
            .spawn(move || driver.run(cold, &receiver, &started_tx))
            .map_err(|error| WorkerError::Ipc(IpcFailure::io(&error)))?;
        started_rx.recv().map_err(|_| WorkerError::Stopped)??;
        Ok(Self {
            inner: Arc::new(Inner {
                sender,
                generation,
                interrupt,
                queued,
                tag,
                clock,
            }),
        })
    }

    /// Tag worker with session it serves (first tag kept)
    ///
    /// Writes the start line and each later restart line
    /// Timing lines only with timing on
    pub(crate) fn tag_session(&self, session: SessionId) {
        let tag = &self.inner.tag;
        if tag.session.set(session).is_err() {
            return;
        }
        let pid = tag.pid.load(Ordering::Acquire);
        crate::lifecycle::hub_log(&start_line(session, pid));
        if !opi_protocol::timing_enabled() {
            return;
        }
        crate::lifecycle::hub_log(&session_worker_line(
            opi_protocol::timing_clock_ms(),
            session,
            pid,
            self.generation(),
            WorkerEvent::Start,
            SESSION_WORKER_PRIORITY,
        ));
    }

    /// Fail outstanding or next request with [`WorkerError::Aborted`]
    ///
    /// Stops worker without restart, Shutdown at its next command boundary
    /// Kills only past the release bound
    /// Safe from any thread while another waits on the worker
    pub fn abort(&self) {
        if let Some((_, lines)) = lock(&self.inner.interrupt).as_ref() {
            let _ = lines.send(Input::Abort(self.inner.clock.stop_waits().1));
        }
    }

    /// Mark worker stopped by the hub (its stops take unscaled waits)
    pub fn hub_stop(&self) {
        self.inner.clock.hub_stop.store(true, Ordering::Release);
    }

    /// Wake driver to ask running command watch about cancel
    ///
    /// Plain command has no watch, idle wake is read by next command
    /// Never waits (callable under the hub lock)
    pub fn cancel(&self) {
        if let Some((_, lines)) = lock(&self.inner.interrupt).as_ref() {
            let _ = lines.send(Input::Cancel);
        }
    }

    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    /// Keep file until worker process of that generation ends
    ///
    /// Dropped once that process stopped or later file replaces it
    /// Dropped at once for process already gone
    /// Returns once driver took it and each dropped file is gone
    pub(crate) fn keep_file(&self, file: Box<dyn Send>, generation: u64) {
        let (done, taken) = mpsc::channel();
        let request = Request::Keep {
            file,
            generation,
            done,
        };
        // Closed driver has stopped its worker, file drops here
        if self.inner.sender.send(request).is_ok() {
            // Ends too when stopping driver drops request unread
            let _ = taken.recv();
        }
    }

    pub fn request(&self, command: WorkerCommand) -> Result<WorkerReply, WorkerError> {
        self.request_by(command, None)
    }

    /// As `request`, refused by the driver at or past `cutoff`
    pub(crate) fn request_by(
        &self,
        command: WorkerCommand,
        cutoff: Option<Instant>,
    ) -> Result<WorkerReply, WorkerError> {
        let (response, result) = mpsc::channel();
        let timeout = self.deadlines().for_command(&command);
        self.inner.send_command(
            command,
            timeout,
            Respond::Plain(response),
            WhenFull::Wait,
            cutoff,
        )?;
        result.recv().map_err(|_| WorkerError::Stopped)?
    }

    /// Queue command with watch (deadline, interim replies, result)
    ///
    /// Returns once queued, the driver refuses it at or past cutoff
    pub(crate) fn request_watched(
        &self,
        command: WorkerCommand,
        watch: Box<dyn Watch>,
        cutoff: Option<Instant>,
    ) -> Result<(), WorkerError> {
        let timeout = self.deadlines().for_command(&command);
        self.inner.send_command(
            command,
            timeout,
            Respond::Watched(watch),
            WhenFull::Wait,
            cutoff,
        )
    }

    /// Command deadlines of this supervisor, scaled to its probe clock
    pub(crate) fn deadlines(&self) -> CommandDeadlines {
        self.inner.clock.deadlines()
    }

    /// Probe clock of the last attach reply (none before one)
    #[cfg(test)]
    pub(crate) fn clock(&self) -> Option<u32> {
        self.inner.clock.get()
    }

    /// Stop waits the driver takes at the probe clock
    #[cfg(test)]
    pub(crate) fn waits(&self) -> CancelWaits {
        self.inner.clock.waits()
    }

    /// Deadlines and waits of a driver stop
    #[cfg(test)]
    pub(crate) fn stop_waits(&self) -> (CommandDeadlines, CancelWaits) {
        self.inner.clock.stop_waits()
    }

    pub fn request_with_timeout(
        &self,
        command: WorkerCommand,
        timeout: Duration,
    ) -> Result<WorkerReply, WorkerError> {
        let (response, result) = mpsc::channel();
        self.inner.send_command(
            command,
            timeout,
            Respond::Plain(response),
            WhenFull::Wait,
            None,
        )?;
        result.recv().map_err(|_| WorkerError::Stopped)?
    }

    pub fn try_request(&self, command: WorkerCommand) -> Result<WorkerReply, WorkerError> {
        let (response, result) = mpsc::channel();
        let timeout = self.deadlines().for_command(&command);
        self.inner.send_command(
            command,
            timeout,
            Respond::Plain(response),
            WhenFull::Refuse,
            None,
        )?;
        result.recv().map_err(|_| WorkerError::Stopped)?
    }

    pub fn shutdown(&self) -> Result<(), WorkerError> {
        let (response, result) = mpsc::channel();
        self.inner
            .sender
            .send(Request::Shutdown { response })
            .map_err(|_| WorkerError::Stopped)?;
        result.recv().map_err(|_| WorkerError::Stopped)?
    }
}

/// Run one discovery child (a `stop` flag cuts a cold one short)
pub fn discover_via_worker(
    program: &WorkerProgram,
    deadline: Duration,
    stop: Option<&AtomicBool>,
) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
    let output = match stop {
        Some(stop) => opi_spawn::discover_probes_until(program, deadline, stop),
        None => opi_spawn::discover_probes(program, deadline),
    }
    .map_err(|error| discovery_launch_failure(&error, deadline))?;
    if !output.success {
        return Err(failed_discovery(&output.stderr, output.status_code));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| DiscoveryFailure::Backend(error.to_string()))
}

// Discovery child past deadline was killed (other errors as reported)
fn discovery_launch_failure(error: &std::io::Error, deadline: Duration) -> DiscoveryFailure {
    if error.kind() == std::io::ErrorKind::TimedOut {
        DiscoveryFailure::Backend(format!(
            "discovery did not finish within {} ms",
            deadline.as_millis()
        ))
    } else {
        DiscoveryFailure::Backend(error.to_string())
    }
}

// Failed discovery is driver fault (stderr kept as message, unparsed)
fn failed_discovery(stderr: &[u8], status_code: Option<i32>) -> DiscoveryFailure {
    let message = String::from_utf8_lossy(stderr).trim().to_string();
    if !message.is_empty() {
        return DiscoveryFailure::Backend(message);
    }
    DiscoveryFailure::Backend(match status_code {
        Some(code) => format!("discovery exited with code {code}"),
        None => "discovery exited with no code".into(),
    })
}

struct RunningWorker {
    process: WorkerProcess,
    stdout: mpsc::Receiver<Input>,
}

// Probe a supervised worker opens and the marks its kills go to
#[derive(Debug)]
struct HeldProbe {
    marks: ProbeMarks,
    probe: String,
}

impl HeldProbe {
    // Worker ended by kill or crash while holding the probe
    fn killed(held: Option<&Self>, holds: bool, path: KillPath) {
        if let Some(held) = held.filter(|_| holds) {
            held.marks.killed(&held.probe, path);
        }
    }
}

// Next envelope for worker generation
fn envelope(generation: u64, body: WorkerCommand) -> CommandEnvelope {
    CommandEnvelope {
        version: WORKER_IPC_VERSION,
        generation,
        request_id: NEXT_REQUEST.fetch_add(1, Ordering::Relaxed),
        body,
    }
}

// Ask worker to stop, kill past release bound (covers target release)
// Killed: caller told it failed, one stop line (class, session)
fn stop(
    worker: &mut RunningWorker,
    generation: u64,
    clock: &ProbeClock,
    class: Option<DeadlineClass>,
    session: Option<SessionId>,
) -> (Result<(), WorkerError>, Stop) {
    let pid = worker.process.id();
    let (deadlines, waits) = clock.stop_waits();
    let bound = deadlines.release_bound();
    let envelope = envelope(generation, WorkerCommand::Shutdown);
    let sent = Instant::now();
    let result = exchange(worker, &envelope, bound, None, waits).map(|_| ());
    // A hub stop cuts the exit wait to the unscaled release bound, also mid-wait
    let reap =
        worker
            .process
            .reap_by_or_cut(sent + bound, &clock.hub_stop, clock.base.release_bound());
    let (stop, reap) = match reap {
        Ok(Ended::Exited) if result.is_ok() => (Stop::Released, String::new()),
        Ok(Ended::Exited) => (Stop::Exited, String::new()),
        Ok(Ended::Killed) => (Stop::Killed, String::new()),
        Err(error) => (Stop::Killed, format!(" ({error})")),
    };
    crate::lifecycle::hub_log(&format!(
        "stop: worker generation {generation} {} after {} ms class={} pid={pid} session={}{reap}",
        stop.word(),
        sent.elapsed().as_millis(),
        class.map_or_else(|| "none".to_owned(), |class| class.to_string()),
        session.map_or_else(|| "-".to_owned(), |session| session.to_string())
    ));
    (result, stop)
}

// Hello wait of one spawn (restarts are always warm)
#[derive(Clone, Copy)]
enum Hello<'a> {
    Warm,
    Cold(&'a ColdStarts),
}

fn spawn_worker(
    config: &SupervisorConfig,
    generation: u64,
    interrupt: &Interrupt,
    timing: &mut SpawnTiming,
    hello: Hello<'_>,
    waits: CancelWaits,
) -> Result<RunningWorker, WorkerError> {
    let started = Instant::now();
    let (process, stdout) = WorkerProcess::start_with_stderr(&config.program, |pid, line| {
        crate::lifecycle::worker_stderr(pid, line);
        Ok(())
    })
    .map_err(|error| WorkerError::Ipc(IpcFailure::io(&error)))?;
    timing.start = started.elapsed();
    let (lines, receiver) = mpsc::channel();
    *lock(interrupt) = Some((generation, lines.clone()));
    let reader_interrupt = Arc::clone(interrupt);
    thread::spawn(move || {
        read_lines(stdout, &lines);
        // Drop last other sender (driver sees worker exit)
        let mut slot = lock(&reader_interrupt);
        if slot.as_ref().is_some_and(|(owner, _)| *owner == generation) {
            *slot = None;
        }
    });
    let mut worker = RunningWorker {
        process,
        stdout: receiver,
    };
    // Read after the slot is filled (a later stop aborts the slot)
    let wait = match hello {
        Hello::Warm => Ok(None),
        Hello::Cold(cold) => cold.hello(config.startup_timeout).map(Some),
    };
    let answered = wait.and_then(|start| {
        let timeout = start
            .as_ref()
            .map_or(config.startup_timeout, |start| start.timeout);
        handshake(&mut worker, waits, generation, timing, timeout).map(|()| start)
    });
    match answered {
        Ok(start) => {
            if let (Hello::Cold(cold), Some(start)) = (hello, start) {
                cold.warmed(&start);
            }
            Ok(worker)
        }
        Err(error) => {
            // Reap and drain first (forward start refusal lines before error)
            let _ = terminate(&mut worker.process);
            Err(error)
        }
    }
}

// Startup hello (worker answers Ready)
fn handshake(
    worker: &mut RunningWorker,
    waits: CancelWaits,
    generation: u64,
    timing: &mut SpawnTiming,
    timeout: Duration,
) -> Result<(), WorkerError> {
    let hello = envelope(
        generation,
        WorkerCommand::Hello {
            parent_pid: std::process::id(),
        },
    );
    let started = Instant::now();
    let ready = exchange(worker, &hello, timeout, None, waits);
    timing.hello = started.elapsed();
    match ready?.body {
        WorkerReply::Ready { .. } => Ok(()),
        reply => Err(WorkerError::Ipc(IpcFailure::text(format!(
            "invalid startup reply: {reply:?}"
        )))),
    }
}

fn write(process: &mut WorkerProcess, envelope: &CommandEnvelope) -> Result<(), WorkerError> {
    let encoded = encode_line(envelope)?;
    process
        .send(&encoded)
        .map_err(|error| WorkerError::Ipc(IpcFailure::io(&error)))
}

// One worker line (refused over the cap the worker reads)
fn encode_line(envelope: &CommandEnvelope) -> Result<Vec<u8>, WorkerError> {
    let mut encoded = serde_json::to_vec(envelope)
        .map_err(|error| WorkerError::Ipc(IpcFailure::text(error.to_string())))?;
    if encoded.len() > MAX_IPC_LINE_BYTES {
        return Err(WorkerError::LineTooLong {
            bytes: encoded.len(),
        });
    }
    encoded.push(b'\n');
    Ok(encoded)
}

fn exchange(
    worker: &mut RunningWorker,
    envelope: &CommandEnvelope,
    timeout: Duration,
    watch: Option<&mut dyn Watch>,
    waits: CancelWaits,
) -> Result<ReplyEnvelope, WorkerError> {
    let RunningWorker { process, stdout } = worker;
    exchange_over(
        &mut |line| write(process, line),
        stdout,
        envelope,
        timeout,
        watch,
        waits,
    )
}

// Exchange one command over any writer and input (tests see lines)
//   timeout: deadline from send without watch (else watch next)
//   watch:   decides cancel lines and gets their answers
//   waits:   stop before kill on a missed deadline or an abort
#[allow(
    clippy::too_many_lines,
    reason = "one loop reads every line of the exchange in order, its cancel and stop included"
)]
fn exchange_over(
    write: &mut dyn FnMut(&CommandEnvelope) -> Result<(), WorkerError>,
    input: &mpsc::Receiver<Input>,
    envelope: &CommandEnvelope,
    timeout: Duration,
    mut watch: Option<&mut dyn Watch>,
    waits: CancelWaits,
) -> Result<ReplyEnvelope, WorkerError> {
    write(envelope)?;
    let sent = Instant::now();
    if let Some(watch) = watch.as_deref_mut() {
        watch.start(sent);
    }
    let fixed = sent + timeout;
    let mut stopper = Stopper::new(&envelope.body, waits);
    let mut cancel = |stopper: &mut Stopper, by: Asker| -> Result<(), WorkerError> {
        let line = cancel_line(envelope);
        write(&line)?;
        stopper.sent(line.request_id, Instant::now(), by);
        Ok(())
    };
    loop {
        if stopper.may_cancel()
            && let Some(watch) = watch.as_deref_mut()
            && watch.cancel(Instant::now())
        {
            cancel(&mut stopper, Asker::Watch)?;
        }
        let now = Instant::now();
        let deadline = stopper.deadline(watch.as_deref().map_or(fixed, Watch::next));
        let Some(remaining) = deadline
            .checked_duration_since(now)
            .filter(|left| !left.is_zero())
        else {
            if stopper.stopping() {
                return Err(stopper.expired());
            }
            if stopper.begin(StopWhy::Deadline, now)? {
                cancel(&mut stopper, Asker::Hub)?;
            }
            continue;
        };
        let input = match input.recv_timeout(remaining) {
            Ok(input) => input,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(stopper.lost(WorkerError::Crashed));
            }
        };
        if let Input::Abort(waits) = input {
            stopper.wait(waits);
        }
        let line = match input {
            Input::Abort(_) | Input::Line(Err(WorkerError::Aborted)) => {
                if stopper.begin(StopWhy::Abort, Instant::now())? {
                    cancel(&mut stopper, Asker::Hub).map_err(|error| stopper.lost(error))?;
                }
                continue;
            }
            Input::Line(Err(error @ WorkerError::Ipc(_))) => return Err(stopper.lost(error)),
            Input::Line(line) => line?,
            Input::Cancel => continue,
        };
        let reply = reply_envelope(&line)?;
        if reply.generation != envelope.generation {
            continue;
        }
        if let Some(by) = stopper.asker(reply.request_id) {
            let WorkerReply::CancelAck { will_stop, .. } = reply.body else {
                return Err(WorkerError::Malformed(
                    "a cancel answered with another reply than cancel_ack".into(),
                ));
            };
            // Only a cancel the watch asked for reaches it
            if by == Asker::Watch
                && let Some(watch) = watch.as_deref_mut()
            {
                watch.answered(will_stop);
                watch.acked();
            }
            stopper.answered(will_stop)?;
            continue;
        }
        if reply.request_id != envelope.request_id {
            continue;
        }
        let interim = reply.body.is_interim().then(|| reply.body.clone());
        if let Some(reply) = final_reply(&envelope.body, reply)? {
            return stopper.finish(reply);
        }
        if let (Some(watch), Some(interim)) = (watch.as_deref_mut(), interim) {
            watch.report(&interim, Instant::now());
        }
    }
}

// Exchange one command over a test writer as the driver does
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn exchange_command(
    write: &mut dyn FnMut(&CommandEnvelope) -> Result<(), WorkerError>,
    input: &mpsc::Receiver<Input>,
    generation: u64,
    command: WorkerCommand,
    timeout: Duration,
    watch: Option<&mut dyn Watch>,
    waits: CancelWaits,
) -> Result<WorkerReply, WorkerError> {
    let memory = MemoryKind::of(&command);
    let envelope = envelope(generation, command);
    exchange_over(write, input, &envelope, timeout, watch, waits)
        .and_then(|reply| answer_result(reply, memory))
}

// Cancel line for the command of this envelope
fn cancel_line(envelope: &CommandEnvelope) -> CommandEnvelope {
    self::envelope(
        envelope.generation,
        WorkerCommand::Cancel {
            target_request_id: envelope.request_id,
        },
    )
}

// Final reply, or None for flash progress (malformed for other commands)
fn final_reply(
    command: &WorkerCommand,
    reply: ReplyEnvelope,
) -> Result<Option<ReplyEnvelope>, WorkerError> {
    if !reply.body.is_interim() {
        return Ok(Some(reply));
    }
    if command.is_flash() {
        return Ok(None);
    }
    Err(WorkerError::Malformed(
        "flash_progress reply to a command that is not a flash".into(),
    ))
}

// Parse reply line (version checked before body, so mismatch wins)
fn reply_envelope(line: &str) -> Result<ReplyEnvelope, WorkerError> {
    let header: EnvelopeHeader =
        serde_json::from_str(line).map_err(|error| WorkerError::Malformed(error.to_string()))?;
    if header.version != WORKER_IPC_VERSION {
        return Err(WorkerError::Ipc(IpcFailure::text(
            "incompatible IPC version",
        )));
    }
    serde_json::from_str(line).map_err(|error| WorkerError::Malformed(error.to_string()))
}

// Cut refusal text to max bytes (cut marker inside bound)
pub(crate) fn bounded_refusal(message: String) -> String {
    opi_protocol::cut_text(message, MAX_REFUSAL_MESSAGE_BYTES)
}

// Memory a command reads or writes (none for the rest)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemoryKind {
    Read,
    Write,
    Other,
}

impl MemoryKind {
    fn of(command: &WorkerCommand) -> Self {
        match command {
            WorkerCommand::ReadMemory { .. } => Self::Read,
            WorkerCommand::WriteMemory { .. } => Self::Write,
            WorkerCommand::Hello { .. }
            | WorkerCommand::Attach { .. }
            | WorkerCommand::Detach
            | WorkerCommand::Halt { .. }
            | WorkerCommand::Run
            | WorkerCommand::Step
            | WorkerCommand::Reset
            | WorkerCommand::ResetHalt { .. }
            | WorkerCommand::ReadRegister { .. }
            | WorkerCommand::WriteRegister { .. }
            | WorkerCommand::ListRegisters
            | WorkerCommand::DescribeTarget
            | WorkerCommand::BreakpointSet { .. }
            | WorkerCommand::BreakpointClear { .. }
            | WorkerCommand::WatchpointSet { .. }
            | WorkerCommand::WatchpointClear { .. }
            | WorkerCommand::FlashProgram { .. }
            | WorkerCommand::FlashVerify { .. }
            | WorkerCommand::FlashErase { .. }
            | WorkerCommand::FlashEraseRange { .. }
            | WorkerCommand::Cancel { .. }
            | WorkerCommand::Shutdown
            | WorkerCommand::Detect { .. }
            | WorkerCommand::Status
            | WorkerCommand::RttAttach { .. }
            | WorkerCommand::RttPoll { .. }
            | WorkerCommand::RttWrite { .. }
            | WorkerCommand::LoadDebugInfo { .. }
            | WorkerCommand::StackTrace { .. } => Self::Other,
        }
    }
}

// Read fault at failing chunk start, cancel at chunk end with its bytes
// Other replies go through reply_result
fn answer_result(reply: ReplyEnvelope, memory: MemoryKind) -> Result<WorkerReply, WorkerError> {
    if memory == MemoryKind::Read
        && let WorkerReply::ReadFault {
            code,
            message,
            target_state_uncertain,
            address,
        } = reply.body
    {
        return Err(WorkerError::ReadFault {
            code,
            message: bounded_refusal(message),
            target_state_uncertain,
            address,
        });
    }
    if memory != MemoryKind::Other
        && let WorkerReply::Cancelled {
            completed_bytes, ..
        } = reply.body
    {
        return Err(WorkerError::CancelledAfterWrite { completed_bytes });
    }
    reply_result(reply, memory)
}

// Turn typed failure or safe-point stop into an error
// Write fault outside memory write or read fault here is malformed
fn reply_result(reply: ReplyEnvelope, memory: MemoryKind) -> Result<WorkerReply, WorkerError> {
    match reply.body {
        WorkerReply::Error {
            code,
            message,
            target_state_uncertain,
            flash_unchanged,
            verify_effect,
        } => Err(WorkerError::Typed {
            code,
            message: bounded_refusal(message),
            target_state_uncertain,
            flash_unchanged,
            verify_effect,
        }),
        WorkerReply::ReadFault { .. } => Err(WorkerError::Malformed(
            "read_fault reply to a command that reads no memory".into(),
        )),
        WorkerReply::WriteFault { .. } if memory != MemoryKind::Write => Err(
            WorkerError::Malformed("write_fault reply to a command that writes no memory".into()),
        ),
        WorkerReply::WriteFault {
            code,
            message,
            target_state_uncertain,
            address,
            completed_bytes,
        } => Err(WorkerError::WriteFault {
            code,
            message: bounded_refusal(message),
            target_state_uncertain,
            address,
            completed_bytes,
        }),
        WorkerReply::Cancelled {
            completed_bytes: 0, ..
        } => Err(WorkerError::Cancelled),
        // Nonzero cancel of a non-memory command (memory ones mapped first)
        WorkerReply::Cancelled {
            completed_bytes, ..
        } => Err(WorkerError::CancelledAfterWrite { completed_bytes }),
        body @ (WorkerReply::Ready { .. }
        | WorkerReply::Ack { .. }
        | WorkerReply::Attached { .. }
        | WorkerReply::Detached { .. }
        | WorkerReply::Memory { .. }
        | WorkerReply::Register { .. }
        | WorkerReply::RegisterList { .. }
        | WorkerReply::TargetDescription { .. }
        | WorkerReply::FlashProgress { .. }
        | WorkerReply::FlashResult { .. }
        | WorkerReply::CancelAck { .. }
        | WorkerReply::Shutdown
        | WorkerReply::Detected { .. }
        | WorkerReply::Status { .. }
        | WorkerReply::RttAttached { .. }
        | WorkerReply::RttData { .. }
        | WorkerReply::RttWritten { .. }
        | WorkerReply::DebugInfoLoaded { .. }
        | WorkerReply::StackTrace { .. }) => Ok(body),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn read_lines(stdout: impl Read, sender: &LineSender) {
    let mut stdout = BufReader::new(stdout);
    loop {
        let mut bytes = Vec::new();
        let read = stdout
            .by_ref()
            .take(IPC_LINE_READ_LIMIT)
            .read_until(b'\n', &mut bytes);
        let line = match read {
            Ok(0) => return,
            Ok(_) => match ipc_line(bytes) {
                Ok(line) => Ok(line),
                Err(error @ IpcLineError::TooLong) => {
                    let _ =
                        sender.send(Input::Line(Err(WorkerError::Malformed(error.to_string()))));
                    return;
                }
                Err(error @ IpcLineError::NotUtf8(_)) => {
                    Err(WorkerError::Ipc(IpcFailure::text(error.to_string())))
                }
            },
            Err(error) => Err(WorkerError::Ipc(IpcFailure::io(&error))),
        };
        if sender.send(Input::Line(line)).is_err() {
            return;
        }
    }
}

fn terminate(process: &mut WorkerProcess) -> Result<(), WorkerError> {
    process
        .terminate()
        .map_err(|error| WorkerError::Ipc(IpcFailure::io(&error)))
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) mod cold_test_values;
#[cfg(test)]
mod tests;
