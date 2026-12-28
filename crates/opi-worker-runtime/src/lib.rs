//! Shared worker stdio IPC loop (opi-protocol only, never probe-rs)
// Used by both workers (probe-rs worker and scripted worker)
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use opi_protocol::{
    CommandDeadlines, CommandEnvelope, EnvelopeHeader, FlashStage, FlashSteps, IPC_LINE_READ_LIMIT,
    IdleClock, ReplyEnvelope, TargetStateKnowledge, WORKER_IPC_VERSION, WorkerCommand,
    WorkerErrorCode, WorkerReply, ipc_line,
};

// opi-hub gone exit code (nothing reads it)
// Command past deadline, or flash_idle without forward progress
const HUB_GONE_EXIT_CODE: i32 = 0;

pub trait WorkerAdapter {
    fn engine(&self) -> (&'static str, &'static str);
    fn execute(&mut self, command: WorkerCommand) -> WorkerReply;

    /// Execute with progress reports and safe point (runtime calls this)
    ///
    /// Default runs plain `execute` after flash safe point check
    /// (so a cancel that came first stops the flash)
    fn execute_running(&mut self, command: WorkerCommand, running: &Running<'_>) -> WorkerReply {
        if command.is_flash()
            && let Some(stopped) = running.safe_point()
        {
            return stopped;
        }
        self.execute(command)
    }

    /// Memory reads and writes check [`Running::stop_point`] per chunk
    ///
    /// False (default) answers a cancel of one that it will not stop
    fn stops_between_chunks(&self) -> bool {
        false
    }

    /// Answer to opi-hub `Hello` (default engine)
    fn hello(&mut self) -> WorkerReply {
        let (engine, engine_version) = self.engine();
        WorkerReply::Ready {
            engine: engine.into(),
            engine_version: engine_version.into(),
        }
    }

    /// Test adapter answer to `Hello` or a command instead of plain reply
    ///
    /// None keeps plain reply
    #[cfg(feature = "test-support")]
    fn intercept(&mut self, _header: EnvelopeHeader, _command: &WorkerCommand) -> Option<Answer> {
        None
    }

    /// Test hook after a flash settled past its safe point, before reply
    ///
    /// A cancel then answers will not stop, the reply follows
    #[cfg(feature = "test-support")]
    fn after_settle(&mut self, _request_id: u64) {}

    /// Take and reset last `execute` time inside probe library
    ///
    /// None when adapter does not measure it
    fn take_probe_time(&mut self) -> Option<Duration> {
        None
    }

    /// Take and reset probe library scopes of last execute
    ///
    /// None when adapter does not count them
    fn take_probe_scopes(&mut self) -> Option<u64> {
        None
    }

    /// Take and reset last `execute` probe open
    ///
    /// None when it opened nothing
    fn take_open_time(&mut self) -> Option<OpenTime> {
        None
    }

    /// Take and reset last `execute` probe library warnings
    ///
    /// TIMING line tail, None when none raised or not counted
    fn take_warn_tail(&mut self) -> Option<String> {
        None
    }

    /// Release held target before worker stops
    ///
    /// Runtime replies to `Shutdown` only after this returns
    fn release(&mut self) {}
}

/// Test adapter answer in place of plain reply
#[cfg(feature = "test-support")]
#[derive(Debug)]
pub enum Answer {
    /// Lines as given and no reply (empty list leaves command unanswered)
    Raw(Vec<String>),
    /// Lines then usual reply
    RawThen(Vec<String>, WorkerReply),
}

/// What a running command may do besides answer
///
/// Flash reports progress and checks safe point
/// Memory command checks its stop points (adapter with stop points)
/// (each does nothing for other commands and calls outside runtime)
#[derive(Debug)]
pub struct Running<'a> {
    watched: Option<(&'a Link, &'a Control)>,
    // Flash idle clock once opi-hub gone (moved by progress)
    in_flight: Option<&'a InFlight>,
    generation: u64,
    request_id: u64,
}

impl Running<'_> {
    /// Command no cancel reaches (progress goes nowhere)
    pub fn unwatched() -> Running<'static> {
        Running {
            watched: None,
            in_flight: None,
            generation: 0,
            request_id: 0,
        }
    }

    /// Send one `flash_progress` line for this command
    ///
    /// Failed write left to final reply (fails same way)
    pub fn progress(&self, stage: FlashStage, bytes_done: u64, total_bytes: u64) {
        if let Some(in_flight) = self.in_flight {
            in_flight.progress(stage, bytes_done, Instant::now());
        }
        if let Some((link, _)) = self.watched {
            let _ = link.reply(&ReplyEnvelope {
                version: WORKER_IPC_VERSION,
                generation: self.generation,
                request_id: self.request_id,
                body: WorkerReply::FlashProgress {
                    stage,
                    bytes_done,
                    total_bytes,
                },
            });
        }
    }

    /// Command safe point
    ///
    /// `Some(cancelled)` when a cancel came first (command stops here)
    /// None means past it (later cancel no longer stops it)
    pub fn safe_point(&self) -> Option<WorkerReply> {
        let (_, control) = self.watched?;
        control
            .pass(self.request_id)
            .then_some(WorkerReply::Cancelled {
                target_request_id: self.request_id,
                completed_bytes: 0,
            })
    }

    /// Memory command stop point (checked before every chunk)
    ///
    /// `Some(cancelled)` with bytes done once a cancel was told it stops
    /// Never marks the command past (next chunk checks again)
    pub fn stop_point(&self, completed_bytes: u64) -> Option<WorkerReply> {
        let (_, control) = self.watched?;
        control
            .stopping(self.request_id)
            .then_some(WorkerReply::Cancelled {
                target_request_id: self.request_id,
                completed_bytes,
            })
    }

    /// A cancel asked this flash to stop (test hold, safe point not taken)
    #[cfg(feature = "test-support")]
    pub fn cancel_asked(&self) -> bool {
        self.watched.is_some_and(|(_, control)| {
            control.lock().is_some_and(|target| {
                target.request_id == self.request_id && target.point == SafePoint::Stopping
            })
        })
    }

    /// Call `run` as flash `request_id` cancelled before its safe point
    ///
    /// Generation 0, cancel answered `will_stop: true`, progress to `output`
    /// For adapter tests that its flash checks the safe point
    #[cfg(feature = "test-support")]
    pub fn cancelled_flash<R>(
        request_id: u64,
        output: impl Write + Send + 'static,
        run: impl FnOnce(&Running<'_>) -> R,
    ) -> R {
        let link = Link::new(output);
        let control = Control::default();
        *control.lock() = Some(Target {
            generation: 0,
            request_id,
            point: SafePoint::Stopping,
        });
        run(&Running {
            watched: Some((&link, &control)),
            in_flight: None,
            generation: 0,
            request_id,
        })
    }
}

/// Probe open time (whole select and open)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenTime {
    pub total: Duration,
}

/// `TIMING worker` line for one command
///
/// Worker time split into probe library time and rest
/// Both parts read unmeasured without probe time
/// Probe library scopes read unmeasured when adapter does not count them
/// Command that opened the probe adds open time
/// Command that raised probe library warnings ends with their tail
#[allow(clippy::too_many_arguments)]
pub fn timing_line(
    at_unix_ms: u128,
    request_id: u64,
    engine: &str,
    elapsed: Duration,
    probe: Option<Duration>,
    probe_scopes: Option<u64>,
    open: Option<OpenTime>,
    warn_tail: Option<&str>,
) -> String {
    let (probe_us, overhead_us) = probe.map_or_else(
        || ("unmeasured".to_owned(), "unmeasured".to_owned()),
        |probe| {
            (
                probe.as_micros().to_string(),
                elapsed.saturating_sub(probe).as_micros().to_string(),
            )
        },
    );
    let probe_scopes = probe_scopes.map_or_else(|| "unmeasured".to_owned(), |n| n.to_string());
    let open = open.map_or_else(String::new, |open| {
        format!(" open_us={}", open.total.as_micros())
    });
    format!(
        "TIMING worker at_unix_ms={at_unix_ms} request_id={request_id} engine={engine} \
         elapsed_us={} probe_us={probe_us} overhead_us={overhead_us} \
         probe_scopes={probe_scopes}{open}{}",
        elapsed.as_micros(),
        warn_tail.unwrap_or_default()
    )
}

/// Write one worker stderr line, ignoring failure
///
/// opi-hub reads that pipe and may be gone (eprintln! then panics)
/// eprintln! not raw write (so libtest captures it in unit tests)
pub fn stderr_line(line: &str) {
    let _ = opi_crash::expected(|| eprintln!("{line}"));
}

pub fn run(adapter: &mut impl WorkerAdapter) -> Result<(), Box<dyn std::error::Error>> {
    run_until(adapter, |code| {
        stderr_line("worker stopped: hub gone");
        std::process::exit(code)
    })
}

/// [`run`] with adapter `exit` for command past deadline, opi-hub gone
///
/// `exit` must end the process
#[cfg(feature = "test-support")]
pub fn run_with_exit(
    adapter: &mut impl WorkerAdapter,
    exit: impl FnOnce(i32) + Send + 'static,
) -> Result<(), Box<dyn std::error::Error>> {
    run_until(adapter, exit)
}

fn run_until(
    adapter: &mut impl WorkerAdapter,
    exit: impl FnOnce(i32) + Send + 'static,
) -> Result<(), Box<dyn std::error::Error>> {
    let in_flight = Arc::new(InFlight::default());
    let link = Arc::new(Link::new(io::stdout()));
    let control = Arc::new(Control::new(adapter.stops_between_chunks()));
    let (commands, _reader) = read_commands(
        io::stdin(),
        Arc::clone(&in_flight),
        Arc::clone(&link),
        Arc::clone(&control),
        exit,
    );
    serve(adapter, &commands, &in_flight, &link, &control)
}

/// Worker stdout
///
/// Command loop, progress and stdin thread cancel answers share it
/// (whole line under one lock, so lines never interleave)
struct Link(Mutex<Box<dyn Write + Send>>);

impl std::fmt::Debug for Link {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Link").finish_non_exhaustive()
    }
}

impl Link {
    fn new(output: impl Write + Send + 'static) -> Self {
        Self(Mutex::new(Box::new(output)))
    }

    fn reply(&self, reply: &ReplyEnvelope) -> io::Result<()> {
        let line = serde_json::to_string(reply).map_err(io::Error::other)?;
        self.line(&line)
    }

    fn line(&self, line: &str) -> io::Result<()> {
        let mut output = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        output.write_all(format!("{line}\n").as_bytes())?;
        output.flush()
    }
}

// Cancellable flash command position
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SafePoint {
    Before,
    // Cancel answered will_stop true (command stops at safe point)
    Stopping,
    Past,
}

#[derive(Clone, Copy, Debug)]
struct Target {
    generation: u64,
    request_id: u64,
    point: SafePoint,
}

/// Command a cancel can reach (flash, memory command with stop points)
///
/// Stdin thread records it and answers cancels for it
/// Flash passes safe point, command loop settles it (one lock)
/// So a flash told it will stop always ends cancelled, else never
/// A memory command that ends before its next stop point keeps its reply
/// Second field: memory commands have stop points
#[derive(Debug, Default)]
struct Control(Mutex<Option<Target>>, bool);

impl Control {
    fn new(stops_between_chunks: bool) -> Self {
        Self(Mutex::default(), stops_between_chunks)
    }

    // Command a cancel reaches (others answer will_stop false)
    fn watches(&self, command: &WorkerCommand) -> bool {
        command.is_flash() || (self.1 && command.stops_on_cancel())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Target>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // Watch a command just read at our version (hub sends one at a time)
    // Keep a stopping target (so its cancelled reply is never lost)
    fn watch(&self, generation: u64, request_id: u64) {
        let mut target = self.lock();
        if target.is_some_and(|held| held.point == SafePoint::Stopping) {
            return;
        }
        *target = Some(Target {
            generation,
            request_id,
            point: SafePoint::Before,
        });
    }

    // Decide and write cancel answer under lock (before final reply)
    // Repeat cancel gets same answer, any other target will_stop false
    fn cancel(
        &self,
        link: &Link,
        cancel: EnvelopeHeader,
        target_request_id: u64,
    ) -> io::Result<()> {
        let mut target = self.lock();
        let will_stop = match target.as_mut() {
            Some(target)
                if target.generation == cancel.generation
                    && target.request_id == target_request_id
                    && target.point != SafePoint::Past =>
            {
                target.point = SafePoint::Stopping;
                true
            }
            _ => false,
        };
        link.reply(&ReplyEnvelope {
            version: WORKER_IPC_VERSION,
            generation: cancel.generation,
            request_id: cancel.request_id,
            body: WorkerReply::CancelAck {
                target_request_id,
                will_stop,
            },
        })
    }

    // True when command must stop here (else mark it past safe point)
    fn pass(&self, request_id: u64) -> bool {
        match self.lock().as_mut() {
            Some(target) if target.request_id == request_id => {
                if target.point == SafePoint::Stopping {
                    return true;
                }
                target.point = SafePoint::Past;
                false
            }
            _ => false,
        }
    }

    // Memory command must stop at this stop point (never marks it past)
    fn stopping(&self, request_id: u64) -> bool {
        self.lock().is_some_and(|target| {
            target.request_id == request_id && target.point == SafePoint::Stopping
        })
    }

    // Settle done command (true when a cancel was told it would stop)
    fn settle(&self, request_id: u64) -> bool {
        self.lock()
            .take_if(|target| target.request_id == request_id)
            .is_some_and(|target| target.point == SafePoint::Stopping)
    }
}

// Command loop state as stdin thread sees it once opi-hub gone
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    // Run until class deadline (live hub enforces it except for flash)
    Busy(Instant),
    // Run flash until flash_idle without forward progress (as live hub)
    Flashing(IdleClock),
    Done,
}

impl Phase {
    // Running command overrun time (none while no command runs)
    fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Busy(deadline) => Some(*deadline),
            Self::Flashing(clock) => Some(clock.deadline()),
            Self::Idle | Self::Done => None,
        }
    }
}

// Refusal of a flash with no step and no override to time it by
fn no_flash_step() -> WorkerReply {
    WorkerReply::Error {
        code: WorkerErrorCode::UnsupportedOperation,
        message: "no flash step reported; flash refused".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}

#[derive(Debug)]
struct InFlight {
    deadlines: CommandDeadlines,
    // Flash steps reported at attach (flash idle base)
    flash_steps: Mutex<FlashSteps>,
    phase: Mutex<Phase>,
    changed: Condvar,
}

impl Default for InFlight {
    fn default() -> Self {
        Self::new(CommandDeadlines::FROZEN)
    }
}

impl InFlight {
    fn new(deadlines: CommandDeadlines) -> Self {
        Self {
            deadlines,
            flash_steps: Mutex::new(FlashSteps::default()),
            phase: Mutex::new(Phase::Idle),
            changed: Condvar::new(),
        }
    }

    fn set(&self, phase: Phase) {
        *self.phase.lock().unwrap_or_else(PoisonError::into_inner) = phase;
        self.changed.notify_all();
    }

    // Keep flash steps of an attach reply (a detach clears them)
    fn record(&self, reply: &WorkerReply) {
        let steps = if let WorkerReply::Attached {
            flash_step_ms,
            chip_erase_step_ms,
            ..
        } = reply
        {
            FlashSteps::new(*flash_step_ms, *chip_erase_step_ms)
        } else if matches!(reply, WorkerReply::Detached { .. }) {
            FlashSteps::default()
        } else {
            return;
        };
        *self
            .flash_steps
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = steps;
    }

    // Start command clock (flash idle clock, else class deadline)
    //   return: false for a flash with no step and no override (no clock)
    #[must_use]
    fn start(&self, command: &WorkerCommand, taken: Instant) -> bool {
        let phase = if command.is_flash() {
            let step = self
                .flash_steps
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .of(command);
            let Some(idle) = self.deadlines.flash_idle_for(step) else {
                return false;
            };
            Phase::Flashing(IdleClock::new(taken, idle))
        } else {
            // Its class deadline from the shared table (memory class for a read)
            Phase::Busy(taken + self.deadlines.for_command(command))
        };
        self.set(phase);
        true
    }

    // Record flash progress (forward progress moves the idle deadline)
    fn progress(&self, stage: FlashStage, bytes_done: u64, now: Instant) {
        let mut phase = self.phase.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *phase {
            Phase::Flashing(clock) => {
                clock.report(stage, bytes_done, now);
            }
            Phase::Idle | Phase::Busy(_) | Phase::Done => {}
        }
    }

    // Wait while a command runs inside its deadline
    // True at loop end, false once none runs in time (idle or overran)
    fn wait_command(&self) -> bool {
        let mut phase = self.phase.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if *phase == Phase::Done {
                return true;
            }
            let Some(deadline) = phase.deadline() else {
                return false;
            };
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            phase = self
                .changed
                .wait_timeout(phase, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    // Wait for loop end up to bound (false when it does not come)
    fn done_within(&self, bound: Duration) -> bool {
        let phase = self.phase.lock().unwrap_or_else(PoisonError::into_inner);
        let (phase, _) = self
            .changed
            .wait_timeout_while(phase, bound, |phase| *phase != Phase::Done)
            .unwrap_or_else(PoisonError::into_inner);
        *phase == Phase::Done
    }
}

// Set phase on drop (so every exit from command or loop leaves it right)
struct SetOnDrop<'a>(&'a InFlight, Phase);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.set(self.1);
    }
}

// Read opi-hub lines on own thread (so a busy worker sees opi-hub go)
// End of input ends command loop once idle (loop releases probe)
// Exit only past release bound after the deadline or idle
fn read_commands(
    input: impl Read + Send + 'static,
    in_flight: Arc<InFlight>,
    link: Arc<Link>,
    control: Arc<Control>,
    exit: impl FnOnce(i32) + Send + 'static,
) -> (Receiver<io::Result<String>>, JoinHandle<()>) {
    let (sender, commands) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut input = BufReader::new(input);
        loop {
            let mut bytes = Vec::new();
            let read = input
                .by_ref()
                .take(IPC_LINE_READ_LIMIT)
                .read_until(b'\n', &mut bytes);
            let received = match read {
                Ok(0) => break,
                Ok(_) => ipc_line(bytes)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
                Err(error) => Err(error),
            };
            if let Ok(text) = &received
                && control_line(text, &link, &control)
            {
                continue;
            }
            let failed = received.is_err();
            if sender.send(received).is_err() {
                return;
            }
            // Stop at a read error (line too long or not UTF-8)
            if failed {
                break;
            }
        }
        drop(sender);
        // Command in its deadline runs on, then the release gets the bound
        // A queued command not yet started reads idle and gets the bound
        // The bound is the memory deadline, so a read in flight can end
        let bound = in_flight.deadlines.release_bound();
        if !in_flight.wait_command() && !in_flight.done_within(bound) {
            exit(HUB_GONE_EXIT_CODE);
        }
    });
    (commands, reader)
}

// Final reply (cancelled when a cancel was told it would stop, or body)
// Cancelled even if it failed before safe point (did nothing either way)
// Settle reply, then test hook of a flash past its safe point
fn settle_reply(
    adapter: &mut impl WorkerAdapter,
    control: &Control,
    request_id: u64,
    flash: bool,
    body: WorkerReply,
) -> WorkerReply {
    let body = if flash {
        settled(control, request_id, body)
    } else {
        control.settle(request_id);
        body
    };
    #[cfg(feature = "test-support")]
    if flash && !matches!(body, WorkerReply::Cancelled { .. }) {
        adapter.after_settle(request_id);
    }
    #[cfg(not(feature = "test-support"))]
    let _ = (adapter, flash);
    body
}

fn settled(control: &Control, request_id: u64, body: WorkerReply) -> WorkerReply {
    if control.settle(request_id) {
        WorkerReply::Cancelled {
            target_request_id: request_id,
            completed_bytes: 0,
        }
    } else {
        body
    }
}

// Stdin thread line check (true when cancel at our version answered now)
// Record command a cancel reaches at our version
// Pass all other lines to serve unchanged (serve does every check)
// (includes cancels at other versions and lines that do not parse)
fn control_line(line: &str, output: &Link, control: &Control) -> bool {
    let Ok(envelope) = serde_json::from_str::<CommandEnvelope>(line) else {
        return false;
    };
    if envelope.version != WORKER_IPC_VERSION {
        return false;
    }
    match envelope.body {
        WorkerCommand::Cancel { target_request_id } => {
            let cancel = EnvelopeHeader {
                version: envelope.version,
                generation: envelope.generation,
                request_id: envelope.request_id,
            };
            if let Err(error) = control.cancel(output, cancel, target_request_id) {
                stderr_line(&format!("cancel answer not written: {error}"));
            }
            true
        }
        command => {
            if control.watches(&command) {
                control.watch(envelope.generation, envelope.request_id);
            }
            false
        }
    }
}

fn serve(
    adapter: &mut impl WorkerAdapter,
    commands: &Receiver<io::Result<String>>,
    in_flight: &InFlight,
    output: &Link,
    control: &Control,
) -> Result<(), Box<dyn std::error::Error>> {
    let _done = SetOnDrop(in_flight, Phase::Done);
    let mut released = false;
    let served = serve_lines(adapter, commands, in_flight, output, control, &mut released);
    // Hub input ended or failed without Shutdown (never exit holding probe)
    if !released {
        adapter.release();
    }
    served
}

// Command loop (released set once Shutdown released the probe)
fn serve_lines(
    adapter: &mut impl WorkerAdapter,
    commands: &Receiver<io::Result<String>>,
    in_flight: &InFlight,
    output: &Link,
    control: &Control,
    released: &mut bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let timing = opi_protocol::timing_enabled();
    for line in commands {
        let taken = Instant::now();
        let line = line?;
        let header: EnvelopeHeader = serde_json::from_str(&line)?;
        if header.version != WORKER_IPC_VERSION {
            stderr_line(&format!(
                "worker IPC version {WORKER_IPC_VERSION}; a command came at version {}",
                header.version
            ));
            output.reply(&version_refusal(header))?;
            continue;
        }
        let envelope: CommandEnvelope = serde_json::from_str(&line)?;
        // Refused flash skips adapter, still settled as any answer
        let refused = (!in_flight.start(&envelope.body, taken)).then(no_flash_step);
        let _idle = SetOnDrop(in_flight, Phase::Idle);
        let stop = matches!(envelope.body, WorkerCommand::Shutdown);
        let started = std::time::Instant::now();
        // Runtime answers these itself (no probe library time)
        let probed = !matches!(
            envelope.body,
            WorkerCommand::Hello { .. } | WorkerCommand::Shutdown | WorkerCommand::Cancel { .. }
        );
        #[cfg(feature = "test-support")]
        let instead = match refused {
            Some(reply) => Some(reply),
            None => match intercept(adapter, header, &envelope.body) {
                None => None,
                Some(Answer::Raw(lines)) => {
                    control.settle(envelope.request_id);
                    write_lines(output, &lines)?;
                    continue;
                }
                Some(Answer::RawThen(lines, reply)) => {
                    write_lines(output, &lines)?;
                    Some(reply)
                }
            },
        };
        #[cfg(not(feature = "test-support"))]
        let instead = refused;
        let flash = envelope.body.is_flash();
        let body = if let Some(reply) = instead {
            reply
        } else {
            match envelope.body {
                WorkerCommand::Hello { .. } => adapter.hello(),
                WorkerCommand::Shutdown => {
                    adapter.release();
                    *released = true;
                    WorkerReply::Shutdown
                }
                // Stdin thread answers cancels at our version (this one stops nothing)
                WorkerCommand::Cancel { target_request_id } => WorkerReply::CancelAck {
                    target_request_id,
                    will_stop: false,
                },
                command => {
                    let running = Running {
                        watched: control.watches(&command).then_some((output, control)),
                        in_flight: command.is_flash().then_some(in_flight),
                        generation: envelope.generation,
                        request_id: envelope.request_id,
                    };
                    adapter.execute_running(command, &running)
                }
            }
        };
        let body = settle_reply(adapter, control, envelope.request_id, flash, body);
        in_flight.record(&body);
        if timing {
            let elapsed = started.elapsed();
            let (probe, scopes) = if probed {
                (adapter.take_probe_time(), adapter.take_probe_scopes())
            } else {
                (Some(Duration::ZERO), Some(0))
            };
            // Take after every command, so neither shows on a later line
            let open = adapter.take_open_time();
            let warns = adapter.take_warn_tail();
            stderr_line(&timing_line(
                opi_protocol::timing_clock_ms(),
                envelope.request_id,
                adapter.engine().0,
                elapsed,
                probe,
                scopes,
                open,
                warns.as_deref(),
            ));
        }
        let reply = ReplyEnvelope {
            version: WORKER_IPC_VERSION,
            generation: envelope.generation,
            request_id: envelope.request_id,
            body,
        };
        output.reply(&reply)?;
        if stop {
            break;
        }
    }
    Ok(())
}

// Runtime answers Shutdown and Cancel, test adapter sees the rest
#[cfg(feature = "test-support")]
fn intercept(
    adapter: &mut impl WorkerAdapter,
    header: EnvelopeHeader,
    command: &WorkerCommand,
) -> Option<Answer> {
    match command {
        WorkerCommand::Shutdown | WorkerCommand::Cancel { .. } => None,
        command => adapter.intercept(header, command),
    }
}

#[cfg(feature = "test-support")]
fn write_lines(link: &Link, lines: &[String]) -> io::Result<()> {
    lines.iter().try_for_each(|line| link.line(line))
}

/// Answer to a command at another IPC version
///
/// Error at our version echoing its generation and request id
/// opi-hub stops on the version mismatch
pub fn version_refusal(header: EnvelopeHeader) -> ReplyEnvelope {
    ReplyEnvelope {
        version: WORKER_IPC_VERSION,
        generation: header.generation,
        request_id: header.request_id,
        body: WorkerReply::Error {
            code: WorkerErrorCode::UnsupportedOperation,
            message: format!(
                "worker IPC version {WORKER_IPC_VERSION}; the command was version {}",
                header.version
            ),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        },
    }
}

#[cfg(test)]
mod tests;
