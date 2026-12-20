//! Worker IPC forwarder with seeded reply delays and freezes
//!
//! Test support only, never shipped: slow or frozen probe for soak hub
//! Exits with the worker code or 128 plus signal number
//! Exit 1 when the worker never starts or is killed at reap bound
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{ExitCode, ExitStatus};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use opi_protocol::{
    CommandDeadlines, CommandEnvelope, DISCOVER_FLAG, PROBE_SELECTOR_FLAG, ReplyEnvelope,
    SKIP_SELECTOR_FLAG, WorkerCommand, WorkerReply,
};
use opi_spawn::{Ended, WorkerProcess, WorkerProgram, discover_probes};

/// Hold on every delayed command reply
const DELAY: Duration = Duration::from_millis(300);
/// Freezes in order (one forwarder applies those not yet logged)
const FREEZES: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(30)];
/// Fewest command replies before a freeze (from the arm point if armed)
const FREEZE_AFTER_MIN: u64 = 20;
/// Spread of the seeded freeze index past the fewest
const FREEZE_SPAN: u64 = 40;
/// Bound on the inner discovery (under the hub discovery deadline of 5 s)
const DISCOVERY_BOUND: Duration = Duration::from_secs(4);
/// Wait for the worker to exit after its output ends
const REAP_BOUND: Duration = Duration::from_secs(2);

#[derive(Debug, Default)]
struct Options {
    seed: u64,
    delay_every: u32,
    freezes: bool,
    fault_log: Option<PathBuf>,
    hold_file: Option<PathBuf>,
    arm_file: Option<PathBuf>,
    // opi-hub arguments passed on
    rest: Vec<String>,
}

fn main() -> ExitCode {
    let options = match parse(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("forwarder: {error}");
            return ExitCode::from(2);
        }
    };
    if options.rest.iter().any(|arg| arg == DISCOVER_FLAG) {
        return discover(&options.rest);
    }
    forward(&options)
}

// Own flags out, every other argument kept in order
fn parse(args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut options = Options::default();
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--seed" => options.seed = number(&arg, &value()?)?,
            "--delay-every" => options.delay_every = number(&arg, &value()?)?,
            "--freezes" => options.freezes = true,
            "--fault-log" => options.fault_log = Some(value()?.into()),
            "--hold-file" => options.hold_file = Some(value()?.into()),
            "--arm-file" => options.arm_file = Some(value()?.into()),
            _ => options.rest.push(arg),
        }
    }
    Ok(options)
}

fn number<T: std::str::FromStr>(flag: &str, text: &str) -> Result<T, String> {
    text.parse()
        .map_err(|_| format!("{flag} takes a number, not {text}"))
}

// Production worker with the selector the hub passed
fn program(rest: &[String]) -> io::Result<WorkerProgram> {
    let production = WorkerProgram::production()?;
    Ok(match value_of(rest, PROBE_SELECTOR_FLAG) {
        Some(selector) => production.with_probe_selector(selector),
        None => production,
    })
}

fn value_of<'a>(rest: &'a [String], flag: &str) -> Option<&'a str> {
    let at = rest.iter().position(|arg| arg == flag)?;
    rest.get(at + 1).map(String::as_str)
}

// One discovery through the production worker, its output passed on
fn discover(rest: &[String]) -> ExitCode {
    let held: Vec<String> = rest
        .windows(2)
        .filter(|pair| pair[0] == SKIP_SELECTOR_FLAG)
        .map(|pair| pair[1].clone())
        .collect();
    let completed =
        program(rest).and_then(|worker| discover_probes(&worker, &held, DISCOVERY_BOUND));
    match completed {
        Ok(completed) => {
            let _ = io::stdout().write_all(&completed.stdout);
            let _ = io::stderr().write_all(&completed.stderr);
            code_of(completed.status_code.unwrap_or(1))
        }
        Err(error) => {
            eprintln!("forwarder: discovery did not run: {error}");
            ExitCode::from(1)
        }
    }
}

fn forward(options: &Options) -> ExitCode {
    let sink = |_: u32, line: &str| {
        eprintln!("{line}");
        Ok(())
    };
    let started =
        program(&options.rest).and_then(|worker| WorkerProcess::start_with_stderr(&worker, sink));
    let (worker, output) = match started {
        Ok(started) => started,
        Err(error) => {
            eprintln!("forwarder: worker did not start: {error}");
            return ExitCode::from(1);
        }
    };
    if let Some(path) = &options.hold_file
        && let Err(error) = append(path, &worker.id().to_string())
    {
        eprintln!("forwarder: hold file not written: {error}");
    }
    let worker = Arc::new(Mutex::new(worker));
    let sent = Sent::default();
    to_worker(Arc::clone(&worker), Arc::clone(&sent));
    let (lines, queue) = mpsc::channel::<Vec<u8>>();
    let mut faults = Faults::new(options);
    let writer = thread::spawn(move || to_hub(&queue, &mut faults, &sent));
    let mut output = BufReader::new(output);
    loop {
        let mut line = Vec::new();
        match output.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if lines.send(line).is_err() {
                    break;
                }
            }
        }
    }
    // Write every held line before exit
    drop(lines);
    let _ = writer.join();
    let ended = worker
        .lock()
        .map_err(|_| io::Error::other("worker lock poisoned"))
        .and_then(|mut worker| {
            let ended = worker.reap_by(Instant::now() + REAP_BOUND)?;
            Ok((ended, worker.exit_status()?))
        });
    match ended {
        Ok((Ended::Exited, Some(status))) => worker_exit(status),
        Ok((Ended::Exited, None) | (Ended::Killed, _)) | Err(_) => ExitCode::from(1),
    }
}

// Forwarder exit code for the worker exit status
fn worker_exit(status: ExitStatus) -> ExitCode {
    if let Some(code) = status.code() {
        if code != 0 {
            eprintln!("forwarder: worker exited with code {code}");
        }
        return code_of(code);
    }
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        eprintln!("forwarder: worker ended by signal {signal}");
        return code_of(128 + signal);
    }
    ExitCode::from(1)
}

// Exit code as is when it fits a byte, else 1
fn code_of(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

// Commands sent and not yet answered, by request id
type Sent = Arc<Mutex<HashMap<u64, SentCommand>>>;

#[derive(Debug)]
struct SentCommand {
    name: String,
    // Runs under the core deadline
    core: bool,
    // False for Shutdown and Cancel (no timed hub exchange)
    holdable: bool,
}

// Command name as the opi-hub TIMING line writes it (variant only)
fn command_name(command: &WorkerCommand) -> String {
    command.name().to_owned()
}

// Pass opi-hub lines to the worker at once
// Hub gone with no Shutdown exits 1, the worker sees stdin end
fn to_worker(worker: Arc<Mutex<WorkerProcess>>, sent_commands: Sent) {
    thread::spawn(move || {
        let mut input = io::stdin().lock();
        let mut shutdown = false;
        loop {
            let mut line = Vec::new();
            match input.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            if let Ok(envelope) = serde_json::from_slice::<CommandEnvelope>(&line) {
                shutdown |= matches!(envelope.body, WorkerCommand::Shutdown);
                // An extended halt is not core (its own timeout counts)
                let deadlines = CommandDeadlines::FROZEN;
                let command = SentCommand {
                    name: command_name(&envelope.body),
                    core: deadlines.for_command(&envelope.body) == deadlines.core,
                    holdable: !matches!(
                        envelope.body,
                        WorkerCommand::Shutdown | WorkerCommand::Cancel { .. }
                    ),
                };
                if let Ok(mut sent) = sent_commands.lock() {
                    sent.insert(envelope.request_id, command);
                }
            }
            let sent = worker
                .lock()
                .map_err(|_| io::Error::other("worker lock poisoned"))
                .and_then(|mut worker| worker.send(&line));
            if sent.is_err() {
                break;
            }
        }
        if !shutdown {
            std::process::exit(1);
        }
    });
}

#[derive(Debug)]
struct Faults {
    delay_every: u32,
    // Command reply index and hold, in order
    freezes: Vec<(u64, Duration)>,
    log: Option<PathBuf>,
    // Arm file not yet seen (no freeze applies while it is absent)
    arm: Option<PathBuf>,
    // Command replies before the arm point (freeze indexes count past it)
    armed_after: u64,
}

impl Faults {
    fn new(options: &Options) -> Self {
        let applied = options.fault_log.as_deref().map_or(0, logged_freezes);
        let freezes = if options.freezes {
            let mut draw = SplitMix(options.seed.wrapping_add(applied as u64));
            let mut at = 0;
            FREEZES
                .iter()
                .skip(applied)
                .map(|&hold| {
                    at += FREEZE_AFTER_MIN + draw.next() % FREEZE_SPAN;
                    (at, hold)
                })
                .collect()
        } else {
            Vec::new()
        };
        Self {
            delay_every: options.delay_every,
            freezes,
            log: options.fault_log.clone(),
            // A file already there arms from the start, as with no flag
            arm: options.arm_file.clone().filter(|path| !path.exists()),
            armed_after: 0,
        }
    }

    // Hold for this command reply (freeze first, then the delay rule)
    fn hold(&mut self, index: u64, command: &SentCommand) -> Option<(&'static str, Duration)> {
        // Unarmed: check arm file per reply, no wait (that reply is first armed)
        if let Some(path) = &self.arm
            && path.exists()
        {
            self.arm = None;
            self.armed_after = index - 1;
        }
        // Never hold Shutdown or Cancel (counted, may arm)
        if !command.holdable {
            return None;
        }
        let core = command.core;
        // Freeze the first core reply at or past the freeze index
        if let Some(&(at, hold)) = self.freezes.first()
            && self.arm.is_none()
            && core
            && at <= index - self.armed_after
        {
            self.freezes.remove(0);
            return Some(("freeze", hold));
        }
        let every = u64::from(self.delay_every);
        (every > 0 && index.is_multiple_of(every)).then_some(("delay", DELAY))
    }
}

// Worker lines to the hub in order, command replies held by the faults
fn to_hub(queue: &mpsc::Receiver<Vec<u8>>, faults: &mut Faults, sent: &Sent) {
    let mut stdout = io::stdout().lock();
    let mut index = 0;
    for line in queue {
        if let Some(request_id) = command_reply_id(&line) {
            index += 1;
            let command = sent
                .lock()
                .ok()
                .and_then(|mut sent| sent.remove(&request_id))
                .unwrap_or_else(|| SentCommand {
                    name: "unknown".to_owned(),
                    core: false,
                    holdable: true,
                });
            if let Some((kind, hold)) = faults.hold(index, &command) {
                // Log request id so the runner joins hold to opi-hub line
                if let Some(path) = &faults.log {
                    let _ = append(
                        path,
                        &format!(
                            "{index} {kind} {} {request_id} {}",
                            hold.as_millis(),
                            command.name
                        ),
                    );
                }
                thread::sleep(hold);
            }
        }
        if stdout
            .write_all(&line)
            .and_then(|()| stdout.flush())
            .is_err()
        {
            return;
        }
    }
}

// Ready answers Hello, so only later replies count
// Request id of a command reply (none for Ready or a line not parsed)
fn command_reply_id(line: &[u8]) -> Option<u64> {
    serde_json::from_slice::<ReplyEnvelope>(line)
        .ok()
        .filter(|envelope| !matches!(envelope.body, WorkerReply::Ready { .. }))
        .map(|envelope| envelope.request_id)
}

fn logged_freezes(path: &Path) -> usize {
    std::fs::read_to_string(path).map_or(0, |log| {
        log.lines()
            .filter(|line| line.split_whitespace().nth(1) == Some("freeze"))
            .count()
    })
}

fn append(path: &Path, line: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{line}")
}

// Seeded draws (same seed gives the same freeze indexes)
#[derive(Debug)]
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}
