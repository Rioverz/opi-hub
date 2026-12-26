//! Child process creation (only here, fixed shape per executable)
//! No generic command builder (new child kind = new capability)

use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use opi_protocol::{
    DISCOVER_FLAG, PROBE_SELECTOR_FLAG, SKIP_SELECTOR_FLAG, TARGET_FAMILIES_ENV,
    TARGET_VOLTAGE_FLAG,
};

#[cfg(any(test, feature = "test-support"))]
mod scripted;
#[cfg(feature = "test-support")]
pub use scripted::{ipc_forwarder, scripted_worker};
#[cfg(feature = "test-support")]
mod hub_run;
#[cfg(feature = "test-support")]
mod rerun;
#[cfg(all(unix, feature = "test-support"))]
pub use hub_run::signal_pid;
#[cfg(feature = "test-support")]
pub use hub_run::{
    LaunchedHub, RunningHub, first_exit, launch_hub, run_hub, run_hub_with, start_hub,
};
#[cfg(feature = "test-support")]
pub use rerun::{
    RERUN_BOUND, WATCH_BOUND, exit_at_stdin_end, exit_with_parent, rerun_scratch, rerun_watched,
    wait_rerun,
};

const PRODUCTION_WORKER: &str = if cfg!(windows) {
    "opi-probe-rs-worker.exe"
} else {
    "opi-probe-rs-worker"
};
// Child exit poll (std has no timed child wait, unsafe is forbidden)
// Deadline or bound decides outcome, not this interval
const EXIT_POLL: Duration = Duration::from_millis(10);
// Reap wait after kill (bounds supervisor restart, not start budget)
// Only a child stuck in a kernel call (Linux USB) outlives a kill
const REAP_BOUND: Duration = Duration::from_secs(2);
// Stderr drain EOF wait (last lines first, grandchild may hold pipe)
const DRAIN_BOUND: Duration = Duration::from_secs(1);
/// Killed worker wait (reap 2 s plus stderr drain 1 s, not measured)
///
/// Protects opi-hub from a worker that ignores the kill
/// Equal to `opi_protocol::WORKER_KILL_BOUND` (opi-hub test pins it)
pub const KILL_BOUND: Duration = REAP_BOUND.saturating_add(DRAIN_BOUND);

/// Scheduling class a worker spawn asks for
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerPriority {
    /// Windows above normal class
    AboveNormal,
    /// No class asked for (the OS default)
    Normal,
}

impl WorkerPriority {
    /// Word for the hub timing line field
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AboveNormal => "above-normal",
            Self::Normal => "normal",
        }
    }
}

/// Class each session worker spawn asks for
///
/// Above normal on Windows (probe calls keep pace on a busy PC)
/// Normal on Unix (raising a class there needs privilege)
pub const SESSION_WORKER_PRIORITY: WorkerPriority = if cfg!(windows) {
    WorkerPriority::AboveNormal
} else {
    WorkerPriority::Normal
};

/// Longest forwarded worker stderr line (rest of line dropped)
///
/// Bounds memory when a worker never writes a newline
pub const WORKER_LINE_MAX_BYTES: usize = 2048;

/// Exit status and captured output of one-shot child process
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedProcess {
    pub status_code: Option<i32>,
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Worker build identity the hub can read before a start
///
/// Path, size and modification time of the executable
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BuildKey {
    path: PathBuf,
    len: u64,
    modified: SystemTime,
}

/// Worker executable and start arguments the hub may use
///
/// Normal build gets only production worker beside running executable
/// No path constructor (no flag, env or config picks other program)
/// Test support feature adds [`WorkerProgram::scripted`] (dev only)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerProgram {
    executable: PathBuf,
    args: Vec<OsString>,
    environment: Vec<(OsString, OsString)>,
    // Entries of every start (session, discovery and voltage)
    every_start_environment: Vec<(OsString, OsString)>,
    // Names the session start does not inherit from the hub
    removed_environment: Vec<OsString>,
    // Names no start inherits from the hub
    every_start_removed: Vec<OsString>,
}

impl WorkerProgram {
    /// Production worker beside current executable
    pub fn production() -> io::Result<Self> {
        Ok(Self {
            executable: std::env::current_exe()?.with_file_name(PRODUCTION_WORKER),
            args: Vec::new(),
            environment: Vec::new(),
            every_start_environment: Vec::new(),
            removed_environment: Vec::new(),
            every_start_removed: Vec::new(),
        })
    }

    /// Key of the exe this program starts (path, size, modification time)
    pub fn build_key(&self) -> io::Result<BuildKey> {
        let metadata = std::fs::metadata(&self.executable)?;
        Ok(BuildKey {
            path: self.executable.clone(),
            len: metadata.len(),
            modified: metadata.modified()?,
        })
    }

    /// Same program, opening only probe with this selector
    #[must_use]
    pub fn with_probe_selector(&self, selector: &str) -> Self {
        let mut program = self.clone();
        program
            .args
            .extend([PROBE_SELECTOR_FLAG.into(), selector.into()]);
        program
    }

    /// Same program naming the accepted user families file
    ///
    /// None removes the name so a hub value never reaches the session worker
    #[must_use]
    pub fn with_target_families(&self, file: Option<&std::path::Path>) -> Self {
        let mut program = self.clone();
        match file {
            Some(file) => program
                .environment
                .push((TARGET_FAMILIES_ENV.into(), file.as_os_str().to_owned())),
            None => program.removed_environment.push(TARGET_FAMILIES_ENV.into()),
        }
        program
    }

    /// Same program with one entry set on every start
    #[must_use]
    pub fn with_every_start_entry(&self, name: &str, value: &std::path::Path) -> Self {
        let mut program = self.clone();
        program
            .every_start_environment
            .push((name.into(), value.as_os_str().to_owned()));
        program
    }

    /// Same program with one name removed on every start
    ///
    /// A hub-environment value never reaches any start of the worker
    #[must_use]
    pub fn without_every_start_entry(&self, name: &str) -> Self {
        let mut program = self.clone();
        program.every_start_removed.push(name.into());
        program
    }

    /// Scripted worker with given executable and arguments (test only)
    #[cfg(feature = "test-support")]
    pub fn scripted(executable: PathBuf, args: &[&str]) -> Self {
        Self {
            executable,
            args: args.iter().map(OsString::from).collect(),
            environment: Vec::new(),
            every_start_environment: Vec::new(),
            removed_environment: Vec::new(),
            every_start_removed: Vec::new(),
        }
    }

    /// Variable or removal of one name (test only)
    ///
    /// `Some(Some(value))` set, `Some(None)` removed, `None` untouched
    #[cfg(feature = "test-support")]
    pub fn environment_change(&self, name: &str) -> Option<Option<&std::ffi::OsStr>> {
        if let Some((_, value)) = self
            .environment
            .iter()
            .chain(&self.every_start_environment)
            .rev()
            .find(|(set, _)| set == name)
        {
            return Some(Some(value.as_os_str()));
        }
        self.removed_environment
            .iter()
            .chain(&self.every_start_removed)
            .any(|removed| removed == name)
            .then_some(None)
    }
}

/// Rerun one test of running test executable (test only)
///
/// Sets given environment variables and pipes every stream
/// Lets a test run a whole hub as own process and see how it ends
#[cfg(feature = "test-support")]
pub fn rerun_test(test: &str, environment: &[(&str, &std::ffi::OsStr)]) -> io::Result<Child> {
    Command::new(std::env::current_exe()?)
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env_remove(rerun::PARENT_VARIABLE)
        .envs(environment.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

/// Non-text value (lone UTF-16 surrogate on Windows, bad UTF-8 on Unix)
#[cfg(all(windows, feature = "test-support"))]
pub fn not_text() -> OsString {
    use std::os::windows::ffi::OsStringExt;
    OsString::from_wide(&[0xD800])
}

/// Non-text value (lone UTF-16 surrogate on Windows, bad UTF-8 on Unix)
#[cfg(all(unix, feature = "test-support"))]
pub fn not_text() -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(vec![0xff])
}

// Linux errno ESRCH, a stat read racing the reap of its process
#[cfg(any(test, feature = "test-support"))]
const NO_SUCH_PROCESS: i32 = 3;

// Text of a stat read, None when the process is gone (no file or reaped)
#[cfg(any(test, feature = "test-support"))]
fn stat_text(read: io::Result<String>) -> io::Result<Option<String>> {
    match read {
        Ok(stat) => Ok(Some(stat)),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(NO_SUCH_PROCESS) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Whether process has ended (test waits before worker pipe write)
///
/// Linux zombie counts as ended (no pipe end, opi-hub reaps on terminate)
/// Linux vanished or just reaped process reads as ended
/// Windows asks tasklist for pid as CSV (fields language independent)
#[cfg(feature = "test-support")]
pub fn process_gone(pid: u32) -> io::Result<bool> {
    if cfg!(windows) {
        let listed = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()?;
        if !listed.status.success() {
            return Err(io::Error::other(format!(
                "tasklist ended with {}",
                listed.status
            )));
        }
        let field = format!(",\"{pid}\",");
        return Ok(!String::from_utf8_lossy(&listed.stdout)
            .lines()
            .any(|line| line.contains(&field)));
    }
    Ok(
        stat_text(std::fs::read_to_string(format!("/proc/{pid}/stat")))?
            .is_none_or(|stat| stat_ended(&stat)),
    )
}

// Last line of start time query (output complete)
#[cfg(any(test, feature = "test-support"))]
const START_TIMES_END: &str = "end";

/// Start time of each process, None once it has ended (test only)
///
/// Opaque value: equal for one process, a reused pid reads another
/// One query for all pids: Linux reads /proc, Windows starts one PowerShell
/// Linux zombie (as in `process_gone`), vanished or reaped reads as ended
#[cfg(any(test, feature = "test-support"))]
pub fn process_start_times(pids: &[u32]) -> io::Result<Vec<Option<u64>>> {
    if pids.is_empty() {
        return Ok(Vec::new());
    }
    if cfg!(windows) {
        let ids = pids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        // FILETIME is a number (no localised date)
        // Exit code is set for any ended pid (not read)
        let script = format!(
            "Get-Process -Id {ids} -ErrorAction SilentlyContinue | ForEach-Object {{ \
             try {{ \"$($_.Id) $($_.StartTime.ToFileTimeUtc())\" }} catch {{}} }}; '{START_TIMES_END}'"
        );
        let listed = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()?;
        let text = String::from_utf8_lossy(&listed.stdout);
        if !text.lines().any(|line| line.trim() == START_TIMES_END) {
            return Err(io::Error::other(format!(
                "start time query ended with {} before its end line",
                listed.status
            )));
        }
        let read: std::collections::HashMap<u32, u64> = text
            .lines()
            .filter_map(|line| {
                let (pid, start) = line.trim().split_once(' ')?;
                Some((pid.parse().ok()?, start.parse().ok()?))
            })
            .collect();
        return Ok(pids.iter().map(|pid| read.get(pid).copied()).collect());
    }
    pids.iter()
        .map(|pid| {
            Ok(
                stat_text(std::fs::read_to_string(format!("/proc/{pid}/stat")))?
                    .and_then(|stat| stat_start_time(&stat)),
            )
        })
        .collect()
}

/// Parent pid from Linux proc stat, None when unreadable
#[cfg(feature = "test-support")]
pub fn parent_pid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat_field(&stat, PARENT_FIELD)?.parse().ok()
}

// Fields of a Linux stat line by proc(5) number
#[cfg(any(test, feature = "test-support"))]
const STATE_FIELD: usize = 3;
#[cfg(any(test, feature = "test-support"))]
const PARENT_FIELD: usize = 4;
#[cfg(test)]
const GROUP_FIELD: usize = 5;
#[cfg(any(test, feature = "test-support"))]
const START_TIME_FIELD: usize = 22;

// Text of a proc(5) field of a Linux stat line, None if missing
// Fields count from state after the last paren of the command name
#[cfg(any(test, feature = "test-support"))]
fn stat_field(stat: &str, field: usize) -> Option<&str> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(field - STATE_FIELD)
}

// Whether a Linux stat line is of an ended process (zombie or dead)
#[cfg(any(test, feature = "test-support"))]
fn stat_ended(stat: &str) -> bool {
    matches!(stat_field(stat, STATE_FIELD), Some("Z" | "X"))
}

// Start time in clock ticks, stat field 22, None once ended
#[cfg(any(test, feature = "test-support"))]
fn stat_start_time(stat: &str) -> Option<u64> {
    if stat_ended(stat) {
        return None;
    }
    stat_field(stat, START_TIME_FIELD)?.parse().ok()
}

/// Priority class of a live process as Windows names it (test only)
///
/// PowerShell reads it from outside the process (no unsafe call)
#[cfg(all(windows, any(test, feature = "test-support")))]
pub fn priority_class(pid: u32) -> io::Result<String> {
    let read = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!("(Get-Process -Id {pid}).PriorityClass"))
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    if !read.status.success() {
        return Err(io::Error::other(format!(
            "powershell ended with {}",
            read.status
        )));
    }
    Ok(String::from_utf8_lossy(&read.stdout).trim().to_owned())
}

/// Run worker discovery once and collect its output
///
/// Held probes passed as skip selectors (worker leaves them unopened)
/// Child past deadline killed, reaped ([`io::ErrorKind::TimedOut`])
pub fn discover_probes(
    worker: &WorkerProgram,
    held: &[String],
    deadline: Duration,
) -> io::Result<CompletedProcess> {
    discover_probes_until(worker, held, deadline, &AtomicBool::new(false))
}

/// Run worker discovery once, cut short by a stop flag
///
/// A set flag ends the child as its deadline does
pub fn discover_probes_until(
    worker: &WorkerProgram,
    held: &[String],
    deadline: Duration,
    stop: &AtomicBool,
) -> io::Result<CompletedProcess> {
    run_until(discover_command(worker, held), deadline, stop)
}

// Program arguments last (production program has none at discovery)
fn discover_command(worker: &WorkerProgram, held: &[String]) -> Command {
    let mut command = Command::new(&worker.executable);
    command.arg(DISCOVER_FLAG);
    for selector in held {
        command.arg(SKIP_SELECTOR_FLAG).arg(selector);
    }
    command.args(&worker.args);
    every_start(&mut command, worker);
    command
}

// Entries set and removed on every start of the worker
fn every_start(command: &mut Command, worker: &WorkerProgram) {
    for name in &worker.every_start_removed {
        command.env_remove(name);
    }
    command.envs(worker.every_start_environment.iter().cloned());
}

/// Run worker target voltage read of one probe once
///
/// Child past deadline killed, reaped ([`io::ErrorKind::TimedOut`])
pub fn read_target_voltage(
    worker: &WorkerProgram,
    selector: &str,
    deadline: Duration,
) -> io::Result<CompletedProcess> {
    run_until(
        voltage_command(worker, selector),
        deadline,
        &AtomicBool::new(false),
    )
}

// Flag, selector, then program arguments
fn voltage_command(worker: &WorkerProgram, selector: &str) -> Command {
    let mut command = Command::new(&worker.executable);
    command
        .arg(TARGET_VOLTAGE_FLAG)
        .arg(PROBE_SELECTOR_FLAG)
        .arg(selector);
    command.args(&worker.args);
    every_start(&mut command, worker);
    command
}

// Run with deadline (pipes drained on threads, never stall child)
#[cfg(any(test, feature = "test-support"))]
fn run_with_deadline(command: Command, deadline: Duration) -> io::Result<CompletedProcess> {
    run_until(command, deadline, &AtomicBool::new(false))
}

// Run with deadline, a set stop flag ends the child as the deadline does
fn run_until(
    mut command: Command,
    deadline: Duration,
    stop: &AtomicBool,
) -> io::Result<CompletedProcess> {
    let until = Instant::now() + deadline;
    let mut child = spawn_named(
        own_process_group(&mut command, WorkerPriority::Normal)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(reaped(
            &mut child,
            io::Error::other("discovery pipes were not created"),
        ));
    };
    let (sender, pipes) = mpsc::channel();
    drain(stdout, true, sender.clone());
    drain(stderr, false, sender);
    let (mut out, mut err) = (None, None);
    while out.is_none() || err.is_none() {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() || stop.load(Ordering::SeqCst) {
            return timed_out(&mut child, deadline);
        }
        let (is_stdout, read) = match pipes.recv_timeout(left.min(EXIT_POLL)) {
            Ok(message) => message,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return timed_out(&mut child, deadline),
        };
        let bytes = match read {
            Ok(bytes) => bytes,
            Err(error) => return Err(reaped(&mut child, error)),
        };
        if is_stdout {
            out = Some(bytes);
        } else {
            err = Some(bytes);
        }
    }
    // Both pipes closed (child may still run)
    let Some(status) = wait_or_stop(&mut child, until, Some(stop))? else {
        return timed_out(&mut child, deadline);
    };
    Ok(completed(
        status,
        out.unwrap_or_default(),
        err.unwrap_or_default(),
    ))
}

fn drain<R: Read + Send + 'static>(
    mut pipe: R,
    is_stdout: bool,
    sender: mpsc::Sender<(bool, io::Result<Vec<u8>>)>,
) {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = pipe.read_to_end(&mut bytes).map(|_| bytes);
        let _ = sender.send((is_stdout, read));
    });
}

// Child exit status (None if still running at until)
fn wait_until(child: &mut Child, until: Instant) -> io::Result<Option<ExitStatus>> {
    wait_or_stop(child, until, None)
}

// Child exit status (None if still running at until or at a stop)
fn wait_or_stop(
    child: &mut Child,
    until: Instant,
    stop: Option<&AtomicBool>,
) -> io::Result<Option<ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() || stop.is_some_and(|stop| stop.load(Ordering::SeqCst)) {
            return Ok(None);
        }
        thread::sleep(left.min(EXIT_POLL));
    }
}

fn timed_out(child: &mut Child, deadline: Duration) -> io::Result<CompletedProcess> {
    Err(reaped(
        child,
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "discovery child still running after {} ms; killed",
                deadline.as_millis()
            ),
        ),
    ))
}

// Kill and reap after error (keep error kind, add reap failure text)
fn reaped(child: &mut Child, error: io::Error) -> io::Error {
    match kill_and_reap(child) {
        Ok(()) => error,
        Err(reap) => io::Error::new(error.kind(), format!("{error}; {reap}")),
    }
}

// Kill, reap within REAP_BOUND (else Unix zombie, no thread started)
fn kill_and_reap(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_none() {
        child.kill()?;
    }
    if wait_until(child, Instant::now() + REAP_BOUND)?.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "child did not exit within {} ms of kill",
                REAP_BOUND.as_millis()
            ),
        ));
    }
    Ok(())
}

/// How a worker ended
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// Exited on its own in time
    Exited,
    /// Still running at the bound, so killed
    Killed,
}

/// Running worker with newline-delimited IPC on stdin and stdout
///
/// Stderr drained line by line into its start sink
#[derive(Debug)]
pub struct WorkerProcess {
    child: Child,
    stdin: ChildStdin,
    // Disconnected at stderr drain EOF
    drained: mpsc::Receiver<()>,
}

/// Worker stdout pipe read side
#[derive(Debug)]
pub struct WorkerOutput(ChildStdout);

impl Read for WorkerOutput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl WorkerProcess {
    /// Start supervised worker with piped IPC
    ///
    /// Each worker stderr line goes to this process stderr
    pub fn start(program: &WorkerProgram) -> io::Result<(Self, WorkerOutput)> {
        Self::start_with_stderr(program, |_, line| {
            eprintln!("{line}");
            Ok(())
        })
    }

    /// Start supervised worker with piped IPC and stderr sink
    ///
    /// Each stderr line goes with pid, cut at [`WORKER_LINE_MAX_BYTES`]
    /// Sink error ignored (drain reads on, worker never blocks on pipe)
    pub fn start_with_stderr(
        program: &WorkerProgram,
        sink: impl FnMut(u32, &str) -> io::Result<()> + Send + 'static,
    ) -> io::Result<(Self, WorkerOutput)> {
        let mut command = Command::new(&program.executable);
        for name in program
            .removed_environment
            .iter()
            .chain(&program.every_start_removed)
        {
            command.env_remove(name);
        }
        let mut child = spawn_named(
            own_process_group(&mut command, SESSION_WORKER_PRIORITY)
                .args(&program.args)
                .envs(
                    program
                        .environment
                        .iter()
                        .chain(&program.every_start_environment)
                        .map(|(name, value)| (name, value)),
                )
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )?;
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            let _ = kill_and_reap(&mut child);
            return Err(io::Error::other("worker pipes were not created"));
        };
        let drained = drain_lines(stderr, child.id(), sink);
        Ok((
            Self {
                child,
                stdin,
                drained,
            },
            WorkerOutput(stdout),
        ))
    }

    /// Worker process id (read only)
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Write and flush one complete IPC frame
    pub fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        self.stdin.write_all(frame)?;
        self.stdin.flush()
    }

    /// Kill worker if running, then reap it
    ///
    /// Waits bounded time for its last stderr lines to be forwarded
    pub fn terminate(&mut self) -> io::Result<()> {
        kill_and_reap(&mut self.child)?;
        let _ = self.drained.recv_timeout(DRAIN_BOUND);
        Ok(())
    }

    /// Wait for exit until `until`, kill past it, reap either way
    ///
    /// Waits bounded time for its last stderr lines to be forwarded
    pub fn reap_by(&mut self, until: Instant) -> io::Result<Ended> {
        // A stop never set: the cut is never taken
        self.reap_by_or_cut(until, &AtomicBool::new(false), Duration::ZERO)
    }

    /// Wait for exit until `until`, cut to `cut` after a set `stop`, kill past it, reap either way
    ///
    /// Waits bounded time for its last stderr lines to be forwarded
    pub fn reap_by_or_cut(
        &mut self,
        until: Instant,
        stop: &AtomicBool,
        cut: Duration,
    ) -> io::Result<Ended> {
        let mut status = wait_or_stop(&mut self.child, until, Some(stop))?;
        if status.is_none() {
            status = wait_until(&mut self.child, until.min(Instant::now() + cut))?;
        }
        let ended = if status.is_some() {
            Ended::Exited
        } else {
            kill_and_reap(&mut self.child)?;
            Ended::Killed
        };
        let _ = self.drained.recv_timeout(DRAIN_BOUND);
        Ok(ended)
    }

    /// Worker exit status once ended or none while running
    ///
    /// Read after reap as reap keeps the status
    pub fn exit_status(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }
}

// Forward pipe lines to sink until EOF (rest past line max dropped)
fn drain_lines(
    pipe: impl Read + Send + 'static,
    pid: u32,
    mut sink: impl FnMut(u32, &str) -> io::Result<()> + Send + 'static,
) -> mpsc::Receiver<()> {
    let (done, drained) = mpsc::channel::<()>();
    thread::spawn(move || {
        let _done = done;
        let mut reader = BufReader::new(pipe);
        let mut line = Vec::with_capacity(WORKER_LINE_MAX_BYTES);
        loop {
            let buffer = match reader.fill_buf() {
                Ok([]) => break,
                Ok(buffer) => buffer,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            let end = buffer.iter().position(|&byte| byte == b'\n');
            let text = &buffer[..end.unwrap_or(buffer.len())];
            let room = WORKER_LINE_MAX_BYTES - line.len();
            line.extend_from_slice(&text[..text.len().min(room)]);
            let used = text.len() + usize::from(end.is_some());
            reader.consume(used);
            if end.is_some() {
                forward(&mut sink, pid, &line);
                line.clear();
            }
        }
        if !line.is_empty() {
            forward(&mut sink, pid, &line);
        }
    });
    drained
}

fn forward(sink: &mut impl FnMut(u32, &str) -> io::Result<()>, pid: u32, line: &[u8]) {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let _ = sink(pid, &String::from_utf8_lossy(line));
}

// Own process group (Ctrl-C reaches only hub, opi-hub stops each worker)
// Windows: own hidden console (no window, Ctrl-Break reaches only hub)
// Class flag goes in the same call (creation flags replace)
fn own_process_group(command: &mut Command, priority: WorkerPriority) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;
        let class = match priority {
            WorkerPriority::AboveNormal => ABOVE_NORMAL_PRIORITY_CLASS,
            WorkerPriority::Normal => 0,
        };
        command.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW | class)
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Unix asks for no class (SESSION_WORKER_PRIORITY is Normal)
        let _ = priority;
        command.process_group(0)
    }
}

// A child that did not start: the program tried and the OS error
#[derive(Debug)]
struct CannotStart {
    program: PathBuf,
    error: io::Error,
}

impl std::fmt::Display for CannotStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cannot start {}: {}", self.program.display(), self.error)
    }
}

impl std::error::Error for CannotStart {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

// Spawn, naming the program on failure (same kind, OS error as source)
fn spawn_named(command: &mut Command) -> io::Result<Child> {
    command.spawn().map_err(|error| {
        let program = PathBuf::from(command.get_program());
        io::Error::new(error.kind(), CannotStart { program, error })
    })
}

fn completed(status: ExitStatus, stdout: Vec<u8>, stderr: Vec<u8>) -> CompletedProcess {
    CompletedProcess {
        status_code: status.code(),
        success: status.success(),
        stdout,
        stderr,
    }
}

#[cfg(test)]
mod tests;
