//! opi-hub test runs: to its end, to READY, or launched

use std::ffi::OsStr;
use std::io;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::{
    CompletedProcess, DRAIN_BOUND, EXIT_POLL, completed, drain, drain_lines, kill_and_reap, reaped,
    run_with_deadline, spawn_named, wait_until,
};

// opi-hub run bound for slow debug build, --version takes milliseconds
const HUB_RUN_DEADLINE: Duration = Duration::from_mins(1);

/// Run opi-hub executable once to its end (test only)
///
/// Given arguments only, environment inherited; killed past deadline
pub fn run_hub(executable: PathBuf, args: &[&OsStr]) -> io::Result<CompletedProcess> {
    run_hub_with(executable, args, &[])
}

/// Run opi-hub executable once to its end with added env (test only)
///
/// Killed past deadline
pub fn run_hub_with(
    executable: PathBuf,
    args: &[&OsStr],
    environment: &[(&str, &OsStr)],
) -> io::Result<CompletedProcess> {
    let command = hub_command(executable, args, environment);
    run_with_deadline(command, HUB_RUN_DEADLINE)
}

/// Send signal by name without SIG, such as TERM, to pid (Unix only)
///
/// Errors when the pid or name is refused, kill cannot run or fails
#[cfg(unix)]
pub fn signal_pid(pid: u32, name: &str) -> io::Result<()> {
    let args = signal_args(pid, name)?;
    let status = Command::new("kill").args(&args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "kill -s {name} {pid} failed: {status}"
        )))
    }
}

// kill arguments, error for a group pid or an option-like name
#[cfg(unix)]
pub(crate) fn signal_args(pid: u32, name: &str) -> io::Result<[String; 3]> {
    if pid == 0 || i32::try_from(pid).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("pid {pid} is not one process"),
        ));
    }
    if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("signal name {name:?} is not a plain name"),
        ));
    }
    Ok(["-s".to_owned(), name.to_owned(), pid.to_string()])
}

/// opi-hub executable started to its READY line (test only)
///
/// Killed and reaped on drop if still running
#[derive(Debug)]
pub struct RunningHub {
    child: Child,
}

// opi-hub command with arguments and added env, stdin null
fn hub_command(executable: PathBuf, args: &[&OsStr], environment: &[(&str, &OsStr)]) -> Command {
    let mut command = Command::new(executable);
    command
        .args(args)
        .envs(environment.iter().copied())
        .stdin(Stdio::null());
    command
}

/// Start opi-hub with arguments and added environment, wait for READY
///
/// Returns the running hub
/// No READY line by the run deadline kills the hub with a timeout
pub fn start_hub(
    executable: PathBuf,
    args: &[&OsStr],
    environment: &[(&str, &OsStr)],
) -> io::Result<RunningHub> {
    let mut command = hub_command(executable, args, environment);
    command.stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = spawn_named(&mut command)?;
    let Some(stdout) = child.stdout.take() else {
        return Err(reaped(
            &mut child,
            io::Error::other("opi-hub stdout not piped"),
        ));
    };
    let (ready, readied) = mpsc::channel();
    // Read to EOF so a later hub line never meets a closed pipe
    let _drained = drain_lines(stdout, child.id(), move |_, line| {
        if line.starts_with("READY ") {
            let _ = ready.send(());
        }
        Ok(())
    });
    match readied.recv_timeout(HUB_RUN_DEADLINE) {
        Ok(()) => Ok(RunningHub { child }),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(reaped(
            &mut child,
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "opi-hub printed no READY line within {} ms; killed",
                    HUB_RUN_DEADLINE.as_millis()
                ),
            ),
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(reaped(
            &mut child,
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "opi-hub stdout ended before a READY line",
            ),
        )),
    }
}

impl RunningHub {
    /// Send SIGTERM to the hub through kill -s TERM (Unix only)
    ///
    /// Errors when kill cannot run or exits with a failure
    #[cfg(unix)]
    pub fn terminate(&self) -> io::Result<()> {
        signal_pid(self.child.id(), "TERM")
    }

    /// Wait for the hub to exit up to bound
    ///
    /// Exit code or none for a signal death
    /// Past the bound the hub is killed and the error is a timeout
    pub fn wait_by(&mut self, bound: Duration) -> io::Result<Option<i32>> {
        match wait_until(&mut self.child, Instant::now() + bound)? {
            Some(status) => Ok(status.code()),
            None => Err(reaped(
                &mut self.child,
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "opi-hub still running after {} ms; killed",
                        bound.as_millis()
                    ),
                ),
            )),
        }
    }
}

impl Drop for RunningHub {
    fn drop(&mut self) {
        let _ = kill_and_reap(&mut self.child);
    }
}

/// opi-hub executable launched with no READY wait (test only)
///
/// Stderr drained to a buffer, killed and reaped on drop if still running
#[derive(Debug)]
pub struct LaunchedHub {
    child: Child,
    stderr: mpsc::Receiver<(bool, io::Result<Vec<u8>>)>,
}

/// Start opi-hub with arguments and added environment, no READY wait
///
/// Stdin and stdout null, stderr kept for `first_exit`
pub fn launch_hub(
    executable: PathBuf,
    args: &[&OsStr],
    environment: &[(&str, &OsStr)],
) -> io::Result<LaunchedHub> {
    let mut command = hub_command(executable, args, environment);
    command.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = spawn_named(&mut command)?;
    let Some(pipe) = child.stderr.take() else {
        return Err(reaped(
            &mut child,
            io::Error::other("opi-hub stderr not piped"),
        ));
    };
    let (sender, stderr) = mpsc::channel();
    // Read to EOF so a running hub never meets a full pipe
    drain(pipe, false, sender);
    Ok(LaunchedHub { child, stderr })
}

/// First of two launched hubs to exit, by the run deadline
///
/// Its index and output, stdout empty
/// Past the deadline the error is a timeout and drop kills both
pub fn first_exit(hubs: &mut [LaunchedHub; 2]) -> io::Result<(usize, CompletedProcess)> {
    let until = Instant::now() + HUB_RUN_DEADLINE;
    loop {
        for (index, hub) in hubs.iter_mut().enumerate() {
            if let Some(status) = hub.child.try_wait()? {
                return Ok((index, hub.output(status)?));
            }
        }
        if Instant::now() >= until {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "neither opi-hub exited within {} ms",
                    HUB_RUN_DEADLINE.as_millis()
                ),
            ));
        }
        thread::sleep(EXIT_POLL);
    }
}

impl LaunchedHub {
    /// Process id of the hub
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    // Exit status and the stderr drained to its end
    fn output(&self, status: ExitStatus) -> io::Result<CompletedProcess> {
        // Pipe closes with the exit, so the drain ends within its bound
        let (_, read) = self.stderr.recv_timeout(DRAIN_BOUND).map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "opi-hub stderr not drained within {} ms",
                    DRAIN_BOUND.as_millis()
                ),
            )
        })?;
        Ok(completed(status, Vec::new(), read?))
    }
}

impl Drop for LaunchedHub {
    fn drop(&mut self) {
        let _ = kill_and_reap(&mut self.child);
    }
}
