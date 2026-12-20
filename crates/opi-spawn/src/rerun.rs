//! Rerun test children waited on within a bound (test support only)

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::{self, Child, Output};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use std::{env, fs, io, thread};

use crate::{drain, reaped, wait_until};

/// Empty folder for one rerun test under the temp folder (test only)
///
/// Named by label and this process id, emptied first
pub fn rerun_scratch(label: &str) -> io::Result<PathBuf> {
    let dir = env::temp_dir().join(format!("opi-{label}-{}", process::id()));
    match fs::remove_dir_all(&dir) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Bound on one rerun test child (test only)
pub const RERUN_BOUND: Duration = Duration::from_mins(1);

// Variable naming the process a watched rerun child watches
pub(crate) const PARENT_VARIABLE: &str = "OPI_RERUN_PARENT";
// Exit code of a rerun child that ends with its parent or stdin
const ORPHAN_EXIT: i32 = 1;

// Poll of a watched rerun child on its parent
#[cfg(unix)]
const PARENT_POLL: Duration = Duration::from_millis(100);
/// Bound on a rerun child seeing its parent or stdin gone (test only)
pub const WATCH_BOUND: Duration = Duration::from_secs(3);

/// Rerun one test as a child that can watch this process (test only)
pub fn rerun_watched(test: &str, environment: &[(&str, &OsStr)]) -> io::Result<Child> {
    let parent = OsString::from(process::id().to_string());
    let mut named = environment.to_vec();
    named.push((PARENT_VARIABLE, &parent));
    crate::rerun_test(test, &named)
}

/// In a watched rerun child, exit once its parent is gone (Unix only)
///
/// Watches from first call on and exits without a clean stop
pub fn exit_with_parent() {
    #[cfg(unix)]
    {
        let named = env::var(PARENT_VARIABLE).ok();
        let Some(parent) = named.and_then(|id| id.parse::<u32>().ok()) else {
            return;
        };
        thread::spawn(move || {
            while std::os::unix::process::parent_id() == parent {
                thread::sleep(PARENT_POLL);
            }
            process::exit(ORPHAN_EXIT);
        });
    }
}

/// In a rerun child, exit once its stdin ends (test only)
///
/// Reads from first call on and exits without a clean stop
pub fn exit_at_stdin_end() {
    thread::spawn(|| {
        let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
        process::exit(ORPHAN_EXIT);
    });
}

/// Output of a rerun child that ends within bound (test only)
///
/// Past bound the child is killed and reaped, error kind timed out
pub fn wait_rerun(mut child: Child, bound: Duration) -> io::Result<Output> {
    let until = Instant::now() + bound;
    drop(child.stdin.take());
    let (sender, pipes) = mpsc::channel();
    let mut open = 0;
    if let Some(stdout) = child.stdout.take() {
        drain(stdout, true, sender.clone());
        open += 1;
    }
    if let Some(stderr) = child.stderr.take() {
        drain(stderr, false, sender);
        open += 1;
    }
    let Some(status) = wait_until(&mut child, until)? else {
        return Err(reaped(
            &mut child,
            io::Error::new(io::ErrorKind::TimedOut, "rerun child did not end in bound"),
        ));
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    for _ in 0..open {
        let left = until.saturating_duration_since(Instant::now());
        let (is_stdout, read) = pipes.recv_timeout(left).map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "rerun pipes did not close in bound",
            )
        })?;
        if is_stdout {
            out = read?;
        } else {
            err = read?;
        }
    }
    Ok(Output {
        status,
        stdout: out,
        stderr: err,
    })
}
