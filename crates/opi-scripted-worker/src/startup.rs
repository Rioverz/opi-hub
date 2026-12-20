//! Held hello, readiness reply, hanging discovery and voltage child

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use opi_protocol::{PROBE_SELECTOR_FLAG, WorkerReply};

use crate::consts::{
    ABRUPT_EXIT, DISCOVER_HANG_LIMIT, HEARTBEAT_INTERVAL, HOLD_HELLO_LIMIT, HOLD_HELLO_POLL,
    PINNED_ENGINE, SCRIPTED_ENGINE, SLOW_HELLO,
};
use crate::fixture::{attached_before, option};
use crate::log::{log, untimed};
use crate::pin::probe_rs_version;
use crate::scenario::Scenario;

// Hold hello of Nth logged start (from 1) until release file exists
#[derive(Debug)]
pub(crate) struct HoldHello {
    release: PathBuf,
    start: usize,
}

// Read hold once (missing part or start under 1 fails worker)
pub(crate) fn hold_hello(args: &[String]) -> Result<Option<HoldHello>, String> {
    let given = |name: &str| args.iter().any(|arg| arg == name);
    if !given("--hold-hello") && !given("--hold-hello-start") {
        return Ok(None);
    }
    let (Some(release), Some(start), Some(_)) = (
        option(args, "--hold-hello"),
        option(args, "--hold-hello-start"),
        option(args, "--command-log"),
    ) else {
        return Err(
            "--hold-hello <file> needs --hold-hello-start <n> and --command-log <file>".into(),
        );
    };
    match start.parse::<usize>() {
        Ok(start) if start > 0 => Ok(Some(HoldHello {
            release: release.into(),
            start,
        })),
        _ => Err(format!(
            "--hold-hello-start must be a start number from 1, not `{start}`"
        )),
    }
}

// Hello delay of chosen logged starts (from 1)
#[derive(Debug)]
pub(crate) struct HelloDelay {
    delay: Duration,
    starts: Vec<usize>,
}

// Read delay once (missing part or start under 1 fails worker)
pub(crate) fn hello_delay(args: &[String]) -> Result<Option<HelloDelay>, String> {
    let given = |name: &str| args.iter().any(|arg| arg == name);
    if !given("--hello-delay-ms") && !given("--hello-delay-starts") {
        return Ok(None);
    }
    let (Some(ms), Some(starts), Some(_)) = (
        option(args, "--hello-delay-ms"),
        option(args, "--hello-delay-starts"),
        option(args, "--command-log"),
    ) else {
        return Err(
            "--hello-delay-ms <ms> needs --hello-delay-starts <n,..> and --command-log <file>"
                .into(),
        );
    };
    let delay = millis("--hello-delay-ms", &ms)?;
    let starts = starts
        .split(',')
        .map(|start| match start.trim().parse::<usize>() {
            Ok(start) if start > 0 => Ok(start),
            _ => Err(format!(
                "--hello-delay-starts must list start numbers from 1, not `{start}`"
            )),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(HelloDelay { delay, starts }))
}

// Delay of this start (own hello logged, count is its number)
pub(crate) fn hello_delayed(
    delay: Option<&HelloDelay>,
    command_log: Option<&Path>,
) -> Option<Duration> {
    let delay = delay?;
    let logged = std::fs::read_to_string(command_log?).ok()?;
    let start = logged
        .lines()
        .filter(|line| untimed(line) == "hello")
        .count();
    delay.starts.contains(&start).then_some(delay.delay)
}

// Discovery child wait before its list (--discover-delay-ms)
pub(crate) fn discover_delay(args: &[String]) -> Result<Option<Duration>, String> {
    option(args, "--discover-delay-ms")
        .map(|ms| millis("--discover-delay-ms", &ms))
        .transpose()
}

// Voltage child (--target-voltage), logs voltage and the selector
// Prints --voltage text as is (default null), --voltage-fail exits 1
pub(crate) fn target_voltage(args: &[String]) -> ! {
    let selector = option(args, PROBE_SELECTOR_FLAG).unwrap_or_default();
    let command_log = option(args, "--command-log").map(PathBuf::from);
    if let Err(error) = log(command_log.as_deref(), &format!("voltage {selector}")) {
        fail(&format!("command log: {error}"));
    }
    match option(args, "--voltage-delay-ms").map(|ms| millis("--voltage-delay-ms", &ms)) {
        Some(Ok(delay)) => thread::sleep(delay),
        Some(Err(error)) => fail(&error),
        None => {}
    }
    if let Some(text) = option(args, "--voltage-fail") {
        fail(&text);
    }
    println!(
        "{}",
        option(args, "--voltage").unwrap_or_else(|| "null".into())
    );
    std::process::exit(0)
}

// One stderr line, exit 1
fn fail(line: &str) -> ! {
    eprintln!("{line}");
    std::process::exit(1)
}

fn millis(name: &str, value: &str) -> Result<Duration, String> {
    value
        .parse::<u64>()
        .map(Duration::from_millis)
        .map_err(|_| format!("{name} must be milliseconds, not `{value}`"))
}

// Release file if held start (own hello logged, count is its number)
pub(crate) fn held_start<'a>(
    hold: Option<&'a HoldHello>,
    command_log: Option<&Path>,
) -> Option<&'a Path> {
    let hold = hold?;
    let logged = std::fs::read_to_string(command_log?).ok()?;
    (logged
        .lines()
        .filter(|line| untimed(line) == "hello")
        .count()
        == hold.start)
        .then_some(hold.release.as_path())
}

// Wait for file until limit (true if it appeared)
pub(crate) fn wait_for(file: &Path, limit: Duration) -> bool {
    let started = std::time::Instant::now();
    loop {
        if file.exists() {
            return true;
        }
        if started.elapsed() >= limit {
            return false;
        }
        thread::sleep(HOLD_HELLO_POLL);
    }
}

// Startup reply (slow-hello late, held start waits for release)
pub(crate) fn ready(
    scenario: Scenario,
    command_log: Option<&Path>,
    hold: Option<&Path>,
) -> WorkerReply {
    let delay = |slow: bool| match hold {
        Some(release) => {
            wait_for(release, HOLD_HELLO_LIMIT);
        }
        None if slow => thread::sleep(SLOW_HELLO),
        None => {}
    };
    // Read or flash loss replacement waits, fails, session stays recovering
    if matches!(
        scenario,
        Scenario::CrashOnReadRestartFails | Scenario::CrashOnFlashRestartFails
    ) && attached_before(command_log)
    {
        delay(true);
        std::process::exit(ABRUPT_EXIT);
    }
    delay(matches!(
        scenario,
        Scenario::SlowHello | Scenario::SlowRecovery
    ));
    let (engine, engine_version) = if scenario.pinned() {
        (PINNED_ENGINE, probe_rs_version())
    } else {
        SCRIPTED_ENGINE
    };
    WorkerReply::Ready {
        engine: engine.into(),
        engine_version: engine_version.into(),
    }
}

// Discover-hang (no list, stdin null so failed stderr write ends it)
pub(crate) fn discover_hang(command_log: Option<&Path>) -> io::Result<()> {
    let started = std::time::Instant::now();
    let mut stderr = io::stderr();
    while started.elapsed() < DISCOVER_HANG_LIMIT {
        log(command_log, "heartbeat")?;
        if stderr.write_all(b".").is_err() {
            return Ok(());
        }
        thread::sleep(HEARTBEAT_INTERVAL);
    }
    Ok(())
}
