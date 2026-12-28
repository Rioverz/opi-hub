//! Command log, once-only exit marker and heartbeats

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Sender};
use std::sync::{LazyLock, Once, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use opi_protocol::{
    AccessWidth, FlashRange, ImageRun, ResetAfterProgram, TargetTransport, WatchAccess,
    WorkerCommand,
};

use crate::consts::HEARTBEAT_INTERVAL;

// Longest GDB load run whose bytes the log shows
const LOGGED_RUN_BYTES: u64 = 256;

// Stamp every logged line with its time (--log-times, set once)
static LOG_TIMES: OnceLock<bool> = OnceLock::new();

// Process start wall clock (stamps never go back)
static STAMP_EPOCH: OnceLock<(u128, Instant)> = OnceLock::new();

pub(crate) fn set_log_times(on: bool) {
    let _ = LOG_TIMES.set(on);
    stamp_ms();
}

// Unix ms that never go backward in this process
fn stamp_ms() -> u128 {
    let (wall, start) = STAMP_EPOCH.get_or_init(|| {
        let wall = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_millis());
        (wall, Instant::now())
    });
    wall + start.elapsed().as_millis()
}

enum Entry {
    Line(PathBuf, String),
    // Answered once every entry before it is on disk
    Flush(Sender<()>),
}

// One thread writes every stamped line (order kept)
static WRITER: LazyLock<Sender<Entry>> = LazyLock::new(|| {
    let (entries, queue) = mpsc::channel();
    thread::spawn(move || {
        for entry in queue {
            match entry {
                Entry::Line(path, line) => {
                    append(Some(&path), &line).unwrap_or_else(|error| log_failed(&error));
                }
                Entry::Flush(done) => {
                    let _ = done.send(());
                }
            }
        }
    });
    entries
});

fn log_times() -> bool {
    LOG_TIMES.get() == Some(&true)
}

// Append command log line (stamped with --log-times), on disk at return
pub(crate) fn log(path: Option<&Path>, line: &str) -> io::Result<()> {
    log_unwaited(path, line)?;
    flush();
    Ok(())
}

// As log, but a stamped line is written after return
// A slow disk then holds up no answer
fn log_unwaited(path: Option<&Path>, line: &str) -> io::Result<()> {
    if !log_times() {
        return append(path, line);
    }
    if let Some(path) = path {
        let line = format!("{line} @{}", stamp_ms());
        let _ = WRITER.send(Entry::Line(path.to_owned(), line));
    }
    Ok(())
}

// Wait until every stamped line is on disk (call before an exit)
pub(crate) fn flush() {
    if log_times() {
        let (done, written) = mpsc::channel();
        let _ = WRITER.send(Entry::Flush(done));
        let _ = written.recv();
    }
}

// Line without its time stamp (unstamped line as is)
pub(crate) fn untimed(line: &str) -> &str {
    match line.rsplit_once(" @") {
        Some((text, ms)) if !ms.is_empty() && ms.bytes().all(|digit| digit.is_ascii_digit()) => {
            text
        }
        _ => line,
    }
}

// Append one line (one write, no partial line if killed)
fn append(path: Option<&Path>, line: &str) -> io::Result<()> {
    if let Some(path) = path {
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(format!("{line}\n").as_bytes())?;
    }
    Ok(())
}

// Stopped written once (main return or stdin close, whichever first)
static STOPPED: Once = Once::new();

pub(crate) fn log_stopped(marker: Option<&Path>) {
    STOPPED.call_once(|| {
        let _ = append(marker, "stopped");
    });
}

// Commands of a poll tick (tests measure the time between ticks)
fn of_poll_tick(command: &WorkerCommand) -> bool {
    matches!(
        command,
        WorkerCommand::Status | WorkerCommand::RttPoll { .. }
    )
}

// Log tag plus args of attach, halt, memory, comparator and flash
#[allow(
    clippy::too_many_lines,
    reason = "one arm per worker command, each a log line a test reads"
)]
pub(crate) fn log_command(path: Option<&Path>, command: &WorkerCommand) -> io::Result<()> {
    let tag = command_tag(command)?;
    if of_poll_tick(command) {
        return log_unwaited(path, &tag);
    }
    log(path, &tag)?;
    match command {
        // Target "-" when unnamed (probe-rs picks it)
        WorkerCommand::Attach {
            target,
            transport,
            under_reset,
            speed_khz,
            ..
        } => log(
            path,
            &format!(
                "attach {} {} {under_reset}{}",
                target.as_deref().unwrap_or("-"),
                transport.map_or("auto", TargetTransport::as_str),
                speed_text(*speed_khz)
            ),
        )?,
        WorkerCommand::Halt { timeout_ms } => log(path, &format!("halt {timeout_ms}"))?,
        WorkerCommand::ResetHalt { timeout_ms } => {
            log(path, &format!("reset_halt {timeout_ms}"))?;
        }
        WorkerCommand::ReadMemory {
            address,
            length,
            access_width,
        } => log(
            path,
            &format!(
                "read_memory {address} {length} {}",
                width_text(*access_width)
            ),
        )?,
        WorkerCommand::WriteMemory {
            address,
            data,
            access_width,
        } => log(
            path,
            &format!(
                "write_memory {address} {} {}",
                data.len(),
                width_text(*access_width)
            ),
        )?,
        WorkerCommand::BreakpointSet { address, .. } => {
            log(path, &format!("breakpoint_set {address}"))?;
        }
        WorkerCommand::WatchpointSet {
            address,
            length,
            access,
        } => log(path, &watch_text(*address, *length, *access))?,
        WorkerCommand::FlashProgram {
            image_path,
            runs,
            reset,
            skip_erase,
            restore_unwritten,
            ..
        } => log_flash(
            path,
            command,
            image_path,
            runs,
            *reset,
            *skip_erase,
            *restore_unwritten,
        )?,
        WorkerCommand::FlashEraseRange { address, length } => {
            log(path, &format!("erase_range {address} {length}"))?;
        }
        WorkerCommand::Hello { .. }
        | WorkerCommand::Detach
        | WorkerCommand::Run
        | WorkerCommand::Step
        | WorkerCommand::Reset
        | WorkerCommand::ReadRegister { .. }
        | WorkerCommand::WriteRegister { .. }
        | WorkerCommand::ListRegisters
        | WorkerCommand::DescribeTarget
        | WorkerCommand::BreakpointClear { .. }
        | WorkerCommand::WatchpointClear { .. }
        | WorkerCommand::Cancel { .. }
        | WorkerCommand::Shutdown
        | WorkerCommand::Detect { .. }
        | WorkerCommand::Status
        | WorkerCommand::RttAttach { .. }
        | WorkerCommand::RttPoll { .. }
        | WorkerCommand::RttWrite { .. }
        | WorkerCommand::LoadDebugInfo { .. }
        | WorkerCommand::StackTrace { .. }
        | WorkerCommand::FlashVerify { .. }
        | WorkerCommand::FlashErase { .. } => {}
    }
    // Flash options after the flash line, none for other commands
    log_options(path, command)
}

// Speed suffix only when a probe clock is asked (others unchanged)
fn speed_text(speed_khz: Option<u32>) -> String {
    speed_khz.map_or_else(String::new, |speed| format!(" speed {speed}"))
}

// Pass-through options of a program, range of an erase (only those asked for)
fn log_options(path: Option<&Path>, command: &WorkerCommand) -> io::Result<()> {
    match command {
        WorkerCommand::FlashProgram {
            preverify,
            disable_double_buffering,
            skip_sections,
            chip_erase,
            ..
        } => {
            if *chip_erase {
                log(path, "chip_erase")?;
            }
            if *preverify {
                log(path, "preverify")?;
            }
            if *disable_double_buffering {
                log(path, "disable_double_buffering")?;
            }
            for name in skip_sections {
                log(path, &format!("skip_section {name}"))?;
            }
        }
        WorkerCommand::FlashVerify { skip_sections, .. } => {
            for name in skip_sections {
                log(path, &format!("skip_section {name}"))?;
            }
        }
        WorkerCommand::FlashErase {
            range: Some(FlashRange { start, end }),
            restore_unwritten,
            ..
        } => {
            let restore = if *restore_unwritten { " restore" } else { "" };
            log(path, &format!("erase_sectors {start} {end}{restore}"))?;
        }
        WorkerCommand::FlashErase {
            erase_all: true, ..
        } => log(path, "erase_all")?,
        _ => {}
    }
    Ok(())
}

// Flash program line size, reset, and runs (bytes of short runs in hex)
fn log_flash(
    path: Option<&Path>,
    command: &WorkerCommand,
    image_path: &str,
    runs: &[ImageRun],
    reset: ResetAfterProgram,
    skip_erase: bool,
    restore_unwritten: bool,
) -> io::Result<()> {
    log(
        path,
        &format!("line_bytes {}", serde_json::to_vec(command)?.len()),
    )?;
    let reset = match reset {
        ResetAfterProgram::Run => "run",
        ResetAfterProgram::Halt => "halt",
    };
    log(path, &format!("reset {reset}"))?;
    // Only a load over erased ranges logs it (other program lines unchanged)
    if skip_erase {
        log(path, "skip_erase")?;
    }
    // Only a program that asks for it logs it
    if restore_unwritten {
        log(path, "restore_unwritten")?;
    }
    // Unreadable file logs runs without bytes (the reply refuses it)
    let image = if runs.is_empty() {
        Vec::new()
    } else {
        std::fs::read(image_path).unwrap_or_default()
    };
    let mut offset: u64 = 0;
    for run in runs {
        let end = offset.saturating_add(run.length);
        let bytes = if run.length <= LOGGED_RUN_BYTES {
            usize::try_from(offset)
                .ok()
                .zip(usize::try_from(end).ok())
                .and_then(|(start, end)| image.get(start..end))
                .unwrap_or_default()
        } else {
            &[]
        };
        let hex = bytes.iter().fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        });
        let line = format!("run {} {} {hex}", run.address, run.length);
        log(path, line.trim_end())?;
        offset = end;
    }
    Ok(())
}

fn watch_text(address: u64, length: u32, access: WatchAccess) -> String {
    format!("watchpoint_set {address} {} {length}", access_text(access))
}

fn access_text(access: WatchAccess) -> &'static str {
    match access {
        WatchAccess::Read => "read",
        WatchAccess::Write => "write",
        WatchAccess::Access => "access",
    }
}

fn width_text(width: Option<AccessWidth>) -> String {
    width.map_or_else(|| "none".to_owned(), |width| width.bits().to_string())
}

fn command_tag(command: &WorkerCommand) -> serde_json::Result<String> {
    Ok(serde_json::to_value(command)?["command"]
        .as_str()
        .unwrap_or_default()
        .to_owned())
}

// Heartbeat for lifetime (self-ends so waiting test fails, not hangs)
pub(crate) fn heartbeat_for(command_log: Option<&Path>, lifetime: Duration) -> io::Result<()> {
    let started = std::time::Instant::now();
    while started.elapsed() < lifetime {
        log(command_log, "heartbeat")?;
        thread::sleep(HEARTBEAT_INTERVAL);
    }
    Ok(())
}

// Heartbeat until killed or stdin closes past command deadline
pub(crate) fn heartbeat_forever(command_log: Option<&Path>) -> ! {
    loop {
        log(command_log, "heartbeat").unwrap_or_else(|error| log_failed(&error));
        thread::sleep(HEARTBEAT_INTERVAL);
    }
}

// Exit with cause on log write failure (no error return here)
pub(crate) fn log_failed<T>(error: &io::Error) -> T {
    let _ = writeln!(io::stderr(), "scripted worker: command log: {error}");
    std::process::exit(1)
}
