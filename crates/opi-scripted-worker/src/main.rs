//! Scripted probe-rs worker with no probe (tests only, never ships)
use std::env;
use std::io;
use std::path::PathBuf;

use opi_protocol::{DISCOVER_FLAG, PROBE_SELECTOR_FLAG, ProbeProtocol, TARGET_VOLTAGE_FLAG};

mod adapter;
mod consts;
mod description;
mod detection;
mod fixture;
mod log;
mod pin;
mod replies;
mod scenario;
mod semihosting;
mod startup;

use adapter::adapter;
use consts::{SCRIPTED_PROBE, SCRIPTED_SERIAL, SLOW_SHUTDOWN};
use fixture::{
    flash_silent, flash_step_ms, option, probe_index, probe_selector, probe_serial, rtt_lost,
    rtt_poll_ms, rtt_rate, scripted_probes, self_halt,
};
use log::{flush, log, log_stopped, set_log_times};
use replies::{scenario_flood, set_core_registers_listed};
use scenario::Scenario;
use startup::{discover_delay, discover_hang, hello_delay, hold_hello, target_voltage};

// Write stopped on main return or error (killed worker writes none)
struct ExitMarker(Option<PathBuf>);

impl Drop for ExitMarker {
    fn drop(&mut self) {
        log_stopped(self.0.as_deref());
    }
}

// Arguments file beside the exe (one per line, read before argv)
const ARGS_FILE: &str = "opi-scripted-worker.args";
// Given argument that panics at start (worker crash record test)
const PANIC_AT_START: &str = "--panic-at-start";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    opi_crash::install(
        "opi-scripted-worker",
        env!("CARGO_PKG_VERSION"),
        env::var_os(opi_crash::CRASH_DIR_ENV).map(PathBuf::from),
    );
    let given: Vec<String> = env::args().skip(1).collect();
    assert!(
        !given.iter().any(|arg| arg == PANIC_AT_START),
        "scripted worker panic at start"
    );
    let discover = given.first().map(String::as_str) == Some(DISCOVER_FLAG);
    let voltage = given.first().map(String::as_str) == Some(TARGET_VOLTAGE_FLAG);
    let args: Vec<String> = file_args()?.into_iter().chain(given).collect();
    if voltage {
        target_voltage(&args);
    }
    if discover {
        if let Some(delay) = discover_delay(&args)? {
            std::thread::sleep(delay);
        }
        if args
            .iter()
            .any(|arg| arg == Scenario::DiscoverHang.as_str())
        {
            let command_log = option(&args, "--command-log").map(PathBuf::from);
            return Ok(discover_hang(command_log.as_deref())?);
        }
        // Scenario discover-fail (whole discovery fails, text on stderr)
        if let Some(text) = option(&args, Scenario::DiscoverFail.as_str()) {
            eprintln!("{text}");
            std::process::exit(1);
        }
        let probes = scripted_probes(&args)?.map(|probes| probes.len());
        let words = probe_capabilities(&args, probes.unwrap_or(1))?;
        println!("{}", discovery_line_of(probes, words.as_deref()));
        return Ok(());
    }
    let scenario = match scripted_probes(&args)? {
        // Worker n runs entry n (a replacement too)
        Some(probes) => {
            let selector = option(&args, PROBE_SELECTOR_FLAG).unwrap_or_default();
            *probe_index(&selector)
                .and_then(|index| probes.get(index))
                .ok_or_else(|| format!("no --scripted-probes entry for selector `{selector}`"))?
        }
        None => Scenario::parse(args.first().map_or("success", String::as_str))?,
    };
    set_log_times(args.iter().any(|arg| arg == "--log-times"));
    set_core_registers_listed(args.iter().any(|arg| arg == "--list-core-registers"));
    let exit_marker = option(&args, "--exit-marker").map(PathBuf::from);
    let _exit_marker = ExitMarker(exit_marker.clone());
    let mut adapter = adapter(scenario, &args);
    // Log ignore-shutdown pid (so a run can kill it)
    if matches!(
        scenario,
        Scenario::IgnoreShutdown | Scenario::BlockOnDetachIgnoreShutdown
    ) {
        log(
            adapter.command_log.as_deref(),
            &format!("pid {}", std::process::id()),
        )?;
    }
    adapter.self_halt = self_halt(&args)?;
    adapter.rtt_lost = rtt_lost(&args)?;
    adapter.flash_step_ms = flash_step_ms(&args)?;
    adapter.flash_silent = flash_silent(&args)?;
    if scenario.floods() {
        adapter.flood = Some(scenario_flood(rtt_rate(&args)?, adapter.flood_image));
        adapter.rtt_poll_cost = rtt_poll_ms(&args)?;
    }
    adapter.hold = hold_hello(&args)?;
    adapter.hello_delay = hello_delay(&args)?;
    // Marker first (stdin close past deadline exits, skips main)
    let served = opi_worker_runtime::run_with_exit(&mut adapter, move |code| {
        flush();
        log_stopped(exit_marker.as_deref());
        std::process::exit(code)
    });
    // Scenario slow-exit: Shutdown answered, the process ends late
    if scenario == Scenario::SlowExit {
        std::thread::sleep(SLOW_SHUTDOWN);
    }
    served
}

// Lines of the arguments file, none when the file is absent
// An exe path the OS cannot give means no file
fn file_args() -> io::Result<Vec<String>> {
    let Ok(exe) = env::current_exe() else {
        return Ok(Vec::new());
    };
    let path = exe.with_file_name(ARGS_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(text
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!("{}: {error}", path.display()),
        )),
    }
}

// Discovery output (one probe, or one per --scripted-probes entry)
#[cfg(test)]
pub(crate) fn discovery_line(probes: Option<usize>) -> String {
    discovery_line_of(probes, None)
}

// Discovery output with capability word n on probe n (cmsis-dap if none)
fn discovery_line_of(probes: Option<usize>, words: Option<&[String]>) -> String {
    let word = |index: usize| {
        words.map_or(ProbeProtocol::CmsisDap.capability(), |words| {
            words[index].as_str()
        })
    };
    let listed: Vec<String> = match probes {
        None => vec![listed(SCRIPTED_PROBE, SCRIPTED_SERIAL, word(0))],
        Some(count) => (0..count)
            .map(|index| listed(&probe_selector(index), &probe_serial(index), word(index)))
            .collect(),
    };
    format!("[{}]", listed.join(","))
}

// Words of --probe-capability (one per listed probe, in listing order)
fn probe_capabilities(args: &[String], listed: usize) -> Result<Option<Vec<String>>, String> {
    let Some(given) = option(args, "--probe-capability") else {
        return Ok(None);
    };
    let words: Vec<String> = given.split(',').map(str::to_owned).collect();
    if words.len() != listed {
        return Err(format!(
            "--probe-capability names {} words for {listed} listed probes",
            words.len()
        ));
    }
    Ok(Some(words))
}

// One discovered probe as opi-hub reads it
fn listed(selector: &str, serial: &str, capability: &str) -> String {
    format!(
        "{{\"selector\":\"{selector}\",\"serial\":\"{serial}\",\"firmware\":\"scripted\",\"capabilities\":[\"{capability}\"],\"connection_state\":\"available\"}}"
    )
}

#[cfg(test)]
mod tests;
