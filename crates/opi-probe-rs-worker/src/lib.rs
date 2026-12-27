//! probe-rs worker library (sole opener of probes and debug USB)
// Driven by opi-hub over worker IPC (never talks to clients)
// Uses opi-protocol, opi-worker-runtime and opi-crash
// Uses opi-spawn in tests only
// Used only by its binary and the fuzz entry
use std::path::{Path, PathBuf};

use opi_protocol::{DISCOVER_FLAG, TARGET_FAMILIES_ENV, TARGET_VOLTAGE_FLAG};
use opi_worker_runtime::run;

mod adapter;
mod attached;
mod core_state;
mod debug_info;
mod detach;
mod discovery;
mod failure;
mod families;
mod flash;
mod gdb_description;
mod pin;
mod probe_time;
mod probe_warn;
mod progress;
mod rtt;
mod semihosting;
mod stack_trace;
mod usb_trace;
mod voltage;

use adapter::ProbeRsAdapter;
#[cfg(test)]
use adapter::{CaughtCores, release_caught_cores};
use core_state::ResetLatch;
#[cfg(test)]
use core_state::{
    attached_reply, find_register, status_reply, stop_reason, watch_access, watchpoint_units,
};
#[cfg(test)]
use detach::{DetachSteps, detach, detach_outcome};
#[cfg(test)]
use discovery::{
    UsbHost, claim, claimed_interface, claimed_state, listed_state, listing_has_no_bus, select_one,
    stable_selector,
};
use discovery::{discover, probe_selector, skipped_selectors, target_info};
#[cfg(test)]
use failure::{
    MESSAGE_CUT_MARK, MESSAGE_MAX_CHARS, chain_message, classify, error, error_text, open_failure,
};
#[cfg(test)]
use flash::{
    NO_MAIN_FLASH, OutsideMain, WRITE_CHUNK_BYTES, erase_range_of, erase_ranges, main_ranges,
    outside_main, program_options, program_reply, write_in_chunks,
};
#[cfg(test)]
use pin::{WORKSPACE_MANIFEST, pinned_revision, pinned_version};
use pin::{fork_revision, probe_rs_version};
#[cfg(test)]
use probe_time::{OPEN_TIME, probed};

#[cfg(test)]
mod semihosting_tests;

#[cfg(test)]
mod algorithm_choice_tests;
#[cfg(test)]
mod chip_erase_tests;
#[cfg(test)]
mod flash_option_tests;

#[cfg(test)]
mod stop_reason_tests;

#[cfg(test)]
mod classification_tests;

#[cfg(test)]
mod loss_classification_tests;

#[cfg(test)]
mod register_lookup_tests;

#[cfg(test)]
mod gdb_description_tests;

/// The worker process (main calls it)
#[doc(hidden)]
pub fn run_main() -> Result<(), Box<dyn std::error::Error>> {
    opi_crash::install(
        "opi-probe-rs-worker",
        env!("CARGO_PKG_VERSION"),
        std::env::var_os(opi_crash::CRASH_DIR_ENV).map(PathBuf::from),
    );
    // Before any probe-rs call, so every warning is counted
    let warns = probe_warn::install_process(usb_trace_from_env())?;
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--identity") {
        println!(
            "ProbeRsAdapter probe-rs {} {}",
            probe_rs_version(),
            fork_revision()
        );
        return Ok(());
    }
    if args.first().map(String::as_str) == Some(DISCOVER_FLAG) {
        return discover(&skipped_selectors(&args));
    }
    if args.first().map(String::as_str) == Some(TARGET_VOLTAGE_FLAG) {
        // None exits 1 with one stderr line
        voltage::target_voltage(probe_selector(&args).as_deref());
    }
    // After the branches that read no target data, before any Hello
    let registry = match std::env::var_os(TARGET_FAMILIES_ENV) {
        Some(path) => match families::from_file(Path::new(&path)) {
            Ok(registry) => registry,
            Err(cause) => {
                eprintln!("opi-probe-rs-worker: target families {cause}");
                std::process::exit(1);
            }
        },
        None => families::TargetRegistry::default(),
    };
    if args.first().map(String::as_str) == Some("--target-info") {
        let Some(target) = args.get(1) else {
            return Err("--target-info requires a target name".into());
        };
        return target_info(target, &registry);
    }
    let selector = probe_selector(&args);
    run(&mut ProbeRsAdapter {
        session: None,
        selector,
        registry,
        watchpoint_units: 0,
        rtt: None,
        rtt_last: None,
        rtt_previous: None,
        warns,
        reset_latch: ResetLatch::default(),
        console: semihosting::Console::default(),
        erased: None,
        debug_info: None,
        #[cfg(feature = "lag-hook")]
        lag: lag_from_env()?,
    })
}

// USB trace only for OPI_WORKER_USB_TRACE exactly 1
fn usb_trace_from_env() -> bool {
    std::env::var_os(usb_trace::USB_TRACE_ENV).is_some_and(|value| value == "1")
}

// Bench lag before one command (lag-hook builds only)
#[cfg(feature = "lag-hook")]
const LAG_ENV: &str = "OPI_WORKER_LAG";

// Command name and lag of OPI_WORKER_LAG=<command>:<ms> (unset is none)
// Malformed value stops the worker (a typo never runs with no lag)
#[cfg(feature = "lag-hook")]
fn lag_from_env() -> Result<Option<(String, std::time::Duration)>, String> {
    let Some(value) = std::env::var_os(LAG_ENV) else {
        return Ok(None);
    };
    let value = value.to_string_lossy();
    let (command, ms) = value
        .split_once(':')
        .filter(|(command, _)| !command.is_empty())
        .ok_or_else(|| format!("{LAG_ENV}={value}: expected <command>:<ms>"))?;
    let ms = ms
        .parse()
        .map_err(|error| format!("{LAG_ENV}={value}: {error}"))?;
    Ok(Some((
        command.to_owned(),
        std::time::Duration::from_millis(ms),
    )))
}

#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "fuzz"))]
mod test_support;

#[cfg(feature = "fuzz")]
mod fuzz;
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub use fuzz::FuzzWorker;

#[cfg(feature = "fuzz")]
#[cfg(test)]
mod fuzz_tests;
