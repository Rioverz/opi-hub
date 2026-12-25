//! Argument and command log facts (self-halt, attach)

use std::path::{Path, PathBuf};
use std::time::Duration;

use opi_protocol::{PROBE_SELECTOR_FLAG, StopReason};

use crate::consts::{RTT_FLOOD_RATE, SCRIPTED_PROBE, SCRIPTED_SERIAL};
use crate::log::untimed;
use crate::scenario::Scenario;

// Earlier attach logged (restarted worker knows it is replacement)
pub(crate) fn attached_before(path: Option<&Path>) -> bool {
    attaches_before(path) > 0
}

// Attaches in the command log by every worker (none without a log)
pub(crate) fn attaches_before(path: Option<&Path>) -> usize {
    path.and_then(|path| std::fs::read_to_string(path).ok())
        .map_or(0, |logged| {
            logged
                .lines()
                .filter(|line| untimed(line).starts_with("attach "))
                .count()
        })
}

// Scenario per listed probe (absent is one probe, bad name stops)
pub(crate) fn scripted_probes(args: &[String]) -> Result<Option<Vec<Scenario>>, String> {
    option(args, "--scripted-probes")
        .map(|names| names.split(',').map(Scenario::parse).collect())
        .transpose()
}

// Probe index of a scripted-probe-<n> selector
pub(crate) fn probe_index(selector: &str) -> Option<usize> {
    selector
        .strip_prefix(SCRIPTED_PROBE)?
        .strip_prefix('-')
        .filter(|digits| !digits.is_empty() && digits.bytes().all(|digit| digit.is_ascii_digit()))?
        .parse()
        .ok()
}

pub(crate) fn probe_selector(index: usize) -> String {
    format!("{SCRIPTED_PROBE}-{index}")
}

pub(crate) fn probe_serial(index: usize) -> String {
    format!("{SCRIPTED_SERIAL}-{index}")
}

// Probe index of this worker (only with --scripted-probes)
pub(crate) fn own_probe(args: &[String]) -> Option<usize> {
    option(args, "--scripted-probes")?;
    probe_index(&option(args, PROBE_SELECTOR_FLAG)?)
}

// Command log path (PATH.<n> per listed probe)
pub(crate) fn command_log(args: &[String]) -> Option<PathBuf> {
    let path = option(args, "--command-log")?;
    Some(PathBuf::from(match own_probe(args) {
        Some(index) => format!("{path}.{index}"),
        None => path,
    }))
}

// Flood rate in bytes a second (absent is the default)
pub(crate) fn rtt_rate(args: &[String]) -> Result<u64, std::num::ParseIntError> {
    option(args, "--rtt-rate").map_or(Ok(RTT_FLOOD_RATE), |rate| rate.parse())
}

// Flood poll probe time in ms (absent is none, else worker stops)
pub(crate) fn rtt_poll_ms(args: &[String]) -> Result<Option<Duration>, std::num::ParseIntError> {
    option(args, "--rtt-poll-ms")
        .map(|ms| ms.parse().map(Duration::from_millis))
        .transpose()
}

// Self-halt reason (frozen stop reasons only, else worker stops)
pub(crate) fn self_halt(args: &[String]) -> serde_json::Result<Option<StopReason>> {
    option(args, "--self-halt")
        .map(|reason| serde_json::from_value(serde_json::Value::String(reason)))
        .transpose()
}

// Lost count for the first RTT poll (absent is 0, else worker stops)
pub(crate) fn rtt_lost(args: &[String]) -> Result<u64, std::num::ParseIntError> {
    option(args, "--rtt-lost").map_or(Ok(0), |lost| lost.parse())
}

// Mock step whose idle is 6 s (step plus margin)
pub(crate) const DEFAULT_FLASH_STEP_MS: u32 = 4000;

// Chip erase step beside any flash step (probe-rs allows 300 s)
pub(crate) const CHIP_ERASE_STEP_MS: u32 = 300_000;

// Flash step an attach reports in ms (absent is the default)
// none reports no step, else a number or the worker stops
pub(crate) fn flash_step_ms(args: &[String]) -> Result<Option<u32>, std::num::ParseIntError> {
    match option(args, "--flash-step-ms").as_deref() {
        None => Ok(Some(DEFAULT_FLASH_STEP_MS)),
        Some("none") => Ok(None),
        Some(ms) => ms.parse().map(Some),
    }
}

// Silence in ms before a flash first reports (absent is none)
pub(crate) fn flash_silent(args: &[String]) -> Result<Option<Duration>, std::num::ParseIntError> {
    option(args, "--flash-silent-ms")
        .map(|ms| ms.parse().map(Duration::from_millis))
        .transpose()
}

pub(crate) fn option(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}
