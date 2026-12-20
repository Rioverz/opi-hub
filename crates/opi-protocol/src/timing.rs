//! Timing switch and its clock

/// Environment variable turning on latency instrumentation
///
/// At `1` opi-hub and workers print one `TIMING ...` stderr line per call
/// Soak aggregates them into its report
/// Off by default, not part of any wire contract
pub const TIMING_ENV: &str = "OPI_HUB_TIMING";

pub fn timing_enabled() -> bool {
    timing_enabled_by(std::env::var_os(TIMING_ENV).as_deref())
}

pub fn timing_enabled_by(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|value| value == "1")
}

/// Milliseconds since Unix epoch (`at_unix_ms` of every `TIMING` line)
///
/// Clock set before the epoch gives 0
pub fn timing_clock_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_millis())
}
