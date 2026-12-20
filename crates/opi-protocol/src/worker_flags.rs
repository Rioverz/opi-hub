//! opi-hub launcher flags and environment for workers (named here)

/// Start worker as one-shot probe listing instead of session
pub const DISCOVER_FLAG: &str = "--discover";
/// Start worker as one-shot target voltage read of one probe
pub const TARGET_VOLTAGE_FLAG: &str = "--target-voltage";
/// Selector of probe left unopened (with `--discover`, repeatable)
pub const SKIP_SELECTOR_FLAG: &str = "--skip-selector";
/// Selector of the one probe a session worker opens
pub const PROBE_SELECTOR_FLAG: &str = "--probe-selector";
/// Variable naming the accepted target families file to the worker
pub const TARGET_FAMILIES_ENV: &str = "OPI_HUB_TARGET_FAMILIES";
