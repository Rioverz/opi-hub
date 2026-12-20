//! opi-hub end-to-end tests over its real wire (tests under `tests/`)
//!
//! Uses `opi-protocol`, tests also `opi-hub`, `opi-spawn`, `opi-crash`
//! No crate may depend on this one

use std::ops::Range;
use std::time::Duration;

/// Slack on the poll interval for a poll report to reach a client
pub const POLL_REPORT_SLACK: Duration = Duration::from_millis(400);

/// Second flash region the scripted `second-flash-region` target maps
pub const SECOND_REGION: Range<u64> = 0x0810_0000..0x0811_0000;

/// Name of that region in the scripted memory map
pub const SECOND_REGION_NAME: &str = "DATA";

pub fn host_test_crate_marker() -> &'static str {
    "host-only client tests"
}
