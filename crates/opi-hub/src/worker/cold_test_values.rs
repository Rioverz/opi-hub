// Cold start test values of worker and opi-hub shell tests

use std::time::Duration;

// Warm startup and discovery deadline
pub const COLD_WARM: Duration = Duration::from_secs(1);
// Cold budget
pub const COLD_BUDGET: Duration = Duration::from_secs(12);
// Hello or discovery delay in ms (between warm startup and cold budget)
pub const COLD_DELAY: &str = "7000";
pub const COLD_DELAY_TIME: Duration = Duration::from_secs(7);
// Scheduling margin past a kill
pub const COLD_MARGIN: Duration = Duration::from_secs(1);
// Kill bound plus margin
pub const COLD_KILL_BY: Duration = opi_protocol::WORKER_KILL_BOUND.saturating_add(COLD_MARGIN);
// Failed warm start or discovery end bound
pub const COLD_WARM_FAIL_BY: Duration = COLD_WARM.saturating_add(COLD_KILL_BY);
