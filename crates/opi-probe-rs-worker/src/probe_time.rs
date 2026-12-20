//! Probe and open time cells and probe-rs scope count
//! (probed adds its time and 1)
use std::cell::Cell;
use std::time::{Duration, Instant};

use opi_worker_runtime::OpenTime;

thread_local! {
    // Time inside probe-rs since runtime last took it
    // (one command at a time on one thread)
    pub(crate) static PROBE_TIME: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    // Probe-rs scopes since runtime last took them
    pub(crate) static PROBE_SCOPES: Cell<u64> = const { Cell::new(0) };
    // Probe open of current command, if any
    pub(crate) static OPEN_TIME: Cell<Option<OpenTime>> = const { Cell::new(None) };
}

// Run probe-rs call and add its time to probe time
pub(crate) fn probed<T>(call: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let result = call();
    PROBE_TIME.set(PROBE_TIME.get() + started.elapsed());
    PROBE_SCOPES.set(PROBE_SCOPES.get() + 1);
    result
}
