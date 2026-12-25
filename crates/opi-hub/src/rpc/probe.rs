//! Probe discovery and probe facts in replies

use super::*;
use std::time::Instant;

use opi_protocol::{
    ProbeIdentity, ProbeListResult, ProbeProtocol, ProbeTemperatureResult, ProbeVtrefParams,
    ProbeVtrefResult,
};

// Running discoveries in start order (each claims probes not held)
// Discovery may claim a probe reserved after it read the held list
#[derive(Debug, Default)]
pub(super) struct DiscoveriesInFlight {
    ledger: Mutex<DiscoveryLedger>,
    ended: Condvar,
    #[cfg(test)]
    waiters: std::sync::atomic::AtomicUsize,
}

#[derive(Debug, Default)]
struct DiscoveryLedger {
    next: u64,
    running: BTreeSet<u64>,
    // Selector each running voltage child has open
    voltage_reads: Vec<String>,
}

// Discoveries started before a reserve, as its wait found them
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EarlierDiscoveries {
    NoneRunning,
    Ended,
    StillRunning,
}

impl DiscoveriesInFlight {
    // Poisoned ledger still whole (nothing panics while holding it)
    fn ledger(&self) -> MutexGuard<'_, DiscoveryLedger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // Start only in lock section reading held list (takes opi-hub guard)
    pub(super) fn start(self: &Arc<Self>, _held_read: &HubGuard<'_>) -> RunningDiscovery {
        let mut ledger = self.ledger();
        let id = ledger.next;
        ledger.next += 1;
        ledger.running.insert(id);
        RunningDiscovery {
            discoveries: Arc::clone(self),
            id,
        }
    }

    // Discoveries started from here on do not open the probe
    fn start_voltage_read(&self, selector: &str) -> RunningVoltageRead<'_> {
        self.ledger().voltage_reads.push(selector.to_owned());
        RunningVoltageRead {
            discoveries: self,
            selector: selector.to_owned(),
        }
    }

    // Mark (earlier discoveries have lower id)
    // Read only in lock section that reserves (takes opi-hub guard)
    pub(super) fn mark(&self, _reserved: &HubGuard<'_>) -> u64 {
        self.ledger().next
    }

    // Wait up to limit for discoveries started before mark
    //   return: none running, ended, or still running at limit
    pub(super) fn wait_before(&self, mark: u64, limit: std::time::Duration) -> EarlierDiscoveries {
        let ledger = self.ledger();
        if ledger.running.range(..mark).next().is_none() {
            return EarlierDiscoveries::NoneRunning;
        }
        // Counted under lock (test then sees call inside wait)
        #[cfg(test)]
        self.waiters.fetch_add(1, Ordering::SeqCst);
        let (ledger, _) = self
            .ended
            .wait_timeout_while(ledger, limit, |ledger| {
                ledger.running.range(..mark).next().is_some()
            })
            .unwrap_or_else(PoisonError::into_inner);
        #[cfg(test)]
        self.waiters.fetch_sub(1, Ordering::SeqCst);
        if ledger.running.range(..mark).next().is_none() {
            EarlierDiscoveries::Ended
        } else {
            EarlierDiscoveries::StillRunning
        }
    }

    #[cfg(test)]
    pub(super) fn waiters(&self) -> usize {
        self.waiters.load(Ordering::SeqCst)
    }
}

// Running discovery (ends on drop, on every exit)
#[derive(Debug)]
pub(super) struct RunningDiscovery {
    discoveries: Arc<DiscoveriesInFlight>,
    id: u64,
}

impl Drop for RunningDiscovery {
    fn drop(&mut self) {
        self.discoveries.ledger().running.remove(&self.id);
        self.discoveries.ended.notify_all();
    }
}

// Running voltage child (ends on drop, on every exit)
#[derive(Debug)]
struct RunningVoltageRead<'a> {
    discoveries: &'a DiscoveriesInFlight,
    selector: String,
}

impl Drop for RunningVoltageRead<'_> {
    fn drop(&mut self) {
        let reads = &mut self.discoveries.ledger().voltage_reads;
        if let Some(at) = reads.iter().position(|read| *read == self.selector) {
            reads.swap_remove(at);
        }
    }
}

// Read held probes and start discovery in one lock section
// Later reserving claim waits for it until its guard drops
pub(super) fn start_unheld(state: &RpcState) -> (Vec<String>, RunningDiscovery) {
    let hub = state.lock();
    (hub.hub.held_selectors(), state.discoveries.start(&hub))
}

// Discover without opening probes opi-hub holds
pub(super) fn discover_unheld(state: &RpcState) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
    let (held, _running) = start_unheld(state);
    discover_timed(state, &held)
}

// Discover skipping held probes and those a voltage child has open
//
// Only held is for the reply (a probe under a voltage read is not in_use)
// Prints the hub-discovery line if timing on
pub(super) fn discover_timed(
    state: &RpcState,
    held: &[String],
) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
    let started = Instant::now();
    let mut skipped = held.to_vec();
    skipped.extend_from_slice(&state.discoveries.ledger().voltage_reads);
    let result = state.discovery.discover_skipping(&skipped);
    if opi_protocol::timing_enabled() {
        crate::lifecycle::hub_log(&discovery_line(
            opi_protocol::timing_clock_ms(),
            started.elapsed(),
            held.len(),
            &result,
        ));
    }
    result
}

// Timing line per discovery (OPI_HUB_TIMING=1)
// Failure lists no probes and gives hub.doctor word
pub(super) fn discovery_line(
    at_unix_ms: u128,
    total: std::time::Duration,
    held: usize,
    result: &Result<Vec<ProbeRecord>, DiscoveryFailure>,
) -> String {
    let (probes, outcome) = match result {
        Ok(probes) => (probes.len(), "ok"),
        Err(error) => (0, discovery_code(error)),
    };
    format!(
        "TIMING hub-discovery at_unix_ms={at_unix_ms} total_us={} held={held} probes={probes} outcome={outcome}",
        total.as_micros()
    )
}

// Listed probe connection_state, as discovery saw it
// Held by session or reservation is in_use (unopened by discovery)
pub(super) fn listed_connection_state(
    probe: &ProbeRecord,
    held: &[String],
) -> ProbeConnectionState {
    if held.contains(&probe.selector) {
        return ProbeConnectionState::InUse;
    }
    match probe.connection_state {
        crate::ConnectionState::Available => ProbeConnectionState::Available,
        crate::ConnectionState::Busy => ProbeConnectionState::Busy,
        crate::ConnectionState::PermissionDenied => ProbeConnectionState::PermissionDenied,
        crate::ConnectionState::Disconnected => ProbeConnectionState::Error,
    }
}

// Stable discovery failure reason (hub.doctor words, no backend text)
pub(super) fn discovery_code(error: &DiscoveryFailure) -> &'static str {
    match error {
        DiscoveryFailure::NoDevice => "no_device",
        DiscoveryFailure::Permission(_) => "permission",
        DiscoveryFailure::Busy(_) => "busy_device",
        DiscoveryFailure::Backend(_) => "driver",
        DiscoveryFailure::AmbiguousSelection { .. } => "ambiguous_probe",
    }
}

// Selected probe, held list and the discovery guard
struct Selected {
    probe: ProbeRecord,
    held: Vec<String>,
    since: Instant,
    _running: RunningDiscovery,
}

// Parse probe, refuse positional or blank, discover unheld, select
fn select_requested(
    state: &RpcState,
    id: &RpcId,
    params: Option<&Value>,
    method: Method,
) -> Result<Selected, Box<RpcResponse>> {
    // Reject positional array (serde would accept it for params struct)
    let probe = params
        .filter(|params| params.is_object())
        .and_then(|params| ProbeVtrefParams::deserialize(params).ok())
        .map(|params| params.probe)
        .filter(|probe| !probe.trim().is_empty());
    let Some(probe) = probe else {
        return Err(Box::new(invalid_params(id.clone(), "probe required")));
    };
    // Guard kept in Selected, vtref holds it over its voltage child
    let (held, running) = start_unheld(state);
    let since = Instant::now();
    match discover_timed(state, &held).and_then(|probes| select_probe(probes, &probe)) {
        Ok(probe) => Ok(Selected {
            probe,
            held,
            since,
            _running: running,
        }),
        Err(error) => Err(Box::new(session_reply(id.clone(), &error.into(), method))),
    }
}

// Unheld jlink or stlink probe read by a voltage child, others none
// Unknown probe is discovery failure
pub(super) fn probe_vtref(state: &RpcState, id: RpcId, params: Option<&Value>) -> RpcResponse {
    let selected = match select_requested(state, &id, params, Method::ProbeVtref) {
        Ok(selected) => selected,
        Err(response) => return *response,
    };
    let probe = &selected.probe;
    let millivolts = probe_rs_voltage(state, probe, &selected.held, selected.since);
    let result = ProbeVtrefResult {
        target_voltage_mv: millivolts,
    };
    RpcResponse::success(id, encoded(&result))
}

// No probe reports a chip temperature
pub(super) fn probe_temperature(
    state: &RpcState,
    id: RpcId,
    params: Option<&Value>,
) -> RpcResponse {
    // Selected only to refuse an unknown name, dropped here
    if let Err(response) = select_requested(state, &id, params, Method::ProbeTemperature) {
        return *response;
    }
    let result = ProbeTemperatureResult {
        millicelsius: None,
        peak_millicelsius: None,
    };
    RpcResponse::success(id, encoded(&result))
}

// Value read, or none with one hub log line naming what was not read
fn or_logged<T>(
    probe: &ProbeRecord,
    what: &str,
    read: Result<Option<T>, impl std::fmt::Display>,
) -> Option<T> {
    read.unwrap_or_else(|reason| {
        crate::lifecycle::hub_log(&format!("opi-hub: {}: no {what}: {reason}", probe.selector));
        None
    })
}

// Unheld jlink or stlink voltage through the discovery source
// Held probe and other kinds read none, no child started
fn probe_rs_voltage(
    state: &RpcState,
    probe: &ProbeRecord,
    held: &[String],
    since: Instant,
) -> Option<u64> {
    if held.contains(&probe.selector) || !reads_target_voltage(probe) {
        return None;
    }
    let _reading = state.discoveries.start_voltage_read(&probe.selector);
    or_logged(
        probe,
        "voltage from the probe",
        state.discovery.target_voltage(probe, since),
    )
}

// Probe kinds probe-rs reads target voltage of (every kind decided)
fn reads_target_voltage(probe: &ProbeRecord) -> bool {
    match probe.protocol() {
        Some(ProbeProtocol::Jlink | ProbeProtocol::Stlink) => true,
        Some(ProbeProtocol::CmsisDap) | None => false,
    }
}

pub(super) fn discover(state: &RpcState, id: RpcId) -> RpcResponse {
    let (held, _running) = start_unheld(state);
    match discover_timed(state, &held) {
        Ok(probes) => {
            // A listed probe whose recovery failed gets one more open
            let listed: Vec<String> = probes.iter().map(|probe| probe.selector.clone()).collect();
            state.lock().hub.probes_listed(&listed);
            let probes = probes
                .into_iter()
                .map(|probe| ProbeIdentity {
                    kind: probe.kind(),
                    board_revision: None,
                    connection_state: listed_connection_state(&probe, &held).into(),
                    selector: probe.selector,
                    serial: probe.serial,
                    firmware_version: probe.firmware,
                    capabilities: probe.capabilities,
                    target_voltage_mv: None,
                })
                .collect();
            RpcResponse::success(id, encoded(&ProbeListResult { probes }))
        }
        Err(error) => session_reply(id, &error.into(), Method::ProbeList),
    }
}
