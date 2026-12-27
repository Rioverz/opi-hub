//! Probe discovery and probe facts in replies

use super::*;
use std::time::Instant;

use crate::ConnectionState;

use opi_protocol::{
    HostOs, ProbeAccess, ProbeIdentity, ProbeListResult, ProbeProtocol, ProbeTemperatureResult,
    ProbeVtrefParams, ProbeVtrefResult,
};

// Running voltage reads in start order (each opens an unheld probe)
// A probe may be reserved after its read started
#[derive(Debug, Default)]
pub(super) struct VoltageReads {
    ledger: Mutex<ReadLedger>,
    ended: Condvar,
    #[cfg(test)]
    waiters: std::sync::atomic::AtomicUsize,
}

#[derive(Debug, Default)]
struct ReadLedger {
    next: u64,
    running: BTreeSet<u64>,
}

// Voltage reads started before a reserve, as its wait found them
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EarlierReads {
    NoneRunning,
    Ended,
    StillRunning,
}

impl VoltageReads {
    // Poisoned ledger still whole (nothing panics while holding it)
    fn ledger(&self) -> MutexGuard<'_, ReadLedger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // Start only in lock section reading the holds (takes opi-hub guard)
    pub(super) fn start(self: &Arc<Self>, _holds_read: &HubGuard<'_>) -> RunningRead {
        let mut ledger = self.ledger();
        let id = ledger.next;
        ledger.next += 1;
        ledger.running.insert(id);
        RunningRead {
            reads: Arc::clone(self),
            id,
        }
    }

    // Mark (earlier reads have lower id)
    // Read only in lock section that reserves (takes opi-hub guard)
    pub(super) fn mark(&self, _reserved: &HubGuard<'_>) -> u64 {
        self.ledger().next
    }

    // Wait up to limit for voltage reads started before mark
    //   return: none running, ended, or still running at limit
    pub(super) fn wait_before(&self, mark: u64, limit: std::time::Duration) -> EarlierReads {
        let ledger = self.ledger();
        if ledger.running.range(..mark).next().is_none() {
            return EarlierReads::NoneRunning;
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
            EarlierReads::Ended
        } else {
            EarlierReads::StillRunning
        }
    }

    #[cfg(test)]
    pub(super) fn waiters(&self) -> usize {
        self.waiters.load(Ordering::SeqCst)
    }
}

// Running voltage read (ends on drop, on every exit)
#[derive(Debug)]
pub(super) struct RunningRead {
    reads: Arc<VoltageReads>,
    id: u64,
}

impl Drop for RunningRead {
    fn drop(&mut self) {
        self.reads.ledger().running.remove(&self.id);
        self.reads.ended.notify_all();
    }
}

// Discover, hub-discovery line if timing on
pub(super) fn discover_timed(state: &RpcState) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
    let started = Instant::now();
    let result = state.discovery.discover();
    if opi_protocol::timing_enabled() {
        crate::lifecycle::hub_log(&discovery_line(
            opi_protocol::timing_clock_ms(),
            started.elapsed(),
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
    result: &Result<Vec<ProbeRecord>, DiscoveryFailure>,
) -> String {
    let (probes, outcome) = match result {
        Ok(probes) => (probes.len(), "ok"),
        Err(error) => (0, discovery_code(error)),
    };
    format!(
        "TIMING hub-discovery at_unix_ms={at_unix_ms} total_us={} probes={probes} outcome={outcome}",
        total.as_micros()
    )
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

// Parse probe, refuse positional or blank, discover, select
fn select_requested(
    state: &RpcState,
    id: &RpcId,
    params: Option<&Value>,
    method: Method,
) -> Result<ProbeRecord, Box<RpcResponse>> {
    // Reject positional array (serde would accept it for params struct)
    let probe = params
        .filter(|params| params.is_object())
        .and_then(|params| ProbeVtrefParams::deserialize(params).ok())
        .map(|params| params.probe)
        .filter(|probe| !probe.trim().is_empty());
    let Some(probe) = probe else {
        return Err(Box::new(invalid_params(id.clone(), "probe required")));
    };
    discover_timed(state)
        .and_then(|probes| select_probe(probes, &probe))
        .map_err(|error| Box::new(session_reply(id.clone(), &error.into(), method)))
}

// Unheld jlink or stlink probe read by a voltage child, others none
// Unknown probe is discovery failure
pub(super) fn probe_vtref(state: &RpcState, id: RpcId, params: Option<&Value>) -> RpcResponse {
    let since = Instant::now();
    let probe = match select_requested(state, &id, params, Method::ProbeVtref) {
        Ok(probe) => probe,
        Err(response) => return *response,
    };
    let result = ProbeVtrefResult {
        target_voltage_mv: probe_rs_voltage(state, &probe, since),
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

// Start a voltage read of an unheld probe (None when opi-hub holds it)
// Holds read and read started in one lock section
fn start_unheld(state: &RpcState, selector: &str) -> Option<RunningRead> {
    let hub = state.lock();
    if hub.hub.probe_holds().contains_key(selector) {
        return None;
    }
    Some(state.voltage_reads.start(&hub))
}

// Unheld jlink or stlink voltage through the discovery source
// Held probe and other kinds read none, no child started
fn probe_rs_voltage(state: &RpcState, probe: &ProbeRecord, since: Instant) -> Option<u64> {
    if !reads_target_voltage(probe) {
        return None;
    }
    // Read registered over its voltage child (a later claim waits for it)
    let _reading = start_unheld(state, &probe.selector)?;
    or_logged(
        probe,
        "voltage from the probe",
        state.discovery.target_voltage(probe, since),
    )
}

// Probe kinds whose target voltage is worth an open (every kind decided)
// An open can end the debug session of another program
fn reads_target_voltage(probe: &ProbeRecord) -> bool {
    match probe.protocol() {
        // probe-rs jlink/mod.rs:1299 and stlink/mod.rs:333
        Some(ProbeProtocol::Jlink | ProbeProtocol::Stlink) => true,
        // Blackmagic reads one too, but its open changes the reset line
        Some(
            ProbeProtocol::Blackmagic
            | ProbeProtocol::CmsisDap
            | ProbeProtocol::Xds110
            | ProbeProtocol::Ftdi
            | ProbeProtocol::Wlink
            | ProbeProtocol::Ch347
            | ProbeProtocol::TiIcdi,
        )
        | None => false,
    }
}

// Rights of this user on a listed probe
// probe-rs checks them on Linux only
fn listed_access(state: ConnectionState, host: HostOs) -> ProbeAccess {
    match (state, host) {
        (ConnectionState::PermissionDenied, _) => ProbeAccess::Denied,
        (ConnectionState::Available, HostOs::Linux) => ProbeAccess::Allowed,
        (ConnectionState::Available, HostOs::Windows | HostOs::Unsupported) => {
            ProbeAccess::NotChecked
        }
    }
}

// Listed probes as clients see them (holds read after the discovery)
pub(super) fn identities(
    probes: Vec<ProbeRecord>,
    holds: &BTreeMap<String, Option<SessionId>>,
    host: HostOs,
) -> Vec<ProbeIdentity> {
    let identity = |probe: ProbeRecord| {
        let hold = holds.get(&probe.selector);
        ProbeIdentity {
            kind: probe.kind(),
            session_id: hold.copied().flatten(),
            attaching: hold.is_some_and(Option::is_none),
            access: listed_access(probe.connection_state, host).into(),
            selector: probe.selector,
            serial: probe.serial,
            firmware_version: probe.firmware,
            capabilities: probe.capabilities,
        }
    };
    probes.into_iter().map(identity).collect()
}

pub(super) fn discover(state: &RpcState, id: RpcId) -> RpcResponse {
    match discover_timed(state) {
        Ok(probes) => {
            // A listed probe whose recovery failed gets one more open
            let listed: Vec<String> = probes.iter().map(|probe| probe.selector.clone()).collect();
            let holds = {
                let hub = state.lock();
                hub.hub.probes_listed(&listed);
                hub.hub.probe_holds()
            };
            let probes = identities(probes, &holds, HostOs::current());
            RpcResponse::success(id, encoded(&ProbeListResult { probes }))
        }
        Err(error) => session_reply(id, &error.into(), Method::ProbeList),
    }
}
