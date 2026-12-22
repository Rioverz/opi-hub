//! Probe discovery, selection and session worker factories

use std::time::Instant;

use super::*;
use crate::worker::VoltageFailure;

pub trait DiscoverySource: Debug + Send + Sync {
    fn discover(&self) -> Result<Vec<ProbeRecord>, DiscoveryFailure>;

    /// Discover without opening held probes (held or being taken by opi-hub)
    ///
    /// Source that opens nothing ignores the list
    fn discover_skipping(&self, _held: &[String]) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        self.discover()
    }

    /// Target voltage in millivolts of one unheld probe, opened briefly
    ///
    /// Gets the deadline left of the discovery started at `since`
    /// Source that opens nothing reads none
    fn target_voltage(
        &self,
        _probe: &ProbeRecord,
        _since: Instant,
    ) -> Result<Option<u64>, VoltageFailure> {
        Ok(None)
    }
}

impl<T: DiscoverySource + ?Sized> DiscoverySource for Box<T> {
    fn discover(&self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        (**self).discover()
    }

    fn discover_skipping(&self, held: &[String]) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        (**self).discover_skipping(held)
    }

    fn target_voltage(
        &self,
        probe: &ProbeRecord,
        since: Instant,
    ) -> Result<Option<u64>, VoltageFailure> {
        (**self).target_voltage(probe, since)
    }
}

impl<T: DiscoverySource + ?Sized> DiscoverySource for Arc<T> {
    fn discover(&self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        (**self).discover()
    }

    fn discover_skipping(&self, held: &[String]) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        (**self).discover_skipping(held)
    }

    fn target_voltage(
        &self,
        probe: &ProbeRecord,
        since: Instant,
    ) -> Result<Option<u64>, VoltageFailure> {
        (**self).target_voltage(probe, since)
    }
}

/// Deadline left after `elapsed`, none when used up
pub(crate) fn voltage_budget(deadline: Duration, elapsed: Duration) -> Option<Duration> {
    deadline.checked_sub(elapsed).filter(|left| !left.is_zero())
}

// 2^64 as f64, first value a u64 cannot hold
const U64_LIMIT: f64 = 18_446_744_073_709_551_616.0;

/// Volts to millivolts rounded, none if negative, NaN, infinite or huge
pub(crate) fn millivolts(volts: f64) -> Option<u64> {
    if !volts.is_finite() || volts < 0.0 {
        return None;
    }
    let millivolts = (volts * 1000.0).round();
    if millivolts >= U64_LIMIT {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "finite, not negative and under 2^64, so exact"
    )]
    let millivolts = millivolts as u64;
    Some(millivolts)
}

/// Select probe by name (exact selector first, then serial)
pub fn select_probe(probes: Vec<ProbeRecord>, name: &str) -> Result<ProbeRecord, DiscoveryFailure> {
    let mut matches = opi_protocol::probes_named(name, probes);
    match matches.len() {
        0 => Err(DiscoveryFailure::NoDevice),
        1 => usable(matches.remove(0)),
        _ => Err(DiscoveryFailure::AmbiguousSelection {
            name: name.into(),
            candidates: matches.into_iter().map(|probe| probe.selector).collect(),
        }),
    }
}

// Refuse probe unopenable by kind before start
// Other claim failure is a driver fault, as hub.doctor reports
fn usable(probe: ProbeRecord) -> Result<ProbeRecord, DiscoveryFailure> {
    match probe.connection_state {
        ConnectionState::PermissionDenied => Err(DiscoveryFailure::Permission(probe.selector)),
        ConnectionState::Busy => Err(DiscoveryFailure::Busy(probe.selector)),
        ConnectionState::Disconnected => Err(DiscoveryFailure::Backend(probe.selector)),
        ConnectionState::Available => Ok(probe),
    }
}

#[derive(Debug, Clone)]
pub struct WorkerDiscoverySource {
    program: WorkerProgram,
    // Discovery child run limit (killed after)
    deadline: Duration,
    // First discovery of a cold worker build runs to its budget
    cold: Option<Arc<crate::worker::ColdStarts>>,
}

impl WorkerDiscoverySource {
    pub fn new(program: WorkerProgram, deadline: Duration) -> Self {
        Self {
            program,
            deadline,
            cold: None,
        }
    }

    /// Give discoveries the hub cold state
    #[must_use]
    pub(crate) fn with_cold_starts(mut self, cold: Arc<crate::worker::ColdStarts>) -> Self {
        self.cold = Some(cold);
        self
    }
}

impl DiscoverySource for WorkerDiscoverySource {
    fn discover(&self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        self.discover_skipping(&[])
    }

    fn discover_skipping(&self, held: &[String]) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        let records = match &self.cold {
            Some(cold) => {
                let start = cold.discovery(self.deadline);
                let stop = start.is_cold().then(|| cold.stop_flag());
                let records =
                    crate::worker::discover_via_worker(&self.program, held, start.timeout, stop)?;
                cold.warmed(&start);
                records
            }
            None => crate::worker::discover_via_worker(&self.program, held, self.deadline, None)?,
        };
        Ok(records)
    }

    // Warm deadline only, never the cold budget
    fn target_voltage(
        &self,
        probe: &ProbeRecord,
        since: Instant,
    ) -> Result<Option<u64>, VoltageFailure> {
        let left =
            voltage_budget(self.deadline, since.elapsed()).ok_or(VoltageFailure::NoTimeLeft)?;
        let volts = crate::worker::voltage_via_worker(&self.program, &probe.selector, left)?;
        Ok(volts.and_then(millivolts))
    }
}

pub trait SessionWorker: Clone + Debug + Send {
    fn generation(&self) -> u64;
    fn execute(&self, command: WorkerCommand) -> Result<WorkerReply, WorkerError>;
    /// Execute unless cutoff has passed (then Expired, nothing sent)
    fn execute_by(
        &self,
        command: WorkerCommand,
        cutoff: Option<Instant>,
    ) -> Result<WorkerReply, WorkerError> {
        if crate::worker::start_expired(cutoff, Instant::now()) {
            return Err(WorkerError::Expired);
        }
        self.execute(command)
    }
    /// Execute with watch unless `cutoff` has passed
    ///
    /// Past cutoff the watch finishes [`WorkerError::Expired`] as driver
    /// Caller checks first, so a test double may ignore it
    fn execute_watched_by(
        &self,
        command: WorkerCommand,
        watch: Box<dyn crate::worker::Watch>,
        cutoff: Option<Instant>,
    ) -> Result<(), WorkerError>;
    /// Command deadlines
    fn deadlines(&self) -> opi_protocol::CommandDeadlines;
    /// Ask cancel of in-flight command without waiting (see long op)
    fn cancel(&self);
    fn shutdown(&self) -> Result<(), WorkerError>;
    /// Name the session this worker serves (timing line)
    fn tag_session(&self, _session: SessionId) {}
    /// Mark worker hub-stopped (unscaled stop waits, test workers no-op)
    fn hub_stop(&self) {}
    /// Keep file mapped by worker of that generation until it ends
    ///
    /// Test workers map nothing and drop it
    fn keep_file(&self, _file: Box<dyn Send>, _generation: u64) {}
}

impl SessionWorker for WorkerSupervisor {
    fn generation(&self) -> u64 {
        self.generation()
    }

    fn execute(&self, command: WorkerCommand) -> Result<WorkerReply, WorkerError> {
        self.request(command)
    }

    // Driver checks the cutoff when it takes the command
    fn execute_by(
        &self,
        command: WorkerCommand,
        cutoff: Option<Instant>,
    ) -> Result<WorkerReply, WorkerError> {
        self.request_by(command, cutoff)
    }

    fn execute_watched_by(
        &self,
        command: WorkerCommand,
        watch: Box<dyn crate::worker::Watch>,
        cutoff: Option<Instant>,
    ) -> Result<(), WorkerError> {
        self.request_watched(command, watch, cutoff)
    }

    fn deadlines(&self) -> opi_protocol::CommandDeadlines {
        self.deadlines()
    }

    fn cancel(&self) {
        self.cancel();
    }

    fn shutdown(&self) -> Result<(), WorkerError> {
        self.shutdown()
    }

    fn tag_session(&self, session: SessionId) {
        self.tag_session(session);
    }

    fn keep_file(&self, file: Box<dyn Send>, generation: u64) {
        self.keep_file(file, generation);
    }
}

pub trait SessionWorkerFactory: Debug {
    type Worker: SessionWorker;
    fn start(&mut self, probe: &ProbeRecord) -> Result<Self::Worker, WorkerError>;
}

#[derive(Debug, Clone)]
pub struct SupervisorWorkerFactory {
    config: SupervisorConfig,
    // Kills of its workers mark their probe here
    marks: ProbeMarks,
    // First start of a cold worker build waits its budget
    cold: Option<Arc<crate::worker::ColdStarts>>,
}

impl SupervisorWorkerFactory {
    pub fn new(config: SupervisorConfig) -> Self {
        Self {
            config,
            marks: ProbeMarks::default(),
            cold: None,
        }
    }

    /// Give first starts the hub cold state
    #[must_use]
    pub(crate) fn with_cold_starts(mut self, cold: Arc<crate::worker::ColdStarts>) -> Self {
        self.cold = Some(cold);
        self
    }

    /// Start that never takes the cold budget (a crash rebuild)
    pub(crate) fn start_warm(
        &mut self,
        probe: &ProbeRecord,
    ) -> Result<WorkerSupervisor, WorkerError> {
        self.start_with(probe, None)
    }

    fn start_with(
        &self,
        probe: &ProbeRecord,
        cold: Option<&Arc<crate::worker::ColdStarts>>,
    ) -> Result<WorkerSupervisor, WorkerError> {
        let mut config = self.config.clone();
        config.program = config.program.with_probe_selector(&probe.selector);
        // Frozen deadlines take the probe driver class, any other is kept
        if config.deadlines == opi_protocol::CommandDeadlines::FROZEN {
            config.deadlines = opi_protocol::CommandDeadlines::for_driver(probe.protocol());
        }
        WorkerSupervisor::start_marked(config, self.marks.clone(), &probe.selector, cold)
    }

    /// Report worker kills and opens to the one hub mark store
    #[must_use]
    pub(crate) fn with_probe_marks(mut self, marks: ProbeMarks) -> Self {
        self.marks = marks;
        self
    }

    /// Status exchange deadline (max wait of a command for status)
    pub fn status_deadline(&self) -> std::time::Duration {
        Self::status_deadline_of(&self.config.deadlines)
    }

    /// [`Self::status_deadline`] under `deadlines`
    pub(crate) fn status_deadline_of(
        deadlines: &opi_protocol::CommandDeadlines,
    ) -> std::time::Duration {
        deadlines.for_command(&WorkerCommand::Status)
    }

    /// Memory read deadline (longest observer read)
    ///
    /// Max wait of a controller command for an observer read
    pub fn read_deadline(&self) -> std::time::Duration {
        Self::read_deadline_of(&self.config.deadlines)
    }

    /// [`Self::read_deadline`] under `deadlines`
    pub(crate) fn read_deadline_of(
        deadlines: &opi_protocol::CommandDeadlines,
    ) -> std::time::Duration {
        deadlines.for_command(&WorkerCommand::ReadMemory {
            address: 0,
            length: 1,
            access_width: None,
        })
    }
}

impl SessionWorkerFactory for SupervisorWorkerFactory {
    type Worker = WorkerSupervisor;

    fn start(&mut self, probe: &ProbeRecord) -> Result<Self::Worker, WorkerError> {
        self.start_with(probe, self.cold.as_ref())
    }
}

#[cfg(test)]
mod voltage_tests {
    use super::*;

    #[test]
    fn millivolts_round_volts_and_refuse_what_a_u64_cannot_hold() {
        assert_eq!(millivolts(3.2996), Some(3300));
        assert_eq!(millivolts(3.3004), Some(3300));
        assert_eq!(millivolts(0.0), Some(0));
        assert_eq!(millivolts(0.0005), Some(1));
        for refused in [
            -0.1,
            -0.0004,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            1e20,
        ] {
            assert_eq!(millivolts(refused), None, "{refused}");
        }
        // Millivolts just under 2^64 fit, just over do not
        assert_eq!(millivolts(1.8e16), Some(18_000_000_000_000_000_000));
        assert_eq!(millivolts(1.9e16), None);
    }

    #[test]
    fn voltage_budget_is_what_is_left_of_the_deadline() {
        let deadline = Duration::from_secs(5);
        assert_eq!(
            voltage_budget(deadline, Duration::from_secs(2)),
            Some(Duration::from_secs(3))
        );
        assert_eq!(voltage_budget(deadline, Duration::ZERO), Some(deadline));
        assert_eq!(voltage_budget(deadline, deadline), None);
        assert_eq!(voltage_budget(deadline, Duration::from_secs(6)), None);
    }
}
