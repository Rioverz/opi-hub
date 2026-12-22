use std::fmt::{self, Debug};
use std::sync::{Arc, Mutex, PoisonError};

use opi_protocol::{
    DetectionReason, DetectionWord, IdentityConfidence, IdentityWarning, TargetCatalogEntry,
    TargetIdentity, TargetProvenance, TargetTransport, WorkerCommand, WorkerErrorCode, WorkerReply,
};
use opi_target_catalog::{TargetError, Transport};

use crate::worker::{ColdStarts, ProbeMarks, bounded_refusal};
use crate::{SupervisorConfig, TargetCatalogService, WorkerError, WorkerSupervisor};

/// Observation code for resolution cancelled from outside
pub(crate) const CANCELLED: DetectionReason = DetectionReason::Hub(DetectionWord::Cancelled);
/// Observation code for probe answering on another transport than asked
pub(crate) const TRANSPORT_MISMATCH: DetectionReason =
    DetectionReason::Hub(DetectionWord::TransportMismatch);
const MALFORMED_REPLY: DetectionReason = DetectionReason::Hub(DetectionWord::MalformedReply);

/// Open detection access to one probe (outside any session, `target.resolve` only)
pub trait TargetDetector: Debug + Send + Sync {
    /// Open probe with exactly this selector
    fn open(&self, probe: &str) -> Result<Box<dyn DetectionChannel>, ObservationError>;
}

/// Detection on one opened probe
///
/// Runs probe-rs auto attach and drops the session, not read-only
/// Drop stops and reaps everything opened for the probe before returning
pub trait DetectionChannel: Debug + Send {
    /// Send one detect command (no reset, driver clock)
    ///
    ///   return: target probe-rs detected and the transport used
    fn detect(
        &mut self,
        transport: Option<Transport>,
    ) -> Result<(String, Transport), ObservationError>;

    /// End outstanding or later [`Self::detect`] from another thread
    fn aborter(&self) -> Aborter;
}

pub type Aborter = Box<dyn Fn() + Send>;

/// Probe observation failure (stable `code`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationError {
    pub code: DetectionReason,
    /// Worker text (cut to `MAX_REFUSAL_MESSAGE_BYTES`)
    pub detail: Option<String>,
}

impl ObservationError {
    pub fn new(code: DetectionReason) -> Self {
        Self { code, detail: None }
    }
}

/// Cancel one resolution from another thread (e.g. client disconnect)
///
/// Cancel aborts an outstanding detection
#[derive(Clone, Default)]
pub struct Cancellation(Arc<Mutex<CancelState>>);

#[derive(Default)]
struct CancelState {
    cancelled: bool,
    abort: Option<Aborter>,
}

impl Debug for Cancellation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Cancellation")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl Cancellation {
    pub fn cancel(&self) {
        let abort = {
            let mut state = self.state();
            state.cancelled = true;
            state.abort.take()
        };
        if let Some(abort) = abort {
            abort();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.state().cancelled
    }

    // Run abort on later cancel until disarmed (false if already cancelled)
    pub(crate) fn arm(&self, abort: Aborter) -> bool {
        let mut state = self.state();
        if state.cancelled {
            return false;
        }
        state.abort = Some(abort);
        true
    }

    pub(crate) fn disarm(&self) {
        self.state().abort = None;
    }

    fn state(&self) -> std::sync::MutexGuard<'_, CancelState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
pub(crate) enum ResolveError {
    Observation(ObservationError),
    Catalog(TargetError),
    /// probe-rs named no single target, or one `target.list` lacks (text)
    NotDetected(String),
}

impl From<ObservationError> for ResolveError {
    fn from(error: ObservationError) -> Self {
        Self::Observation(error)
    }
}

impl From<TargetError> for ResolveError {
    fn from(error: TargetError) -> Self {
        Self::Catalog(error)
    }
}

/// Target probe-rs detects on probe, as its `target.list` entry
///
/// Channel dropped (worker reaped) before return on every path
pub(crate) fn detect_target(
    catalog: &dyn TargetCatalogService,
    detector: &dyn TargetDetector,
    probe: &str,
    transport: Option<Transport>,
    cancel: &Cancellation,
) -> Result<(TargetCatalogEntry, Transport), ResolveError> {
    let detected = {
        let mut channel = detector.open(probe)?;
        if !cancel.arm(channel.aborter()) {
            return Err(ObservationError::new(CANCELLED).into());
        }
        let detected = channel.detect(transport);
        cancel.disarm();
        detected
    };
    if cancel.is_cancelled() {
        return Err(ObservationError::new(CANCELLED).into());
    }
    let (target, used) = match detected {
        Ok(detected) => detected,
        Err(ObservationError {
            code: DetectionReason::Worker(WorkerErrorCode::TargetNotDetected),
            detail,
        }) => return Err(ResolveError::NotDetected(detail.unwrap_or_default())),
        Err(error) => return Err(error.into()),
    };
    if transport.is_some_and(|requested| requested != used) {
        return Err(ObservationError::new(TRANSPORT_MISMATCH).into());
    }
    match catalog.find_target(&target)? {
        Some((entry, _)) => Ok((entry, used)),
        None => Err(ResolveError::NotDetected(unlisted(&target))),
    }
}

/// Refusal text of a detected name `target.list` does not hold
pub(crate) fn unlisted(target: &str) -> String {
    format!("probe-rs detected {target}, which target.list does not hold")
}

pub(crate) fn wire_transport(transport: Transport) -> TargetTransport {
    match transport {
        Transport::Swd => TargetTransport::Swd,
        Transport::Jtag => TargetTransport::Jtag,
        Transport::Cjtag => TargetTransport::Cjtag,
        Transport::CjtagShort => TargetTransport::CjtagShort,
    }
}

pub(crate) fn catalog_transport(transport: TargetTransport) -> Transport {
    match transport {
        TargetTransport::Swd => Transport::Swd,
        TargetTransport::Jtag => Transport::Jtag,
        TargetTransport::Cjtag => Transport::Cjtag,
        TargetTransport::CjtagShort => Transport::CjtagShort,
    }
}

/// Session target for a catalog entry on the transport used
///
/// Warning `identity_unverified` exactly for a user target file entry
pub(crate) fn session_identity(
    entry: &TargetCatalogEntry,
    transport: Transport,
    confidence: IdentityConfidence,
) -> TargetIdentity {
    TargetIdentity {
        probe_rs_target: entry.target.clone(),
        transport: wire_transport(transport).into(),
        provenance: entry.provenance.clone(),
        identity_confidence: Some(confidence),
        identity_warning: user_file(entry).then_some(IdentityWarning::IdentityUnverified),
    }
}

// Entry comes from a user target file (user family or correction)
// Exhaustive, so a new provenance fails to build (Unknown only matched)
pub(crate) fn user_file(entry: &TargetCatalogEntry) -> bool {
    match entry.provenance {
        TargetProvenance::User | TargetProvenance::OpiCorrection => true,
        TargetProvenance::Builtin | TargetProvenance::Unknown { .. } => false,
    }
}

/// Production detector (one worker per resolution)
///
/// Worker started for exact probe selector, never restarted
#[derive(Debug, Clone)]
pub struct WorkerDetector {
    config: SupervisorConfig,
    // Kills of its workers mark their probe here
    marks: ProbeMarks,
    // First start of a cold worker build waits its budget
    cold: Option<Arc<ColdStarts>>,
}

impl WorkerDetector {
    pub fn new(config: SupervisorConfig) -> Self {
        Self {
            config,
            marks: ProbeMarks::default(),
            cold: None,
        }
    }

    /// Give first starts the opi-hub cold state
    #[must_use]
    pub(crate) fn with_cold_starts(mut self, cold: Arc<ColdStarts>) -> Self {
        self.cold = Some(cold);
        self
    }

    /// Report worker kills and opens to the one hub mark store
    #[must_use]
    pub(crate) fn with_probe_marks(mut self, marks: ProbeMarks) -> Self {
        self.marks = marks;
        self
    }
}

impl TargetDetector for WorkerDetector {
    fn open(&self, probe: &str) -> Result<Box<dyn DetectionChannel>, ObservationError> {
        let mut config = self.config.clone();
        config.program = config.program.with_probe_selector(probe);
        config.max_restarts = 0;
        let worker =
            WorkerSupervisor::start_marked(config, self.marks.clone(), probe, self.cold.as_ref())
                .map_err(|_| {
                ObservationError::new(DetectionReason::Hub(DetectionWord::WorkerUnavailable))
            })?;
        Ok(Box::new(WorkerDetectionChannel { worker }))
    }
}

#[derive(Debug)]
struct WorkerDetectionChannel {
    worker: WorkerSupervisor,
}

impl Drop for WorkerDetectionChannel {
    fn drop(&mut self) {
        // Return after worker exits or is killed, and is reaped
        let _ = self.worker.shutdown();
    }
}

impl DetectionChannel for WorkerDetectionChannel {
    fn detect(
        &mut self,
        transport: Option<Transport>,
    ) -> Result<(String, Transport), ObservationError> {
        let reply = self
            .worker
            .request(WorkerCommand::Detect {
                transport: transport.map(wire_transport),
            })
            .map_err(|error| worker_observation(&error))?;
        let WorkerReply::Detected { target, transport } = reply else {
            return Err(ObservationError::new(MALFORMED_REPLY));
        };
        Ok((target, catalog_transport(transport)))
    }

    fn aborter(&self) -> Aborter {
        let worker = self.worker.clone();
        Box::new(move || worker.abort())
    }
}

fn worker_reason(error: &WorkerError) -> DetectionReason {
    let hub = DetectionReason::Hub;
    match error {
        WorkerError::Typed { code, .. }
        | WorkerError::WriteFault { code, .. }
        | WorkerError::ReadFault { code, .. } => DetectionReason::Worker(*code),
        WorkerError::ProbeMismatch { .. } => hub(DetectionWord::ProbeMismatch),
        // Line over cap (no detect line comes near it) or own catalog failed
        WorkerError::LineTooLong { .. } | WorkerError::Catalog { .. } => {
            hub(DetectionWord::CatalogError)
        }
        WorkerError::Timeout | WorkerError::DeadlineStopped { .. } => {
            hub(DetectionWord::WorkerTimeout)
        }
        WorkerError::QueueFull | WorkerError::Expired => hub(DetectionWord::WorkerBusy),
        WorkerError::Malformed(_) => MALFORMED_REPLY,
        WorkerError::Aborted | WorkerError::Cancelled | WorkerError::CancelledAfterWrite { .. } => {
            CANCELLED
        }
        WorkerError::Crashed | WorkerError::Ipc(_) | WorkerError::Stopped => {
            hub(DetectionWord::WorkerLost)
        }
    }
}

// Worker error as resolve reason and text
pub(crate) fn worker_observation(error: &WorkerError) -> ObservationError {
    ObservationError {
        code: worker_reason(error),
        detail: worker_detail(error),
    }
}

// Worker text kept in the reply (none for loss, timeout or cancel)
fn worker_detail(error: &WorkerError) -> Option<String> {
    match error {
        WorkerError::Typed { message, .. }
        | WorkerError::WriteFault { message, .. }
        | WorkerError::ReadFault { message, .. } => Some(message.clone()),
        WorkerError::Malformed(text) => Some(bounded_refusal(text.clone())),
        WorkerError::Ipc(failure) => Some(bounded_refusal(failure.message().to_owned())),
        WorkerError::ProbeMismatch { .. }
        | WorkerError::Catalog { .. }
        | WorkerError::LineTooLong { .. }
        | WorkerError::Timeout
        | WorkerError::QueueFull
        | WorkerError::Aborted
        | WorkerError::Cancelled
        | WorkerError::DeadlineStopped { .. }
        | WorkerError::CancelledAfterWrite { .. }
        | WorkerError::Crashed
        | WorkerError::Stopped
        | WorkerError::Expired => None,
    }
}

#[cfg(test)]
mod tests;
