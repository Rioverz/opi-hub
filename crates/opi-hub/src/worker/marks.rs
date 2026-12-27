//! Probes a worker kill may have wedged (kept past the session)
//!
//! A kill of a worker that held the probe marks it killed in use
//! The next attach or detect open of it is the recovery attempt
//! A failed attempt blocks opens of it until a probe list

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use opi_protocol::{SessionDetachedReason, WorkerErrorCode, WorkerReply};

use super::WorkerError;

/// How the worker that held the probe ended
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KillPath {
    /// Killed after a missed deadline
    Deadline,
    /// Killed after an abort
    Abort,
    /// Killed at a stop (Shutdown not answered in the bound)
    Stop,
    /// Crashed, or ended on a malformed reply or an IPC failure
    Crash,
}

impl KillPath {
    fn word(self) -> &'static str {
        match self {
            Self::Deadline => "deadline",
            Self::Abort => "abort",
            Self::Stop => "stop",
            Self::Crash => "crash",
        }
    }
}

/// What opi-hub knows of a probe after a kill
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProbeMark {
    /// Next open is the recovery attempt
    KilledInUse(KillPath),
    /// Recovery open failed (path and error kept), no open until a list
    RecoveryFailed { path: KillPath, error: String },
}

/// Probe marks of one hub, keyed by canonical probe selector
///
/// Leaf lock (no worker I/O or other lock taken under it)
#[derive(Debug, Clone, Default)]
pub(crate) struct ProbeMarks(Arc<Mutex<HashMap<String, ProbeMark>>>);

impl ProbeMarks {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, ProbeMark>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Mark of `probe` (None when unmarked)
    pub(crate) fn mark(&self, probe: &str) -> Option<ProbeMark> {
        self.lock().get(probe).cloned()
    }

    /// Failed recovery error of `probe` (None unless recovery failed)
    pub(crate) fn needs_replug(&self, probe: &str) -> Option<String> {
        match self.mark(probe)? {
            ProbeMark::RecoveryFailed { error, .. } => Some(error),
            ProbeMark::KilledInUse(_) => None,
        }
    }

    /// Worker holding `probe` was killed (never lowers recovery failed)
    pub(crate) fn killed(&self, probe: &str, path: KillPath) {
        let mut marks = self.lock();
        if matches!(marks.get(probe), Some(ProbeMark::RecoveryFailed { .. })) {
            return;
        }
        marks.insert(probe.to_owned(), ProbeMark::KilledInUse(path));
        drop(marks);
        crate::lifecycle::hub_log(&format!(
            "probe: {probe} killed in use (path={})",
            path.word()
        ));
    }

    /// Open of a marked `probe` ended with `result` (recovery verdict)
    ///
    /// Success clears the mark, a probe-side failure fails recovery
    /// A refusal the probe answered leaves it for the next open
    pub(crate) fn opened(&self, probe: &str, result: &Result<WorkerReply, WorkerError>) {
        let mut marks = self.lock();
        let Some(&ProbeMark::KilledInUse(path)) = marks.get(probe) else {
            return;
        };
        let line = match result {
            Ok(_) => {
                marks.remove(probe);
                format!("probe: {probe} recovered at open")
            }
            Err(error) if open_failed(error) => {
                marks.insert(
                    probe.to_owned(),
                    ProbeMark::RecoveryFailed {
                        path,
                        error: error.to_string(),
                    },
                );
                format!(
                    "probe: {probe} recovery failed at open; it may need a replug ({})",
                    replug_code()
                )
            }
            Err(_) => return,
        };
        drop(marks);
        crate::lifecycle::hub_log(&line);
    }

    /// Give failed recoveries of listed `probes` one more open
    pub(crate) fn listed(&self, probes: &[String]) {
        let mut marks = self.lock();
        let mut armed = Vec::new();
        for probe in probes {
            if let Some(mark) = marks.get_mut(probe)
                && let ProbeMark::RecoveryFailed { path, .. } = *mark
            {
                *mark = ProbeMark::KilledInUse(path);
                armed.push(probe.clone());
            }
        }
        drop(marks);
        for probe in armed {
            crate::lifecycle::hub_log(&format!(
                "probe: {probe} listed again; next open is a recovery attempt"
            ));
        }
    }
}

/// Wire name of the replug detach code (serde name, no second literal)
pub(crate) fn replug_code() -> String {
    serde_json::to_value(SessionDetachedReason::ProbeNeedsReplug)
        .ok()
        .and_then(|code| code.as_str().map(str::to_owned))
        .unwrap_or_default()
}

// Whether open failed at the probe (worker lost or probe-side code)
fn open_failed(error: &WorkerError) -> bool {
    match error {
        WorkerError::Timeout
        | WorkerError::Crashed
        | WorkerError::Malformed(_)
        | WorkerError::Ipc(_) => true,
        WorkerError::Typed { code, .. }
        | WorkerError::WriteFault { code, .. }
        | WorkerError::ReadFault { code, .. } => probe_code(*code),
        WorkerError::QueueFull
        | WorkerError::ProbeMismatch { .. }
        | WorkerError::Catalog { .. }
        | WorkerError::Stopped
        | WorkerError::Aborted
        | WorkerError::Cancelled
        | WorkerError::DeadlineStopped { .. }
        | WorkerError::CancelledAfterWrite { .. }
        | WorkerError::LineTooLong { .. }
        | WorkerError::Expired => false,
    }
}

// Whether worker code means the probe failed (each code listed)
fn probe_code(code: WorkerErrorCode) -> bool {
    match code {
        WorkerErrorCode::ProbeOpenFailed
        | WorkerErrorCode::ProbeFailed
        | WorkerErrorCode::ProbeDisconnected => true,
        WorkerErrorCode::AccessFault
        | WorkerErrorCode::AlreadyAttached
        | WorkerErrorCode::AmbiguousMainFlash
        | WorkerErrorCode::BreakpointCleanupFailed
        | WorkerErrorCode::CoreNotHalted
        | WorkerErrorCode::CoreStateUnknown
        | WorkerErrorCode::FlashEraseFailed
        | WorkerErrorCode::FlashFailed
        | WorkerErrorCode::FlashGateRejected
        | WorkerErrorCode::ImageStagingFailed
        | WorkerErrorCode::InvalidDebugInfo
        | WorkerErrorCode::InvalidImageEncoding
        | WorkerErrorCode::InvalidWorkerState
        | WorkerErrorCode::NoDebugInfo
        | WorkerErrorCode::NotAttached
        // Held by another program, not wedged
        | WorkerErrorCode::ProbeBusy
        | WorkerErrorCode::ProbeSelectionRequired
        | WorkerErrorCode::ReadFailed
        | WorkerErrorCode::RttAmbiguous
        | WorkerErrorCode::RttChannelMissing
        | WorkerErrorCode::RttCorrupted
        | WorkerErrorCode::RttNotAttached
        | WorkerErrorCode::RttNotFound
        | WorkerErrorCode::TargetAttachFailed
        | WorkerErrorCode::TargetLocked
        | WorkerErrorCode::TargetLost
        | WorkerErrorCode::TargetNotDetected
        | WorkerErrorCode::TargetOperationFailed
        | WorkerErrorCode::TransportMismatch
        | WorkerErrorCode::TransportSelectFailed
        | WorkerErrorCode::TransportUnknown
        | WorkerErrorCode::UnsupportedAccessWidth
        | WorkerErrorCode::UnsupportedFlashRegion
        | WorkerErrorCode::UnsupportedOperation
        | WorkerErrorCode::UnsupportedSpeed
        | WorkerErrorCode::WatchpointCleanupFailed
        | WorkerErrorCode::WatchpointRefused
        | WorkerErrorCode::WatchpointUnitsExhausted => false,
    }
}
