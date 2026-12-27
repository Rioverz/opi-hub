//! Detach steps and their order
use opi_protocol::{DetachState, TargetStateKnowledge, WorkerDetachReason, WorkerReply};
use opi_worker_runtime::stderr_line;
use probe_rs::Session;

use crate::core_state::{status_reply, with_core_read};
use crate::probe_time::probed;

// Target steps of detach (so order is tested without probe)
pub(crate) trait DetachSteps {
    // None when read fails
    fn read_state(&mut self) -> Option<DetachState>;
    fn clear_breakpoints(&mut self) -> Result<(), probe_rs::Error>;
    fn clear_watchpoints(&mut self) -> Result<(), probe_rs::Error>;
    fn resume(&mut self) -> Result<(), probe_rs::Error>;
}

impl DetachSteps for Session {
    fn read_state(&mut self) -> Option<DetachState> {
        match with_core_read(self, |mut core| {
            Ok(status_reply(core.status()?, Vec::new()))
        }) {
            WorkerReply::Status { run_state, .. } => Some(run_state.into()),
            _ => None,
        }
    }

    fn clear_breakpoints(&mut self) -> Result<(), probe_rs::Error> {
        probed(|| self.clear_all_hw_breakpoints())
    }

    fn clear_watchpoints(&mut self) -> Result<(), probe_rs::Error> {
        probed(|| self.clear_all_hw_watchpoints())
    }

    fn resume(&mut self) -> Result<(), probe_rs::Error> {
        probed(|| self.core(0).and_then(|mut core| core.run()))
    }
}

// Detach before session drop (drop repeats clears, only logs errors)
//   order: clear, read, resume core if not running, read state again
// Remove once probe-rs reports drop errors or adds a release call
pub(crate) fn detach(steps: &mut impl DetachSteps, watchpoints: bool) -> WorkerReply {
    let initial_state = steps.read_state().unwrap_or(DetachState::Unknown);
    let breakpoints = steps.clear_breakpoints();
    if let Err(failure) = &breakpoints {
        stderr_line(&format!(
            "opi-probe-rs-worker: detach: clearing hardware breakpoints failed: {failure}"
        ));
    }
    // Clear unless attach read 0 units (failed unit reread fails detach)
    let watchpoints = if watchpoints {
        steps.clear_watchpoints()
    } else {
        Ok(())
    };
    if let Err(failure) = &watchpoints {
        stderr_line(&format!(
            "opi-probe-rs-worker: detach: clearing hardware watchpoints failed: {failure}"
        ));
    }
    let clear = breakpoints.and(watchpoints);
    // The clears may leave a running core halted, so read it again
    let after_clears = steps.read_state().unwrap_or(DetachState::Unknown);
    // Drop may still free a core a failed resume left halted
    let resume = (after_clears != DetachState::Running).then(|| steps.resume());
    if let Some(Err(failure)) = &resume {
        stderr_line(&format!(
            "opi-probe-rs-worker: detach: resuming the core failed: {failure}"
        ));
    }
    let (resulting_state, reason, target_state_uncertain) =
        detach_outcome(&clear, resume.as_ref(), steps.read_state());
    WorkerReply::Detached {
        initial_state,
        resulting_state,
        reason,
        target_state_uncertain,
    }
}

/// Detach outcome from clear, resume and read after them
///
/// Resume None when core already running, read None when it failed
/// Reason order is failed clear, then resume, then read
pub(crate) fn detach_outcome<E>(
    clear: &Result<(), E>,
    resume: Option<&Result<(), E>>,
    read: Option<DetachState>,
) -> (
    DetachState,
    Option<WorkerDetachReason>,
    TargetStateKnowledge,
) {
    let resulting_state = read.unwrap_or(DetachState::Unknown);
    let reason = if clear.is_err() {
        Some(WorkerDetachReason::ReleaseStepFailed)
    } else if matches!(resume, Some(Err(_))) {
        Some(WorkerDetachReason::ResumeFailed)
    } else if read.is_none() {
        Some(WorkerDetachReason::StateReadFailed)
    } else if resulting_state == DetachState::Running {
        None
    } else {
        // Core left not running needs reason (resumed or not)
        Some(WorkerDetachReason::ResumeFailed)
    };
    let target_state_uncertain = TargetStateKnowledge::from(
        resulting_state == DetachState::Unknown
            || reason == Some(WorkerDetachReason::ReleaseStepFailed),
    );
    (resulting_state, reason, target_state_uncertain)
}
