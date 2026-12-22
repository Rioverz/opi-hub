//! Session worker of RPC opi-hub (supervisor, scripted in tests)

use super::*;

use crate::sessions::WaitDeadlines;
#[cfg(any(test, feature = "test-support"))]
use crate::sessions::{TapeWorker, TapeWorkerFactory};
#[cfg(any(test, feature = "test-support"))]
use crate::{ScriptedWorker, ScriptedWorkerFactory};

/// Worker one RPC session holds
#[derive(Debug, Clone)]
pub(crate) enum HubWorker {
    Supervisor(WorkerSupervisor),
    #[cfg(any(test, feature = "test-support"))]
    Scripted(ScriptedWorker),
    #[cfg(any(test, feature = "test-support"))]
    Tape(TapeWorker),
}

impl HubWorker {
    // Stop in-flight command now (scripted cancel is no-op)
    pub(crate) fn abort(&self) {
        match self {
            Self::Supervisor(worker) => worker.abort(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(worker) => worker.cancel(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Tape(worker) => worker.cancel(),
        }
    }

    // Attach exchange (own path, apart from session commands)
    pub(crate) fn request(&self, command: WorkerCommand) -> Result<WorkerReply, WorkerError> {
        match self {
            Self::Supervisor(worker) => worker.request(command),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(worker) => worker.execute(command),
            #[cfg(any(test, feature = "test-support"))]
            Self::Tape(worker) => worker.execute(command),
        }
    }
}

impl SessionWorker for HubWorker {
    fn generation(&self) -> u64 {
        match self {
            Self::Supervisor(worker) => worker.generation(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(worker) => worker.generation(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Tape(worker) => worker.generation(),
        }
    }

    fn execute(&self, command: WorkerCommand) -> Result<WorkerReply, WorkerError> {
        match self {
            Self::Supervisor(worker) => SessionWorker::execute(worker, command),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(worker) => worker.execute(command),
            #[cfg(any(test, feature = "test-support"))]
            Self::Tape(worker) => worker.execute(command),
        }
    }

    fn execute_by(
        &self,
        command: WorkerCommand,
        cutoff: Option<std::time::Instant>,
    ) -> Result<WorkerReply, WorkerError> {
        match self {
            Self::Supervisor(worker) => worker.execute_by(command, cutoff),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(worker) => worker.execute_by(command, cutoff),
            #[cfg(any(test, feature = "test-support"))]
            Self::Tape(worker) => worker.execute_by(command, cutoff),
        }
    }

    fn execute_watched_by(
        &self,
        command: WorkerCommand,
        watch: Box<dyn crate::worker::Watch>,
        cutoff: Option<std::time::Instant>,
    ) -> Result<(), WorkerError> {
        match self {
            Self::Supervisor(worker) => worker.execute_watched_by(command, watch, cutoff),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(worker) => worker.execute_watched_by(command, watch, cutoff),
            #[cfg(any(test, feature = "test-support"))]
            Self::Tape(worker) => worker.execute_watched_by(command, watch, cutoff),
        }
    }

    fn deadlines(&self) -> opi_protocol::CommandDeadlines {
        match self {
            Self::Supervisor(worker) => SessionWorker::deadlines(worker),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(worker) => worker.deadlines(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Tape(worker) => worker.deadlines(),
        }
    }

    fn cancel(&self) {
        match self {
            Self::Supervisor(worker) => SessionWorker::cancel(worker),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(worker) => worker.cancel(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Tape(worker) => worker.cancel(),
        }
    }

    fn shutdown(&self) -> Result<(), WorkerError> {
        match self {
            Self::Supervisor(worker) => SessionWorker::shutdown(worker),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(worker) => worker.shutdown(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Tape(worker) => worker.shutdown(),
        }
    }

    fn tag_session(&self, session: SessionId) {
        match self {
            Self::Supervisor(worker) => SessionWorker::tag_session(worker, session),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(worker) => worker.tag_session(session),
            #[cfg(any(test, feature = "test-support"))]
            Self::Tape(worker) => worker.tag_session(session),
        }
    }

    fn hub_stop(&self) {
        match self {
            Self::Supervisor(worker) => worker.hub_stop(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(_) | Self::Tape(_) => {}
        }
    }

    fn keep_file(&self, file: Box<dyn Send>, generation: u64) {
        match self {
            Self::Supervisor(worker) => worker.keep_file(file, generation),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(_) | Self::Tape(_) => {}
        }
    }
}

/// Worker starts of RPC opi-hub
#[derive(Debug, Clone)]
// Allow large variant (test variants tiny beside supervisor factory)
#[cfg_attr(any(test, feature = "test-support"), allow(clippy::large_enum_variant))]
pub(crate) enum HubWorkers {
    Supervisor(SupervisorWorkerFactory),
    #[cfg(any(test, feature = "test-support"))]
    Scripted(ScriptedWorkerFactory),
    #[cfg(any(test, feature = "test-support"))]
    Tape(TapeWorkerFactory),
}

impl HubWorkers {
    // Start without cold budget (crash rebuild)
    pub(crate) fn start_warm(&mut self, probe: &ProbeRecord) -> Result<HubWorker, WorkerError> {
        match self {
            Self::Supervisor(workers) => workers.start_warm(probe).map(HubWorker::Supervisor),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(workers) => workers.start(probe).map(HubWorker::Scripted),
            #[cfg(any(test, feature = "test-support"))]
            Self::Tape(workers) => workers.start(probe).map(HubWorker::Tape),
        }
    }

    // Slot waits of a command (status exchange, observer read)
    pub(crate) fn wait_deadlines(&self) -> WaitDeadlines {
        match self {
            Self::Supervisor(workers) => WaitDeadlines {
                status: workers.status_deadline(),
                read: workers.read_deadline(),
            },
            // Test workers answer frozen deadlines
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(_) | Self::Tape(_) => {
                let frozen = opi_protocol::CommandDeadlines::FROZEN;
                WaitDeadlines {
                    status: SupervisorWorkerFactory::status_deadline_of(&frozen),
                    read: SupervisorWorkerFactory::read_deadline_of(&frozen),
                }
            }
        }
    }
}

impl SessionWorkerFactory for HubWorkers {
    type Worker = HubWorker;

    fn start(&mut self, probe: &ProbeRecord) -> Result<HubWorker, WorkerError> {
        match self {
            Self::Supervisor(workers) => workers.start(probe).map(HubWorker::Supervisor),
            #[cfg(any(test, feature = "test-support"))]
            Self::Scripted(workers) => workers.start(probe).map(HubWorker::Scripted),
            #[cfg(any(test, feature = "test-support"))]
            Self::Tape(workers) => workers.start(probe).map(HubWorker::Tape),
        }
    }
}
