//! opi-hub (sessions, leases, JSON-RPC)
//!
//! Depends on `opi-protocol`, `opi-spawn` and `opi-target-catalog`
//! Only tests use it (opi-client, opi-client-test, opi-cli, opi-mcp)
//! Never depends on probe-rs directly or opens a probe (workers do)
mod action_log;
mod catalog;
mod coordinator;
mod gdb;
mod lifecycle;
mod ownership;
mod records;
mod resolve;
mod rpc;
mod sessions;
#[cfg(test)]
mod test_child;
#[cfg(test)]
mod test_ports;
#[cfg(test)]
mod test_rtt;
mod worker;

pub use catalog::{
    CatalogConfig, CatalogSettings, HubTargetCatalog, StaticTargetCatalog, TargetCatalogService,
};
pub use lifecycle::{
    DiscoveryRecord, EndpointConfig, EndpointSources, HUB_LOG_MIN_CAP_BYTES, HubAccess,
    HubDirectories, HubLog, InstanceGuard, LifecycleError, SESSION_LOG_BUDGET_BYTES,
    SESSION_LOG_SEGMENT_BYTES, StateGuard, catalog_platform, install_hub_log, log_to_file,
    read_discovery, unix_time_ms,
};
pub use opi_protocol::CommandDeadlines;
pub use opi_spawn::WorkerProgram;
pub use opi_target_catalog::{HostPlatform, TargetError};
pub use records::{ConnectionState, DiscoveryFailure, ProbeRecord};
#[doc(hidden)]
pub use rpc::Liveness;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use rpc::dispatch_for_fuzzing;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use rpc::fuzz::FuzzHub;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use rpc::test_hub::{
    TestAccess, TestHubAt, TestSocket, TlsStandIn, dial_hub_key, dial_task, dial_task_with,
    dial_test_hub, dial_test_hub_over, spawn_test_hub, spawn_tls_test_hub, tls_to_task,
};
pub use rpc::{
    HALTED_STATUS_POLL_INTERVAL, HUB_VERSION, HubServer, HubServerTask, INTERNAL_FAILURE_EXIT_CODE,
    OriginPolicy, RpcState, STATUS_POLL_INTERVAL,
};
pub use sessions::{DiscoverySource, MAX_CLIENT_LABEL_BYTES, MAX_REATTACH_TRIES};
#[cfg(any(test, feature = "test-support"))]
pub use sessions::{
    RTT_DRAIN_BYTES_PER_TICK, ScriptedDiscoverySource, ScriptedWorker, ScriptedWorkerFactory,
};
#[cfg(any(test, feature = "test-support"))]
pub use worker::cold_test_values::{
    COLD_BUDGET, COLD_DELAY, COLD_DELAY_TIME, COLD_KILL_BY, COLD_WARM, COLD_WARM_FAIL_BY,
};
pub use worker::{COLD_START_BUDGET, SupervisorConfig, WorkerError, WorkerSupervisor};

// Crate-internal names (not library interface)
pub(crate) use coordinator::{
    CoordinationError, ProbeCoordinator, ProbeReservation, QueuedOperation, ReleasePart, SessionId,
};
pub(crate) use opi_target_catalog::Transport;
pub(crate) use ownership::{ConnectionCredential, ConnectionId, LeaseError, LeaseTable};
pub(crate) use records::ClientRef;
pub(crate) use resolve::{TargetDetector, WorkerDetector};
pub(crate) use sessions::{
    Attachment, CoreExecution, HubLoss, SessionError, SessionFacts, SessionHub, SessionSnapshot,
    SessionState, SessionStatus, SessionWorker, SessionWorkerFactory, SupervisorWorkerFactory,
    WorkerDiscoverySource, command_loss, select_probe,
};

// Crate names for tests and the fuzz entry
#[cfg(any(test, feature = "test-support"))]
pub(crate) use coordinator::SequentialSessionIds;
#[cfg(test)]
pub(crate) use coordinator::SessionIdSource;
#[cfg(test)]
pub(crate) use resolve::{Aborter, DetectionChannel, ObservationError};
#[cfg(test)]
pub(crate) use sessions::{BreakpointRefusal, CapabilityRefusal, WatchpointRefusal};
