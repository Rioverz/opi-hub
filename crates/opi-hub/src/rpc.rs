#![allow(
    clippy::wildcard_imports,
    reason = "rpc is one module split into files; its children share the root's names through globs"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::{self, Debug};
use std::io::Write as _;
use std::net::SocketAddr;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{FutureExt, Sink, SinkExt, StreamExt};
use opi_protocol::MAX_MEMORY_BLOCK_BYTES;
use opi_protocol::{
    BreakpointKind, DetachResultReason, DetachState, DetectionWord, ErrorReason, FlashRegion,
    HubNegotiateParams, HubNegotiateResult, IdentityConfidence, ImageFormat, Method, ProbeHeldWord,
    RPC_API_VERSION, RpcError, RpcId, RpcNotification, RpcRequest, RpcResponse,
    SessionAttachParams, SetupCode, TargetCatalogEntry, TargetListResult, TargetResolveParams,
    TargetSearchParams, TargetStateKnowledge, TargetTransport, WatchAccess, WorkerCommand,
    WorkerReply,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Interval, MissedTickBehavior, Sleep};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{self, Message, http};
use tokio_tungstenite::{WebSocketStream, accept_hdr_async_with_config};

use crate::resolve::{self, Cancellation, ResolveError};
use crate::sessions::{
    CommandOutcome, Delivery, EraseToken, EventSink, Missed, MutationGrant, OverflowNotice,
    SessionEvent, SessionEventKind, Subscription, execution_effect, execution_of, status_of,
};
use crate::{
    ClientRef, ConnectionCredential, CoordinationError, DiscoveryFailure, DiscoverySource,
    EndpointConfig, HubLog, ProbeRecord, ProbeReservation, SessionError, SessionHub, SessionId,
    SessionWorker, SessionWorkerFactory, SupervisorConfig, SupervisorWorkerFactory,
    TargetCatalogService, TargetDetector, TargetError, Transport, WorkerDetector,
    WorkerDiscoverySource, WorkerError, WorkerSupervisor, command_loss, select_probe,
};
use workers::{HubWorker, HubWorkers};

mod debug;
mod doctor_text;
mod errors;
mod flash;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod fuzz;
mod hub;
mod notification;
mod operation;
mod probe;
mod reply;
mod rtt;
mod session;
mod target;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod test_hub;
pub(crate) mod transport;
mod upgrade;
mod upload;
mod workers;

use errors::*;
pub(crate) use hub::Counted;
use hub::*;
use notification::*;
use operation::*;
pub use operation::{HALTED_STATUS_POLL_INTERVAL, STATUS_POLL_INTERVAL};
use probe::*;
pub(crate) use reply::user_file_last_check;
use reply::*;
use session::*;
use target::*;
pub(crate) use transport::LISTEN_BACKLOG;
use transport::*;
pub use transport::{HubServer, HubServerTask, OriginPolicy};

/// opi-hub version (from opi-hub build)
pub const HUB_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use opi_protocol::Liveness;

#[derive(Debug)]
struct StateInner {
    hub: SessionHub<HubWorker>,
    // Last claim of each probe by canonical selector (names a reserved refusal's holder)
    claim_holders: HashMap<String, ClaimHolder>,
    /// Hold for the next blocking job (taken by the connection loop)
    #[cfg(test)]
    job_hold: Option<Arc<JobHold>>,
    /// Hold for the next flash reply, after its slot frees
    #[cfg(test)]
    flash_reply_hold: Option<Arc<JobHold>>,
    /// Hold for the next flash, before its slot-freeing section
    #[cfg(test)]
    flash_section_hold: Option<Arc<JobHold>>,
}

// opi-hub sizes a state takes from worker config or frozen bounds
#[derive(Clone, Copy)]
struct StateSizes {
    bounds: opi_protocol::HubBounds,
    // Claim wait for running voltage reads
    voltage_wait: std::time::Duration,
    crash_rebuilds: u32,
}

#[derive(Debug, Clone)]
pub struct RpcState {
    inner: Arc<Mutex<StateInner>>,
    // Shared by all connections (immutable, outside session lock)
    catalog: Arc<dyn TargetCatalogService>,
    // target.resolve detection (outside session lock, probe reserved)
    detector: Arc<dyn TargetDetector>,
    // Discovery and worker start (may block on USB or process, no lock)
    discovery: Arc<dyn DiscoverySource>,
    // Running voltage reads (a probe claim waits for them)
    voltage_reads: Arc<VoltageReads>,
    // Claim wait for running voltage reads (one discovery child deadline)
    voltage_wait: std::time::Duration,
    // Builds seen warm (first start of a cold build waits its budget)
    cold: Arc<crate::worker::ColdStarts>,
    workers: HubWorkers,
    // Last recorded event seq (wakes subscribers on each hub lock release)
    events: Arc<watch::Sender<u64>>,
    // Raised once hub.stop reply is written (main then stops opi-hub)
    stop: Arc<watch::Sender<bool>>,
    // Job and RTT read replies not yet delivered (stop waits for them)
    replies_owed: Arc<std::sync::atomic::AtomicUsize>,
    // Stop notice, set under the hub guard when a stop commits
    stopping: Arc<watch::Sender<Option<Arc<opi_protocol::HubStoppingParams>>>>,
    // Open WebSocket connections and GDB clients (the stop waits for them)
    ws_open: Arc<std::sync::atomic::AtomicUsize>,
    gdb_open: Arc<std::sync::atomic::AtomicUsize>,
    facts: Arc<HubFacts>,
    // opi-hub log file, if any (health reported by hub.status)
    hub_log: Option<&'static HubLog>,
    // Session file writer (installed with opi-hub log)
    session_logs: Option<Arc<crate::lifecycle::SessionLogWriter>>,
    // Session file sizes (given to the writer whenever both are set)
    session_sizes: crate::lifecycle::SessionSizes,
    // Session files keep memory and register values
    log_values: Arc<AtomicBool>,
    failure: Arc<InternalFailure>,
    // GDB endpoint client bounds
    pub(crate) gdb: crate::gdb::Limits,
    // Fixed GDB port per probe (None: every GDB listener on a system port)
    pub(crate) gdb_ports: Option<Arc<crate::gdb::ports::PortTable>>,
    // Runtime that serves GDB doors (held, so the poll thread binds too)
    pub(crate) runtime: Option<tokio::runtime::Handle>,
    // Flash images staged for the worker
    images: Arc<flash::ImageDir>,
    // Files sent in pieces, per connection (in the image folder)
    uploads: Arc<upload::Uploads>,
    // opi-hub waits, from the worker config (fixed for the hub life)
    bounds: opi_protocol::HubBounds,
    // Call budgets every accepted negotiate advertises
    budgets: Arc<opi_protocol::MethodBudgets>,
    // Operator token (None: no operator force, holder rule only)
    operator_token: Option<hub::OperatorToken>,
    // Operator allowed force_control with approval unattended
    unattended_takeover: bool,
    // Flash-uncertain state file (None: no state folder, none written)
    record_file: Option<Arc<PathBuf>>,
    // One state file writer at a time (taken before the hub lock)
    record_writer: Arc<Mutex<()>>,
    // State folder had group or other rights when found
    state_found: crate::lifecycle::FolderFound,
    // Method a claim reserves for (None as built)
    // A labelled copy is local to one claim and never stored
    claim_method: Option<Method>,
}

// hub.status facts besides versions
// Empty paths only in embedded hub given no directories
#[derive(Debug)]
struct HubFacts {
    started: std::time::Instant,
    // Set once server is bound
    endpoint: Mutex<Option<SocketAddr>>,
    discovery_path: PathBuf,
    log_dir: PathBuf,
}

impl HubFacts {
    fn new(discovery_path: PathBuf, log_dir: PathBuf) -> Self {
        Self {
            started: std::time::Instant::now(),
            endpoint: Mutex::new(None),
            discovery_path,
            log_dir,
        }
    }
}

/// Exit code after an internal failure (`EX_SOFTWARE`)
pub const INTERNAL_FAILURE_EXIT_CODE: i32 = 70;

// Watchpoint length when debug.set_watchpoint names none (one word)
pub(crate) const WATCHPOINT_WORD_BYTES: u64 = 4;
// Largest address a watched byte may have, plus one (32-bit cores)
const WATCHPOINT_ADDRESS_END: u64 = 1 << 32;

// Internal failure handler, state untrusted (log once, flush, exit)
// Never panic here (runs while a thread unwinds)
#[derive(Default)]
struct InternalFailure {
    reported: AtomicBool,
    exit: Option<Box<ExitAction>>,
    session_logs: OnceLock<Arc<crate::lifecycle::SessionLogWriter>>,
    actions: OnceLock<crate::action_log::ActionLog>,
}

type ExitAction = dyn Fn(&str, i32) + Send + Sync;

impl InternalFailure {
    fn exiting(exit: impl Fn(&str, i32) + Send + Sync + 'static) -> Self {
        Self {
            reported: AtomicBool::new(false),
            exit: Some(Box::new(exit)),
            session_logs: OnceLock::new(),
            actions: OnceLock::new(),
        }
    }

    fn report(&self, what: &str) {
        if self.reported.swap(true, Ordering::SeqCst) {
            return;
        }
        let line = format!("opi-hub: internal failure: {what}; exiting");
        crate::lifecycle::log_to_file(&line);
        if let Some(exit) = &self.exit {
            hub::log_flushes(hub::flush_logs_before_exit(
                self.session_logs.get().map(Arc::as_ref),
                self.actions
                    .get()
                    .unwrap_or(&crate::action_log::ActionLog::OFF),
                crate::lifecycle::SESSION_LOG_EXIT_WAIT,
            ));
            exit(&line, INTERNAL_FAILURE_EXIT_CODE);
        }
    }
}

impl Debug for InternalFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InternalFailure")
            .field("reported", &self.reported)
            .field("exits", &self.exit.is_some())
            .field("session_logs", &self.session_logs)
            .field("actions", &self.actions)
            .finish()
    }
}

impl RpcState {
    /// [`Self::with_cold_start`] with no cold budget (warm waits only)
    pub fn with_supervisor(
        config: SupervisorConfig,
        catalog: Arc<dyn TargetCatalogService>,
    ) -> Self {
        Self::with_cold_start(config, catalog, std::time::Duration::ZERO)
    }

    /// opi-hub whose first start and discovery of a worker build wait
    /// `cold_budget` (when above the warm wait)
    pub fn with_cold_start(
        config: SupervisorConfig,
        catalog: Arc<dyn TargetCatalogService>,
        cold_budget: std::time::Duration,
    ) -> Self {
        let cold = crate::worker::ColdStarts::new(config.program.clone(), cold_budget);
        let discovery =
            WorkerDiscoverySource::new(config.program.clone(), config.discovery_deadline)
                .with_cold_starts(Arc::clone(&cold));
        Self::with_discovery_cold(config, catalog, Box::new(discovery), cold)
    }

    /// Discovery file and log directory for `hub.status`
    #[must_use]
    pub fn with_directories(mut self, discovery_path: PathBuf, log_dir: PathBuf) -> Self {
        self.facts = Arc::new(HubFacts::new(discovery_path, log_dir));
        self
    }

    /// Report health of `log` in `hub.status`
    #[must_use]
    pub fn with_hub_log(mut self, log: &'static HubLog) -> Self {
        self.hub_log = Some(log);
        self.install_session_logs(log, crate::lifecycle::available_space);
        self
    }

    /// `with_hub_log` with session files reading free space via `free_space`
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_hub_log_reading_free_space(
        mut self,
        log: &'static HubLog,
        free_space: fn(&Path) -> std::io::Result<u64>,
    ) -> Self {
        self.hub_log = Some(log);
        self.install_session_logs(log, free_space);
        self
    }

    /// Session files kept under `bytes` in all (before or after opi-hub log)
    #[must_use]
    pub fn with_session_budget(mut self, bytes: u64) -> Self {
        self.session_sizes.budget = bytes;
        self.apply_session_sizes();
        self
    }

    /// Session file segments roll past `bytes` (before or after opi-hub log)
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_session_segment_bytes(mut self, bytes: u64) -> Self {
        self.session_sizes.segment_bytes = bytes;
        self.apply_session_sizes();
        self
    }

    /// Action log in the state folder, one line per board change
    #[must_use]
    pub fn with_action_log(self, state: opi_crash::private::PrivateFolder) -> Self {
        self.install_action_log(crate::action_log::ActionLog::start(state))
    }

    /// `with_action_log` with writer settings
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_action_log_settings(
        self,
        state: opi_crash::private::PrivateFolder,
        settings: crate::action_log::Settings,
    ) -> Self {
        self.install_action_log(crate::action_log::ActionLog::start_with(state, settings))
    }

    fn install_action_log(self, log: crate::action_log::ActionLog) -> Self {
        let _ = self.failure.actions.set(log);
        self
    }

    /// Action log of board changes (off without state folder)
    ///
    /// Held by the failure handler, which flushes it before an exit
    pub(crate) fn actions(&self) -> &crate::action_log::ActionLog {
        self.failure
            .actions
            .get()
            .unwrap_or(&crate::action_log::ActionLog::OFF)
    }

    /// Keep memory and register values in session files when `on`
    ///
    /// Default: left out
    #[must_use]
    pub fn with_log_values(self, on: bool) -> Self {
        self.log_values.store(on, Ordering::Relaxed);
        self
    }

    /// GDB port table in state folder `state_dir` (read now, opi-hub range)
    #[must_use]
    pub fn with_gdb_ports(self, state_dir: &Path) -> Self {
        use crate::gdb::ports::{GDB_PORT_RANGE_SIZE, GDB_PORT_RANGE_START};
        self.with_port_table(state_dir, GDB_PORT_RANGE_START, GDB_PORT_RANGE_SIZE)
    }

    /// State folder's answer from its start check (before the loads)
    ///
    /// Without it the state files count as in a private folder
    #[must_use]
    pub fn with_state_found(mut self, found: crate::lifecycle::FolderFound) -> Self {
        self.state_found = found;
        self
    }

    /// Image folder in state folder `state_dir` (old files removed now)
    ///
    /// Without it the hub stages images in a temporary folder of its own
    #[must_use]
    pub fn with_image_dir(mut self, state_dir: &Path) -> Self {
        self.images = Arc::new(flash::ImageDir::in_state_dir(state_dir));
        self
    }

    /// `with_gdb_ports` on `count` ports from `first`
    ///
    /// Own test range (parallel tests do not compete for opi-hub range)
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_gdb_ports_in(self, state_dir: &Path, first: u16, count: u16) -> Self {
        self.with_port_table(state_dir, first, count)
    }

    fn with_port_table(mut self, state_dir: &Path, first: u16, count: u16) -> Self {
        let found = self.state_found;
        let table = crate::gdb::ports::PortTable::load(state_dir, found, first, count);
        self.gdb_ports = Some(Arc::new(table));
        self
    }

    /// Re-attach tries after a link loss (hub config, 1 to 5)
    #[must_use]
    pub fn with_reattach_tries(self, tries: u32) -> Self {
        self.lock().hub.set_reattach_tries(tries);
        self
    }

    /// Accept `force_control` with approval unattended when `on`
    ///
    /// Default: refused, the operator opts in at opi-hub start
    #[must_use]
    pub fn with_unattended_takeover(mut self, on: bool) -> Self {
        self.unattended_takeover = on;
        self
    }

    /// Operator token a forced `hub.stop` may send
    ///
    /// Without it only the holder of every started flash can force
    #[must_use]
    pub fn with_operator_token(mut self, token: String) -> Self {
        self.operator_token = Some(hub::OperatorToken::new(token));
        self
    }

    /// Flash-uncertain records in state folder `state_dir`
    ///
    /// Loaded now, none when missing or bad (bad one logged)
    /// Stops write it, attaches read it
    #[must_use]
    pub fn with_flash_records(mut self, state_dir: &Path) -> Self {
        let path = state_dir.join(opi_protocol::FLASH_UNCERTAIN_FILE);
        let records = hub::load_flash_records(&path, self.state_found);
        self.lock().hub.set_flash_records(records);
        self.record_file = Some(Arc::new(path));
        self
    }

    /// Exit with [`INTERNAL_FAILURE_EXIT_CODE`] on internal failure
    ///
    /// Failure line also goes to stderr (such as a panic under opi-hub lock)
    /// Without it opi-hub only logs failure to file and serves nothing more
    /// opi-hub binary always sets it
    #[must_use]
    pub fn exit_on_internal_failure(self) -> Self {
        self.on_internal_failure(|line, code| {
            // Ignore stderr write failure (runs while a thread unwinds)
            let _ = writeln!(std::io::stderr(), "{line}");
            std::process::exit(code)
        })
    }

    /// Run `exit` with logged line and exit code on internal failure
    ///
    /// Replaces ending the process
    #[must_use]
    pub(crate) fn on_internal_failure(
        mut self,
        exit: impl Fn(&str, i32) + Send + Sync + 'static,
    ) -> Self {
        let failure = InternalFailure::exiting(exit);
        if let Some(writer) = self.failure.session_logs.get() {
            let _ = failure.session_logs.set(Arc::clone(writer));
        }
        let _ = failure.actions.set(self.actions().clone());
        self.failure = Arc::new(failure);
        self
    }

    /// Take opi-hub lock and panic while holding it
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    pub fn panic_under_lock(&self) {
        let _held = self.lock();
        panic!("a panic injected under the opi-hub lock");
    }

    /// [`Self::with_supervisor`] with probes from `discovery` (not worker)
    pub fn with_discovery(
        config: SupervisorConfig,
        catalog: Arc<dyn TargetCatalogService>,
        discovery: Box<dyn DiscoverySource>,
    ) -> Self {
        let cold =
            crate::worker::ColdStarts::new(config.program.clone(), std::time::Duration::ZERO);
        Self::with_discovery_cold(config, catalog, discovery, cold)
    }

    fn with_discovery_cold(
        config: SupervisorConfig,
        catalog: Arc<dyn TargetCatalogService>,
        discovery: Box<dyn DiscoverySource>,
        cold: Arc<crate::worker::ColdStarts>,
    ) -> Self {
        // One probe mark store: worker kills set it, sessions read it
        let marks = crate::worker::ProbeMarks::default();
        let detector = Arc::new(
            WorkerDetector::new(config.clone())
                .with_probe_marks(marks.clone())
                .with_cold_starts(Arc::clone(&cold)),
        );
        let sizes = StateSizes {
            // Attach waits for running voltage reads up to one discovery deadline
            voltage_wait: config.discovery_deadline,
            crash_rebuilds: config.max_restarts,
            bounds: opi_protocol::HubBounds {
                deadlines: config.deadlines,
                worker_start: config.startup_timeout,
                worker_kill: opi_protocol::WORKER_KILL_BOUND,
                clock: opi_protocol::TransferClock::NONE,
            },
        };
        let workers = SupervisorWorkerFactory::new(config)
            .with_probe_marks(marks.clone())
            .with_cold_starts(Arc::clone(&cold));
        Self::with_workers(
            HubWorkers::Supervisor(workers),
            sizes,
            catalog,
            detector,
            Arc::from(discovery),
            cold,
            marks,
        )
    }

    /// opi-hub whose session workers run in process from `workers`
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_scripted_workers(
        workers: crate::ScriptedWorkerFactory,
        catalog: Arc<dyn TargetCatalogService>,
        discovery: Box<dyn DiscoverySource>,
        detector: Arc<dyn TargetDetector>,
    ) -> std::io::Result<Self> {
        Self::with_test_workers(HubWorkers::Scripted(workers), catalog, discovery, detector)
    }

    // opi-hub on test workers with frozen sizes
    #[cfg(any(test, feature = "test-support"))]
    fn with_test_workers(
        workers: HubWorkers,
        catalog: Arc<dyn TargetCatalogService>,
        discovery: Box<dyn DiscoverySource>,
        detector: Arc<dyn TargetDetector>,
    ) -> std::io::Result<Self> {
        // Zero budget never applies, so program is never read or run
        let cold = crate::worker::ColdStarts::new(
            crate::WorkerProgram::production()?,
            std::time::Duration::ZERO,
        );
        let sizes = StateSizes {
            voltage_wait: SupervisorConfig::DISCOVERY_DEADLINE,
            crash_rebuilds: SupervisorConfig::MAX_RESTARTS,
            bounds: opi_protocol::HubBounds::FROZEN,
        };
        Ok(Self::with_workers(
            workers,
            sizes,
            catalog,
            detector,
            Arc::from(discovery),
            cold,
            crate::worker::ProbeMarks::default(),
        ))
    }

    // One build path of every RPC state
    fn with_workers(
        workers: HubWorkers,
        sizes: StateSizes,
        catalog: Arc<dyn TargetCatalogService>,
        detector: Arc<dyn TargetDetector>,
        discovery: Arc<dyn DiscoverySource>,
        cold: Arc<crate::worker::ColdStarts>,
        marks: crate::worker::ProbeMarks,
    ) -> Self {
        let StateSizes {
            voltage_wait,
            crash_rebuilds,
            bounds,
        } = sizes;
        Self {
            inner: Arc::new(Mutex::new(StateInner {
                hub: SessionHub::new()
                    .with_crash_rebuilds(crash_rebuilds)
                    .with_probe_marks(marks)
                    .with_user_file_refusals(user_file_refusals(catalog.as_ref())),
                claim_holders: HashMap::new(),
                #[cfg(test)]
                job_hold: None,
                #[cfg(test)]
                flash_reply_hold: None,
                #[cfg(test)]
                flash_section_hold: None,
            })),
            catalog,
            detector,
            discovery,
            voltage_reads: Arc::default(),
            voltage_wait,
            cold,
            workers,
            events: Arc::new(watch::channel(0).0),
            stop: Arc::new(watch::channel(false).0),
            replies_owed: Arc::default(),
            stopping: Arc::new(watch::channel(None).0),
            ws_open: Arc::default(),
            gdb_open: Arc::default(),
            facts: Arc::new(HubFacts::new(PathBuf::new(), PathBuf::new())),
            hub_log: None,
            session_logs: None,
            session_sizes: crate::lifecycle::SessionSizes::default(),
            log_values: Arc::default(),
            failure: Arc::new(InternalFailure::default()),
            gdb: crate::gdb::Limits::default(),
            gdb_ports: None,
            runtime: tokio::runtime::Handle::try_current().ok(),
            images: Arc::default(),
            uploads: Arc::default(),
            bounds,
            budgets: Arc::new(bounds.budgets()),
            operator_token: None,
            unattended_takeover: false,
            record_file: None,
            record_writer: Arc::default(),
            state_found: crate::lifecycle::FolderFound::Private,
            claim_method: None,
        }
    }

    // Copy of this state labelled with the claiming method (one claim only)
    fn claiming(&self, method: Method) -> Self {
        Self {
            claim_method: Some(method),
            ..self.clone()
        }
    }
}

impl RpcState {
    /// Hold next blocking job or RTT read of any connection before it runs
    #[cfg(test)]
    pub(crate) fn hold_next_job(&self) -> Arc<JobHold> {
        let hold = Arc::new(JobHold::default());
        self.lock().job_hold = Some(Arc::clone(&hold));
        hold
    }

    /// Hold the next flash reply after its slot frees
    #[cfg(test)]
    pub(crate) fn hold_next_flash_reply(&self) -> Arc<JobHold> {
        let hold = Arc::new(JobHold::default());
        self.lock().flash_reply_hold = Some(Arc::clone(&hold));
        hold
    }

    /// Hold the next flash after its wait, before its slot-freeing section
    #[cfg(test)]
    pub(crate) fn hold_next_flash_section(&self) -> Arc<JobHold> {
        let hold = Arc::new(JobHold::default());
        self.lock().flash_section_hold = Some(Arc::clone(&hold));
        hold
    }

    /// Run the armed flash reply hold (no hub lock held while it waits)
    #[cfg(test)]
    fn run_flash_reply_hold(&self) {
        let hold = self.lock().flash_reply_hold.take();
        run_hold(hold);
    }

    /// Run the armed flash section hold (no hub lock held while it waits)
    #[cfg(test)]
    fn run_flash_section_hold(&self) {
        let hold = self.lock().flash_section_hold.take();
        run_hold(hold);
    }

    // Poisoned lock normally unseen (poisoning panic ends opi-hub at drop)
    // Without exit action nothing is served after it
    fn lock(&self) -> HubGuard<'_> {
        let inner = self.inner.lock().unwrap_or_else(|_| {
            self.failure.report("the opi-hub lock was found poisoned");
            panic!("the opi-hub state is not used after an internal failure")
        });
        HubGuard {
            inner,
            events: &self.events,
            failure: &self.failure,
            panicking: std::thread::panicking(),
        }
    }
}

// Block on an armed hold: reached, wait for release, ended
#[cfg(test)]
fn run_hold(hold: Option<Arc<JobHold>>) {
    let Some(hold) = hold else { return };
    hold.reached.notify_one();
    tokio::runtime::Handle::current().block_on(hold.release.notified());
    hold.ended.notify_one();
}

// opi-hub under its lock (release wakes subscribers on new events)
struct HubGuard<'a> {
    inner: MutexGuard<'a, StateInner>,
    events: &'a watch::Sender<u64>,
    failure: &'a InternalFailure,
    // Thread already unwinding at lock time (as std guard decides poison)
    panicking: bool,
}

impl Deref for HubGuard<'_> {
    type Target = StateInner;

    fn deref(&self) -> &StateInner {
        &self.inner
    }
}

impl DerefMut for HubGuard<'_> {
    fn deref_mut(&mut self) -> &mut StateInner {
        &mut self.inner
    }
}

impl Drop for HubGuard<'_> {
    fn drop(&mut self) {
        // Panic began under this guard (state may be half updated, tell none)
        if std::thread::panicking() && !self.panicking {
            self.failure
                .report("a panic while the opi-hub lock was held");
            return;
        }
        let seq = self.inner.hub.last_event_seq();
        self.events.send_if_modified(|latest| {
            let changed = *latest != seq;
            *latest = seq;
            changed
        });
    }
}

enum Dispatched {
    Reply(RpcResponse),
    // Valid target.resolve or session.attach (find, reserve, observe probe)
    Resolve(Box<ResolveJob>),
    // Work that may wait on a session worker or child process
    //   session commands and reads, or a probe discovery
    Blocking {
        id: RpcId,
        job: Box<dyn FnOnce() -> Blocked + Send>,
    },
    // hub.stop decision and reply (raise stop once a success is written)
    Shutdown {
        id: RpcId,
        job: Box<dyn FnOnce() -> RpcResponse + Send>,
    },
    // rtt.read wait (awaited on connection task, no blocking thread)
    RttWait(Box<rtt::RttWait>),
}

// Blocking session work result
//   Subscribed: snapshot reply and subscription for events
enum Blocked {
    Reply(RpcResponse),
    Subscribed(RpcResponse, Subscription),
}

impl From<RpcResponse> for Dispatched {
    fn from(response: RpcResponse) -> Self {
        Self::Reply(response)
    }
}

/// Version negotiation of one connection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Negotiation {
    /// No parsed hub.negotiate yet
    None,
    Accepted,
    /// A parsed client version was refused
    Refused,
}

impl Negotiation {
    /// The refusal for a method that needs negotiation, none once accepted
    fn refusal(self) -> Option<ErrorReason> {
        match self {
            Self::Accepted => None,
            Self::None => Some(ErrorReason::NegotiationRequired),
            Self::Refused => Some(ErrorReason::VersionIncompatible),
        }
    }
}

// Dispatch request read now (start deadline counts from here)
fn dispatch(
    state: &RpcState,
    credential: &ConnectionCredential,
    negotiation: &mut Negotiation,
    text: &str,
) -> Dispatched {
    dispatch_at(
        state,
        credential,
        negotiation,
        text,
        std::time::Instant::now(),
    )
}

// Read time plus start_within_ms, where the method honours it
//   return: None when absent or too large for the clock
fn start_cutoff(
    read: std::time::Instant,
    method: Method,
    start_within_ms: Option<u64>,
) -> Option<std::time::Instant> {
    start_within_ms
        .filter(|_| opi_protocol::honours_start_within(method))
        .and_then(|ms| read.checked_add(std::time::Duration::from_millis(ms)))
}

// Parse one request (JSON that is no request keeps an id that reads)
fn read_request(text: &str) -> Result<RpcRequest, (RpcId, &'static str, ErrorReason)> {
    // An array would fill the request fields in order
    let request = if text.trim_start().starts_with('[') {
        None
    } else {
        serde_json::from_str(text).ok()
    };
    request.ok_or_else(|| match serde_json::from_str::<Value>(text) {
        Ok(json) => {
            let id = serde_json::from_value(json["id"].clone()).unwrap_or(RpcId::Null);
            (id, "invalid request", ErrorReason::InvalidRequest)
        }
        Err(_) => (RpcId::Null, "parse error", ErrorReason::ParseError),
    })
}

// RPC-to-worker mapping as one auditable table
//   read: when the transport read the frame
#[deny(clippy::wildcard_enum_match_arm)]
#[expect(
    clippy::too_many_lines,
    reason = "one arm per method, every method named"
)]
fn dispatch_at(
    state: &RpcState,
    credential: &ConnectionCredential,
    negotiation: &mut Negotiation,
    text: &str,
    read: std::time::Instant,
) -> Dispatched {
    let refuse = |id, message: &str, reason| -> Dispatched {
        error_reply(id, message, HubError::new(reason)).into()
    };
    let request = match read_request(text) {
        Ok(request) => request,
        Err((id, message, reason)) => return refuse(id, message, reason),
    };
    if request.jsonrpc != "2.0" {
        let reason = ErrorReason::InvalidRequest;
        return refuse(request.id, "invalid JSON-RPC version", reason);
    }
    let method = Method::from_name(&request.method);
    // Unknown method before negotiation is refused for negotiation
    if let Some(reason) = negotiation.refusal()
        && method.is_none_or(Method::needs_negotiation)
    {
        return refuse(request.id, "protocol negotiation required", reason);
    }
    let Some(method) = method else {
        return refuse(request.id, "method not found", ErrorReason::MethodNotFound);
    };
    // Refuse unlisted params first (never reach worker, lease or label)
    if let Some(message) = unlisted_params(method, request.params.as_ref()) {
        return invalid_params(request.id, message).into();
    }
    // Set label even if request then fails (label shows in events only)
    if method.needs_negotiation()
        && let Some(client_id) = request
            .params
            .as_ref()
            .and_then(|params| params["client_id"].as_str())
    {
        state
            .lock()
            .hub
            .set_label(credential.connection_id(), client_id);
    }
    // Start deadline only where the hub honours it (others run late)
    let caller = Caller {
        state,
        credential,
        method,
        cutoff: start_cutoff(read, method, request.start_within_ms),
    };
    match method {
        Method::HubStatus => state.hub_status_reply(request.id).into(),
        Method::HubStop => shutdown_job(state, credential, request),
        Method::HubNegotiate => negotiate(state, request, negotiation),
        Method::TargetResolve => resolve_request(state, request.id, request.params.as_ref()),
        Method::ProbeList => off_task(state, request.id, request.params, |state, id, _| {
            discover(state, id)
        }),
        Method::HubDoctor => off_task(state, request.id, request.params, doctor),
        Method::ProbeVtref => off_task(state, request.id, request.params, probe_vtref),
        Method::ProbeTemperature => off_task(state, request.id, request.params, probe_temperature),
        Method::SessionStatus => status_job(state, credential, request),
        Method::SessionCapabilities => {
            session_lookup(state, request.id, request.params.as_ref(), capabilities).into()
        }
        Method::GdbInfo => gdb_info(state, credential, request.id, request.params.as_ref()).into(),
        Method::TargetList => list_targets(state, request.id, request.params.as_ref()).into(),
        Method::TargetSearch => search_targets(state, request.id, request.params.as_ref()).into(),
        Method::SessionAttach => attach(state, credential, request.id, request.params.as_ref()),
        Method::SessionAcquireControl => {
            acquire(state, credential, request.id, request.params.as_ref()).into()
        }
        Method::SessionReleaseControl => {
            release(state, credential, request.id, request.params.as_ref()).into()
        }
        Method::SessionForceControl => {
            force(state, credential, request.id, request.params.as_ref()).into()
        }
        Method::SessionList => list_job(state, credential, request),
        Method::SessionSubscribe => subscribe_job(state, credential, request),
        Method::SessionDetach => worker_command(caller, request, session::detach),
        Method::DebugHalt => worker_command(caller, request, debug::halt),
        Method::DebugRun => worker_command(caller, request, debug::run),
        Method::DebugStep => worker_command(caller, request, debug::step),
        Method::DebugReset => worker_command(caller, request, debug::reset),
        Method::DebugResetHalt => worker_command(caller, request, debug::reset_halt),
        Method::DebugReadMemory => worker_command(caller, request, debug::read_memory),
        Method::DebugWriteMemory => worker_command(caller, request, debug::write_memory),
        Method::DebugReadRegister => worker_command(caller, request, debug::read_register),
        Method::DebugWriteRegister => worker_command(caller, request, debug::write_register),
        Method::DebugListRegisters => worker_command(caller, request, debug::list_registers),
        Method::DebugSetBreakpoint => worker_command(caller, request, debug::breakpoint_set),
        Method::DebugClearBreakpoint => worker_command(caller, request, debug::breakpoint_clear),
        Method::DebugSetWatchpoint => worker_command(caller, request, debug::watchpoint_set),
        Method::DebugClearWatchpoint => worker_command(caller, request, debug::watchpoint_clear),
        Method::DebugLoadDebugInfo => debug::load_debug_info_job(caller, request),
        Method::DebugStackTrace => worker_command(caller, request, debug::stack_trace),
        Method::FlashProgram => flash::program_job(caller, request),
        Method::FlashVerify => flash::verify_job(caller, request),
        Method::FlashErase => authorized_worker_command(caller, request, flash::erase),
        Method::RttSubscribe => rtt::subscribe(state, credential, request),
        Method::RttUnsubscribe => {
            rtt::unsubscribe(state, credential, request.id, request.params.as_ref()).into()
        }
        Method::RttRead => rtt::read(state, credential, request.id, request.params.as_ref()),
        Method::SemihostingRead => rtt::semihosting_read(state, credential, request),
        Method::RttWrite => worker_command(caller, request, rtt::write),
        Method::UploadCreate => upload::create_job(caller, request),
        Method::UploadAppend => upload::append_job(caller, request),
        Method::UploadDiscard => upload::discard_job(caller, request),
    }
}

// Reply built on a blocking thread (connection keeps reading)
fn off_task(
    state: &RpcState,
    id: RpcId,
    params: Option<Value>,
    reply: fn(&RpcState, RpcId, Option<&Value>) -> RpcResponse,
) -> Dispatched {
    let state = state.clone();
    Dispatched::Blocking {
        id: id.clone(),
        job: Box::new(move || Blocked::Reply(reply(&state, id, params.as_ref()))),
    }
}

// hub.stop off task (the stop decision waits up to the core class)
// A forced call has its token checked here, before any flash is asked
fn shutdown_job(
    state: &RpcState,
    credential: &ConnectionCredential,
    request: RpcRequest,
) -> Dispatched {
    let params = request.params.as_ref();
    let force = match params.and_then(|params| params.get("force")) {
        None => false,
        Some(Value::Bool(force)) => *force,
        Some(_) => {
            return invalid_params(request.id, "force must be a boolean").into();
        }
    };
    let token = match params.and_then(|params| params.get("operator_token")) {
        None => None,
        Some(Value::String(token)) => Some(token.as_str()),
        Some(_) => {
            return invalid_params(request.id, "operator_token must be a string").into();
        }
    };
    let caller = credential.connection_id();
    // Read only with force (an unforced stop ignores any token)
    let operator = match token.filter(|_| force) {
        None => false,
        Some(token) if state.operator_token_matches(token) => true,
        Some(_) => return state.wrong_operator_token(request.id, caller).into(),
    };
    let state = state.clone();
    let id = request.id;
    Dispatched::Shutdown {
        id: id.clone(),
        job: Box::new(move || {
            state.hub_stop_reply(
                id,
                hub::StopAsk::Call {
                    force,
                    caller,
                    operator,
                },
            )
        }),
    }
}

/// One request through `dispatch` on its own connection (fuzz harness)
///
///   return: reply as sent, or `None` for a job or wait (unrun)
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn dispatch_for_fuzzing(state: &RpcState, negotiated: bool, text: &str) -> Option<String> {
    let credential = ConnectionCredential::issue();
    let mut negotiation = if negotiated {
        Negotiation::Accepted
    } else {
        Negotiation::None
    };
    let reply = match dispatch(state, &credential, &mut negotiation, text) {
        Dispatched::Reply(response) => Some(fuzz::reply_text(&response)),
        Dispatched::Resolve(_)
        | Dispatched::Blocking { .. }
        | Dispatched::Shutdown { .. }
        | Dispatched::RttWait(_) => None,
    };
    fuzz::end_connection(state, &credential);
    reply
}

// Gate refusals of user target files failing static checks (wire names)
fn user_file_refusals(
    catalog: &dyn TargetCatalogService,
) -> BTreeMap<String, crate::sessions::UserFileRefusal> {
    catalog
        .user_file_reports()
        .into_iter()
        .map(|(name, report)| {
            let refusal = crate::sessions::UserFileRefusal {
                checks: report
                    .failures
                    .iter()
                    .map(|failure| crate::catalog::wire_check(failure.check))
                    .collect(),
                detail: report
                    .failures
                    .iter()
                    .map(|failure| format!("{}.", failure.detail))
                    .collect::<Vec<_>>()
                    .join(" "),
                path: report.path,
            };
            (name, refusal)
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests;
