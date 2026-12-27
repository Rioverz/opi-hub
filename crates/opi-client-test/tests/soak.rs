//! Seeded opi-hub JSON-RPC soak (same seed and iterations redo a run)
#![allow(
    clippy::cast_possible_truncation,
    clippy::collapsible_if,
    clippy::needless_pass_by_value,
    reason = "test harness: keeps its casts, nested ifs and by-value helpers"
)]

use std::collections::{BTreeMap, VecDeque};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use futures_util::{SinkExt, StreamExt};
use opi_hub::{
    CatalogConfig, CommandDeadlines, EndpointConfig, HubServer, HubServerTask, HubTargetCatalog,
    OriginPolicy, RpcState, STATUS_POLL_INTERVAL, SupervisorConfig, TestHubAt, TestSocket,
    WorkerSupervisor, dial_hub_key,
};
use opi_protocol::{
    ErrorCode, HubNegotiateParams, HubNegotiateResult, RPC_API_VERSION, RpcResponse,
};
use opi_spawn::{WorkerProgram, scripted_worker};
use serde_json::{Value, json};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;

use actions::Execution;

#[path = "soak/actions.rs"]
mod actions;
#[path = "soak/client_tests.rs"]
mod client_tests;
#[path = "soak/forwarder.rs"]
mod forwarder;
#[path = "soak/rtt.rs"]
mod rtt;

const DEFAULT_ITERATIONS: u64 = 40;
const EPOCH_ITERATIONS: u64 = 20;
const CALL_DEADLINE: Duration = Duration::from_secs(15);
// Report rewrite interval (at iteration boundary)
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30);
const ATTACH_DEADLINE: Duration = Duration::from_secs(45);
const STATUS_DEADLINE: Duration = Duration::from_secs(5);
const WORKER_DEADLINE: Duration = Duration::from_secs(2);
const SCRATCH_DEFAULT: u64 = 0x2000_3C00;
const SCRATCH_WINDOW: u64 = 0x400;
// Default breakpoint base (scripted worker flash, 16 KiB window)
const CODE_BASE: u64 = 0x0800_0000;
const CODE_WINDOW: u64 = 0x4000;
// Block read size (most debug.read_memory allows)
const BLOCK_READ_BYTES: u64 = 16_384;
// Round-trip registers (r0-r7 hold no control state)
// Unlike pc, sp, lr and xpsr
const WRITABLE_REGISTERS: [&str; 8] = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"];
// Scripted worker flag listing r0-r7 (the register trip needs them)
const LIST_CORE_REGISTERS: &str = "--list-core-registers";
// Missing capability (refused before any worker command)
const CAPABILITY_UNAVAILABLE: i32 = ErrorCode::CapabilityUnavailable.code();
// Contract error list as written, not from ErrorCode
// Own oracle so a code drifted in ErrorCode is still caught
const CONTRACT_ERROR_CODES: &[i32] = &[
    -32700, -32600, -32601, -32602, -32603, -32010, -32011, -32012, -32013, -32014, -32015, -32016,
    -32017, -32018, -32019, -32021, -32022, -32023, -32024, -32025, -32027, -32028, -32029, -32030,
    -32031, -32032,
];
const OBSERVER_MUTATION: i32 = ErrorCode::NoController.code();

// Release refused as no_controller with no holder
// (the hub dropped the lease on a loss no walk call saw)
fn lease_dropped(response: &RpcResponse) -> bool {
    response.error.as_ref().is_some_and(|error| {
        let data = error.data.as_ref();
        error.code == OBSERVER_MUTATION
            && data.and_then(|data| data.get("code")) == Some(&json!("no_controller"))
            && data
                .and_then(|data| data.get("holder"))
                .is_none_or(Value::is_null)
    })
}
// Reads allowed without lease (writes and control still need it)
const OBSERVER_READS: [&str; 3] = [
    "debug.read_memory",
    "debug.read_register",
    "debug.list_registers",
];
// Reads that need halted core (memory read does not)
const REGISTER_READS: [&str; 2] = ["debug.read_register", "debug.list_registers"];
const INVALID_SESSION_STATE: i32 = ErrorCode::InvalidState.code();
const DEBUG_UNITS_EXHAUSTED: i32 = ErrorCode::DebugUnitsExhausted.code();
// Reasons a hub-raised -32012 names
// In-flight work, unknown or detached session, probe coordination
const STATE_REFUSALS: [&str; 11] = [
    "operation_in_flight",
    "status_in_flight",
    "observer_read_in_flight",
    "no_operation_in_flight",
    "session_detached",
    "unknown_session",
    "probe_in_session",
    "probe_reserved",
    "unknown_probe",
    "stale_reservation",
    "reservations_exhausted",
];
// Stop-on-failure report history size and params summary length
const EXCHANGE_HISTORY: usize = 20;
const PARAMS_SUMMARY_CHARS: usize = 120;

// Bytes of MemoryBlock result
fn memory_bytes(result: &Value) -> Option<Vec<u8>> {
    BASE64.decode(result["data"].as_str()?).ok()
}

// Why read reply length differs from asked (if it does)
fn read_length_failure(asked: u64, response: &Value) -> Option<String> {
    let data = memory_bytes(response).map_or(0, |bytes| bytes.len());
    (data as u64 != asked).then(|| format!("asked {asked} bytes, got {data}"))
}
// Errors after which hub released lease and rebuilt worker
// Transport dropped, outcome uncertain, deadline missed, worker crashed
const LOSS_CODES: [i32; 4] = [
    ErrorCode::TransportLoss.code(),
    ErrorCode::CommandOutcomeUnknown.code(),
    ErrorCode::OperationTimeout.code(),
    ErrorCode::WorkerCrashed.code(),
];
// Refused during a rebuild (the loss that began it released the lease)
const TARGET_RECOVERING: i32 = ErrorCode::TargetRecovering.code();
// Code and data.code every read meets in read-fault scenarios
// Same rows as the hub_shell.rs worker faults frozen codes test
const READ_FAULTS: [(&str, i32, &str); 5] = [
    (
        "crash-on-read",
        ErrorCode::WorkerCrashed.code(),
        "worker_crashed",
    ),
    (
        "timeout-on-read",
        ErrorCode::OperationTimeout.code(),
        "deadline_exceeded",
    ),
    (
        "uncertain-on-read",
        ErrorCode::CommandOutcomeUnknown.code(),
        "target_operation_failed",
    ),
    (
        "lost-on-read",
        ErrorCode::TransportLoss.code(),
        "target_lost",
    ),
    (
        "slow-recovery",
        ErrorCode::TransportLoss.code(),
        "target_lost",
    ),
];
// Run states of a session opi-hub rebuilt after loss
const REBUILT_STATES: [&str; 4] = ["halted", "running", "locked_up", "unknown"];

// Read fault code and data.code for scenario (none if reads not faulted)
fn read_fault(scenario: &str) -> Option<(i32, &'static str)> {
    READ_FAULTS
        .iter()
        .find(|(name, ..)| *name == scenario)
        .map(|&(_, code, data_code)| (code, data_code))
}
const METHOD_NOT_FOUND: i32 = ErrorCode::MethodNotFound.code();
// Epoch worker scenarios (success weighted so normal path dominates)
// on-read faults hit live session, crash and timeout fail attach
const SCENARIOS: &[&str] = &[
    "success",
    "success",
    "success",
    "success",
    "delayed",
    "crash",
    "timeout",
    "slow-recovery",
    "stale-generation",
    "crash-on-read",
    "timeout-on-read",
    "uncertain-on-read",
    "lost-on-read",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    HubStatus,
    SessionList,
    ProbeList,
    TargetList,
    TargetSearch,
    Subscribe,
    Attach,
    Detach,
    Halt,
    Run,
    Step,
    Reset,
    ResetHalt,
    ReadMemory,
    WriteMemoryRoundTrip,
    ListRegisters,
    ReadRegister,
    BreakpointRoundTrip,
    ObserverTakesControl,
    OwnerForcesControl,
    InvalidMethod,
    InvalidParams,
    CompetitorAttach,
    ObserverReconnect,
    ReadBlock,
    RegisterWriteRoundTrip,
    WatchpointRoundTrip,
}

const WEIGHTED_ACTIONS: &[(Action, u64)] = &[
    (Action::HubStatus, 6),
    (Action::SessionList, 4),
    (Action::ProbeList, 2),
    (Action::TargetList, 2),
    (Action::TargetSearch, 2),
    (Action::Subscribe, 2),
    (Action::Attach, 6),
    (Action::Detach, 3),
    (Action::Halt, 5),
    (Action::Run, 5),
    (Action::Step, 3),
    (Action::Reset, 1),
    (Action::ResetHalt, 2),
    (Action::ReadMemory, 6),
    (Action::WriteMemoryRoundTrip, 6),
    (Action::ListRegisters, 2),
    (Action::ReadRegister, 4),
    (Action::BreakpointRoundTrip, 3),
    (Action::ObserverTakesControl, 2),
    (Action::OwnerForcesControl, 2),
    (Action::InvalidMethod, 2),
    (Action::InvalidParams, 2),
    (Action::CompetitorAttach, 2),
    (Action::ObserverReconnect, 2),
    // Off unless OPI_SOAK_WEIGHTS names it (weight 0 keeps past draws)
    (Action::ReadBlock, 0),
    (Action::RegisterWriteRoundTrip, 0),
    (Action::WatchpointRoundTrip, 0),
];

/// Draw table (`WEIGHTED_ACTIONS` with weights from spec replaced)
///
///   spec:   form `Step=20,ReadMemory=0`
///   return: error for unknown name, bad number or zero total
fn weights_from(spec: Option<&str>) -> Result<Vec<(Action, u64)>, String> {
    let mut table = WEIGHTED_ACTIONS.to_vec();
    for entry in spec.into_iter().flat_map(|spec| spec.split(',')) {
        let (name, weight) = entry
            .split_once('=')
            .ok_or_else(|| format!("OPI_SOAK_WEIGHTS entry must be Name=weight, got {entry:?}"))?;
        let weight: u64 = weight
            .trim()
            .parse()
            .map_err(|_| format!("OPI_SOAK_WEIGHTS weight must be a number, got {entry:?}"))?;
        let slot = table
            .iter_mut()
            .find(|(action, _)| format!("{action:?}") == name.trim())
            .ok_or_else(|| format!("OPI_SOAK_WEIGHTS names no action {name:?}"))?;
        slot.1 = weight;
    }
    if table.iter().all(|(_, weight)| *weight == 0) {
        return Err("OPI_SOAK_WEIGHTS leaves every weight at 0".into());
    }
    Ok(table)
}

/// splitmix64 stream (tiny, seedable)
///
/// Picks actions, addresses, values and mock epoch scenarios
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn action(&mut self, table: &[(Action, u64)]) -> Action {
        let total: u64 = table.iter().map(|(_, weight)| weight).sum();
        let mut roll = self.below(total);
        for (action, weight) in table {
            if roll < *weight {
                return *action;
            }
            roll -= weight;
        }
        Action::HubStatus
    }
}

struct Config {
    /// Run seed (`OPI_SOAK_SEED`, default 1)
    seed: u64,
    /// Iteration count (`OPI_SOAK_ITERATIONS`, default 40)
    iterations: u64,
    /// Run time limit (`OPI_SOAK_DURATION_S`, 0 means none)
    ///
    /// First limit reached stops run
    duration: Option<Duration>,
    /// JSON report path (`OPI_SOAK_REPORT`)
    ///
    /// Rewritten every 30 s (state running), once more at end (finished)
    /// Each write via renamed temp file (stopped run keeps last checkpoint)
    report: Option<PathBuf>,
    /// Running hub to soak instead (`OPI_SOAK_ENDPOINT`)
    ///
    /// Form `wss://127.0.0.1:<port>`, with a real probe
    endpoint: Option<String>,
    /// Access key file of that hub (`OPI_SOAK_KEY_FILE`)
    key_file: Option<PathBuf>,
    /// Probe selector (`OPI_SOAK_PROBE`, endpoint mode)
    probe: String,
    /// Catalog target (`OPI_SOAK_TARGET`, endpoint mode)
    target: Option<String>,
    /// RAM round trips may clobber (`OPI_SOAK_SCRATCH`)
    ///
    /// 1 KiB from default 0x20003C00, written while target halted
    scratch: u64,
    /// Breakpoint window base (`OPI_SOAK_CODE_BASE`)
    ///
    /// Start of the target code, default `CODE_BASE`
    code_base: u64,
    /// Block read address (`OPI_SOAK_BLOCK_READ`, needed by `ReadBlock`)
    block_read: Option<u64>,
    /// Draw table (`OPI_SOAK_WEIGHTS`, else `WEIGHTED_ACTIONS`)
    weights: Vec<(Action, u64)>,
    /// Attach under reset (`OPI_SOAK_UNDER_RESET=0` attaches running)
    under_reset: bool,
    /// Stop at first failure (`OPI_SOAK_STOP_ON_FIRST_FAILURE=1`)
    ///
    /// Report keeps last exchanges before it
    stop_on_first_failure: bool,
    /// Stalled subscriber (`OPI_SOAK_STALLED_SUBSCRIBER=1`)
    ///
    /// One more connection subscribes to every session, never reads
    /// Lets opi-hub memory be watched with a stopped reader
    /// Report counts its subscriptions
    stalled_subscriber: bool,
    /// Synthetic failure after this iteration (`OPI_SOAK_FAIL_AT`)
    ///
    /// Test-only hook
    fail_at: Option<u64>,
    /// Report checkpoint interval (`CHECKPOINT_INTERVAL` outside tests)
    checkpoint_interval: Duration,
}

impl Config {
    fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    // Settings read through var (tests pass values without the environment)
    fn from_lookup(var: impl Fn(&str) -> Option<String>) -> Self {
        let var = |name: &str| var(name).filter(|value| !value.is_empty());
        let number = |name: &str, default: u64| {
            var(name).map_or(default, |value| {
                let text = value.trim();
                text.strip_prefix("0x")
                    .map_or_else(
                        || text.parse().ok(),
                        |hex| u64::from_str_radix(hex, 16).ok(),
                    )
                    .unwrap_or_else(|| panic!("{name} must be a number, got {value:?}"))
            })
        };
        let duration = number("OPI_SOAK_DURATION_S", 0);
        let iterations = number("OPI_SOAK_ITERATIONS", DEFAULT_ITERATIONS);
        assert!(
            iterations >= 1,
            "OPI_SOAK_ITERATIONS must be at least 1, got {iterations}"
        );
        let block_read = var("OPI_SOAK_BLOCK_READ").map(|_| number("OPI_SOAK_BLOCK_READ", 0));
        let weights = weights_from(var("OPI_SOAK_WEIGHTS").as_deref())
            .unwrap_or_else(|refusal| panic!("{refusal}"));
        assert!(
            block_read.is_some()
                || weights
                    .iter()
                    .all(|(action, weight)| *action != Action::ReadBlock || *weight == 0),
            "ReadBlock is weighted but OPI_SOAK_BLOCK_READ is not set"
        );
        Self {
            seed: number("OPI_SOAK_SEED", 1),
            iterations,
            duration: (duration > 0).then(|| Duration::from_secs(duration)),
            report: var("OPI_SOAK_REPORT").map(PathBuf::from),
            endpoint: var("OPI_SOAK_ENDPOINT"),
            key_file: var("OPI_SOAK_KEY_FILE").map(PathBuf::from),
            probe: var("OPI_SOAK_PROBE").unwrap_or_else(|| "scripted-probe".into()),
            target: var("OPI_SOAK_TARGET"),
            scratch: number("OPI_SOAK_SCRATCH", SCRATCH_DEFAULT),
            code_base: number("OPI_SOAK_CODE_BASE", CODE_BASE),
            block_read,
            weights,
            under_reset: var("OPI_SOAK_UNDER_RESET").as_deref() != Some("0"),
            stop_on_first_failure: var("OPI_SOAK_STOP_ON_FIRST_FAILURE").as_deref() == Some("1"),
            stalled_subscriber: var("OPI_SOAK_STALLED_SUBSCRIBER").as_deref() == Some("1"),
            fail_at: Some(number("OPI_SOAK_FAIL_AT", 0)).filter(|iteration| *iteration > 0),
            checkpoint_interval: CHECKPOINT_INTERVAL,
        }
    }

    fn mock(&self) -> bool {
        self.endpoint.is_none()
    }
}

#[derive(Debug)]
struct Failure {
    iteration: u64,
    scenario: String,
    action: String,
    step: String,
    detail: String,
    // Failure wall-clock time (match with host samples, 0 before 1970)
    at_unix_ms: u64,
    // Send time and RPC error code of the newest call (None: no call or
    // no RPC error), for the judge to place a refusal in a rebuild
    call_sent_unix_ms: Option<u64>,
    code: Option<i32>,
    // Empty unless run stops on first failure
    exchanges: Vec<Exchange>,
    // Request id and send time of a hung call, else None
    hung: Option<(i64, u64)>,
}

impl Failure {
    fn to_json(&self) -> Value {
        let mut entry = json!({
            "iteration": self.iteration,
            "scenario": self.scenario,
            "action": self.action,
            "step": self.step,
            "detail": self.detail,
            "at_unix_ms": self.at_unix_ms,
        });
        if let Some(sent_unix_ms) = self.call_sent_unix_ms {
            entry["call_sent_unix_ms"] = sent_unix_ms.into();
        }
        if let Some(code) = self.code {
            entry["code"] = code.into();
        }
        if !self.exchanges.is_empty() {
            entry["exchanges"] =
                Value::Array(self.exchanges.iter().map(Exchange::to_json).collect());
        }
        if let Some((id, sent_unix_ms)) = self.hung {
            entry["request_id"] = id.into();
            entry["sent_unix_ms"] = sent_unix_ms.into();
        }
        entry
    }
}

// Scenario fault outcomes (loss answers, how held session came back)
#[derive(Debug, Default)]
struct FaultOutcomes {
    faults: u64,
    rebuilt: u64,
    // Detached sessions by detached_reason
    detached: BTreeMap<String, u64>,
}

impl FaultOutcomes {
    fn to_json(&self) -> Value {
        json!({"faults": self.faults, "rebuilt": self.rebuilt, "detached": self.detached})
    }
}

// Soak session state after loss answer
#[derive(Debug, PartialEq, Eq)]
enum AfterLoss {
    // Listed in rebuilt run state, no controller
    Rebuilt,
    // Listed detached with reason, no controller
    Detached,
    // Anything else (already recorded as failure)
    Failed,
}

#[derive(Debug, Clone)]
struct Exchange {
    iteration: u64,
    client: Who,
    method: String,
    params: String,
    outcome: String,
    elapsed_ms: u64,
}

impl Exchange {
    fn to_json(&self) -> Value {
        json!({
            "iteration": self.iteration,
            "client": format!("{:?}", self.client).to_lowercase(),
            "method": self.method,
            "params": self.params,
            "outcome": self.outcome,
            "elapsed_ms": self.elapsed_ms,
        })
    }
}

// Call params cut for a report line
fn params_summary(params: &Value) -> String {
    let text = params.to_string();
    if text.chars().count() <= PARAMS_SUMMARY_CHARS {
        return text;
    }
    let cut: String = text.chars().take(PARAMS_SUMMARY_CHARS).collect();
    format!("{cut}...")
}

type Socket = TestSocket;

// URL and access key file of the hub a walk dials
type HubAt = TestHubAt;

struct Client {
    socket: Socket,
    next_id: i64,
    // Last call with no reply in its deadline
    last_hang: Option<Hung>,
    // Late replies read since the walk last took them
    late: Vec<rtt::LateReply>,
    // Every late reply this client read, kept or not
    late_seen: u64,
}

// Call with no reply in its deadline, named for the report
#[derive(Debug, Clone)]
struct Hung {
    deadline: Duration,
    id: i64,
    method: String,
    sent_unix_ms: u64,
}

enum CallError {
    Hang(Hung),
    Transport(String),
}

impl Client {
    async fn connect(url: &HubAt) -> Result<Self, String> {
        let socket = timeout(CALL_DEADLINE, dial_hub_key(&url.url, &url.key_file))
            .await
            .map_err(|_| format!("connect to {url} hung"))?
            .map_err(|error| format!("connect to {url}: {error}"))?;
        let mut client = Self {
            socket,
            next_id: 1,
            last_hang: None,
            late: Vec::new(),
            late_seen: 0,
        };
        let negotiated = client
            .call(
                "hub.negotiate",
                serde_json::to_value(HubNegotiateParams {
                    client_api_version: RPC_API_VERSION.to_owned(),
                })
                .map_err(|error| format!("negotiate params: {error}"))?,
                CALL_DEADLINE,
            )
            .await
            .map_err(|error| format!("negotiate: {}", error.describe()))?;
        let accepted = negotiated
            .result
            .and_then(|result| serde_json::from_value::<HubNegotiateResult>(result).ok())
            .is_some_and(|result| result.accepted);
        if !accepted {
            return Err("negotiation not accepted".into());
        }
        Ok(client)
    }

    async fn call(
        &mut self,
        method: &str,
        params: Value,
        deadline: Duration,
    ) -> Result<RpcResponse, CallError> {
        let id = self.next_id;
        self.next_id += 1;
        // Null means no params member (some methods refuse an empty object)
        let mut request = json!({"jsonrpc": "2.0", "id": id, "method": method});
        if !params.is_null() {
            request["params"] = params;
        }
        // Wall clock just before the send
        let sent_unix_ms = rtt::unix_ms();
        self.socket
            .send(Message::Text(request.to_string().into()))
            .await
            .map_err(|error| CallError::Transport(format!("send {method}: {error}")))?;
        loop {
            let Ok(frame) = timeout(deadline, self.socket.next()).await else {
                return Err(self.hang(deadline, id, method, sent_unix_ms));
            };
            let frame = frame
                .ok_or_else(|| CallError::Transport(format!("{method}: socket closed")))?
                .map_err(|error| CallError::Transport(format!("{method}: {error}")))?;
            let Message::Text(text) = frame else {
                continue;
            };
            let frame: Value = serde_json::from_str(&text)
                .map_err(|error| CallError::Transport(format!("{method}: bad json: {error}")))?;
            // Skip notifications (only reply to own request id counts)
            if frame.get("id").is_none() {
                continue;
            }
            let response: RpcResponse = serde_json::from_value(frame)
                .map_err(|error| CallError::Transport(format!("{method}: bad json: {error}")))?;
            if response.id == opi_protocol::RpcId::Number(id) {
                return Ok(response);
            }
            rtt::WRONG_ID_REPLIES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.note_late(&response, text.len());
        }
    }

    fn hang(&mut self, deadline: Duration, id: i64, method: &str, sent_unix_ms: u64) -> CallError {
        let hung = Hung {
            deadline,
            id,
            method: method.to_owned(),
            sent_unix_ms,
        };
        self.last_hang = Some(hung.clone());
        CallError::Hang(hung)
    }

    // Reply to an id no call waits for, kept to its bound
    fn note_late(&mut self, response: &RpcResponse, bytes: usize) {
        self.late_seen += 1;
        let hung = self
            .last_hang
            .as_ref()
            .filter(|hung| response.id == opi_protocol::RpcId::Number(hung.id));
        rtt::push_late(
            &mut self.late,
            rtt::LateReply {
                id: json!(response.id),
                // Read time is an upper bound on when the reply arrived
                read_unix_ms: rtt::unix_ms(),
                outcome: reply_outcome(response),
                message: response
                    .error
                    .as_ref()
                    .map(|error| rtt::cut_message(&error.message)),
                bytes,
                hung: hung.map(|hung| (hung.method.clone(), hung.sent_unix_ms)),
            },
        );
    }
}

// Outcome of a reply as an exchange records it
fn reply_outcome(response: &RpcResponse) -> String {
    response.error.as_ref().map_or_else(
        || "ok".to_owned(),
        |error| match error.data.as_ref().and_then(|data| data["code"].as_str()) {
            Some(code) => format!("error {} {code}", error.code),
            None => format!("error {}", error.code),
        },
    )
}

impl CallError {
    fn describe(&self) -> String {
        match self {
            Self::Hang(hung) => format!("no response within {:?}", hung.deadline),
            Self::Transport(detail) => detail.clone(),
        }
    }
}

// Scripted worker of a soak epoch under scenario
fn worker_config(scenario: &str) -> SupervisorConfig {
    SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &[scenario, LIST_CORE_REGISTERS]),
        queue_capacity: 4,
        startup_timeout: Duration::from_secs(2),
        deadlines: CommandDeadlines::uniform(WORKER_DEADLINE),
        max_restarts: 4,
        discovery_deadline: WORKER_DEADLINE,
    }
}

// Scripted worker whose status re-halts a running core for reason
fn self_halt_config(scenario: &str, reason: &str) -> SupervisorConfig {
    SupervisorConfig {
        program: WorkerProgram::scripted(
            scripted_worker(),
            &[scenario, LIST_CORE_REGISTERS, "--self-halt", reason],
        ),
        ..worker_config(scenario)
    }
}

struct MockHub {
    task: HubServerTask,
    scenario: &'static str,
}

// Target catalog of the repo (no user targets)
fn soak_catalog() -> HubTargetCatalog {
    catalog_with(std::env::temp_dir().join("opi-soak-no-user-targets"))
}

// Target catalog of the repo with the user targets in this dir
fn catalog_with(user_target_dir: PathBuf) -> HubTargetCatalog {
    HubTargetCatalog::load(&CatalogConfig { user_target_dir }).unwrap()
}

impl MockHub {
    async fn start(scenario: &'static str) -> Self {
        Self::with_config(scenario, worker_config(scenario)).await
    }

    /// opi-hub on a given worker config, labelled with scenario
    async fn with_config(scenario: &'static str, config: SupervisorConfig) -> Self {
        Self::with_catalog(scenario, config, soak_catalog()).await
    }

    /// opi-hub on a given worker config and target catalog
    async fn with_catalog(
        scenario: &'static str,
        config: SupervisorConfig,
        catalog: HubTargetCatalog,
    ) -> Self {
        let catalog = Arc::new(catalog);
        let task = HubServer::for_test(
            EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
            OriginPolicy::default(),
            RpcState::with_supervisor(config, catalog),
        )
        .unwrap()
        .poll_status(STATUS_POLL_INTERVAL)
        .spawn()
        .await
        .unwrap();
        Self { task, scenario }
    }

    fn at(&self) -> HubAt {
        HubAt::of(&self.task).unwrap()
    }
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "independent flags of the model the soak checks opi-hub against"
)]
struct Soak {
    config: Config,
    rng: Rng,
    url: HubAt,
    hub: Option<MockHub>,
    owner: Client,
    observer: Client,
    session: Option<Value>,
    owner_controls: bool,
    // Observer holds lease
    // Neither holding means Free session (owner writes on one-shot keys)
    observer_controls: bool,
    // Core may be running (unknown after attach)
    // So core_not_halted on a register or memory read is no failure
    running: bool,
    // Stop reason the core is halted for (a halt keeps it, a run ends it)
    held_reason: Option<String>,
    // Comparator count from session capabilities (once attached)
    breakpoint_units: Option<u64>,
    // Watchpoint unit count from session capabilities
    watchpoint_units: Option<u64>,
    // Strict epoch (success scenario, always in endpoint mode)
    // Attach, owner writes, observer refusal, detach pass, bad calls fail
    strict: bool,
    scenario: String,
    iteration: u64,
    counts: BTreeMap<String, u64>,
    // Accepted hub refusals by data.code
    refusals: BTreeMap<String, u64>,
    failures: Vec<Failure>,
    // Last EXCHANGE_HISTORY calls (oldest first)
    exchanges: VecDeque<Exchange>,
    status_latency_max: Duration,
    reconnects: u64,
    // Held only to keep socket open (never read after subscribe reply)
    stalled: Option<Client>,
    stalled_subscriptions: u64,
    // Last action stepped (for report)
    last_action: Option<Action>,
    // End run state read before final detach (None until then or no status)
    end_run_state: Option<String>,
    // Methods end step sent (in order)
    finish_calls: Vec<&'static str>,
    // Register write not undone (run stops, target reset before detach)
    unrestored: Option<Value>,
    // Writable registers the session lists, kept with its session id
    // Read at the first register trip of a session (one list call)
    writable: Option<(Value, Vec<&'static str>)>,
    // Register trips skipped (the session lists none of WRITABLE_REGISTERS)
    register_trips_skipped: u64,
    // First loss of running step (method, code), checked at step end
    // Set only in mock mode with session held
    loss: Option<(String, i32)>,
    // Newest call: send time and RPC error code (each failure keeps both)
    last_call: Option<(u64, Option<i32>)>,
    // Fault outcomes by scenario (for report)
    fault_outcomes: BTreeMap<String, FaultOutcomes>,
    // RTT chunk hooks (runner environment, else none)
    rtt: Option<rtt::RttHooks>,
}

impl Soak {
    async fn new(config: Config) -> Self {
        let mut rng = Rng(config.seed);
        let (hub, url, scenario) = if config.mock() {
            let scenario = SCENARIOS[rng.below(SCENARIOS.len() as u64) as usize];
            let hub = MockHub::start(scenario).await;
            let url = hub.at();
            (Some(hub), url, scenario.to_owned())
        } else {
            let at = HubAt {
                url: config.endpoint.clone().unwrap(),
                key_file: config.key_file.clone().expect(
                    "OPI_SOAK_ENDPOINT needs OPI_SOAK_KEY_FILE, the access.key of that opi-hub",
                ),
            };
            (None, at, "endpoint".to_owned())
        };
        let owner = Client::connect(&url).await.expect("owner connects");
        let observer = Client::connect(&url).await.expect("observer connects");
        let strict = scenario == "success" || !config.mock();
        let mut soak = Self {
            config,
            rng,
            url,
            hub,
            owner,
            observer,
            session: None,
            owner_controls: false,
            observer_controls: false,
            running: true,
            held_reason: None,
            breakpoint_units: None,
            watchpoint_units: None,
            strict,
            scenario,
            iteration: 0,
            counts: BTreeMap::new(),
            refusals: BTreeMap::new(),
            failures: Vec::new(),
            exchanges: VecDeque::with_capacity(EXCHANGE_HISTORY),
            status_latency_max: Duration::ZERO,
            reconnects: 0,
            stalled: None,
            stalled_subscriptions: 0,
            last_action: None,
            end_run_state: None,
            finish_calls: Vec::new(),
            unrestored: None,
            writable: None,
            register_trips_skipped: 0,
            loss: None,
            last_call: None,
            fault_outcomes: BTreeMap::new(),
            rtt: None,
        };
        soak.open_stalled().await;
        soak
    }

    /// Open stalled subscriber on current hub when switch is on
    ///
    /// Subscribes to every session, reads that one reply only
    async fn open_stalled(&mut self) {
        if !self.config.stalled_subscriber {
            return;
        }
        let mut client = Client::connect(&self.url)
            .await
            .expect("stalled subscriber connects");
        let response = client
            .call("session.subscribe", Value::Null, CALL_DEADLINE)
            .await
            .unwrap_or_else(|error| panic!("stalled subscriber subscribes: {}", error.describe()));
        if let Some(error) = response.error {
            panic!("stalled subscriber subscribes: {error:?}");
        }
        self.stalled = Some(client);
        self.stalled_subscriptions += 1;
    }

    fn fail(&mut self, action: Action, step: &str, detail: impl Into<String>) {
        self.fail_with(action, step, detail.into(), None);
    }

    // A failure, with the request id and send time of a hung call
    fn fail_with(&mut self, action: Action, step: &str, detail: String, hung: Option<(i64, u64)>) {
        let exchanges = if self.config.stop_on_first_failure {
            // Run stops after this step (only its first failure counts)
            if !self.failures.is_empty() {
                return;
            }
            self.exchanges.iter().cloned().collect()
        } else {
            Vec::new()
        };
        self.failures.push(Failure {
            iteration: self.iteration,
            scenario: self.scenario.clone(),
            action: format!("{action:?}"),
            step: step.to_owned(),
            detail,
            at_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_millis() as u64),
            call_sent_unix_ms: self.last_call.map(|(sent, _)| sent),
            code: self.last_call.and_then(|(_, code)| code),
            exchanges,
            hung,
        });
    }

    fn record(
        &mut self,
        who: Who,
        method: &str,
        params: String,
        outcome: String,
        elapsed: Duration,
    ) {
        if self.exchanges.len() == EXCHANGE_HISTORY {
            self.exchanges.pop_front();
        }
        self.exchanges.push_back(Exchange {
            iteration: self.iteration,
            client: who,
            method: method.to_owned(),
            params,
            outcome,
            elapsed_ms: elapsed.as_millis() as u64,
        });
    }

    /// One RPC with universal checks
    ///
    /// Must answer in time, error must carry contract code
    async fn call(
        &mut self,
        who: Who,
        action: Action,
        method: &str,
        params: Value,
        deadline: Duration,
    ) -> Option<RpcResponse> {
        let client = match who {
            Who::Owner => &mut self.owner,
            Who::Observer => &mut self.observer,
        };
        let summary = params_summary(&params);
        let started = Instant::now();
        let sent_unix_ms = rtt::unix_ms();
        let answer = client.call(method, params, deadline).await;
        let late = std::mem::take(&mut client.late);
        let code = answer
            .as_ref()
            .ok()
            .and_then(|response| response.error.as_ref())
            .map(|error| error.code);
        self.last_call = Some((sent_unix_ms, code));
        let outcome = match &answer {
            Ok(response) => reply_outcome(response),
            Err(CallError::Hang(_)) => {
                rtt::UNANSWERED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                "hang".to_owned()
            }
            Err(CallError::Transport(_)) => "transport".to_owned(),
        };
        // Record first (failing call is newest exchange of its failure)
        self.record(who, method, summary, outcome, started.elapsed());
        self.keep_late(late);
        match answer {
            Ok(response) => {
                if let Some(error) = &response.error {
                    if !CONTRACT_ERROR_CODES.contains(&error.code) {
                        self.fail(
                            action,
                            method,
                            format!("undeclared error code {}: {}", error.code, error.message),
                        );
                    }
                }
                if self.config.mock()
                    && let Some(error) = &response.error
                    && LOSS_CODES.contains(&error.code)
                {
                    self.outcomes().faults += 1;
                    if self.session.is_some() && self.loss.is_none() {
                        self.loss = Some((method.to_owned(), error.code));
                    }
                }
                Some(response)
            }
            Err(error) => {
                let hung = match &error {
                    CallError::Hang(hung) => Some((hung.id, hung.sent_unix_ms)),
                    CallError::Transport(_) => None,
                };
                self.fail_with(action, method, error.describe(), hung);
                if matches!(error, CallError::Transport(_)) {
                    self.reconnect(who).await;
                }
                None
            }
        }
    }

    async fn reconnect(&mut self, who: Who) {
        self.reconnects += 1;
        match Client::connect(&self.url).await {
            Ok(client) => match who {
                Who::Owner => {
                    self.owner = client;
                    // Lease died with connection
                    self.owner_controls = false;
                }
                Who::Observer => {
                    self.observer = client;
                    self.observer_controls = false;
                }
            },
            Err(detail) => panic!("cannot reconnect {who:?}: {detail}"),
        }
    }

    fn attach_params(&self) -> Value {
        let mut params = json!({"client_id": "soak", "probe": self.config.probe,
                                "under_reset": self.config.under_reset});
        if let Some(target) = &self.config.target {
            params["target"] = Value::String(target.clone());
        }
        params
    }

    fn session_params(&self, extra: Value) -> Value {
        let mut params = json!({"session_id": self.session.clone().unwrap_or(Value::Null)});
        if let Some(map) = extra.as_object() {
            params.as_object_mut().unwrap().extend(map.clone());
        }
        params
    }

    /// Require success in strict epochs
    fn expect_ok(&mut self, action: Action, method: &str, response: &RpcResponse) -> bool {
        if response.result.is_some() {
            return true;
        }
        if self.strict {
            self.fail(
                action,
                method,
                format!("expected success, got {:?}", response.error),
            );
        }
        false
    }

    fn expect_error(
        &mut self,
        action: Action,
        method: &str,
        response: &RpcResponse,
        code: Option<i32>,
    ) {
        match (&response.error, code) {
            (Some(error), Some(expected)) if error.code != expected => {
                self.fail(
                    action,
                    method,
                    format!("expected error {expected}, got {}", error.code),
                );
            }
            (None, _) => self.fail(action, method, "expected an error, got success"),
            _ => {}
        }
    }

    async fn step(&mut self, action: Action) {
        self.act(action).await;
        if let Some((method, code)) = self.loss.take() {
            self.check_after_loss(action, &method, code).await;
            // Loss met by the check calls is not carried to next step
            self.loss = None;
        }
    }

    async fn act(&mut self, action: Action) {
        *self.counts.entry(format!("{action:?}")).or_insert(0) += 1;
        let has_session = self.session.is_some();
        match action {
            Action::HubStatus => self.act_hub_status(action).await,
            Action::SessionList => self.act_session_list(action).await,
            Action::ProbeList => self.act_probe_list(action).await,
            Action::TargetList => self.act_target_list(action).await,
            Action::TargetSearch => self.act_target_search(action).await,
            Action::Subscribe => self.act_subscribe(action, has_session).await,
            Action::Attach => self.act_attach(action, has_session).await,
            Action::Detach => self.act_detach(action, has_session).await,
            Action::Halt => {
                self.act_execution(action, Execution::Halt, has_session)
                    .await;
            }
            Action::Run => {
                self.act_execution(action, Execution::Run, has_session)
                    .await;
            }
            Action::Step => {
                self.act_execution(action, Execution::Step, has_session)
                    .await;
            }
            Action::Reset => {
                self.act_execution(action, Execution::Reset, has_session)
                    .await;
            }
            Action::ResetHalt => {
                self.act_execution(action, Execution::ResetHalt, has_session)
                    .await;
            }
            Action::ReadMemory => self.act_read_memory(action, has_session).await,
            Action::ReadBlock => self.act_read_block(action, has_session).await,
            Action::WriteMemoryRoundTrip => {
                self.act_write_memory_round_trip(action, has_session).await;
            }
            Action::ListRegisters => self.act_list_registers(action, has_session).await,
            Action::ReadRegister => self.act_read_register(action, has_session).await,
            Action::BreakpointRoundTrip => {
                self.act_breakpoint_round_trip(action, has_session).await;
            }
            Action::RegisterWriteRoundTrip => {
                self.act_register_write_round_trip(action, has_session)
                    .await;
            }
            Action::WatchpointRoundTrip => {
                self.act_watchpoint_round_trip(action, has_session).await;
            }
            Action::ObserverTakesControl => {
                self.act_observer_takes_control(action, has_session).await;
            }
            Action::OwnerForcesControl => self.act_owner_forces_control(action, has_session).await,
            Action::InvalidMethod => self.act_invalid_method(action).await,
            Action::InvalidParams => self.act_invalid_params(action).await,
            Action::CompetitorAttach => self.act_competitor_attach(action, has_session).await,
            Action::ObserverReconnect => self.act_observer_reconnect(action).await,
        }
    }

    fn scratch_address(&mut self, length: u64) -> u64 {
        let slots = (SCRATCH_WINDOW - length) / 4;
        self.config.scratch + 4 * self.rng.below(slots)
    }

    /// Owner mutation (result when it succeeded)
    ///
    /// Refused while observer holds control
    /// One-shot key in Free session, error tolerated in fault epoch
    async fn owner_mutation(
        &mut self,
        action: Action,
        method: &str,
        params: Value,
    ) -> Option<Value> {
        let response = self
            .call(Who::Owner, action, method, params, CALL_DEADLINE)
            .await?;
        self.owner_answer(action, method, response)
    }

    // Owner mutation answer (result when it succeeded)
    fn owner_answer(
        &mut self,
        action: Action,
        method: &str,
        response: RpcResponse,
    ) -> Option<Value> {
        if method == "debug.read_memory"
            && let Some(fault) = read_fault(&self.scenario)
        {
            return self.faulted_read(action, response, fault);
        }
        if !self.owner_controls {
            if OBSERVER_READS.contains(&method) {
                return self.observer_read(action, method, response);
            }
            if self.observer_controls {
                // Not ours to mutate (opi-hub must say so, not act)
                self.expect_error(action, method, &response, Some(OBSERVER_MUTATION));
                return None;
            }
            // Nobody holds session (one-shot key, answered as for a holder)
        }
        if let Some(error) = &response.error {
            let refused_while_running = self.running
                && error.code == INVALID_SESSION_STATE
                && error
                    .data
                    .as_ref()
                    .is_some_and(|data| data["code"] == "core_not_halted");
            if refused_while_running {
                // Core runs and opi-hub said so (session unchanged)
                // A step refusal counts apart from register refusals
                let key = if method == "debug.step" {
                    "step_core_not_halted"
                } else {
                    "core_not_halted"
                };
                *self.refusals.entry(key.into()).or_default() += 1;
                return None;
            }
            if self.strict {
                self.fail(
                    action,
                    method,
                    format!("expected success, got {} {}", error.code, error.message),
                );
            }
            // Loss, -32011 or rebuild refusal: lease gone until owner reacquires
            // Strict mode records the loss once, then follows opi-hub
            if LOSS_CODES.contains(&error.code)
                || error.code == OBSERVER_MUTATION
                || error.code == TARGET_RECOVERING
            {
                self.owner_controls = false;
            }
            return None;
        }
        response.result
    }

    /// Owner read without lease (served as observer read)
    ///
    /// Succeeds, refused for session state or lost in fault epoch
    /// Never refused as mutation, changes no control belief
    fn observer_read(
        &mut self,
        action: Action,
        method: &str,
        response: RpcResponse,
    ) -> Option<Value> {
        let Some(error) = &response.error else {
            return response.result;
        };
        let refusal = if error.code == INVALID_SESSION_STATE {
            // Count each hub-raised -32012 by reason (one without data fails)
            match error.data.as_ref().and_then(|data| data["code"].as_str()) {
                Some(code) if STATE_REFUSALS.contains(&code) => Some(code),
                Some("core_not_halted") if self.running && REGISTER_READS.contains(&method) => {
                    Some("core_not_halted")
                }
                _ => None,
            }
        } else {
            None
        };
        if let Some(name) = refusal {
            *self.refusals.entry(name.into()).or_default() += 1;
            return None;
        }
        if error.code == OBSERVER_MUTATION {
            self.fail(action, method, "observer read refused as a mutation");
        } else if self.strict || !LOSS_CODES.contains(&error.code) {
            self.fail(
                action,
                method,
                format!(
                    "expected success, -32012 or a loss code for a read without control, got {} {}",
                    error.code, error.message
                ),
            );
        }
        None
    }

    /// Judge memory read in read-fault scenario
    ///
    /// Passes on success, scenario code pair or -32012 in `STATE_REFUSALS`
    /// Counted as observer reads (detached gives `session_detached`)
    /// Else fails naming both, `core_not_halted` too (no halt needed)
    fn faulted_read(
        &mut self,
        action: Action,
        response: RpcResponse,
        fault: (i32, &'static str),
    ) -> Option<Value> {
        let Some(error) = &response.error else {
            return response.result;
        };
        let data_code = error.data.as_ref().and_then(|data| data["code"].as_str());
        if (error.code, data_code) == (fault.0, Some(fault.1)) {
            return None;
        }
        if error.code == INVALID_SESSION_STATE
            && let Some(refusal) = data_code.filter(|code| STATE_REFUSALS.contains(code))
        {
            *self.refusals.entry(refusal.into()).or_default() += 1;
            return None;
        }
        let detail = format!(
            "a read under {} must answer {} {}, succeed or be refused with -32012, got {} {:?}: {}",
            self.scenario, fault.0, fault.1, error.code, data_code, error.message
        );
        self.fail(action, "debug.read_memory", detail);
        None
    }

    // Fault counts of running scenario
    fn outcomes(&mut self) -> &mut FaultOutcomes {
        self.fault_outcomes
            .entry(self.scenario.clone())
            .or_default()
    }

    /// Judge soak session in `session.list` after method answered loss
    ///
    /// Rebuilt drops both lease beliefs (counted), detached counts reason
    /// Recovering, unlisted, controller left, no reason or list error fail
    /// Failure names action, method, loss, state (unlisted drops session)
    fn after_loss(
        &mut self,
        action: Action,
        method: &str,
        loss: i32,
        list: &RpcResponse,
    ) -> AfterLoss {
        let Some(result) = &list.result else {
            self.fail(
                action,
                "session.list",
                format!("after {method} answered {loss}: {:?}", list.error),
            );
            return AfterLoss::Failed;
        };
        let listed = result["sessions"].as_array().and_then(|sessions| {
            sessions
                .iter()
                .find(|session| self.session.as_ref() == Some(&session["session_id"]))
                .cloned()
        });
        let Some(listed) = listed else {
            self.fail(
                action,
                "session.list",
                format!("after {method} answered {loss} the session is not listed"),
            );
            self.session = None;
            self.owner_controls = false;
            return AfterLoss::Failed;
        };
        let run_state = listed["run_state"].as_str().unwrap_or_default();
        let controlled = !listed["controller"].is_null();
        if REBUILT_STATES.contains(&run_state) && !controlled {
            self.owner_controls = false;
            self.observer_controls = false;
            // Rebuilt core runs unless listed halted (locked is not halted)
            self.running = run_state != "halted";
            self.held_reason = listed["stop_reason"].as_str().map(str::to_owned);
            self.outcomes().rebuilt += 1;
            return AfterLoss::Rebuilt;
        }
        if run_state == "detached"
            && !controlled
            && let Some(reason) = listed["detached_reason"].as_str()
        {
            *self
                .outcomes()
                .detached
                .entry(reason.to_owned())
                .or_default() += 1;
            return AfterLoss::Detached;
        }
        self.fail(
            action,
            "session.list",
            format!(
                "after {method} answered {loss} the session is {:?}, controller {}, detached_reason {}",
                listed["run_state"], listed["controller"], listed["detached_reason"]
            ),
        );
        AfterLoss::Failed
    }

    /// Fail unless `probe.list` answer lists soak probe unheld and not denied
    fn probe_free(&mut self, action: Action, list: &RpcResponse) {
        let hold = list.result.as_ref().and_then(|result| {
            result["probes"]
                .as_array()?
                .iter()
                .find(|probe| probe["selector"] == self.config.probe.as_str())
                .map(|probe| json!([probe["session_id"], probe["attaching"], probe["access"]]))
        });
        let free = |access: &str| hold == Some(json!([null, false, access]));
        if free("allowed") || free("not_checked") {
            return;
        }
        let seen = hold.map_or_else(
            || format!("not listed ({:?})", list.error),
            |hold| hold.to_string(),
        );
        let detail = format!(
            "probe {} is not free after its session ended: {seen}",
            self.config.probe
        );
        self.fail(action, "probe.list", detail);
    }

    /// Attach refused under read-only faults fails (probe must be free)
    ///
    /// Other scenarios keep their tolerance
    fn refused_attach(&mut self, action: Action, response: &RpcResponse) {
        if let Some(error) = &response.error
            && read_fault(&self.scenario).is_some()
        {
            self.fail(
                action,
                "session.attach",
                format!(
                    "an epoch that faults only reads refused the attach: {} {}",
                    error.code, error.message
                ),
            );
        }
    }

    // session.list from observer, then after_loss (detached session ended)
    async fn check_after_loss(&mut self, action: Action, method: &str, loss: i32) {
        let Some(list) = self
            .call(
                Who::Observer,
                action,
                "session.list",
                Value::Null,
                CALL_DEADLINE,
            )
            .await
        else {
            return;
        };
        if self.after_loss(action, method, loss, &list) == AfterLoss::Detached {
            self.end_detached(action).await;
        }
    }

    // Owner session.detach (success drops session, beliefs, checks probe)
    // Refused detach fails
    async fn end_detached(&mut self, action: Action) {
        let params = self.session_params(json!({}));
        let Some(response) = self
            .call(Who::Owner, action, "session.detach", params, CALL_DEADLINE)
            .await
        else {
            return;
        };
        if let Some(error) = &response.error {
            self.fail(
                action,
                "session.detach",
                format!(
                    "a detached session refused its detach: {} {}",
                    error.code, error.message
                ),
            );
            return;
        }
        self.session = None;
        self.owner_controls = false;
        self.observer_controls = false;
        self.check_probe_free(action).await;
    }

    // probe.list from observer, then probe_free
    async fn check_probe_free(&mut self, action: Action) {
        if let Some(list) = self
            .call(
                Who::Observer,
                action,
                "probe.list",
                Value::Null,
                CALL_DEADLINE,
            )
            .await
        {
            self.probe_free(action, &list);
        }
    }

    /// Call opi-hub must refuse with code and `data.code` (session kept)
    ///
    /// Each refusal counted under its `data.code`
    async fn expect_refusal(
        &mut self,
        action: Action,
        method: &'static str,
        params: Value,
        code: i32,
        data_code: &'static str,
    ) {
        let params = self.session_params(params);
        let Some(response) = self
            .call(Who::Owner, action, method, params, CALL_DEADLINE)
            .await
        else {
            return;
        };
        if !self.owner_controls && self.observer_controls {
            // opi-hub checks lease before comparator limit or capability
            // Refused as any owner mutation while observer holds
            self.expect_error(action, method, &response, Some(OBSERVER_MUTATION));
            return;
        }
        let refused = response.error.as_ref().is_some_and(|error| {
            error.code == code
                && error
                    .data
                    .as_ref()
                    .is_some_and(|data| data["code"] == data_code)
        });
        if refused {
            *self.refusals.entry(data_code.into()).or_default() += 1;
        } else {
            self.fail(
                action,
                method,
                format!("expected the {data_code} refusal, got {response:?}"),
            );
        }
    }

    // Register value (None when read failed)
    async fn read_register(&mut self, action: Action, params: Value) -> Option<u64> {
        self.owner_mutation(action, "debug.read_register", params)
            .await
            .and_then(|result| result["value"].as_u64())
    }

    // Halt running core for round trip (false when halt failed)
    async fn halt_for_trip(&mut self, action: Action) -> bool {
        let halt = self.session_params(json!({"timeout_ms": 1000}));
        if self
            .owner_mutation(action, "debug.halt", halt)
            .await
            .is_none()
        {
            return false;
        }
        self.running = false;
        let held = self.held_reason.take();
        let held = held.unwrap_or_else(|| "user_halt".to_owned());
        self.check_execution(action, "debug.halt", Some(&held))
            .await;
        self.held_reason = Some(held);
        true
    }

    // Run core again after trip halted it
    async fn resume_after_trip(&mut self, action: Action) {
        let run = self.session_params(json!({}));
        if self
            .owner_mutation(action, "debug.run", run)
            .await
            .is_some()
        {
            self.running = true;
            self.held_reason = None;
            self.check_execution(action, "debug.run", None).await;
        }
    }

    /// Check opi-hub state after successful execution command
    ///
    /// Running without reason, or halted with worker reason
    async fn check_execution(&mut self, action: Action, method: &str, stop_reason: Option<&str>) {
        let Some(response) = self
            .call(
                Who::Owner,
                action,
                "session.list",
                Value::Null,
                CALL_DEADLINE,
            )
            .await
        else {
            return;
        };
        let Some(result) = response.result else {
            return;
        };
        let Some(status) = result["sessions"]
            .as_array()
            .and_then(|sessions| {
                sessions
                    .iter()
                    .find(|s| Some(&s["session_id"]) == self.session.as_ref())
            })
            .cloned()
        else {
            return;
        };
        let expected_state = if stop_reason.is_some() {
            "halted"
        } else {
            "running"
        };
        let expected_reason = stop_reason.map_or(Value::Null, Value::from);
        if status["run_state"] != expected_state || status["stop_reason"] != expected_reason {
            self.fail(
                action,
                method,
                format!(
                    "after {method} expected {expected_state}/{expected_reason}, hub reports {}/{}",
                    status["run_state"], status["stop_reason"]
                ),
            );
        }
    }

    fn check_session_list(&mut self, action: Action, response: RpcResponse) {
        let Some(result) = response.result else {
            if self.strict {
                self.fail(action, "session.list", format!("{:?}", response.error));
            }
            return;
        };
        let listed: Vec<Value> = result["sessions"]
            .as_array()
            .map(|sessions| {
                sessions
                    .iter()
                    .map(|session| session["session_id"].clone())
                    .collect()
            })
            .unwrap_or_default();
        match &self.session {
            Some(session) if !listed.contains(session) => {
                self.fail(
                    action,
                    "session.list",
                    format!("hub lost session {session}; listed {listed:?}"),
                );
                self.session = None;
                self.owner_controls = false;
            }
            None if !listed.is_empty() => {
                self.fail(
                    action,
                    "session.list",
                    format!("hub holds sessions the soak closed: {listed:?}"),
                );
            }
            _ => {}
        }
    }

    /// Restart mock hub under next seeded scenario
    async fn next_epoch(&mut self) {
        if !self.config.mock() {
            return;
        }
        let scenario = SCENARIOS[self.rng.below(SCENARIOS.len() as u64) as usize];
        self.start_hub(scenario).await;
    }

    /// Start mock hub on scenario in place of current
    ///
    /// Fresh clients, no session
    async fn start_hub(&mut self, scenario: &'static str) {
        self.start_hub_with(scenario, worker_config(scenario)).await;
    }

    async fn start_hub_with(&mut self, scenario: &'static str, config: SupervisorConfig) {
        if let Some(hub) = self.hub.take() {
            hub.task.shutdown().await;
        }
        let hub = MockHub::with_config(scenario, config).await;
        self.url = hub.at();
        hub.scenario.clone_into(&mut self.scenario);
        self.strict = scenario == "success";
        self.hub = Some(hub);
        self.session = None;
        self.owner_controls = false;
        self.observer_controls = false;
        self.owner = Client::connect(&self.url)
            .await
            .expect("owner reconnects for the epoch");
        self.observer = Client::connect(&self.url)
            .await
            .expect("observer reconnects for the epoch");
        self.open_stalled().await;
    }

    async fn run(&mut self) {
        let started = Instant::now();
        let mut last_checkpoint: Option<Instant> = None;
        let mut stopped_on_failure = false;
        if self.rtt.is_some() {
            println!("SOAK RTT EVENTS START at_unix_ms={}", rtt::unix_ms());
        }
        while self.iteration < self.config.iterations {
            if self
                .config
                .duration
                .is_some_and(|limit| started.elapsed() >= limit)
            {
                break;
            }
            if let Some(path) = &self.config.report
                && last_checkpoint
                    .is_none_or(|written| written.elapsed() >= self.config.checkpoint_interval)
            {
                // Unwritable checkpoint (file held by reader) retried next interval
                if let Err(error) = self.write_report(path, "running") {
                    println!("SOAK CHECKPOINT FAILED: {error}");
                }
                last_checkpoint = Some(Instant::now());
            }
            if self.iteration > 0 && self.iteration.is_multiple_of(EPOCH_ITERATIONS) {
                self.next_epoch().await;
            }
            self.run_due_events(started.elapsed()).await;
            self.iteration += 1;
            let action = self.rng.action(&self.config.weights);
            self.last_call = None;
            self.step(action).await;
            self.keep_rate().await;
            self.last_action = Some(action);
            if self.config.fail_at == Some(self.iteration) {
                // Synthetic failure (follows no call)
                self.last_call = None;
                self.fail(
                    action,
                    "fail-at hook",
                    format!("synthetic failure (OPI_SOAK_FAIL_AT={})", self.iteration),
                );
            }
            if (self.config.stop_on_first_failure && !self.failures.is_empty())
                || self.unrestored.is_some()
            {
                stopped_on_failure = true;
                break;
            }
        }
        self.finish(stopped_on_failure).await;
        if let Some(hub) = self.hub.take() {
            hub.task.shutdown().await;
        }
    }

    /// Leave target in stated state, then detach
    ///
    /// Failure-stopped soak only detaches (session may have failed)
    /// Unrestored register resets target first (firmware must not run it)
    /// Reset outcome recorded (refused or unanswered end calls fail)
    async fn finish(&mut self, stopped_on_failure: bool) {
        if !stopped_on_failure {
            let failures = self.failures.len();
            self.resume_for_the_end().await;
            let state = self.end_run_state.clone();
            if self.failures.len() == failures && state.as_deref() != Some("running") {
                let action = self.last_action.unwrap_or(Action::Attach);
                self.fail(
                    action,
                    "end run state",
                    state.unwrap_or_else(|| "none".into()),
                );
            }
        }
        if self.unrestored.is_some() && self.session.is_some() {
            let params =
                self.session_params(json!({"approval": "interactive", "reason": "soak takeover"}));
            self.finish_call("session.force_control", params, CALL_DEADLINE)
                .await;
            let params = self.session_params(json!({}));
            let outcome = match self.finish_call("debug.reset", params, CALL_DEADLINE).await {
                Some(response) => response
                    .error
                    .map_or_else(|| "ok".to_owned(), |error| error.code.to_string()),
                None => "no reply".to_owned(),
            };
            if let Some(unrestored) = &mut self.unrestored {
                unrestored["reset"] = outcome.into();
            }
        }
        if self.session.is_some() {
            let params = self.session_params(json!({}));
            self.end_call("session.detach", params, CALL_DEADLINE).await;
        }
    }

    // Attach if needed, take control (no-op if held), run halted core
    // Reported run state is end state (re-halt on breakpoint not rerun)
    async fn resume_for_the_end(&mut self) {
        if self.session.is_none() {
            let params = self.attach_params();
            let session = self
                .end_call("session.attach", params, ATTACH_DEADLINE)
                .await
                .map(|result| result["status"]["session_id"].clone())
                .filter(|session| !session.is_null());
            let Some(session) = session else {
                return;
            };
            self.session = Some(session);
        }
        let params =
            self.session_params(json!({"approval": "interactive", "reason": "soak takeover"}));
        self.end_call("session.force_control", params, CALL_DEADLINE)
            .await;
        let mut state = self.end_status().await;
        if state.as_deref() == Some("halted") {
            let params = self.session_params(json!({}));
            self.end_call("debug.run", params, CALL_DEADLINE).await;
            state = self.end_status().await;
        }
        self.end_run_state = state;
    }

    async fn end_status(&mut self) -> Option<String> {
        let params = self.session_params(json!({}));
        let status = self
            .end_call("session.status", params, CALL_DEADLINE)
            .await?;
        status["run_state"].as_str().map(str::to_owned)
    }

    // One judged end-step call (refused or unanswered fails the run)
    async fn end_call(
        &mut self,
        method: &'static str,
        params: Value,
        deadline: Duration,
    ) -> Option<Value> {
        let detail = match self.finish_call(method, params, deadline).await {
            Some(RpcResponse {
                error: Some(error), ..
            }) => {
                let data_code = error.data.as_ref().and_then(|data| data["code"].as_str());
                format!(
                    "{} {}: {}",
                    error.code,
                    data_code.unwrap_or("none"),
                    error.message
                )
            }
            Some(response) => return Some(response.result.unwrap_or(Value::Null)),
            None => "no reply".to_owned(),
        };
        let action = self.last_action.unwrap_or(Action::Attach);
        self.fail(action, &format!("end {method}"), detail);
        None
    }

    // One end-step call (recorded by method, not counted or judged)
    async fn finish_call(
        &mut self,
        method: &'static str,
        params: Value,
        deadline: Duration,
    ) -> Option<RpcResponse> {
        self.finish_calls.push(method);
        let answer = self.owner.call(method, params, deadline).await.ok();
        // An end step may read the answer of the walk last hung call
        let late = std::mem::take(&mut self.owner.late);
        self.keep_late(late);
        answer
    }

    // One owner debug.read_memory (wrong reply length fails)
    async fn read_and_check(&mut self, action: Action, address: u64, length: u64) {
        let params = self.session_params(json!({"address": address, "length": length}));
        if let Some(response) = self
            .owner_mutation(action, "debug.read_memory", params)
            .await
            && let Some(failure) = read_length_failure(length, &response)
        {
            self.fail(action, "debug.read_memory", failure);
        }
    }

    fn report(&self) -> Value {
        let mut report = json!({
            "seed": self.config.seed,
            "iterations": self.iteration,
            "mode": if self.config.mock() { "mock" } else { "endpoint" },
            "reconnects": self.reconnects,
            "status_latency_max_ms": self.status_latency_max.as_millis() as u64,
            "actions": self.counts,
            "accepted_refusals": self.refusals,
            "last_action": self.last_action.map(|action| format!("{action:?}")),
            "end_run_state": self.end_run_state,
            "fault_outcomes": self
                .fault_outcomes
                .iter()
                .map(|(scenario, outcomes)| (scenario.clone(), outcomes.to_json()))
                .collect::<serde_json::Map<_, _>>(),
            "failures": self.failures.iter().map(Failure::to_json).collect::<Vec<_>>(),
        });
        // Key only when switch set (report keeps its shape otherwise)
        if self.config.stalled_subscriber {
            report["stalled_subscriptions"] = self.stalled_subscriptions.into();
        }
        if self.config.weights != WEIGHTED_ACTIONS {
            report["weights"] = self
                .config
                .weights
                .iter()
                .map(|(action, weight)| (format!("{action:?}"), Value::from(*weight)))
                .collect::<serde_json::Map<_, _>>()
                .into();
        }
        if let Some(address) = self.config.block_read {
            report["block_read"] = format!("{address:#x}").into();
        }
        if let Some(unrestored) = &self.unrestored {
            report["unrestored"] = unrestored.clone();
        }
        if self.register_trips_skipped > 0 {
            report["register_trips_skipped"] = self.register_trips_skipped.into();
        }
        self.rtt_report(&mut report);
        report
    }

    /// Write report with state via synced temp file renamed over path
    ///
    /// Reader or killed run only sees a whole report
    fn write_report(&self, path: &Path, state: &str) -> std::io::Result<()> {
        let mut report = self.report();
        report["state"] = state.into();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut temp = path.as_os_str().to_owned();
        temp.push(".tmp");
        let mut file = std::fs::File::create(&temp)?;
        file.write_all(serde_json::to_string_pretty(&report)?.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    }
}

#[derive(Clone, Copy, Debug)]
enum Who {
    Owner,
    Observer,
}

// Every epoch scenario starts worker (stale name cannot fake a crash)
#[test]
fn every_soak_scenario_starts_the_scripted_worker() {
    let mut scenarios = SCENARIOS.to_vec();
    scenarios.sort_unstable();
    scenarios.dedup();
    for scenario in scenarios {
        let worker = WorkerSupervisor::start(worker_config(scenario))
            .unwrap_or_else(|error| panic!("{scenario}: {error}"));
        worker.shutdown().unwrap();
    }
}

// Every allocation of the test process goes through dhat when profiling
#[cfg(feature = "heap-profile")]
#[global_allocator]
static HEAP: dhat::Alloc = dhat::Alloc;

#[cfg(feature = "heap-profile")]
const HEAP_SAMPLE_S: u64 = 60;

// Frames kept per allocation past allocator frames (dhat default 10)
#[cfg(feature = "heap-profile")]
const HEAP_FRAMES: usize = 32;

// Heap profiler, writes the OPI_SOAK_HEAP_PROFILE file when dropped
// and a task printing the live heap every HEAP_SAMPLE_S
#[cfg(feature = "heap-profile")]
fn heap_profile() -> Option<(dhat::Profiler, tokio::task::JoinHandle<()>)> {
    let path = PathBuf::from(std::env::var_os("OPI_SOAK_HEAP_PROFILE")?);
    let profiler = dhat::Profiler::builder()
        .file_name(path)
        .trim_backtraces(Some(HEAP_FRAMES))
        .build();
    let sampler = tokio::spawn(async {
        let mut every = tokio::time::interval(Duration::from_secs(HEAP_SAMPLE_S));
        loop {
            every.tick().await;
            let live = dhat::HeapStats::get();
            println!(
                "SOAK HEAP at_unix_ms={} live_bytes={} live_blocks={}",
                rtt::unix_ms(),
                live.curr_bytes,
                live.curr_blocks
            );
        }
    });
    Some((profiler, sampler))
}

// Seeded soak keeps opi-hub invariants (short mock run in cargo test)
// Calls in deadline, contract codes, hub.status ready, sessions match
#[tokio::test]
async fn seeded_soak_holds_hub_invariants() {
    let config = Config::from_env();
    #[cfg(feature = "heap-profile")]
    let heap = heap_profile();
    let mut soak = Soak::new(config).await;
    soak.rtt = rtt::RttHooks::from_env().unwrap_or_else(|refusal| panic!("{refusal}"));
    soak.run().await;
    // The profile is written here, before the report and the exit
    #[cfg(feature = "heap-profile")]
    if let Some((profiler, sampler)) = heap {
        sampler.abort();
        drop(profiler);
    }
    let report = soak.report();
    if let Some(path) = &soak.config.report {
        soak.write_report(path, "finished").unwrap();
    }
    println!("SOAK SEED: {}", soak.config.seed);
    println!("SOAK MODE: {}", report["mode"]);
    println!("SOAK ITERATIONS: {}", soak.iteration);
    println!("SOAK RECONNECTS: {}", soak.reconnects);
    println!("SOAK LAST ACTION: {}", report["last_action"]);
    println!("SOAK END RUN STATE: {}", report["end_run_state"]);
    if soak.config.stalled_subscriber {
        println!("SOAK STALLED SUBSCRIPTIONS: {}", soak.stalled_subscriptions);
    }
    println!(
        "SOAK STATUS LATENCY MAX MS: {}",
        report["status_latency_max_ms"]
    );
    for (action, count) in &soak.counts {
        println!("SOAK ACTION {action}: {count}");
    }
    print_failures(&soak.failures);
    println!("SOAK FAILURES: {}", soak.failures.len());
    // Under the RTT runner the judge owns the failures by their tags
    assert!(
        soak.rtt.is_some() || soak.failures.is_empty(),
        "soak found {} failures; reproduce with OPI_SOAK_SEED={} OPI_SOAK_ITERATIONS={}",
        soak.failures.len(),
        soak.config.seed,
        soak.config.iterations
    );
    println!("SOAK PASS");
}

// One SOAK FAILURE line per failure, each with its exchanges
fn print_failures(failures: &[Failure]) {
    for failure in failures {
        println!(
            "SOAK FAILURE iteration={} scenario={} action={} step={}: {}",
            failure.iteration, failure.scenario, failure.action, failure.step, failure.detail
        );
        for exchange in &failure.exchanges {
            println!(
                "SOAK EXCHANGE iteration={} client={:?} method={} outcome={} elapsed_ms={} params={}",
                exchange.iteration,
                exchange.client,
                exchange.method,
                exchange.outcome,
                exchange.elapsed_ms,
                exchange.params
            );
        }
    }
}

const HOOK_ITERATIONS: u64 = 30;
// Past first epoch change (exchanges span opi-hub restart)
const HOOK_AT: u64 = 25;

// Seed-1 mock config (length, option, hook) immune to soak env vars
fn mock_config(iterations: u64, stop_on_first_failure: bool, fail_at: Option<u64>) -> Config {
    Config {
        seed: 1,
        iterations,
        duration: None,
        report: None,
        endpoint: None,
        key_file: None,
        probe: "scripted-probe".into(),
        target: None,
        scratch: SCRATCH_DEFAULT,
        code_base: CODE_BASE,
        block_read: None,
        weights: WEIGHTED_ACTIONS.to_vec(),
        under_reset: true,
        stop_on_first_failure,
        stalled_subscriber: false,
        fail_at,
        checkpoint_interval: CHECKPOINT_INTERVAL,
    }
}

// Short mock soak with fail-at hook
async fn hooked_soak(stop_on_first_failure: bool) -> Value {
    let config = mock_config(HOOK_ITERATIONS, stop_on_first_failure, Some(HOOK_AT));
    let mut soak = Soak::new(config).await;
    soak.run().await;
    soak.report()
}

// With option on, run ends at hooked failure
// Report holds only it, with prior exchanges oldest first
#[tokio::test]
async fn stop_on_first_failure_ends_at_the_failure_with_its_last_exchanges() {
    let report = Box::pin(hooked_soak(true)).await;
    assert_eq!(report["iterations"], HOOK_AT);
    let failures = report["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0]["iteration"], HOOK_AT);
    assert_eq!(failures[0]["step"], "fail-at hook");
    let exchanges = failures[0]["exchanges"].as_array().unwrap();
    assert!(
        (1..=EXCHANGE_HISTORY).contains(&exchanges.len()),
        "{exchanges:?}"
    );
    let iterations: Vec<u64> = exchanges
        .iter()
        .map(|exchange| exchange["iteration"].as_u64().unwrap())
        .collect();
    assert!(iterations.is_sorted(), "{iterations:?}");
    // Without session most actions call nothing
    // Newest exchange may be from earlier iteration, never later
    assert!(
        iterations.last().is_some_and(|last| *last <= HOOK_AT),
        "{iterations:?}"
    );
}

// Without option hooked failure kept as any other, run goes on
// Failure entry has exactly the fields of any other
#[tokio::test]
async fn without_the_option_the_hook_failure_is_kept_and_the_run_goes_on() {
    let report = Box::pin(hooked_soak(false)).await;
    assert_eq!(report["iterations"], HOOK_ITERATIONS);
    let failures = report["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0]["step"], "fail-at hook");
    let mut keys: Vec<&str> = failures[0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "action",
            "at_unix_ms",
            "detail",
            "iteration",
            "scenario",
            "step"
        ]
    );
}

// Short seed-1 mock soak (length, option, hook)
async fn soak_with(iterations: u64, stop_on_first_failure: bool, fail_at: Option<u64>) -> Value {
    // Box body so held Soak stays off caller future
    Box::pin(async move {
        let config = mock_config(iterations, stop_on_first_failure, fail_at);
        let mut soak = Soak::new(config).await;
        soak.run().await;
        soak.report()
    })
    .await
}

// Past first epoch change (checkpoints span opi-hub restart)
const CHECKPOINT_TEST_ITERATIONS: u64 = 60;
const CHECKPOINT_POLL: Duration = Duration::from_millis(1);

// Checkpoint every iteration (poller sees only whole JSON, running)
// Iteration count never goes back, final write marked finished
#[tokio::test]
async fn checkpoints_are_valid_json_while_the_soak_runs() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = std::env::temp_dir().join(format!("opi-soak-checkpoint-{}", std::process::id()));
    let path = dir.join("report.json");
    let _ = std::fs::remove_file(&path);
    let config = Config {
        report: Some(path.clone()),
        checkpoint_interval: Duration::ZERO,
        ..mock_config(CHECKPOINT_TEST_ITERATIONS, false, None)
    };
    let done = Arc::new(AtomicBool::new(false));
    let reader = {
        let (path, done) = (path.clone(), Arc::clone(&done));
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            while !done.load(Ordering::Relaxed) {
                // Read meeting rename may fail to open (retried)
                if let Ok(text) = std::fs::read_to_string(&path) {
                    let report: Value = serde_json::from_str(&text)
                        .unwrap_or_else(|error| panic!("checkpoint is not JSON ({error}): {text}"));
                    seen.push((report["state"].clone(), report["iterations"].as_u64()));
                }
                std::thread::sleep(CHECKPOINT_POLL);
            }
            seen
        })
    };
    let mut soak = Soak::new(config).await;
    soak.run().await;
    done.store(true, Ordering::Relaxed);
    let seen = reader.join().expect("every checkpoint read parses");
    soak.write_report(&path, "finished").unwrap();
    let last: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        !seen.is_empty(),
        "no checkpoint was read while the soak ran"
    );
    assert!(seen.iter().all(|(state, _)| state == "running"), "{seen:?}");
    let iterations: Vec<u64> = seen
        .iter()
        .map(|(_, iterations)| iterations.expect("iterations is a number"))
        .collect();
    assert!(iterations.is_sorted(), "{iterations:?}");
    assert_eq!(last["state"], "finished");
    assert_eq!(last["iterations"], CHECKPOINT_TEST_ITERATIONS);
}

// Outcome is ok, hang, transport or error code (optional data code)
fn is_outcome(outcome: &str) -> bool {
    let words: Vec<&str> = outcome.split(' ').collect();
    match words.as_slice() {
        ["ok" | "hang" | "transport"] => true,
        ["error", code] | ["error", code, _] => code.parse::<i64>().is_ok(),
        _ => false,
    }
}

// Over 20 calls before failure keep the last 20, oldest first
// Six fields each, known client, params cut at limit, valid outcome
#[tokio::test]
async fn a_full_exchange_history_holds_exactly_the_last_twenty_well_formed_entries() {
    // Seed 1 makes far more than 20 calls by iteration 60
    let hook_at = 60;
    let report = soak_with(hook_at, true, Some(hook_at)).await;
    assert_eq!(report["iterations"], hook_at);
    let failures = report["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1, "{failures:?}");
    let exchanges = failures[0]["exchanges"].as_array().unwrap();
    assert_eq!(exchanges.len(), EXCHANGE_HISTORY, "{exchanges:?}");
    let mut previous = 0;
    for exchange in exchanges {
        let mut keys: Vec<&str> = exchange
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "client",
                "elapsed_ms",
                "iteration",
                "method",
                "outcome",
                "params"
            ],
            "{exchange}"
        );
        let iteration = exchange["iteration"].as_u64().unwrap();
        assert!((previous..=hook_at).contains(&iteration), "{exchanges:?}");
        previous = iteration;
        assert!(
            ["owner", "observer"].contains(&exchange["client"].as_str().unwrap()),
            "{exchange}"
        );
        assert!(
            !exchange["method"].as_str().unwrap().is_empty(),
            "{exchange}"
        );
        let params = exchange["params"].as_str().unwrap();
        let chars = params.chars().count();
        assert!(
            chars <= PARAMS_SUMMARY_CHARS
                || (chars == PARAMS_SUMMARY_CHARS + 3 && params.ends_with("...")),
            "{exchange}"
        );
        assert!(
            is_outcome(exchange["outcome"].as_str().unwrap()),
            "{exchange}"
        );
        assert!(exchange["elapsed_ms"].is_u64(), "{exchange}");
    }
}

// Option alone stops nothing (clean run goes to end, no failure)
// First-iteration failure stops there (no later exchange)
#[tokio::test]
async fn the_option_stops_only_at_a_failure_even_the_first_iteration() {
    let clean = soak_with(HOOK_ITERATIONS, true, None).await;
    assert_eq!(clean["iterations"], HOOK_ITERATIONS);
    assert_eq!(clean["failures"], serde_json::json!([]), "{clean}");
    let first = soak_with(HOOK_ITERATIONS, true, Some(1)).await;
    assert_eq!(first["iterations"], 1);
    let failures = first["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0]["iteration"], 1);
    assert_eq!(failures[0]["step"], "fail-at hook");
    // No call yet means no exchanges key (as empty history)
    let none = Vec::new();
    let exchanges = failures[0]["exchanges"].as_array().unwrap_or(&none);
    assert!(exchanges.len() <= EXCHANGE_HISTORY, "{exchanges:?}");
    assert!(
        exchanges
            .iter()
            .all(|exchange| exchange["iteration"].as_u64().unwrap() <= 1),
        "{exchanges:?}"
    );
}

// Three mock epochs (stalled subscriber reopened after each restart)
const STALLED_ITERATIONS: u64 = 3 * EPOCH_ITERATIONS;
// Drain wait for next queued frame on stalled socket
const STALLED_DRAIN: Duration = Duration::from_secs(2);
// Seed whose first epoch runs success (sessions record events)
// Seed 1 starts with timeout and records none
const SUCCESS_FIRST_SEED: u64 = 14;
// Report keys of a soak without the switch
const REPORT_KEYS: [&str; 11] = [
    "accepted_refusals",
    "actions",
    "end_run_state",
    "failures",
    "fault_outcomes",
    "iterations",
    "last_action",
    "mode",
    "reconnects",
    "seed",
    "status_latency_max_ms",
];

// Seed-1 mock config with stalled-subscriber switch (not from env)
fn stalled_config(
    iterations: u64,
    stalled_subscriber: bool,
    stop_on_first_failure: bool,
    fail_at: Option<u64>,
) -> Config {
    Config {
        stalled_subscriber,
        ..mock_config(iterations, stop_on_first_failure, fail_at)
    }
}

// Observer read refused with any hub-raised -32012 reason
// Counted by name, no strict failure, -32012 without data fails
#[tokio::test]
async fn an_observer_read_counts_each_state_refusal_by_name() {
    let mut soak = Soak::new(mock_config(1, false, None)).await;
    soak.strict = true;
    let refused = |data: Value| -> RpcResponse {
        serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"code": INVALID_SESSION_STATE, "message": "refused", "data": data}
        }))
        .unwrap()
    };
    for name in STATE_REFUSALS {
        let response = refused(json!({"code": name, "target_state_uncertain": false}));
        assert!(
            soak.observer_read(Action::ReadMemory, "debug.read_memory", response)
                .is_none()
        );
    }
    assert!(soak.failures.is_empty(), "{:?}", soak.failures.len());
    for name in STATE_REFUSALS {
        assert_eq!(soak.refusals.get(name), Some(&1), "{name}");
    }
    soak.observer_read(
        Action::ReadMemory,
        "debug.read_memory",
        refused(Value::Null),
    );
    assert_eq!(soak.failures.len(), 1);
}

// Soak after its run (test can reach stalled client)
async fn stalled_soak(
    iterations: u64,
    stalled_subscriber: bool,
    stop_on_first_failure: bool,
    fail_at: Option<u64>,
) -> Soak {
    // Box body so held Soak stays off caller future
    Box::pin(async move {
        let mut soak = Soak::new(stalled_config(
            iterations,
            stalled_subscriber,
            stop_on_first_failure,
            fail_at,
        ))
        .await;
        soak.run().await;
        soak
    })
    .await
}

fn report_keys(report: &Value) -> Vec<String> {
    let mut keys: Vec<String> = report.as_object().unwrap().keys().cloned().collect();
    keys.sort_unstable();
    keys
}

// Without switch no stalled client, report keys unchanged
#[tokio::test]
async fn without_the_switch_no_stalled_client_and_the_old_report_keys() {
    let soak = stalled_soak(STALLED_ITERATIONS, false, false, None).await;
    assert!(soak.stalled.is_none());
    assert_eq!(soak.stalled_subscriptions, 0);
    let report = soak.report();
    assert_eq!(report_keys(&report), REPORT_KEYS);
    assert_eq!(report["failures"].as_array().unwrap().len(), 0, "{report}");
}

// With switch each mock epoch opens one stalled subscription (counted)
#[tokio::test]
async fn a_stalled_subscriber_is_opened_each_epoch() {
    let soak = stalled_soak(STALLED_ITERATIONS, true, false, None).await;
    let report = soak.report();
    assert_eq!(report["failures"].as_array().unwrap().len(), 0, "{report}");
    assert_eq!(report["stalled_subscriptions"], 3);
    assert!(soak.stalled.is_some(), "the last one is kept to the end");
    let mut keys = REPORT_KEYS.to_vec();
    keys.push("stalled_subscriptions");
    keys.sort_unstable();
    assert_eq!(report_keys(&report), keys);
}

// Stalled subscription, never read after its reply, after one epoch
// holds every recorded event, gap-free up to the fresh subscriber seq
#[tokio::test]
async fn a_stalled_subscriber_never_reads_what_the_hub_sends() {
    let mut config = stalled_config(EPOCH_ITERATIONS, true, false, None);
    config.seed = SUCCESS_FIRST_SEED;
    let mut soak = Soak::new(config).await;
    assert_eq!(soak.scenario, "success");
    assert_eq!(soak.stalled_subscriptions, 1);
    while soak.iteration < EPOCH_ITERATIONS {
        soak.iteration += 1;
        let action = soak.rng.action(&soak.config.weights);
        soak.step(action).await;
    }
    let mut fresh = Client::connect(&soak.url).await.expect("fresh client");
    let reply = fresh
        .call("session.subscribe", Value::Null, CALL_DEADLINE)
        .await
        .map_err(|error| error.describe())
        .unwrap();
    let newest = reply.result.expect("subscribe reply")["event_seq"]
        .as_u64()
        .unwrap();
    assert!(newest > 0, "the epoch recorded events");

    let mut stalled = soak.stalled.take().expect("the stalled client is open");
    let mut seqs = Vec::new();
    while seqs.last() != Some(&newest) {
        let frame = timeout(STALLED_DRAIN, stalled.socket.next())
            .await
            .unwrap_or_else(|_| panic!("queued events end before {newest}: {seqs:?}"))
            .expect("socket open")
            .expect("frame");
        let Message::Text(text) = frame else {
            continue;
        };
        let frame: Value = serde_json::from_str(&text).unwrap();
        assert!(
            frame.get("id").is_none(),
            "only notifications are queued: {frame}"
        );
        if let Some(seq) = frame["params"]["event_seq"].as_u64() {
            seqs.push(seq);
        }
    }
    // Fresh opi-hub numbers events from 1
    // Nothing happens before stalled subscribe at end of Soak::new
    assert_eq!(seqs, (1..=newest).collect::<Vec<_>>());
}

// Switch leaves pass rules alone
// Stop option still ends run at hooked failure
#[tokio::test]
async fn a_stalled_subscriber_keeps_the_stop_rule() {
    let soak = stalled_soak(HOOK_ITERATIONS, true, true, Some(HOOK_AT)).await;
    let report = soak.report();
    assert_eq!(report["iterations"], HOOK_AT);
    let failures = report["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0]["step"], "fail-at hook");
    assert_eq!(report["stalled_subscriptions"], 2);
}

// End step to resume halted core, then detach
const RESUME_CALLS: [&str; 5] = [
    "session.force_control",
    "session.status",
    "debug.run",
    "session.status",
    "session.detach",
];
// Success-seed stop iteration with session open
const STOP_WITH_SESSION: u64 = 15;

// Success-seed soak before first action
async fn success_soak(stop_on_first_failure: bool, fail_at: Option<u64>) -> Soak {
    let mut config = stalled_config(HOOK_ITERATIONS, false, stop_on_first_failure, fail_at);
    config.seed = SUCCESS_FIRST_SEED;
    let soak = Soak::new(config).await;
    assert_eq!(soak.scenario, "success");
    soak
}

// Methods of a breakpoint trip (without session.list checks)
fn trip_methods(soak: &mut Soak) -> Vec<String> {
    soak.exchanges
        .drain(..)
        .map(|exchange| exchange.method)
        .filter(|method| method != "session.list")
        .collect()
}

// Trip on running core halts first, runs after (no mid-trip stop)
// Halted core not halted or run, no comparator means one refusal only
#[tokio::test]
async fn a_breakpoint_trip_halts_a_running_core_first_and_runs_it_after() {
    let mut soak = success_soak(false, None).await;
    soak.start_hub("pinned-breakpoints").await;
    soak.strict = true;
    soak.step(Action::Attach).await;
    assert_eq!(soak.breakpoint_units, Some(4));
    assert!(soak.running);

    soak.exchanges.clear();
    soak.step(Action::BreakpointRoundTrip).await;
    let methods = trip_methods(&mut soak);
    assert_eq!(
        methods.first().map(String::as_str),
        Some("debug.halt"),
        "{methods:?}"
    );
    assert_eq!(
        methods.last().map(String::as_str),
        Some("debug.run"),
        "{methods:?}"
    );
    let sets = methods
        .iter()
        .filter(|m| *m == "debug.set_breakpoint")
        .count();
    let clears = methods
        .iter()
        .filter(|m| *m == "debug.clear_breakpoint")
        .count();
    assert!(clears >= 1, "{methods:?}");
    // All four used, one more set is refused
    assert!(sets == clears || (clears == 4 && sets == 5), "{methods:?}");
    assert_eq!(methods.len(), 2 + sets + clears, "{methods:?}");
    assert!(soak.running);

    soak.step(Action::Halt).await;
    soak.exchanges.clear();
    soak.step(Action::BreakpointRoundTrip).await;
    let methods = trip_methods(&mut soak);
    assert!(
        methods
            .iter()
            .all(|m| m == "debug.set_breakpoint" || m == "debug.clear_breakpoint"),
        "{methods:?}"
    );
    assert!(
        methods.iter().any(|m| m == "debug.set_breakpoint"),
        "{methods:?}"
    );
    assert!(
        methods.iter().any(|m| m == "debug.clear_breakpoint"),
        "{methods:?}"
    );
    assert!(!soak.running);

    soak.start_hub("success").await;
    soak.step(Action::Attach).await;
    assert_eq!(soak.breakpoint_units, Some(0));
    soak.exchanges.clear();
    soak.step(Action::BreakpointRoundTrip).await;
    assert_eq!(trip_methods(&mut soak), ["debug.set_breakpoint"]);
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
}

// Trip with failed halt on running core ends there
// No breakpoint set or cleared, no run sent
#[tokio::test]
async fn a_breakpoint_trip_whose_halt_fails_arms_nothing() {
    let mut soak = success_soak(false, None).await;
    soak.start_hub("pinned-breakpoints").await;
    soak.step(Action::Attach).await;
    assert_eq!(soak.breakpoint_units, Some(4));
    assert!(soak.running);
    // Observer holds lease (owner halt refused)
    let params = soak.session_params(json!({}));
    for (who, method) in [
        (Who::Owner, "session.release_control"),
        (Who::Observer, "session.acquire_control"),
    ] {
        let response = soak
            .call(
                who,
                Action::ObserverTakesControl,
                method,
                params.clone(),
                CALL_DEADLINE,
            )
            .await
            .unwrap();
        assert!(response.error.is_none(), "{method}: {:?}", response.error);
    }
    soak.owner_controls = false;
    soak.observer_controls = true;
    soak.exchanges.clear();
    soak.step(Action::BreakpointRoundTrip).await;
    let methods = trip_methods(&mut soak);
    assert_eq!(methods, ["debug.halt"], "{methods:?}");
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
}

// Code window base away from the default (RP2040-like XIP start)
const OTHER_CODE_BASE: u64 = 0x1000_0000;
// Breakpoint trips per scenario in the code window test
const CODE_BASE_TRIPS: usize = 8;

// Parsed params of the exchanges with this method, in order
fn params_of(exchanges: &[Exchange], method: &str) -> Vec<Value> {
    exchanges
        .iter()
        .filter(|exchange| exchange.method == method)
        .map(|exchange| serde_json::from_str(&exchange.params).unwrap())
        .collect()
}

// Breakpoint set addresses since the last drain (exchanges drained)
fn set_addresses(soak: &mut Soak) -> Vec<u64> {
    let exchanges: Vec<Exchange> = soak.exchanges.drain(..).collect();
    params_of(&exchanges, "debug.set_breakpoint")
        .iter()
        .map(|params| params["address"].as_u64().unwrap())
        .collect()
}

#[test]
fn the_code_base_is_read_from_the_environment_as_hex() {
    let with = |value: &'static str| {
        Config::from_lookup(|name| (name == "OPI_SOAK_CODE_BASE").then(|| value.to_owned()))
    };
    assert_eq!(with("0x10000000").code_base, OTHER_CODE_BASE);
    assert_eq!(with("0x0").code_base, 0);
    assert_eq!(Config::from_lookup(|_| None).code_base, CODE_BASE);
}

// Every set address lies in the configured code window
// Pinned units and the no-unit refusal path both read the base
#[tokio::test]
async fn breakpoint_trips_set_only_addresses_in_the_given_code_window() {
    let window = OTHER_CODE_BASE..OTHER_CODE_BASE + CODE_WINDOW;
    let mut soak = success_soak(false, None).await;
    soak.config.code_base = OTHER_CODE_BASE;
    soak.start_hub("pinned-breakpoints").await;
    soak.step(Action::Attach).await;
    assert_eq!(soak.breakpoint_units, Some(4));
    soak.step(Action::Halt).await;
    for _ in 0..CODE_BASE_TRIPS {
        soak.exchanges.clear();
        soak.step(Action::BreakpointRoundTrip).await;
        let addresses = set_addresses(&mut soak);
        assert!(!addresses.is_empty());
        assert!(
            addresses.iter().all(|address| window.contains(address)),
            "{addresses:#x?}"
        );
    }

    soak.start_hub("success").await;
    soak.step(Action::Attach).await;
    assert_eq!(soak.breakpoint_units, Some(0));
    soak.exchanges.clear();
    soak.step(Action::BreakpointRoundTrip).await;
    let addresses = set_addresses(&mut soak);
    assert_eq!(addresses.len(), 1, "{addresses:#x?}");
    assert!(window.contains(&addresses[0]), "{addresses:#x?}");
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
}

// Soak ending with halted core runs it before final detach
// Reports run state opi-hub then gives
#[tokio::test]
async fn a_finished_soak_resumes_a_halted_core_before_it_detaches() {
    let mut soak = success_soak(false, None).await;
    soak.step(Action::Attach).await;
    soak.step(Action::Halt).await;
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    soak.finish(false).await;
    assert_eq!(soak.finish_calls, RESUME_CALLS);
    assert_eq!(soak.end_run_state.as_deref(), Some("running"));
    assert_eq!(soak.report()["end_run_state"], "running");
}

// No session, core halted by detach: attach under reset, run sent
// Mock reports halted, plain re-attach resume shows on hardware only
#[tokio::test]
async fn a_finished_soak_with_no_session_attaches_under_reset_and_resumes() {
    let mut soak = success_soak(false, None).await;
    assert!(soak.config.under_reset);
    for action in [Action::Attach, Action::Halt, Action::Detach] {
        soak.step(action).await;
    }
    assert!(soak.session.is_none());
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    soak.finish(false).await;
    let mut calls = vec!["session.attach"];
    calls.extend(RESUME_CALLS);
    assert_eq!(soak.finish_calls, calls);
    assert_eq!(soak.end_run_state.as_deref(), Some("running"));
}

// Failure-stopped soak with session only detaches
// No run into maybe-failed session, no end state, last action named
#[tokio::test]
async fn a_soak_stopped_on_a_failure_only_detaches() {
    let mut soak = success_soak(true, Some(STOP_WITH_SESSION)).await;
    soak.run().await;
    assert_eq!(soak.iteration, STOP_WITH_SESSION);
    assert_eq!(soak.failures.len(), 1, "{:?}", soak.failures);
    assert_eq!(soak.finish_calls, ["session.detach"]);
    let report = soak.report();
    assert!(report["end_run_state"].is_null(), "{report}");
    assert!(report["last_action"].is_string(), "{report}");
}

// End step on running core (no run)
const LEAVE_RUNNING_CALLS: [&str; 3] =
    ["session.force_control", "session.status", "session.detach"];

// Sessions opi-hub lists (asked on fresh connection)
async fn listed_sessions(url: &HubAt) -> usize {
    let mut client = Client::connect(url).await.expect("fresh client");
    let reply = client
        .call("session.list", Value::Null, CALL_DEADLINE)
        .await
        .map_err(|error| error.describe())
        .unwrap();
    reply.result.expect("session.list reply")["sessions"]
        .as_array()
        .unwrap()
        .len()
}

// Soak ending with running core sends no run
// End step adds no action, failure or refusal to counts
#[tokio::test]
async fn a_finished_soak_leaves_a_running_core_running_without_a_run() {
    let mut soak = success_soak(false, None).await;
    for action in [Action::Attach, Action::Run] {
        soak.step(action).await;
    }
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    let counts = soak.counts.clone();
    let refusals = soak.refusals.clone();
    soak.finish(false).await;
    assert_eq!(soak.finish_calls, LEAVE_RUNNING_CALLS);
    assert_eq!(soak.end_run_state.as_deref(), Some("running"));
    assert_eq!(soak.counts, counts);
    assert_eq!(soak.refusals, refusals);
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    assert_eq!(listed_sessions(&soak.url).await, 0);
}

// Soak ending with observer in control takes control back
// Even if believed held, so run is served and detach ends session
#[tokio::test]
async fn a_finished_soak_takes_control_back_from_the_observer_to_resume() {
    let mut soak = success_soak(false, None).await;
    for action in [Action::Attach, Action::Halt] {
        soak.step(action).await;
    }
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    let params = soak.session_params(json!({"approval": "interactive", "reason": "soak takeover"}));
    let forced = soak
        .observer
        .call("session.force_control", params, CALL_DEADLINE)
        .await
        .map_err(|error| error.describe())
        .unwrap();
    assert!(forced.result.is_some(), "the observer takes control");
    assert!(soak.owner_controls, "the soak's belief is now stale");
    soak.finish(false).await;
    assert_eq!(soak.finish_calls, RESUME_CALLS);
    assert_eq!(soak.end_run_state.as_deref(), Some("running"));
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    assert_eq!(listed_sessions(&soak.url).await, 0);
}

// Refused end attach stops finish (nothing more sent, no end state)
// The refusal is the one failure
#[tokio::test]
async fn a_finished_soak_whose_end_attach_is_refused_sends_nothing_more() {
    let mut soak = success_soak(false, None).await;
    soak.config.probe = "no-such-probe".into();
    soak.finish(false).await;
    assert_eq!(soak.finish_calls, ["session.attach"]);
    assert!(soak.end_run_state.is_none());
    assert_eq!(end_failures(&soak), [("Attach", "end session.attach")]);
    assert!(soak.counts.is_empty(), "{:?}", soak.counts);
    assert!(soak.report()["end_run_state"].is_null());
}

// Failure-stopped soak without session sends nothing (no attach, run)
#[tokio::test]
async fn a_soak_stopped_with_no_session_open_sends_nothing() {
    let mut soak = success_soak(true, None).await;
    for action in [Action::Attach, Action::Halt, Action::Detach] {
        soak.step(action).await;
    }
    assert!(soak.session.is_none());
    soak.finish(true).await;
    assert!(soak.finish_calls.is_empty(), "{:?}", soak.finish_calls);
    assert!(soak.end_run_state.is_none());
}

// Both report fields null before first step, then after a success run
// counted last action and end state running, whatever the last action
#[tokio::test]
async fn a_finished_soak_reports_its_last_action_and_a_running_end_state() {
    let mut config = stalled_config(EPOCH_ITERATIONS, false, false, None);
    config.seed = SUCCESS_FIRST_SEED;
    let mut soak = Soak::new(config).await;
    assert_eq!(soak.scenario, "success");
    let before = soak.report();
    assert!(before["last_action"].is_null(), "{before}");
    assert!(before["end_run_state"].is_null(), "{before}");
    soak.run().await;
    let report = soak.report();
    assert_eq!(report["failures"].as_array().unwrap().len(), 0, "{report}");
    let last = report["last_action"].as_str().expect("a last action");
    assert!(
        report["actions"][last].as_u64().unwrap_or(0) >= 1,
        "{report}"
    );
    assert_eq!(report["end_run_state"], "running", "{report}");
    assert_eq!(soak.finish_calls.last(), Some(&"session.detach"));
}

// Step of a running core is an expected refusal under its own key
// After a halt the step succeeds and the counts stay as they were
#[tokio::test]
async fn a_step_of_a_running_core_is_an_expected_refusal_under_its_own_key() {
    let mut soak = success_soak(false, None).await;
    soak.start_hub("success").await;
    soak.strict = true;
    for action in [Action::Attach, Action::Run, Action::Step] {
        soak.step(action).await;
    }
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    assert_eq!(soak.refusals.get("step_core_not_halted"), Some(&1));
    assert_eq!(soak.refusals.get("core_not_halted"), None);
    assert!(soak.running);
    let refusals = soak.refusals.clone();
    for action in [Action::Halt, Action::Step] {
        soak.step(action).await;
    }
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    assert_eq!(soak.refusals, refusals);
}

// First 40 seed-1 draws of table before ReadBlock and weights
// Weight-0 entry must not move a past seed
const SEED_1_FIRST_DRAWS: [Action; 40] = [
    Action::SessionList,
    Action::Halt,
    Action::TargetSearch,
    Action::WriteMemoryRoundTrip,
    Action::Run,
    Action::Run,
    Action::Attach,
    Action::ReadRegister,
    Action::SessionList,
    Action::Run,
    Action::WriteMemoryRoundTrip,
    Action::ResetHalt,
    Action::ReadRegister,
    Action::Step,
    Action::CompetitorAttach,
    Action::WriteMemoryRoundTrip,
    Action::ReadMemory,
    Action::HubStatus,
    Action::ObserverReconnect,
    Action::HubStatus,
    Action::BreakpointRoundTrip,
    Action::ReadRegister,
    Action::ResetHalt,
    Action::ObserverTakesControl,
    Action::ReadRegister,
    Action::BreakpointRoundTrip,
    Action::BreakpointRoundTrip,
    Action::Step,
    Action::BreakpointRoundTrip,
    Action::ReadMemory,
    Action::TargetList,
    Action::WriteMemoryRoundTrip,
    Action::WriteMemoryRoundTrip,
    Action::Attach,
    Action::ObserverReconnect,
    Action::ReadMemory,
    Action::ObserverTakesControl,
    Action::TargetList,
    Action::SessionList,
    Action::ListRegisters,
];

#[test]
fn the_default_draw_replays_the_old_sequence() {
    let mut rng = Rng(1);
    let table = weights_from(None).unwrap();
    let draws: Vec<Action> = (0..SEED_1_FIRST_DRAWS.len())
        .map(|_| rng.action(&table))
        .collect();
    assert_eq!(draws, SEED_1_FIRST_DRAWS);
}

const WEIGHT_TEST_DRAWS: usize = 200;

fn step_draws(table: &[(Action, u64)]) -> usize {
    let mut rng = Rng(1);
    (0..WEIGHT_TEST_DRAWS)
        .filter(|_| rng.action(table) == Action::Step)
        .count()
}

// Step 1000 vs table total 76 is nearly every draw
// Default weight 3 is a few
#[test]
fn a_weights_spec_changes_the_draw_and_none_does_not() {
    assert_eq!(weights_from(None).unwrap(), WEIGHTED_ACTIONS);
    assert!(step_draws(&weights_from(None).unwrap()) < WEIGHT_TEST_DRAWS / 10);
    let weighted = weights_from(Some("Step=1000,ReadMemory=0")).unwrap();
    assert!(
        weighted.contains(&(Action::Step, 1000)) && weighted.contains(&(Action::ReadMemory, 0))
    );
    assert!(step_draws(&weighted) > WEIGHT_TEST_DRAWS * 9 / 10);
}

#[test]
fn an_unknown_weight_name_is_refused() {
    let refusal = weights_from(Some("Stepp=3")).unwrap_err();
    assert!(refusal.contains("names no action"), "{refusal}");
    assert!(weights_from(Some("Step")).is_err() && weights_from(Some("Step=x")).is_err());
}

#[test]
fn a_zero_weight_total_is_refused() {
    let spec: Vec<String> = WEIGHTED_ACTIONS
        .iter()
        .map(|(action, _)| format!("{action:?}=0"))
        .collect();
    let refusal = weights_from(Some(&spec.join(","))).unwrap_err();
    assert!(refusal.contains("every weight at 0"), "{refusal}");
}

#[test]
fn a_read_of_the_wrong_length_fails() {
    let reply = |length: usize| json!({"data": BASE64.encode(vec![0u8; length])});
    assert_eq!(read_length_failure(BLOCK_READ_BYTES, &reply(16_384)), None);
    assert_eq!(
        read_length_failure(BLOCK_READ_BYTES, &reply(16_383)),
        Some("asked 16384 bytes, got 16383".into())
    );
    assert!(read_length_failure(4, &json!({})).is_some());
}

const BLOCK_SOAK_ITERATIONS: u64 = 200;

// 16 KiB run weights (every memory read is a block read)
#[tokio::test]
async fn a_weighted_block_read_runs_in_mock() {
    let mut config = stalled_config(BLOCK_SOAK_ITERATIONS, false, false, None);
    config.seed = SUCCESS_FIRST_SEED;
    config.weights = weights_from(Some("ReadMemory=0,WriteMemoryRoundTrip=0,ReadBlock=6")).unwrap();
    config.block_read = Some(SCRATCH_DEFAULT & !(BLOCK_READ_BYTES - 1));
    let mut soak = Soak::new(config).await;
    soak.run().await;
    let report = soak.report();
    assert_eq!(report["failures"].as_array().unwrap().len(), 0, "{report}");
    assert!(
        report["actions"]["ReadBlock"].as_u64().unwrap_or(0) > 0,
        "{report}"
    );
    assert!(report["actions"]["ReadMemory"].is_null(), "{report}");
    assert_eq!(report["weights"]["ReadBlock"], 6, "{report}");
    assert_eq!(report["block_read"], "0x20000000", "{report}");
}

const TRIP_TEST_STEPS: usize = 120;

// Mock soak drawing only both round trips and halt and run between
// Writes read back, registers restored, watchpoints refused (kept)
#[tokio::test]
async fn a_weighted_register_and_watchpoint_soak_runs_in_mock() {
    let mut soak = success_soak(false, None).await;
    soak.step(Action::Attach).await;
    assert_eq!(soak.watchpoint_units, Some(0));
    let table = [
        (Action::RegisterWriteRoundTrip, 6),
        (Action::WatchpointRoundTrip, 6),
        (Action::Halt, 1),
        (Action::Run, 1),
    ];
    for _ in 0..TRIP_TEST_STEPS {
        let action = soak.rng.action(&table);
        soak.step(action).await;
    }
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    assert!(soak.unrestored.is_none());
    assert!(soak.counts["RegisterWriteRoundTrip"] > 0 && soak.counts["WatchpointRoundTrip"] > 0);
    assert!(soak.refusals["watchpoints"] > 0, "{:?}", soak.refusals);
    // Scripted registers start at 0 (restored register reads 0)
    soak.step(Action::Halt).await;
    for name in WRITABLE_REGISTERS {
        let params = soak.session_params(json!({"name": name}));
        let value = soak.read_register(Action::ReadRegister, params).await;
        assert_eq!(value, Some(0), "{name}");
    }
}

// Attaches and register trips on drifting registers (stop option given)
async fn drifting_register_soak(stop_on_first_failure: bool) -> Soak {
    let mut config = stalled_config(HOOK_ITERATIONS, false, stop_on_first_failure, None);
    config.seed = SUCCESS_FIRST_SEED;
    config.weights = WEIGHTED_ACTIONS
        .iter()
        .map(|(action, _)| {
            let drawn = matches!(action, Action::Attach | Action::RegisterWriteRoundTrip);
            (*action, u64::from(drawn))
        })
        .collect();
    let mut soak = Soak::new(config).await;
    soak.start_hub("register-drift").await;
    soak.run().await;
    soak
}

fn assert_reset_and_stopped(soak: &Soak) {
    let report = soak.report();
    let unrestored = &report["unrestored"];
    assert!(unrestored["register"].is_string(), "{report}");
    assert_eq!(unrestored["reset"], "ok", "{report}");
    assert!(soak.iteration < HOOK_ITERATIONS, "{report}");
    let reset = soak
        .finish_calls
        .iter()
        .position(|call| *call == "debug.reset");
    let detach = soak
        .finish_calls
        .iter()
        .position(|call| *call == "session.detach");
    assert!(reset.is_some() && reset < detach, "{:?}", soak.finish_calls);
    assert!(
        !soak.finish_calls.contains(&"debug.run"),
        "{:?}",
        soak.finish_calls
    );
}

// Without stop option read-back and restore fail
// Original written back once, run stops, target reset before detach
#[tokio::test]
async fn a_register_restore_that_does_not_hold_resets_and_stops_the_run() {
    let soak = Box::pin(drifting_register_soak(false)).await;
    assert_eq!(soak.failures.len(), 2, "{:?}", soak.failures);
    assert_reset_and_stopped(&soak);
    let original = soak.unrestored.as_ref().unwrap()["original"]
        .as_u64()
        .unwrap();
    let writes: Vec<&Exchange> = soak
        .exchanges
        .iter()
        .filter(|exchange| exchange.method == "debug.write_register")
        .collect();
    assert_eq!(writes.len(), 2, "{writes:?}");
    assert!(
        writes[1].params.contains(&format!("\"value\":{original}")),
        "{writes:?}"
    );
}

// Stop option keeps first failure only (register record still reported)
#[tokio::test]
async fn in_stop_on_first_failure_mode_the_unrestored_record_is_kept() {
    let soak = Box::pin(drifting_register_soak(true)).await;
    assert_eq!(soak.failures.len(), 1, "{:?}", soak.failures);
    assert_reset_and_stopped(&soak);
}

// Register list as the real worker spells it (upper case, extra names)
const LISTED_ARM_REGISTERS: [&str; 12] = [
    "SP", "PC", "R7", "R6", "R5", "R4", "R3", "R2", "R1", "R0", "R12", "XPSR",
];
// Draws compared between the listed and the old register draw
const REGISTER_DRAWS: usize = 64;
// Seed whose first register draw is not r0
const REGISTER_SEED: u64 = 2;

// Methods and writes of one register trip (exchanges drained)
fn register_trip_calls(soak: &mut Soak) -> (usize, Vec<String>) {
    let exchanges: Vec<Exchange> = soak.exchanges.drain(..).collect();
    let lists = exchanges
        .iter()
        .filter(|exchange| exchange.method == "debug.list_registers")
        .count();
    let written = params_of(&exchanges, "debug.write_register")
        .iter()
        .map(|params| params["name"].as_str().unwrap().to_owned())
        .collect();
    (lists, written)
}

#[test]
fn the_listed_register_filter_keeps_writable_names_ignoring_case() {
    assert!(actions::writable_among(["pc", "sp"]).is_empty());
    assert_eq!(
        actions::writable_among(LISTED_ARM_REGISTERS),
        WRITABLE_REGISTERS
    );
    assert_eq!(actions::writable_among(["r3", "R1", "lr"]), ["r1", "r3"]);
}

// On Arm the listed draw picks what the fixed table drew
#[test]
fn the_listed_register_draw_is_the_old_draw_on_arm() {
    let listed = actions::writable_among(LISTED_ARM_REGISTERS);
    let (mut new, mut old) = (Rng(1), Rng(1));
    for _ in 0..REGISTER_DRAWS {
        assert_eq!(
            listed[new.below(listed.len() as u64) as usize],
            WRITABLE_REGISTERS[old.below(WRITABLE_REGISTERS.len() as u64) as usize]
        );
    }
}

// Register list of a session, read at its first trip, kept for the next
// Read again for a new session id after a re-attach
#[tokio::test]
async fn a_register_trip_reads_the_list_once_per_session_and_again_after_a_reattach() {
    let mut soak = success_soak(false, None).await;
    soak.step(Action::Attach).await;
    soak.step(Action::Halt).await;
    let first_session = soak.session.clone();
    soak.exchanges.clear();
    let drawn = Rng(REGISTER_SEED).below(WRITABLE_REGISTERS.len() as u64) as usize;
    assert_ne!(drawn, 0);
    soak.rng = Rng(REGISTER_SEED);
    soak.step(Action::RegisterWriteRoundTrip).await;
    let (lists, written) = register_trip_calls(&mut soak);
    assert_eq!(lists, 1);
    assert_eq!(
        written.first().map(String::as_str),
        Some(WRITABLE_REGISTERS[drawn])
    );
    soak.step(Action::RegisterWriteRoundTrip).await;
    let (lists, written) = register_trip_calls(&mut soak);
    assert_eq!(lists, 0);
    assert!(!written.is_empty());

    soak.step(Action::Detach).await;
    soak.step(Action::Attach).await;
    assert!(soak.session.is_some() && soak.session != first_session);
    soak.step(Action::Halt).await;
    soak.exchanges.clear();
    soak.step(Action::RegisterWriteRoundTrip).await;
    let (lists, written) = register_trip_calls(&mut soak);
    assert_eq!(lists, 1);
    assert!(!written.is_empty());
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    assert_eq!(soak.register_trips_skipped, 0);
}

// Worker listing only pc and sp: trip skipped, counted, core run again
// Empty list kept: later trips skip without a halt or a list
#[tokio::test]
async fn a_session_listing_no_writable_register_skips_the_trip_and_counts_it() {
    let mut soak = success_soak(false, None).await;
    soak.start_hub_with(
        "success",
        SupervisorConfig {
            program: WorkerProgram::scripted(scripted_worker(), &["success"]),
            ..worker_config("success")
        },
    )
    .await;
    soak.step(Action::Attach).await;
    assert!(soak.running);
    soak.exchanges.clear();
    soak.step(Action::RegisterWriteRoundTrip).await;
    assert_eq!(
        trip_methods(&mut soak),
        ["debug.halt", "debug.list_registers", "debug.run"]
    );
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    assert_eq!(soak.register_trips_skipped, 1);
    assert_eq!(soak.report()["register_trips_skipped"], 1);
    assert!(soak.running);

    soak.step(Action::RegisterWriteRoundTrip).await;
    assert!(trip_methods(&mut soak).is_empty());
    assert_eq!(soak.register_trips_skipped, 2);
    assert!(soak.running);
}

#[tokio::test]
async fn a_refused_watchpoint_keeps_the_session() {
    let mut soak = success_soak(false, None).await;
    soak.step(Action::Attach).await;
    soak.step(Action::WatchpointRoundTrip).await;
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    assert_eq!(soak.refusals["watchpoints"], 2, "{:?}", soak.refusals);
    assert_eq!(listed_sessions(&soak.url).await, 1);
}

// opi-hub answer with body (result or error) beside envelope only
fn answer(body: Value) -> RpcResponse {
    let mut message = json!({"jsonrpc": "2.0", "id": 1});
    message
        .as_object_mut()
        .unwrap()
        .extend(body.as_object().unwrap().clone());
    serde_json::from_value(message).unwrap()
}

fn refused_with(code: i32, data_code: &str) -> RpcResponse {
    answer(json!({"error": {"code": code, "message": "refused", "data": {"code": data_code}}}))
}

// session.list answer listing only the soak session
fn listing(session: Value) -> RpcResponse {
    answer(json!({"result": {"sessions": [session]}}))
}

fn listed_session(run_state: &str, controller: Value, detached_reason: Value) -> Value {
    json!({
        "session_id": "sess-soak",
        "run_state": run_state,
        "controller": controller,
        "detached_reason": detached_reason,
    })
}

// Read-fault read passes on scenario codes, success or counted -32012
// Wrong code, wrong data.code and core_not_halted each fail
#[tokio::test]
async fn a_faulted_read_passes_only_its_own_loss_a_success_or_a_state_refusal() {
    let mut soak = Soak::new(mock_config(1, false, None)).await;
    let fault = read_fault("crash-on-read").unwrap();
    let crashed = ErrorCode::WorkerCrashed.code();
    let cases = [
        (
            refused_with(ErrorCode::TransportLoss.code(), "worker_crashed"),
            1,
        ),
        (refused_with(crashed, "target_lost"), 1),
        (refused_with(INVALID_SESSION_STATE, "core_not_halted"), 1),
        (refused_with(crashed, "worker_crashed"), 0),
        (refused_with(INVALID_SESSION_STATE, "session_detached"), 0),
    ];
    for (response, failures) in cases {
        let shown = format!("{response:?}");
        let before = soak.failures.len();
        assert!(
            soak.faulted_read(Action::ReadMemory, response, fault)
                .is_none()
        );
        assert_eq!(soak.failures.len() - before, failures, "{shown}");
    }
    let read = soak.faulted_read(
        Action::ReadMemory,
        answer(json!({"result": {"data": "00"}})),
        fault,
    );
    assert_eq!(read, Some(json!({"data": "00"})));
    assert_eq!(soak.failures.len(), 3, "{:?}", soak.failures);
    assert_eq!(soak.refusals.get("session_detached"), Some(&1));
}

// A -32017 drops the owner control belief
// Each failure keeps newest call send time and RPC code, if any
#[tokio::test]
async fn a_rebuild_refusal_drops_control_and_its_failure_keeps_the_send_time_and_code() {
    let mut soak = Soak::new(mock_config(1, false, None)).await;
    soak.strict = true;
    soak.owner_controls = true;
    let before = rtt::unix_ms();
    let listed = soak
        .call(
            Who::Owner,
            Action::ReadMemory,
            "session.list",
            Value::Null,
            CALL_DEADLINE,
        )
        .await;
    assert!(listed.is_some_and(|response| response.error.is_none()));
    let (sent, code) = soak.last_call.unwrap();
    assert!((before..=rtt::unix_ms()).contains(&sent), "{sent}");
    assert_eq!(code, None);
    let unknown = soak
        .call(
            Who::Owner,
            Action::Halt,
            "debug.halt",
            json!({"session_id": "sess-unknown"}),
            CALL_DEADLINE,
        )
        .await;
    let error_code = unknown
        .and_then(|response| response.error)
        .map(|error| error.code);
    assert!(error_code.is_some(), "an unknown session is an RPC error");
    assert_eq!(soak.last_call.unwrap().1, error_code);
    soak.failures.clear();
    soak.owner_controls = true;
    soak.last_call = Some((sent, None));
    soak.fail(Action::ReadMemory, "check", "not an RPC error");
    soak.last_call = Some((sent, Some(TARGET_RECOVERING)));
    let refused = refused_with(TARGET_RECOVERING, "session_recovering");
    assert_eq!(soak.owner_answer(Action::Halt, "debug.halt", refused), None);
    assert!(!soak.owner_controls);
    let failures: Vec<Value> = soak.failures.iter().map(Failure::to_json).collect();
    assert_eq!(failures.len(), 2, "{failures:#?}");
    assert_eq!(failures[0]["call_sent_unix_ms"], sent);
    assert!(failures[0].get("code").is_none(), "{failures:#?}");
    assert_eq!(failures[1]["call_sent_unix_ms"], sent);
    assert_eq!(failures[1]["code"], TARGET_RECOVERING);
}

// Rebuilt session takes its listed run state
// (running or locked_up is not halted)
#[tokio::test]
async fn a_rebuilt_session_takes_its_listed_run_state() {
    let mut soak = Soak::new(mock_config(1, false, None)).await;
    for (before, run_state, running) in [
        (true, "halted", false),
        (false, "running", true),
        (false, "locked_up", true),
    ] {
        soak.session = Some(json!("sess-soak"));
        soak.running = before;
        let rebuilt = listing(listed_session(run_state, Value::Null, Value::Null));
        assert_eq!(
            soak.after_loss(Action::ReadMemory, "debug.read_memory", -32010, &rebuilt),
            AfterLoss::Rebuilt,
            "{run_state}"
        );
        assert_eq!(soak.running, running, "{run_state}");
    }
}

// After loss: rebuilt without controller, or detached with reason
// Recovering, unlisted, controller left or no reason each fail
#[tokio::test]
async fn after_a_loss_the_session_is_rebuilt_free_or_detached_with_a_reason() {
    let mut soak = Soak::new(mock_config(1, false, None)).await;
    let failing = [
        listing(listed_session("recovering", Value::Null, Value::Null)),
        answer(json!({"result": {"sessions": []}})),
        listing(listed_session(
            "halted",
            json!({"client_id": "soak-owner"}),
            Value::Null,
        )),
        listing(listed_session("detached", Value::Null, Value::Null)),
    ];
    for list in failing {
        soak.session = Some(json!("sess-soak"));
        let before = soak.failures.len();
        let outcome = soak.after_loss(Action::ReadMemory, "debug.read_memory", -32010, &list);
        assert_eq!(outcome, AfterLoss::Failed, "{list:?}");
        assert_eq!(soak.failures.len() - before, 1, "{list:?}");
    }

    soak.session = Some(json!("sess-soak"));
    let unlisted = answer(json!({"result": {"sessions": []}}));
    soak.after_loss(Action::ReadMemory, "debug.read_memory", -32010, &unlisted);
    assert!(soak.session.is_none(), "not listed drops the session");

    soak.session = Some(json!("sess-soak"));
    soak.owner_controls = true;
    soak.observer_controls = true;
    let rebuilt = listing(listed_session("halted", Value::Null, Value::Null));
    assert_eq!(
        soak.after_loss(Action::ReadMemory, "debug.read_memory", -32010, &rebuilt),
        AfterLoss::Rebuilt
    );
    assert!(!soak.owner_controls && !soak.observer_controls);
    let detached = listing(listed_session(
        "detached",
        Value::Null,
        json!("worker_start_failed"),
    ));
    assert_eq!(
        soak.after_loss(Action::ReadMemory, "debug.read_memory", -32025, &detached),
        AfterLoss::Detached
    );
    let held = listing(listed_session(
        "detached",
        json!({"client_id": "soak-owner"}),
        json!("worker_start_failed"),
    ));
    assert_eq!(
        soak.after_loss(Action::ReadMemory, "debug.read_memory", -32025, &held),
        AfterLoss::Failed
    );
    assert_eq!(soak.failures.len(), 6, "{:?}", soak.failures);
    let outcomes = &soak.fault_outcomes[&soak.scenario];
    assert_eq!(outcomes.rebuilt, 1);
    assert_eq!(
        outcomes.detached,
        BTreeMap::from([("worker_start_failed".to_owned(), 1)])
    );
}

// Ended session leaves probe unheld (held, attaching, denied or unlisted fails)
#[tokio::test]
async fn an_ended_session_leaves_its_probe_available() {
    let mut soak = Soak::new(mock_config(1, false, None)).await;
    let probes = |probes: Value| answer(json!({"result": {"probes": probes}}));
    let probe = |selector: &str, session: Option<&str>, attaching: bool, access: &str| json!([{"selector": selector, "session_id": session, "attaching": attaching, "access": access}]);
    for held in [
        probe("scripted-probe", Some("sess-1"), false, "allowed"),
        probe("scripted-probe", None, true, "allowed"),
        probe("scripted-probe", None, false, "denied"),
        probe("other-probe", None, false, "allowed"),
    ] {
        soak.probe_free(Action::Detach, &probes(held));
    }
    assert_eq!(soak.failures.len(), 4);
    for access in ["allowed", "not_checked"] {
        soak.probe_free(
            Action::Detach,
            &probes(probe("scripted-probe", None, false, access)),
        );
    }
    assert_eq!(soak.failures.len(), 4, "{:?}", soak.failures);
}

// Read-fault epoch must not refuse attach (probe free again)
// Epoch whose worker fails attach may
#[tokio::test]
async fn an_epoch_that_faults_only_reads_must_not_refuse_an_attach() {
    let mut soak = Soak::new(mock_config(1, false, None)).await;
    let refusal = refused_with(INVALID_SESSION_STATE, "probe_in_session");
    soak.start_hub("crash-on-read").await;
    soak.refused_attach(Action::Attach, &refusal);
    assert_eq!(soak.failures.len(), 1);
    soak.start_hub("crash").await;
    soak.refused_attach(Action::Attach, &refusal);
    assert_eq!(soak.failures.len(), 1, "{:?}", soak.failures);
}

// One attach and faulted read (session back rebuilt or detached)
async fn one_faulted_read(scenario: &'static str) {
    // Box body so held Soak stays off caller future
    Box::pin(async move {
        let mut soak = Soak::new(mock_config(1, false, None)).await;
        soak.start_hub(scenario).await;
        soak.step(Action::Attach).await;
        assert!(soak.session.is_some(), "{:?}", soak.failures);
        soak.step(Action::ReadMemory).await;
        assert!(soak.failures.is_empty(), "{:?}", soak.failures);
        let report = soak.report();
        let outcome = &report["fault_outcomes"][scenario];
        assert!(outcome["faults"].as_u64() >= Some(1), "{report}");
        let detached: u64 = outcome["detached"]
            .as_object()
            .unwrap()
            .values()
            .filter_map(Value::as_u64)
            .sum();
        assert!(
            outcome["rebuilt"].as_u64().unwrap() + detached >= 1,
            "{report}"
        );
    })
    .await;
}

// Each new scenario faults live read (soak checks read and session)
#[tokio::test]
async fn a_crash_on_read_is_checked_and_the_session_comes_back() {
    one_faulted_read("crash-on-read").await;
}

#[tokio::test]
async fn a_timeout_on_read_is_checked_and_the_session_comes_back() {
    one_faulted_read("timeout-on-read").await;
}

#[tokio::test]
async fn an_uncertain_read_is_checked_and_the_session_comes_back() {
    one_faulted_read("uncertain-on-read").await;
}

#[tokio::test]
async fn a_lost_read_is_checked_and_the_session_comes_back() {
    one_faulted_read("lost-on-read").await;
}

// Read judge uses epoch scenario (another scenario loss fails)
#[tokio::test]
async fn a_read_answering_another_scenarios_loss_fails() {
    let mut soak = Soak::new(mock_config(1, false, None)).await;
    soak.start_hub("crash-on-read").await;
    soak.step(Action::Attach).await;
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    // opi-hub still crashes read (-32025), soak expects -32010
    "lost-on-read".clone_into(&mut soak.scenario);
    soak.step(Action::ReadMemory).await;
    assert_eq!(soak.failures.len(), 1, "{:?}", soak.failures);
    assert_eq!(soak.failures[0].step, "debug.read_memory");
}

// Reads crash up to restart budget 4, then detached worker_start_failed
// Soak ends it, finds probe free and attaches again
#[tokio::test]
async fn a_worker_that_keeps_crashing_ends_detached_and_the_probe_is_free_again() {
    let mut soak = Soak::new(mock_config(1, false, None)).await;
    soak.start_hub("crash-on-read").await;
    soak.step(Action::Attach).await;
    assert!(soak.session.is_some(), "{:?}", soak.failures);
    for rebuilt in 1..=4 {
        soak.step(Action::ReadMemory).await;
        let outcomes = &soak.fault_outcomes["crash-on-read"];
        assert_eq!(outcomes.rebuilt, rebuilt, "{:?}", soak.failures);
        assert!(outcomes.detached.is_empty());
        assert!(soak.session.is_some());
    }
    soak.step(Action::ReadMemory).await;
    let outcomes = &soak.fault_outcomes["crash-on-read"];
    assert_eq!(outcomes.rebuilt, 4);
    assert_eq!(
        outcomes.detached,
        BTreeMap::from([("worker_start_failed".to_owned(), 1)])
    );
    assert_eq!(outcomes.faults, 5);
    assert!(soak.session.is_none());
    assert!(soak.finish_calls.is_empty());
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    soak.step(Action::Attach).await;
    assert!(soak.session.is_some(), "{:?}", soak.failures);
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
}

// Action and step of each failure
fn end_failures(soak: &Soak) -> Vec<(&str, &str)> {
    soak.failures
        .iter()
        .map(|failure| (failure.action.as_str(), failure.step.as_str()))
        .collect()
}

// Session released before the end (opi-hub answers worker detach faults)
// Every end call on it is refused and each is one failure
#[tokio::test]
async fn a_finished_soak_on_a_released_session_fails_each_end_call() {
    let mut soak = success_soak(false, None).await;
    soak.step(Action::Attach).await;
    let params = soak.session_params(json!({}));
    let detached = soak
        .owner
        .call("session.detach", params, CALL_DEADLINE)
        .await;
    assert!(detached.is_ok_and(|reply| reply.error.is_none()));
    soak.finish(false).await;
    assert!(soak.end_run_state.is_none());
    let steps = [
        "end session.force_control",
        "end session.status",
        "end session.detach",
    ];
    assert_eq!(end_failures(&soak), steps.map(|step| ("Attach", step)));
}

// Refused end run is one failure (the halted end state adds none)
#[tokio::test]
async fn a_finished_soak_whose_end_run_is_refused_fails_once() {
    let mut soak = success_soak(false, None).await;
    soak.start_hub("refused-on-run").await;
    soak.step(Action::Attach).await;
    soak.step(Action::Halt).await;
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    soak.last_action = Some(Action::Halt);
    soak.finish(false).await;
    assert_eq!(soak.end_run_state.as_deref(), Some("halted"));
    assert_eq!(end_failures(&soak), [("Halt", "end debug.run")]);
}

// Core halted again after an answered end run fails the end state
#[tokio::test]
async fn a_finished_soak_whose_core_ends_halted_fails_its_end_state() {
    let mut soak = success_soak(false, None).await;
    let config = self_halt_config("success", "breakpoint");
    soak.start_hub_with("success", config).await;
    soak.strict = false;
    soak.step(Action::Attach).await;
    soak.step(Action::Halt).await;
    let before = soak.failures.len();
    soak.finish(false).await;
    assert_eq!(soak.end_run_state.as_deref(), Some("halted"));
    assert_eq!(soak.finish_calls, RESUME_CALLS);
    assert_eq!(soak.failures.len(), before + 1, "{:?}", soak.failures);
    let failure = &soak.failures[before];
    assert_eq!(
        (failure.step.as_str(), failure.detail.as_str()),
        ("end run state", "halted")
    );
}

// Iterations below one refused before any attach
#[test]
#[should_panic(expected = "OPI_SOAK_ITERATIONS must be at least 1, got 0")]
fn a_soak_of_zero_iterations_is_refused() {
    Config::from_lookup(|name| (name == "OPI_SOAK_ITERATIONS").then(|| "0".to_owned()));
}
