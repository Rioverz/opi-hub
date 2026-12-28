//! Client against in-process opi-hub with shipped catalog
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};

use opi_client::{
    Client, ClientError, Direction, Event, Events, FaultCause, FaultStatus, Options, Session,
    VerifyOptions, connect_discovered_pinned, connect_pinned,
};
use opi_hub::{
    CatalogConfig, CommandDeadlines, EndpointConfig, HubLog, HubServer, HubServerTask,
    HubTargetCatalog, InstanceGuard, LifecycleError, OriginPolicy, RpcState, SupervisorConfig,
    TestAccess, TestSocket, WorkerProgram, dial_task, install_hub_log, log_to_file, read_discovery,
    spawn_test_hub, spawn_tls_test_hub, unix_time_ms,
};
use opi_protocol::{
    BreakpointKind, Call, ControlHold, ControlOwner, ControlRole, DISCOVERY_FILE, DebugWriteMemory,
    DebugWriteMemoryParams, DiscoveryRecord, EraseToken, ErrorCode, FlashOutcome, FlashProgram,
    FlashProgramParams, FlashRegion, ForceApproval, HubNegotiate, HubNegotiateParams,
    HubStateReason, HubStatus, HubStop, HubStopParams, HubStopResult, ImageFormat, Lenient,
    MAX_OPEN_UPLOADS, MethodBudget, OperationPhase, OwnerKind, ProbeList, ProbeVtref,
    ProbeVtrefParams, RPC_API_VERSION, RpcErrorData, SessionAcquireControl, SessionAttach,
    SessionAttachParams, SessionAttachResult, SessionId, SessionList, SessionParams, TargetList,
    TargetResolve, TargetResolveParams, TargetSearch, TargetSearchParams, TargetTransport,
    UPLOAD_PIECE_BYTES, UserFileAcceptance, UserFileCheck, WatchAccess,
};
use opi_spawn::scripted_worker;
use serde_json::Value;
use tokio_tungstenite::tungstenite::Message;

/// Hub supervisor wait bound
const HUB_DEADLINE: Duration = Duration::from_secs(2);

/// Probe the scripted worker lists
const SCRIPTED_PROBE: &str = "scripted-probe";

/// Client-side wait bound (stuck call or stream is red)
const CASE_BOUND: Duration = Duration::from_secs(20);

/// Quiet time that ends event collection for a step
const QUIET_WINDOW: Duration = Duration::from_millis(500);

async fn hub(program: WorkerProgram) -> HubServerTask {
    hub_with(program, CommandDeadlines::uniform(HUB_DEADLINE)).await
}

async fn hub_with(program: WorkerProgram, deadlines: CommandDeadlines) -> HubServerTask {
    spawn_test_hub(hub_config(program, deadlines))
        .await
        .unwrap()
}

fn hub_config(program: WorkerProgram, deadlines: CommandDeadlines) -> SupervisorConfig {
    SupervisorConfig {
        program,
        queue_capacity: 4,
        startup_timeout: HUB_DEADLINE,
        deadlines,
        max_restarts: 0,
        discovery_deadline: HUB_DEADLINE,
    }
}

// opi-hub whose access.key is written to this run folder (kept with it)
async fn hub_in(program: WorkerProgram, run_dir: &Path) -> (TestAccess, HubServerTask) {
    let (folders, access) = TestAccess::new(Some(run_dir)).unwrap();
    let deadlines = CommandDeadlines::uniform(HUB_DEADLINE);
    let task = spawn_tls_test_hub(hub_config(program, deadlines), access)
        .await
        .unwrap();
    (folders, task)
}

// Pinned client of a test hub with the key of its run folder
async fn client_at(hub: &HubServerTask, options: Options) -> Client {
    let url = format!("wss://{}", hub.local_addr());
    connect_pinned(&url, hub.test_run_dir().unwrap(), options)
        .await
        .unwrap()
}

fn sent_request(frames: &[(Direction, String)], method: &str) -> Value {
    frames
        .iter()
        .filter(|(direction, _)| *direction == Direction::Sent)
        .map(|(_, text)| serde_json::from_str::<Value>(text).unwrap())
        .find(|request| request["method"] == method)
        .unwrap_or_else(|| panic!("no {method} request was sent"))
}

fn received_reply(frames: &[(Direction, String)], id: &Value) -> bool {
    frames
        .iter()
        .filter(|(direction, _)| *direction == Direction::Received)
        .map(|(_, text)| serde_json::from_str::<Value>(text).unwrap())
        .any(|reply| reply["id"] == *id && reply.get("result").is_some())
}

#[tokio::test]
async fn the_client_negotiates_and_calls_a_real_hub_sending_no_params_member_for_unit_params() {
    let hub = hub(WorkerProgram::production().unwrap()).await;
    let frames = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&frames);
    let mut options = Options::default();
    options.observer = Some(Arc::new(move |direction, text: &str| {
        log.lock().unwrap().push((direction, text.to_owned()));
    }));
    let client = client_at(&hub, options).await;

    let status = client.call::<HubStatus>(()).await.unwrap();
    assert_eq!(status.api_version, RPC_API_VERSION);
    let negotiated = client
        .call::<HubNegotiate>(HubNegotiateParams {
            client_api_version: RPC_API_VERSION.to_owned(),
        })
        .await
        .unwrap();
    assert!(negotiated.accepted);
    let list = client.call::<TargetList>(()).await.unwrap();
    assert!(!list.targets.is_empty());
    client.close().await;

    let frames = frames.lock().unwrap();
    for method in ["hub.status", "target.list"] {
        let request = sent_request(&frames, method);
        assert!(request.get("params").is_none(), "{request}");
        assert!(
            received_reply(&frames, &request["id"]),
            "no reply to {method} was observed"
        );
    }
}

fn publish(run_dir: &Path, endpoint: String) -> InstanceGuard {
    let mut guard = InstanceGuard::acquire(run_dir).unwrap();
    guard
        .publish(&DiscoveryRecord {
            pid: std::process::id(),
            endpoint,
            api_version: RPC_API_VERSION.to_owned(),
            started_at_ms: 0,
        })
        .unwrap();
    guard
}

#[tokio::test]
async fn the_client_reaches_the_hub_named_in_its_discovery_file() {
    let run_dir = tempfile::tempdir().unwrap();
    let (_access, hub) = hub_in(WorkerProgram::production().unwrap(), run_dir.path()).await;
    let _guard = publish(run_dir.path(), format!("wss://{}", hub.local_addr()));
    assert!(run_dir.path().join(DISCOVERY_FILE).is_file());

    let client = connect_discovered_pinned(run_dir.path(), Options::default())
        .await
        .unwrap();
    let status = client.call::<HubStatus>(()).await.unwrap();
    assert_eq!(status.api_version, RPC_API_VERSION);
    client.close().await;
}

#[tokio::test]
async fn a_missing_discovery_file_is_an_error_naming_its_path() {
    let (run, _) = TestAccess::new(None).unwrap();
    let missing = connect_discovered_pinned(run.run_dir(), Options::default()).await;
    let error: ClientError = missing.expect_err("connected with no discovery file");
    let path = run.run_dir().join(DISCOVERY_FILE);
    let text = error.to_string();
    assert!(text.contains(&path.display().to_string()), "{text}");
}

// Discovery and target calls give typed results (scripted worker)
#[tokio::test]
async fn the_discovery_and_target_calls_read_typed_results_from_a_real_hub() {
    let worker = scripted_worker();
    let hub = hub(WorkerProgram::scripted(worker, &["detect-only"])).await;
    let client = client_at(&hub, Options::default()).await;

    let listed = client.call::<ProbeList>(()).await.unwrap();
    let probe = listed
        .probes
        .iter()
        .find(|probe| probe.selector == SCRIPTED_PROBE)
        .unwrap_or_else(|| panic!("{SCRIPTED_PROBE} is not listed: {listed:?}"));
    assert_eq!(probe.serial.as_deref(), Some("SCRIPTED"));
    let vtref = client
        .call::<ProbeVtref>(ProbeVtrefParams {
            probe: SCRIPTED_PROBE.into(),
        })
        .await
        .unwrap();
    assert_eq!(vtref.target_voltage_mv, None);

    let catalog = client.call::<TargetList>(()).await.unwrap();
    assert!(
        catalog
            .targets
            .iter()
            .any(|entry| entry.target == "STM32F072RB")
    );
    let found = client
        .call::<TargetSearch>(TargetSearchParams {
            query: "STM32F072RB".into(),
        })
        .await
        .unwrap();
    assert!(
        found
            .targets
            .iter()
            .any(|entry| entry.target == "STM32F072RB"),
        "{found:?}"
    );
    let identity = client
        .call::<TargetResolve>(TargetResolveParams {
            probe: SCRIPTED_PROBE.into(),
            transport: None,
        })
        .await
        .unwrap();
    assert_eq!(identity.probe_rs_target, "STM32F072RB");
    client.close().await;
}

async fn client_named(hub: &HubServerTask, name: Option<&str>) -> Client {
    let mut options = Options::default();
    if let Some(name) = name {
        options.name = name.to_owned();
    }
    client_at(hub, options).await
}

// Collect events until stream ends or stays quiet
async fn events_until_quiet(events: &mut Events) -> (Vec<Event>, bool) {
    let mut seen = Vec::new();
    loop {
        match tokio::time::timeout(QUIET_WINDOW, events.next()).await {
            Ok(Some(event)) => seen.push(event),
            Ok(None) => return (seen, true),
            Err(_) => return (seen, false),
        }
    }
}

fn event_seq_and_session(event: &Event) -> (u64, SessionId) {
    match event {
        Event::StateChanged(params) => (params.event_seq, params.session_id),
        Event::ControlChanged(params) => (params.event_seq, params.session_id),
        Event::Operation(params) => (params.event_seq, params.session_id),
        Event::TargetRecovered(params) => (params.event_seq, params.session_id),
        other => panic!("not a session event: {other:?}"),
    }
}

// Check session events numbered from after + 1 with no gap
fn assert_in_order(events: &[Event], after: u64, session: SessionId) {
    for (n, event) in events.iter().enumerate() {
        let (event_seq, id) = event_seq_and_session(event);
        assert_eq!(
            event_seq,
            after + 1 + u64::try_from(n).unwrap(),
            "item {n}: {events:?}"
        );
        assert_eq!(id, session, "item {n}");
    }
}

async fn listed(client: &Client) -> Vec<SessionId> {
    let list = client.call::<SessionList>(()).await.unwrap();
    list.sessions
        .iter()
        .map(|status| status.session_id)
        .collect()
}

// Session driven by one client and seen in order by another
#[tokio::test]
async fn a_session_is_driven_and_observed_through_the_typed_client() {
    let hub = hub(WorkerProgram::scripted(scripted_worker(), &["success"])).await;
    let agent = client_named(&hub, Some("agent-a")).await;
    let watcher = client_named(&hub, Some("watcher")).await;
    let (first_snapshot, mut first) = tokio::time::timeout(CASE_BOUND, watcher.subscribe())
        .await
        .unwrap()
        .unwrap();
    assert!(first_snapshot.sessions.is_empty());

    let (session, attached) = agent
        .attach(SCRIPTED_PROBE, None, None, true, None)
        .await
        .unwrap();
    let id = session.id();
    assert_eq!(attached.status.session_id, id);
    let attach_owner = attached.status.controller.clone().expect("a controller");
    assert_eq!(attach_owner.client_id.as_deref(), Some("agent-a"));
    assert_eq!(listed(&watcher).await, vec![id]);

    let status = session.status().await.unwrap();
    assert_eq!(status.session_id, id);
    let seen = watcher.session(id).status().await.unwrap();
    assert_eq!(seen.session_id, status.session_id);
    assert_eq!(seen.run_state, status.run_state);
    let capabilities = session.capabilities().await.unwrap();
    assert!(capabilities.debug);

    assert!(session.release_control().await.unwrap().released);
    let acquired = session.acquire_control().await.unwrap();
    assert_eq!(acquired.role, ControlRole::Controller);
    assert_eq!(acquired.connection_id, attach_owner.connection_id);
    assert_eq!(acquired.client_id.as_deref(), Some("agent-a"));
    let forced = session
        .force_control(ForceApproval::Interactive, "bench reset")
        .await
        .unwrap();
    assert_eq!(forced.owner.connection_id, attach_owner.connection_id);

    let (second_snapshot, mut second) = tokio::time::timeout(CASE_BOUND, watcher.subscribe())
        .await
        .unwrap()
        .unwrap();
    let (before, ended) = events_until_quiet(&mut first).await;
    assert!(ended, "the earlier stream did not end: {before:?}");
    assert_in_order(&before, first_snapshot.event_seq, id);
    assert!(
        before
            .iter()
            .any(|event| matches!(event, Event::ControlChanged(_))),
        "{before:?}"
    );

    let detached = session.detach().await.unwrap();
    assert!(detached.ok);
    let (after, ended) = events_until_quiet(&mut second).await;
    assert!(!ended, "{after:?}");
    assert_in_order(&after, second_snapshot.event_seq, id);
    let issued = after
        .iter()
        .find_map(|event| match event {
            Event::Operation(params) if params.phase == OperationPhase::Issued => Some(params),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no issued operation: {after:?}"));
    let all: Vec<&Event> = before.iter().chain(&after).collect();
    assert!(
        all.iter()
            .any(|event| matches!(event, Event::StateChanged(_))),
        "{all:?}"
    );
    let origin = issued.origin.as_ref().expect("an origin");
    assert_eq!(origin.client_id.as_deref(), Some("agent-a"));
    assert_eq!(origin.connection_id, attach_owner.connection_id);
    assert_eq!(listed(&watcher).await, Vec::<SessionId>::new());

    let unnamed = client_named(&hub, None).await;
    let (_, again) = unnamed
        .attach(SCRIPTED_PROBE, None, None, true, None)
        .await
        .unwrap();
    let owner = again.status.controller.expect("a controller");
    assert_eq!(owner.client_id.as_deref(), Some("opi-client"));
    for client in [agent, watcher, unnamed] {
        client.close().await;
    }
}

/// Scripted target RAM and flash base
const RAM: u64 = 0x2000_0000;
const FLASH: u64 = 0x0800_0000;
/// Flash target (flash policy lets a flash run on it)
const FLASH_TARGET: &str = "stm32f030c8";

async fn on_hub(scenario: &str, name: &str) -> (HubServerTask, Client, Arc<Mutex<Frames>>) {
    let hub = hub(WorkerProgram::scripted(scripted_worker(), &[scenario])).await;
    recorded_on(hub, name).await
}

// Client of this name on the hub, recording its frames
async fn recorded_on(
    hub: HubServerTask,
    name: &str,
) -> (HubServerTask, Client, Arc<Mutex<Frames>>) {
    let frames = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&frames);
    let mut options = Options::default();
    options.name = name.to_owned();
    options.observer = Some(Arc::new(move |direction, text: &str| {
        log.lock().unwrap().push((direction, text.to_owned()));
    }));
    let client = client_at(&hub, options).await;
    (hub, client, frames)
}

type Frames = Vec<(Direction, String)>;

fn sent_methods(frames: &Mutex<Frames>) -> Vec<String> {
    frames
        .lock()
        .unwrap()
        .iter()
        .filter(|(direction, _)| *direction == Direction::Sent)
        .map(|(_, text)| serde_json::from_str::<Value>(text).unwrap()["method"].to_string())
        .collect()
}

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(CASE_BOUND, future)
        .await
        .expect("the call never ended")
}

// Each debug call gives typed result with growing operation id
#[tokio::test]
async fn the_debug_calls_give_typed_results_from_a_real_hub() {
    let (_hub, client, _) = on_hub("success", "agent-a").await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let mut operations = vec![bounded(session.halt(None)).await.unwrap()];
    let bytes = vec![0x11, 0x22, 0x33, 0x44];
    operations.push(
        bounded(session.write_memory(RAM, bytes.clone(), None))
            .await
            .unwrap(),
    );
    let block = bounded(session.read_memory(RAM, bytes.len(), None))
        .await
        .unwrap();
    assert_eq!(
        (block.address, block.data, block.truncated),
        (RAM, bytes, false)
    );
    operations.push(
        bounded(session.write_register("pc", 0x0800_0100))
            .await
            .unwrap(),
    );
    let register = bounded(session.read_register("pc")).await.unwrap();
    assert_eq!((register.value, register.available), (0x0800_0100, true));
    let listing = bounded(session.list_registers()).await.unwrap();
    assert!(
        listing
            .registers
            .iter()
            .any(|listed| listed.name == "pc" && listed.value == 0x0800_0100),
        "{listing:?}"
    );
    operations.push(bounded(session.step()).await.unwrap());
    operations.push(bounded(session.run()).await.unwrap());
    operations.push(bounded(session.reset()).await.unwrap());
    operations.push(bounded(session.reset_halt(Some(1000))).await.unwrap());
    assert!(operations.iter().all(|ack| ack.ok), "{operations:?}");
    for pair in operations.windows(2) {
        assert!(
            pair[1].operation_id > pair[0].operation_id,
            "{operations:?}"
        );
    }
    client.close().await;

    let (_hub, client, _) = on_hub("pinned-comparators", "agent-a").await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    bounded(session.halt(None)).await.unwrap();
    for ack in [
        bounded(session.set_breakpoint(FLASH + 0x100, BreakpointKind::Hardware)).await,
        bounded(session.clear_breakpoint(FLASH + 0x100)).await,
        bounded(session.set_watchpoint(RAM, WatchAccess::Write)).await,
        bounded(session.clear_watchpoint(RAM)).await,
    ] {
        assert!(ack.unwrap().ok);
    }
    client.close().await;
}

/// Arm fault status block: CFSR, HFSR, DFSR, MMFAR, BFAR (Armv7-M B3.2.15-B3.2.18)
const FAULT_STATUS: u64 = 0xE000_ED28;
/// DACCVIOL, MMARVALID, PRECISERR, BFARVALID and INVSTATE
const FAULT_CFSR: u32 = 1 << 1 | 1 << 7 | 1 << 9 | 1 << 15 | 1 << 17;
/// FORCED
const FAULT_HFSR: u32 = 1 << 30;
const FAULT_DFSR: u32 = 0x0000_0002;
const FAULT_MMFAR: u32 = 0x2000_1004;
const FAULT_BFAR: u32 = 0x4002_3800;

// Fault status: one 32-bit read of 20 bytes, decoded, and readable without control
#[tokio::test]
async fn the_fault_status_is_one_read_decoded_and_readable_without_control() {
    let (hub, holder, frames) = on_hub("success", "cli-0").await;
    let (session, _) =
        bounded(holder.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let words: Vec<u8> = [FAULT_CFSR, FAULT_HFSR, FAULT_DFSR, FAULT_MMFAR, FAULT_BFAR]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    bounded(session.write_memory(FAULT_STATUS, words, None))
        .await
        .unwrap();

    let before = frames.lock().unwrap().len();
    let status = bounded(session.read_fault_status()).await.unwrap();
    let expected = FaultStatus {
        cfsr: FAULT_CFSR,
        hfsr: FAULT_HFSR,
        mmfar: Some(FAULT_MMFAR),
        bfar: Some(FAULT_BFAR),
    };
    assert_eq!(status, expected);
    assert_eq!(
        status.causes(),
        [
            FaultCause::Daccviol {
                address: Some(FAULT_MMFAR)
            },
            FaultCause::Preciserr {
                address: Some(FAULT_BFAR)
            },
            FaultCause::Invstate,
            FaultCause::Forced,
        ]
    );
    let sent: Vec<Value> = frames.lock().unwrap()[before..]
        .iter()
        .filter(|(direction, _)| *direction == Direction::Sent)
        .map(|(_, text)| serde_json::from_str::<Value>(text).unwrap())
        .collect();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0]["method"], "debug.read_memory");
    assert_eq!(sent[0]["params"]["address"], FAULT_STATUS);
    assert_eq!(sent[0]["params"]["length"], 20);
    assert_eq!(sent[0]["params"]["access_width"], 32);

    let watcher = client_named(&hub, Some("cli-1")).await;
    let read = bounded(watcher.session(session.id()).read_fault_status())
        .await
        .unwrap();
    assert_eq!(read, expected);
    watcher.close().await;
    holder.close().await;
}

// Program and erase give typed flash results (JTAG, no named target)
#[tokio::test]
async fn program_and_erase_give_typed_flash_results_from_a_real_hub() {
    let (_hub, client, _) = on_hub("success", "agent-a").await;
    let (session, attached) = bounded(client.attach(
        SCRIPTED_PROBE,
        Some("STM32F072RB"),
        Some(TargetTransport::Jtag),
        true,
        None,
    ))
    .await
    .unwrap();
    let image = vec![0xde, 0xad, 0xbe, 0xef];
    let programmed = bounded(session.program(ImageFormat::Raw, image, Some(FLASH), None))
        .await
        .unwrap();
    assert_eq!(programmed.outcome, Lenient::Known(FlashOutcome::Verified));
    assert_eq!(programmed.affected_address, Some(FLASH));
    let target = attached.status.target.expect("a target").probe_rs_target;
    let token = EraseToken {
        erase_all: None,
        target,
        region: FlashRegion::Main,
        identity_unverified: false,
        range: None,
        erase_sequence: false,
    };
    let erased = bounded(session.erase(FlashRegion::Main, Some(token)))
        .await
        .unwrap();
    assert!(matches!(erased.outcome, Lenient::Known(_)), "{erased:?}");
    assert_eq!(
        erased.affected_region,
        Some(Lenient::Known(FlashRegion::Main))
    );
    assert!(erased.operation_id > programmed.operation_id);
    client.close().await;
}

// Verify through the client answers verified, nothing written
#[tokio::test]
async fn verify_gives_a_typed_flash_result_from_a_real_hub() {
    let (_hub, client, _) = on_hub("success", "agent-a").await;
    let (session, _) = bounded(client.attach(
        SCRIPTED_PROBE,
        Some("STM32F072RB"),
        Some(TargetTransport::Swd),
        true,
        None,
    ))
    .await
    .unwrap();
    let image = vec![0xde, 0xad, 0xbe, 0xef];
    let options = VerifyOptions::default();
    let verified = bounded(session.verify(ImageFormat::Raw, image, Some(FLASH), options))
        .await
        .unwrap();
    assert_eq!(verified.outcome, Lenient::Known(FlashOutcome::Verified));
    assert_eq!(verified.bytes_written, Some(0));
    client.close().await;
}

/// Event as phase or stage, operation id and session
fn handed(event: &Event) -> (String, u64, SessionId) {
    match event {
        Event::Operation(params) => (
            format!("{:?}", params.phase).to_lowercase(),
            params
                .operation
                .operation_id
                .expect("a handed-on operation has an id"),
            params.session_id,
        ),
        Event::FlashProgress(params) => (
            format!("{:?}", params.stage).to_lowercase(),
            params.operation_id,
            params.session_id,
        ),
        other => panic!("handed on: {other:?}"),
    }
}

// Program hands its own events to callback and to held stream
#[tokio::test]
async fn call_with_events_hands_a_programs_own_events_from_a_real_hub() {
    let (_hub, client, frames) = on_hub("fill-progress", "agent-a").await;
    let (session, _) = bounded(client.attach(SCRIPTED_PROBE, Some(FLASH_TARGET), None, true, None))
        .await
        .unwrap();
    let id = session.id();
    let mut seen = Vec::new();
    let result = bounded(session.call_with_events(
        async |s| {
            s.program(ImageFormat::Raw, vec![0xde, 0xad], Some(FLASH), None)
                .await
        },
        |event| seen.push(handed(&event)),
    ))
    .await
    .unwrap();
    let own = result.operation_id;
    let want: Vec<(String, u64, SessionId)> = [
        "issued", "erase", "erase", "program", "program", "verify", "verify", "result",
    ]
    .into_iter()
    .map(|what| (what.to_owned(), own, id))
    .collect();
    assert_eq!(seen, want);
    assert!(
        sent_methods(&frames).contains(&"\"session.subscribe\"".to_owned()),
        "the call did not subscribe"
    );

    let (_, mut events) = bounded(client.subscribe()).await.unwrap();
    let mut seen = Vec::new();
    let result = bounded(session.call_with_events(
        async |s| {
            s.program(ImageFormat::Raw, vec![0xde, 0xad], Some(FLASH), None)
                .await
        },
        |event| seen.push(handed(&event)),
    ))
    .await
    .unwrap();
    assert!(result.operation_id > own);
    assert_eq!(seen.len(), want.len(), "{seen:?}");
    let (streamed, _) = events_until_quiet(&mut events).await;
    let streamed: Vec<_> = streamed
        .iter()
        .filter(|event| matches!(event, Event::Operation(_) | Event::FlashProgress(_)))
        .map(handed)
        .filter(|(_, operation_id, _)| *operation_id == result.operation_id)
        .collect();
    assert_eq!(streamed, seen);
    client.close().await;
}

// Refused halt hands on issued and result, returns opi-hub error
#[tokio::test]
async fn call_with_events_hands_on_a_refused_halts_issued_and_result() {
    let (_hub, client, _) = on_hub("refused-on-halt", "agent-a").await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let mut seen = Vec::new();
    let result = bounded(session.call_with_events(
        async |s| s.halt(None).await,
        |event| seen.push(handed(&event)),
    ))
    .await;
    assert!(matches!(result, Err(ClientError::Hub { .. })), "{result:?}");
    let phases: Vec<&str> = seen.iter().map(|(what, _, _)| what.as_str()).collect();
    assert_eq!(phases, ["issued", "result"]);
    assert!(seen.iter().all(|(_, _, id)| *id == session.id()));
    client.close().await;
}

// Other client call inside closure is sent and refused by opi-hub
#[tokio::test]
async fn another_clients_call_inside_call_with_events_goes_to_the_hub() {
    let (hub, client, _) = on_hub("success", "agent-a").await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let other = client_named(&hub, Some("agent-b")).await;
    let id = session.id();
    let mut others = None;
    let result = bounded(session.call_with_events(
        async |s| {
            let halted = s.halt(None).await;
            others = Some(other.session(id).halt(None).await);
            halted
        },
        |_| {},
    ))
    .await;
    result.unwrap();
    let others = others.unwrap();
    assert!(
        matches!(
            others,
            Err(ClientError::Hub {
                code: ErrorCode::NoController,
                ..
            })
        ),
        "{others:?}"
    );
    other.close().await;
    client.close().await;
}

// Five clients on one session (no queue, refusals immediate)

const CLIENTS: usize = 5;

/// Rounds of every client taking a turn
const ROUNDS: usize = 3;

/// Refusal bound, wide so a loaded host does not fail a refusal
const REFUSAL_BOUND: Duration = Duration::from_millis(250);

/// Control free bound after kill, wide for a loaded host
const CRASH_BOUND: Duration = Duration::from_millis(250);

/// Seeded mixed run steps
const MIXED_STEPS: u64 = 40;

fn code_of(error: &ClientError) -> ErrorCode {
    match error {
        ClientError::Hub { code, .. } => *code,
        other => panic!("not a Hub error: {other:?}"),
    }
}

// Data of a hub error that carries some
fn data_of(error: &ClientError) -> &RpcErrorData {
    match error {
        ClientError::Hub {
            data: Some(data), ..
        } => data,
        other => panic!("not a Hub error with data: {other:?}"),
    }
}

// Check call refused with code within refusal bound
async fn refused<T: std::fmt::Debug>(
    call: impl std::future::Future<Output = Result<T, ClientError>>,
    code: ErrorCode,
) {
    let started = Instant::now();
    let answer = bounded(call).await;
    let took = started.elapsed();
    let error = answer.expect_err("the call was not refused");
    assert_eq!(code_of(&error), code, "{error}");
    assert!(took < REFUSAL_BOUND, "refused after {took:?}");
}

// One CLI command (take control, write tag to RAM, release)
async fn take_turn(client: &Client, id: SessionId, tag: u8) -> ControlOwner {
    let session = client.session(id);
    let owner = bounded(session.acquire_control()).await.unwrap();
    assert!(
        bounded(session.write_memory(RAM, vec![tag; 4], None))
            .await
            .unwrap()
            .ok
    );
    assert!(bounded(session.release_control()).await.unwrap().released);
    owner
}

async fn assert_free(client: &Client, id: SessionId) {
    let status = bounded(client.session(id).status()).await.unwrap();
    assert_eq!(status.controller, None, "{status:?}");
}

// Next event matching filter
async fn next_where(events: &mut Events, wanted: impl Fn(&Event) -> bool) -> Event {
    loop {
        let event = bounded(events.next()).await.expect("the stream ended");
        if wanted(&event) {
            return event;
        }
    }
}

fn released_by(event: &Event, connection_id: u64) -> bool {
    matches!(event, Event::ControlChanged(params)
        if params.to.is_none()
            && params.from.as_ref().is_some_and(|from| from.connection_id == connection_id))
}

fn issued(event: &Event) -> bool {
    matches!(event, Event::Operation(params) if params.phase == OperationPhase::Issued)
}

// Raw socket client (drop sends no close frame, as killed CLI)
struct RawClient {
    socket: TestSocket,
    next_id: i64,
}

impl RawClient {
    async fn connect(hub: &HubServerTask) -> Self {
        let socket = dial_task(hub).await.unwrap();
        let mut raw = Self { socket, next_id: 0 };
        raw.call::<HubNegotiate>(HubNegotiateParams {
            client_api_version: RPC_API_VERSION.to_owned(),
        })
        .await;
        raw
    }

    async fn send<C: Call>(&mut self, params: C::Params) -> i64 {
        let params = serde_json::to_value(params).unwrap();
        self.send_within(C::METHOD.name(), params, None).await
    }

    // Request with this start deadline member (None sends none)
    async fn send_within(
        &mut self,
        method: &str,
        params: Value,
        start_within_ms: Option<u64>,
    ) -> i64 {
        self.next_id += 1;
        let mut request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": self.next_id,
            "method": method,
            "params": params,
        });
        if let Some(start_within_ms) = start_within_ms {
            request["start_within_ms"] = start_within_ms.into();
        }
        self.socket
            .send(Message::Text(request.to_string().into()))
            .await
            .unwrap();
        self.next_id
    }

    // Reply to request id (frames before it skipped)
    async fn reply(&mut self, id: i64) -> Value {
        loop {
            let frame = bounded(self.socket.next()).await.unwrap().unwrap();
            let Message::Text(text) = frame else {
                continue;
            };
            let reply: Value = serde_json::from_str(&text).unwrap();
            if reply["id"] == id {
                return reply;
            }
        }
    }

    async fn call<C: Call>(&mut self, params: C::Params) -> C::Result {
        let id = self.send::<C>(params).await;
        let reply = self.reply(id).await;
        serde_json::from_value(reply["result"].clone()).unwrap_or_else(|_| panic!("{reply}"))
    }
}

// Five clients take turns, control free after each command
#[tokio::test]
async fn five_clients_take_turns_and_leave_control_free_after_each_command() {
    let hub = hub(WorkerProgram::scripted(scripted_worker(), &["success"])).await;
    let watcher = client_named(&hub, Some("watcher")).await;
    let (_, mut seen) = bounded(watcher.subscribe()).await.unwrap();
    let mut clients = Vec::new();
    for n in 0..CLIENTS {
        clients.push(client_named(&hub, Some(&format!("cli-{n}"))).await);
    }
    let (session, _) =
        bounded(clients[0].attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let id = session.id();
    assert!(bounded(session.release_control()).await.unwrap().released);
    for round in 0..ROUNDS {
        for turn in 0..CLIENTS {
            let n = (turn * 3 + round) % CLIENTS;
            let owner = take_turn(&clients[n], id, u8::try_from(n).unwrap()).await;
            next_where(&mut seen, |event| released_by(event, owner.connection_id)).await;
            assert_free(&watcher, id).await;
        }
    }
    for client in clients {
        client.close().await;
    }
    watcher.close().await;
}

// Client without control refused at once, reads while idle
#[tokio::test]
async fn a_client_without_control_is_refused_at_once_and_reads_while_idle() {
    let hub = hub(WorkerProgram::scripted(scripted_worker(), &["success"])).await;
    let holder = client_named(&hub, Some("cli-0")).await;
    let other = client_named(&hub, Some("cli-1")).await;
    let (held, _) = bounded(holder.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
        .await
        .unwrap();
    let id = held.id();
    let blocked = other.session(id);
    refused(blocked.acquire_control(), ErrorCode::NoController).await;
    refused(
        blocked.write_memory(RAM, vec![1; 4], None),
        ErrorCode::NoController,
    )
    .await;
    let block = bounded(blocked.read_memory(RAM, 4, None)).await.unwrap();
    assert_eq!(block.data.len(), 4);
    assert!(bounded(held.release_control()).await.unwrap().released);
    take_turn(&other, id, 2).await;
    holder.close().await;
    other.close().await;
}

// Data of no-controller refusal (-32011)
async fn no_controller<T: std::fmt::Debug>(
    call: impl std::future::Future<Output = Result<T, ClientError>>,
) -> RpcErrorData {
    match bounded(call).await {
        Err(ClientError::Hub {
            code: ErrorCode::NoController,
            data: Some(data),
            ..
        }) => *data,
        other => panic!("not a -32011 with data: {other:?}"),
    }
}

// No-controller refusal data within refusal bound
async fn no_controller_at_once<T: std::fmt::Debug>(
    call: impl std::future::Future<Output = Result<T, ClientError>>,
) -> RpcErrorData {
    let started = Instant::now();
    let data = no_controller(call).await;
    let took = started.elapsed();
    assert!(took < REFUSAL_BOUND, "refused after {took:?}");
    data
}

// Refusal names holder, hold kind and since time
#[tokio::test]
async fn a_refusal_names_who_holds_control_and_since_when() {
    let hub = hub(WorkerProgram::scripted(scripted_worker(), &["success"])).await;
    let alpha = client_named(&hub, Some("alpha")).await;
    let beta = client_named(&hub, Some("beta")).await;
    let before_attach = unix_time_ms();
    let (held, attached) =
        bounded(alpha.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let owner = attached.status.controller.expect("a controller");
    assert_eq!(owner.client_id.as_deref(), Some("alpha"));
    let blocked = beta.session(held.id());
    let refusals = [
        no_controller(blocked.halt(None)).await,
        no_controller(blocked.acquire_control()).await,
        no_controller(blocked.release_control()).await,
    ];
    let after_refusals = unix_time_ms();
    for data in refusals {
        assert_eq!(data.code.as_deref(), Some("no_controller"), "{data:?}");
        assert_eq!(data.holder.as_ref(), Some(&owner), "{data:?}");
        assert_eq!(
            data.holder.as_ref().unwrap().kind,
            Some(Lenient::Known(OwnerKind::Rpc))
        );
        assert_eq!(data.hold, Some(Lenient::Known(ControlHold::Explicit)));
        let since = data.since_ms.expect("no since_ms");
        assert!(
            (before_attach..=after_refusals).contains(&since),
            "{before_attach} <= {since} <= {after_refusals}"
        );
    }
    assert!(bounded(held.release_control()).await.unwrap().released);
    assert!(bounded(blocked.halt(None)).await.unwrap().ok);
    assert_eq!(
        no_controller(blocked.release_control()).await,
        RpcErrorData {
            code: Some("no_controller".into()),
            action: Some(opi_protocol::ErrorAction::AcquireControl.into()),
            origin: Some(opi_protocol::ErrorOrigin::Hub.into()),
            target_state_uncertain: Some(false),
            ..RpcErrorData::default()
        }
    );
    alpha.close().await;
    beta.close().await;
}

// Write in free session holds it for that one command
#[tokio::test]
async fn a_write_in_a_free_session_holds_it_for_that_one_command() {
    let hub = hub_with(
        WorkerProgram::scripted(scripted_worker(), &["slow-write"]),
        CommandDeadlines::FROZEN,
    )
    .await;
    let owner = client_named(&hub, Some("cli-0")).await;
    let writer = client_named(&hub, Some("writer")).await;
    let other = client_named(&hub, Some("other")).await;
    let watcher = client_named(&hub, Some("watcher")).await;
    let (held, _) = bounded(owner.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
        .await
        .unwrap();
    let id = held.id();
    assert!(bounded(held.release_control()).await.unwrap().released);
    let (_, mut seen) = bounded(watcher.subscribe()).await.unwrap();
    let writing = writer.session(id);
    let blocked = other.session(id);
    let before_write = unix_time_ms();
    let write = bounded(writing.write_memory(RAM, vec![7; 4], None));
    let others = async {
        next_where(&mut seen, issued).await;
        let refusals = [
            no_controller_at_once(blocked.write_memory(RAM, vec![1; 4], None)).await,
            no_controller_at_once(blocked.acquire_control()).await,
            no_controller_at_once(blocked.release_control()).await,
        ];
        (refusals, unix_time_ms())
    };
    let (written, (refusals, after_refusals)) = tokio::join!(write, others);
    assert!(written.unwrap().ok);
    for data in refusals {
        assert_eq!(data.code.as_deref(), Some("no_controller"), "{data:?}");
        assert_eq!(data.hold, Some(Lenient::Known(ControlHold::OneShot)));
        let holder = data.holder.as_ref().expect("no holder");
        assert_eq!(holder.client_id.as_deref(), Some("writer"), "{data:?}");
        let since = data.since_ms.expect("no since_ms");
        assert!(
            (before_write..=after_refusals).contains(&since),
            "{before_write} <= {since} <= {after_refusals}"
        );
    }
    let taken = bounded(blocked.acquire_control()).await.unwrap();
    assert_eq!(taken.client_id.as_deref(), Some("other"));
    for client in [owner, writer, other, watcher] {
        client.close().await;
    }
}

// Busy session refuses a non-controller change at once, its read waits
#[tokio::test]
async fn a_busy_session_refuses_at_once_and_works_after() {
    let hub = hub_with(
        WorkerProgram::scripted(scripted_worker(), &["slow-write"]),
        CommandDeadlines::FROZEN,
    )
    .await;
    let holder = client_named(&hub, Some("cli-0")).await;
    let other = client_named(&hub, Some("cli-1")).await;
    let watcher = client_named(&hub, Some("watcher")).await;
    let (held, _) = bounded(holder.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
        .await
        .unwrap();
    let id = held.id();
    let (_, mut seen) = bounded(watcher.subscribe()).await.unwrap();
    let blocked = other.session(id);
    let write = bounded(held.write_memory(RAM, vec![7; 4], None));
    let others = async {
        next_where(&mut seen, issued).await;
        refused(
            blocked.write_memory(RAM, vec![9; 4], None),
            ErrorCode::NoController,
        )
        .await;
        refused(blocked.acquire_control(), ErrorCode::NoController).await;
        let read = bounded(blocked.read_memory(RAM, 4, None)).await.unwrap();
        assert_eq!(read.data, vec![7; 4]);
        let sent = Instant::now();
        let halted = bounded(held.halt(None)).await;
        (halted, sent, Instant::now())
    };
    let (written, (halted, halt_sent, halt_answered)) = tokio::join!(write, others);
    let (written, halted) = (written.unwrap(), halted.unwrap());
    assert!(written.ok && halted.ok);
    // Check halt issued after write (ids in issue order)
    assert!(
        halted.operation_id > written.operation_id,
        "{written:?} {halted:?}"
    );
    let deadlines = CommandDeadlines::FROZEN;
    let took = halt_answered - halt_sent;
    assert!(
        took < deadlines.memory + deadlines.core,
        "halt answered after {took:?}"
    );
    assert!(bounded(held.release_control()).await.unwrap().released);
    take_turn(&other, id, 2).await;
    for client in [holder, other, watcher] {
        client.close().await;
    }
}

// Clients close in mixed order, control stays free
#[tokio::test]
async fn clients_closing_in_mixed_order_leave_the_session_and_the_rest_working() {
    let hub = hub(WorkerProgram::scripted(scripted_worker(), &["success"])).await;
    let watcher = client_named(&hub, Some("watcher")).await;
    let (_, mut seen) = bounded(watcher.subscribe()).await.unwrap();
    let mut clients = Vec::new();
    for n in 0..CLIENTS {
        clients.push(Some(client_named(&hub, Some(&format!("cli-{n}"))).await));
    }
    let first = clients[0].as_ref().unwrap();
    let (session, _) = bounded(first.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
        .await
        .unwrap();
    let id = session.id();
    assert!(bounded(session.release_control()).await.unwrap().released);
    for (n, client) in clients.iter().enumerate() {
        take_turn(client.as_ref().unwrap(), id, u8::try_from(n).unwrap()).await;
    }

    // Close cli-2 holding control and cli-4 idle
    let leaving = clients[2].take().unwrap();
    let owner = bounded(leaving.session(id).acquire_control())
        .await
        .unwrap();
    leaving.close().await;
    next_where(&mut seen, |event| released_by(event, owner.connection_id)).await;
    assert_free(&watcher, id).await;
    clients[4].take().unwrap().close().await;

    clients.push(Some(client_named(&hub, Some("cli-5")).await));
    for (n, client) in clients.iter().enumerate() {
        if let Some(client) = client {
            take_turn(client, id, u8::try_from(n).unwrap()).await;
            assert_free(&watcher, id).await;
        }
    }
    assert_eq!(listed(&watcher).await, vec![id]);
    for client in clients.into_iter().flatten() {
        client.close().await;
    }
    watcher.close().await;
}

// Killed controller mid-flash frees control, flash cancelled
#[tokio::test]
async fn a_client_killed_mid_flash_leaves_control_free_and_the_flash_cancelled() {
    // Release file never created (worker holds flash for 2 s)
    let release_dir = tempfile::tempdir().unwrap();
    let release = release_dir.path().join("release");
    let hub = hub_with(
        WorkerProgram::scripted(
            scripted_worker(),
            &[
                "hold-before-safe-point",
                "--release",
                release.to_str().unwrap(),
            ],
        ),
        CommandDeadlines::FROZEN,
    )
    .await;
    let watcher = client_named(&hub, Some("watcher")).await;
    let other = client_named(&hub, Some("cli-1")).await;
    let mut killed = RawClient::connect(&hub).await;
    let attached = killed
        .call::<SessionAttach>(attach_params("cli-0", true, true))
        .await;
    let id = attached.status.session_id;
    let killed_connection = attached
        .status
        .controller
        .expect("a controller")
        .connection_id;
    let (_, mut seen) = bounded(watcher.subscribe()).await.unwrap();
    killed.send::<FlashProgram>(program_params(id, 0xAA)).await;
    let Event::Operation(flash) = next_where(&mut seen, issued).await else {
        unreachable!()
    };

    let dropped = Instant::now();
    drop(killed);
    next_where(&mut seen, |event| released_by(event, killed_connection)).await;
    let freed = dropped.elapsed();
    assert!(freed < CRASH_BOUND, "control freed after {freed:?}");
    bounded(other.session(id).acquire_control()).await.unwrap();
    let Event::Operation(ended) = next_where(&mut seen, |event| {
        matches!(event, Event::Operation(params)
            if params.operation.operation_id == flash.operation.operation_id
                && params.phase != OperationPhase::Issued)
    })
    .await
    else {
        unreachable!()
    };
    assert_eq!(ended.phase, OperationPhase::Cancelled, "{ended:?}");
    assert!(
        bounded(other.session(id).write_memory(RAM, vec![3; 4], None))
            .await
            .unwrap()
            .ok
    );
    other.close().await;
    watcher.close().await;
}

// Seeded open, turn, read, close and kill steps keep control free
#[tokio::test]
async fn clients_coming_and_going_in_a_seeded_order_keep_the_session_whole() {
    let hub = hub(WorkerProgram::scripted(scripted_worker(), &["success"])).await;
    let watcher = client_named(&hub, Some("watcher")).await;
    let (_, mut seen) = bounded(watcher.subscribe()).await.unwrap();
    let (session, _) =
        bounded(watcher.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let id = session.id();
    assert!(bounded(session.release_control()).await.unwrap().released);
    let mut slots: Vec<Option<Client>> = (0..CLIENTS).map(|_| None).collect();
    let mut state: u64 = 0x5EED_0171_802F;
    // Steps run per kind (open, turn, read, close, killed)
    let mut done = [0_u32; 5];
    for step in 0..MIXED_STEPS {
        // Fixed LCG (Knuth MMIX constants) so a red run repeats
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let slot = usize::try_from((state >> 33) % CLIENTS as u64).unwrap();
        let action = (state >> 41) % 5;
        let tag = u8::try_from(step).unwrap();
        match (action, slots[slot].take()) {
            (_, None) => {
                slots[slot] = Some(client_named(&hub, Some(&format!("cli-{slot}"))).await);
                done[0] += 1;
            }
            (0 | 1, Some(client)) => {
                take_turn(&client, id, tag).await;
                slots[slot] = Some(client);
                done[1] += 1;
            }
            (2, Some(client)) => {
                bounded(client.session(id).read_memory(RAM, 4, None))
                    .await
                    .unwrap();
                slots[slot] = Some(client);
                done[2] += 1;
            }
            (3, Some(client)) => {
                client.close().await;
                done[3] += 1;
            }
            (_, Some(client)) => {
                // Replace slot with CLI killed holding control, write sent
                client.close().await;
                let mut killed = RawClient::connect(&hub).await;
                let owner = killed
                    .call::<SessionAcquireControl>(SessionParams {
                        session_id: id,
                        client_id: Some(format!("cli-{slot}")),
                    })
                    .await;
                killed
                    .send::<DebugWriteMemory>(DebugWriteMemoryParams {
                        session_id: id,
                        client_id: Some(format!("cli-{slot}")),
                        address: RAM,
                        data: vec![tag; 4],
                        access_width: None,
                    })
                    .await;
                // Write starts while killed CLI holds control
                let Event::Operation(write) = next_where(&mut seen, |event| {
                    matches!(event, Event::Operation(params)
                    if params.phase == OperationPhase::Issued
                        && params.origin.as_ref().is_some_and(|origin| {
                            origin.connection_id == owner.connection_id
                        }))
                })
                .await
                else {
                    unreachable!()
                };
                drop(killed);
                // Release and write end come in either order
                let (mut released, mut ended) = (false, false);
                while !(released && ended) {
                    let event = bounded(seen.next()).await.expect("the stream ended");
                    released |= released_by(&event, owner.connection_id);
                    ended |= matches!(&event, Event::Operation(params)
                        if params.operation.operation_id == write.operation.operation_id
                            && params.phase != OperationPhase::Issued);
                }
                done[4] += 1;
            }
        }
        assert_free(&watcher, id).await;
    }
    assert!(done.iter().all(|&n| n > 0), "{done:?}");
    for client in slots.into_iter().flatten() {
        client.close().await;
    }
    watcher.close().await;
}

// Check call with events refused before send (no connection id)
async fn knows_no_connection(session: opi_client::Session<'_>) {
    let result = bounded(session.call_with_events(async |s| s.status().await, |_| {})).await;
    match result {
        Err(ClientError::Transport(cause)) => {
            assert!(
                cause.to_string().contains("knows no connection id"),
                "{cause}"
            );
        }
        other => panic!("{other:?}"),
    }
}

// Watchers share one session and learn no connection id
#[tokio::test]
async fn clients_that_watch_share_one_session_and_learn_no_connection() {
    let hub = hub(WorkerProgram::scripted(scripted_worker(), &["success"])).await;
    let first = client_named(&hub, Some("watch-a")).await;
    let second = client_named(&hub, Some("watch-b")).await;
    let (watching, attached) = bounded(first.attach_to_watch(SCRIPTED_PROBE, None, None, None))
        .await
        .unwrap();
    let (joining, joined) = bounded(second.attach_to_watch(SCRIPTED_PROBE, None, None, None))
        .await
        .unwrap();
    let id = watching.id();
    assert_eq!(joining.id(), id);
    assert_eq!(attached.status.session_id, id);
    assert_eq!(joined.status.session_id, id);
    assert_eq!(joined.operation_id, attached.operation_id);
    let status = bounded(watching.status()).await.unwrap();
    assert_eq!(status.controller, None);
    assert_eq!(status.observers, Some(2));
    knows_no_connection(watching).await;
    knows_no_connection(joining).await;

    let holder = client_named(&hub, Some("holder")).await;
    let owner = bounded(holder.session(id).acquire_control()).await.unwrap();
    let late = client_named(&hub, Some("watch-c")).await;
    let (beside, reply) = bounded(late.attach_to_watch(SCRIPTED_PROBE, None, None, None))
        .await
        .unwrap();
    assert_eq!(beside.id(), id);
    let controller = reply.status.controller.expect("the holder");
    assert_eq!(controller.connection_id, owner.connection_id);
    assert_eq!(controller.client_id.as_deref(), Some("holder"));
    knows_no_connection(beside).await;
    for client in [first, second, holder, late] {
        client.close().await;
    }
}

// Connect GDB, send first packet, read one reply (keep stream)
async fn gdb_enters(address: String) -> (std::net::TcpStream, String) {
    use std::io::{Read, Write};
    tokio::task::spawn_blocking(move || {
        let mut gdb = std::net::TcpStream::connect(&address).unwrap();
        gdb.set_read_timeout(Some(CASE_BOUND)).unwrap();
        let body = "qSupported:multiprocess+;swbreak+";
        let sum = body.bytes().fold(0u8, u8::wrapping_add);
        gdb.write_all(format!("${body}#{sum:02x}").as_bytes())
            .unwrap();
        let mut answer = Vec::new();
        let mut chunk = [0u8; 1024];
        while answer
            .iter()
            .position(|byte| *byte == b'#')
            .is_none_or(|hash| answer.len() < hash + 3)
        {
            let read = gdb.read(&mut chunk).expect("no GDB answer in time");
            assert_ne!(read, 0, "the GDB door closed instead of answering");
            answer.extend_from_slice(&chunk[..read]);
        }
        (gdb, String::from_utf8(answer).unwrap())
    })
    .await
    .unwrap()
}

// GDB info gives door address and labels next GDB to enter
#[tokio::test]
async fn gdb_info_gives_the_door_and_names_the_next_gdb() {
    for label in [Some("x"), None] {
        let hub = hub(WorkerProgram::scripted(scripted_worker(), &["success"])).await;
        let client = client_named(&hub, Some("watch")).await;
        let (session, _) = bounded(client.attach_to_watch(SCRIPTED_PROBE, None, None, None))
            .await
            .unwrap();
        let info = bounded(session.gdb_info(label)).await.unwrap();
        assert!(info.enabled, "{label:?}");
        let address = bounded(session.status())
            .await
            .unwrap()
            .gdb_address
            .expect("an open door");
        assert_eq!(info.connection_string.as_deref(), Some(address.as_str()));
        let (_gdb, answer) = gdb_enters(address).await;
        assert!(answer.starts_with("+$"), "{answer}");
        assert!(!answer.starts_with("+$E."), "{answer}");
        let controller = bounded(session.status())
            .await
            .unwrap()
            .controller
            .expect("the GDB holds");
        assert_eq!(controller.client_id.as_deref(), label, "{controller:?}");
        assert_eq!(controller.kind, Some(Lenient::Known(OwnerKind::Gdb)));
        client.close().await;
    }
}

// Shutdown test child env (opi-hub directory, set only in child)
const SHUTDOWN_CHILD: &str = "OPI_CLIENT_TEST_SHUTDOWN_DIR";
const SHUTDOWN_TEST: &str = "a_hub_stop_from_the_client_stops_the_hub_process_cleanly";

/// Stop line written to opi-hub log
const STOPPED_LINE: &str = "opi-hub: stopped";

/// Shutdown rounds (checks reply then close, not order)
///
/// Order is checked in opi-hub src/rpc/tests.rs (dispatch shutdown)
const SHUTDOWN_ROUNDS: usize = 3;

// opi-hub half (as main, scripted worker, waits for shutdown call)
async fn run_shutdown_child(dir: &Path) {
    let run_dir = dir.join("run");
    install_hub_log(HubLog::open(&dir.join("log")).unwrap());
    let mut guard = InstanceGuard::acquire(&run_dir).unwrap();
    let command_log = dir.join("worker.log");
    let (_access, task) = hub_in(
        WorkerProgram::scripted(
            scripted_worker(),
            &["success", "--command-log", command_log.to_str().unwrap()],
        ),
        &run_dir,
    )
    .await;
    guard
        .publish(&DiscoveryRecord {
            pid: std::process::id(),
            endpoint: format!("wss://{}", task.local_addr()),
            api_version: RPC_API_VERSION.to_owned(),
            started_at_ms: 0,
        })
        .unwrap();
    tokio::time::timeout(CASE_BOUND, task.stop_requested())
        .await
        .expect("no hub.stop came");
    task.shutdown().await;
    log_to_file(STOPPED_LINE);
    drop(guard);
}

// opi-hub shutdown from client stops opi-hub process cleanly
#[tokio::test]
async fn a_hub_stop_from_the_client_stops_the_hub_process_cleanly() {
    if let Some(dir) = std::env::var_os(SHUTDOWN_CHILD) {
        run_shutdown_child(Path::new(&dir)).await;
        return;
    }
    scripted_worker();
    let dir = tempfile::tempdir().unwrap();
    let run_dir = dir.path().join("run");
    let child =
        opi_spawn::rerun_test(SHUTDOWN_TEST, &[(SHUTDOWN_CHILD, dir.path().as_os_str())]).unwrap();
    let started = Instant::now();
    let client = loop {
        match connect_discovered_pinned(&run_dir, Options::default()).await {
            Ok(client) => break client,
            Err(error) => assert!(
                started.elapsed() < CASE_BOUND,
                "the child opi-hub never published: {error}"
            ),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let (_session, _) = bounded(client.attach(SCRIPTED_PROBE, None, None, true, None))
        .await
        .unwrap();

    let reply = bounded(client.call::<HubStop>(HubStopParams::default())).await;
    assert_eq!(
        reply.unwrap(),
        HubStopResult {
            sessions: 1,
            cutting: None
        }
    );

    let output = bounded(tokio::task::spawn_blocking(move || {
        child.wait_with_output()
    }))
    .await
    .unwrap()
    .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(!run_dir.join(DISCOVERY_FILE).exists());
    assert!(!run_dir.join("hub.lock").exists());
    let log = std::fs::read_to_string(dir.path().join("log").join("hub.log")).unwrap();
    assert!(
        log.lines().any(|line| line.ends_with(STOPPED_LINE)),
        "{log}"
    );
    let commands = std::fs::read_to_string(dir.path().join("worker.log")).unwrap();
    assert_eq!(commands.lines().last(), Some("shutdown"), "{commands}");
    client.close().await;
}

// Lock test child env (opi-hub run directory, set only in child)
const LOCK_HOLDER_CHILD: &str = "OPI_CLIENT_TEST_LOCK_HOLDER_DIR";
const LOCK_HOLDER_TEST: &str = "a_real_hub_holds_its_lock_until_killed_then_it_is_reclaimed";

/// Lock reclaim wait after kill (Windows frees locks late)
const RECLAIM_BOUND: Duration = Duration::from_secs(5);

// opi-hub half (take lock, serve, publish, run until killed)
async fn run_lock_holder_child(run_dir: &Path) {
    let mut guard = InstanceGuard::acquire(run_dir).unwrap();
    let program = WorkerProgram::scripted(scripted_worker(), &["success"]);
    let (_access, task) = hub_in(program, run_dir).await;
    guard
        .publish(&DiscoveryRecord {
            pid: std::process::id(),
            endpoint: format!("wss://{}", task.local_addr()),
            api_version: RPC_API_VERSION.to_owned(),
            started_at_ms: 0,
        })
        .unwrap();
    tokio::time::sleep(CASE_BOUND).await;
    task.shutdown().await;
    drop(guard);
}

// opi-hub holds lock while alive, lock reclaimed once killed
#[tokio::test]
async fn a_real_hub_holds_its_lock_until_killed_then_it_is_reclaimed() {
    if let Some(dir) = std::env::var_os(LOCK_HOLDER_CHILD) {
        opi_spawn::exit_at_stdin_end();
        run_lock_holder_child(Path::new(&dir)).await;
        return;
    }
    scripted_worker();
    let dir = tempfile::tempdir().unwrap();
    let run_dir = dir.path().join("run");
    let mut child = opi_spawn::rerun_test(
        LOCK_HOLDER_TEST,
        &[(LOCK_HOLDER_CHILD, run_dir.as_os_str())],
    )
    .unwrap();
    let started = Instant::now();
    let endpoint = loop {
        if let Ok(record) = read_discovery(&run_dir) {
            break record.endpoint;
        }
        assert!(
            started.elapsed() < CASE_BOUND,
            "the child opi-hub never published"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    let refused = InstanceGuard::acquire(&run_dir).unwrap_err();
    assert!(
        matches!(&refused, LifecycleError::AlreadyRunning(found) if *found == endpoint),
        "{refused:?}"
    );

    // Record a port that takes TCP and never answers, held until checked
    // so no test takes it (only the OS lock shows child alive)
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_endpoint = format!("wss://{}", listener.local_addr().unwrap());
    std::fs::write(
        run_dir.join(DISCOVERY_FILE),
        serde_json::to_vec(&DiscoveryRecord {
            pid: child.id(),
            endpoint: dead_endpoint,
            api_version: RPC_API_VERSION.to_owned(),
            started_at_ms: 0,
        })
        .unwrap(),
    )
    .unwrap();
    let refused = InstanceGuard::acquire(&run_dir).unwrap_err();
    assert!(
        matches!(refused, LifecycleError::NotAnswering { pid: Some(pid) } if pid == child.id()),
        "{refused:?}"
    );
    drop(listener);

    child.kill().unwrap();
    child.wait().unwrap();
    let killed = Instant::now();
    let guard = loop {
        match InstanceGuard::acquire(&run_dir) {
            Ok(guard) => break guard,
            Err(error) => assert!(
                killed.elapsed() < RECLAIM_BOUND,
                "the killed opi-hub's lock was not taken over: {error}"
            ),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(!run_dir.join(DISCOVERY_FILE).exists());
    drop(guard);
}

// opi-hub shutdown reply comes before stop closes connection
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hub_stop_answers_before_the_stop_in_every_round() {
    for round in 0..SHUTDOWN_ROUNDS {
        let task = hub(WorkerProgram::production().unwrap()).await;
        let endpoint = format!("wss://{}", task.local_addr());
        let run_dir = task.test_run_dir().unwrap().to_path_buf();
        let stopper = tokio::spawn(async move {
            task.stop_requested().await;
            task.shutdown().await;
        });
        let client = Box::pin(bounded(connect_pinned(
            &endpoint,
            &run_dir,
            Options::default(),
        )))
        .await
        .unwrap();
        let reply = bounded(client.call::<HubStop>(HubStopParams::default())).await;
        assert!(
            matches!(
                reply,
                Ok(HubStopResult {
                    sessions: 0,
                    cutting: None
                })
            ),
            "round {round}: {reply:?}"
        );
        bounded(stopper).await.unwrap();
        client.close().await;
    }
}

// Lost Command Recovery

/// Worker starts per attach (the session worker)
const ATTACH_STARTS: usize = 1;

/// Command log poll period (same as worker hold poll)
const LOG_POLL: Duration = Duration::from_millis(10);

fn logged(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn hellos(log: &Path) -> usize {
    logged(log).iter().filter(|line| *line == "hello").count()
}

/// Worker starts per lost command recovery (restart, rebuild, kill)
const RECOVERY_STARTS: usize = 3;

// Bounds on these deadlines, start bound set by the caller
fn recovery_bounds(deadlines: CommandDeadlines) -> opi_protocol::HubBounds {
    opi_protocol::HubBounds {
        deadlines,
        worker_start: Duration::ZERO,
        // opi-spawn kill bound (opi-hub has no input for it)
        worker_kill: opi_protocol::WORKER_KILL_BOUND,
        clock: opi_protocol::TransferClock::NONE,
    }
}

// opi-hub that restarts its worker once in the start bound, plus client
async fn recovery_hub(
    program: WorkerProgram,
    bounds: opi_protocol::HubBounds,
) -> (HubServerTask, Client) {
    let hub = spawn_test_hub(SupervisorConfig {
        startup_timeout: bounds.worker_start,
        max_restarts: 1,
        ..hub_config(program, bounds.deadlines)
    })
    .await
    .unwrap();
    let mut options = Options::default();
    options.bounds = bounds;
    let client = client_at(&hub, options).await;
    (hub, client)
}

// opi-hub answers lost core command before client gives up
#[tokio::test]
async fn the_hub_answers_a_lost_core_command_before_the_client_gives_up() {
    let mut bounds = recovery_bounds(CommandDeadlines::uniform(HUB_DEADLINE));
    // Start bound four times margin slack (hold is half)
    let slack = bounds
        .call_margin()
        .checked_sub(bounds.deadlines.memory)
        .unwrap();
    bounds.worker_start = 4 * slack;
    let hold = bounds.worker_start / 2;
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("commands.log");
    let release = dir.path().join("release");
    let held_start = (ATTACH_STARTS + 1).to_string();
    let program = WorkerProgram::scripted(
        scripted_worker(),
        &[
            "timeout-on-step-reattach-block",
            "--command-log",
            log.to_str().unwrap(),
            "--hold-hello",
            release.to_str().unwrap(),
            "--hold-hello-start",
            &held_start,
        ],
    );
    let (_hub, client) = recovery_hub(program, bounds).await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, false, None))
            .await
            .unwrap();
    assert_eq!(hellos(&log), ATTACH_STARTS, "{:?}", logged(&log));

    let let_go = async {
        while hellos(&log) < ATTACH_STARTS + 1 {
            tokio::time::sleep(LOG_POLL).await;
        }
        tokio::time::sleep(hold).await;
        std::fs::write(&release, b"").unwrap();
    };
    let sent = Instant::now();
    let (stepped, ()) = tokio::join!(bounded(session.step()), bounded(let_go));
    let answered = sent.elapsed();
    let error = stepped.expect_err("the step was answered");
    assert_eq!(code_of(&error), ErrorCode::OperationTimeout, "{error}");
    let without_recovery = bounds.deadlines.core + bounds.call_margin();
    assert!(
        answered > without_recovery,
        "answered after {answered:?}, before a bound without the recovery ({without_recovery:?})"
    );
    bounded(client.call::<HubStatus>(())).await.unwrap();

    // Check rebuild ran (attach after held start)
    let commands = logged(&log);
    assert_eq!(
        hellos(&log),
        ATTACH_STARTS + RECOVERY_STARTS,
        "{commands:?}"
    );
    let held_at = commands
        .iter()
        .enumerate()
        .filter(|(_, line)| *line == "hello")
        .nth(ATTACH_STARTS)
        .unwrap()
        .0;
    assert!(
        commands[held_at..].iter().any(|line| line == "attach"),
        "the replacement never reached its attach: {commands:?}"
    );
    client.close().await;
}

/// Lost command class deadlines, memory longest so also release bound
const SCALED: CommandDeadlines = CommandDeadlines {
    core: Duration::from_secs(1),
    attach: Duration::from_millis(1500),
    memory: Duration::from_secs(5),
    short: Duration::from_millis(500),
    flash_idle: Some(Duration::from_secs(1)),
};

/// Worker starts per succeeding rebuild, held restart and rebuild worker
const REBUILT_STARTS: usize = 2;

/// Worker starts per lost detach (restart, then shutdown, no rebuild)
const RELEASE_STARTS: usize = 1;

/// The one held start (the restart after the attach worker)
const HELD_START: usize = ATTACH_STARTS + 1;

// opi-hub on the scaled deadlines, its restart held past the call margin
struct LostCommand {
    _hub: HubServerTask,
    client: Client,
    bounds: opi_protocol::HubBounds,
    // Advertised limit of the timed method (raw negotiate)
    limit: Duration,
    _dir: tempfile::TempDir,
    log: std::path::PathBuf,
}

impl LostCommand {
    async fn start(scenario: &str, method: &str) -> Self {
        let mut bounds = recovery_bounds(SCALED);
        // Hold one second past the margin, start bound twice the hold
        let hold = bounds.call_margin() + Duration::from_secs(1);
        bounds.worker_start = 2 * hold;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("commands.log");
        let hold_ms = hold.as_millis().to_string();
        let start_number = HELD_START.to_string();
        let program = WorkerProgram::scripted(
            scripted_worker(),
            &[
                scenario,
                "--command-log",
                log.to_str().unwrap(),
                "--hello-delay-ms",
                &hold_ms,
                "--hello-delay-starts",
                &start_number,
            ],
        );
        let (hub, client) = recovery_hub(program, bounds).await;
        let limit = advertised_limit(&hub, method).await;
        Self {
            _hub: hub,
            client,
            bounds,
            limit,
            _dir: dir,
            log,
        }
    }

    async fn attach(&self) -> Session<'_> {
        let (session, _) =
            bounded(
                self.client
                    .attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, false, None),
            )
            .await
            .unwrap();
        assert_eq!(hellos(&self.log), ATTACH_STARTS, "{:?}", logged(&self.log));
        session
    }

    // Answer after class plus margin (recovery ran), inside the limit
    async fn timed<T>(&self, class: Duration, call: impl std::future::Future<Output = T>) -> T {
        let sent = Instant::now();
        let answer = bounded(call).await;
        let answered = sent.elapsed();
        let without_recovery = class + self.bounds.call_margin();
        assert!(
            answered > without_recovery,
            "answered after {answered:?}, before a bound without the recovery \
             ({without_recovery:?}): {:?}",
            logged(&self.log)
        );
        assert!(
            answered < self.limit,
            "answered after {answered:?}, past the advertised {:?}",
            self.limit
        );
        answer
    }

    // opi-hub still answers, worker starts as the recovery path makes them
    async fn close(self, starts: usize) {
        bounded(self.client.call::<HubStatus>(())).await.unwrap();
        assert_eq!(
            hellos(&self.log),
            ATTACH_STARTS + starts,
            "{:?}",
            logged(&self.log)
        );
        self.client.close().await;
    }
}

// Advertised hub time of a method (flash: limit at the idle override)
async fn advertised_limit(hub: &HubServerTask, method: &str) -> Duration {
    let mut raw = RawClient {
        socket: dial_task(hub).await.unwrap(),
        next_id: 0,
    };
    let id = raw
        .send::<HubNegotiate>(HubNegotiateParams {
            client_api_version: RPC_API_VERSION.to_owned(),
        })
        .await;
    let reply = raw.reply(id).await;
    let entry = reply["result"]["budgets"]["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["method"] == method)
        .unwrap_or_else(|| panic!("no {method} budget: {reply}"))
        .clone();
    let budget: MethodBudget = serde_json::from_value(entry).unwrap();
    budget
        .flash_limit(None)
        .or(budget.budget_ms.map(Duration::from_millis))
        .unwrap_or_else(|| panic!("{method} is unbounded"))
}

// Lost core read answered after its recovery, inside its budget
#[tokio::test]
async fn a_lost_core_read_is_answered_after_its_recovery_within_its_budget() {
    let case = LostCommand::start("timeout-on-read-register", "debug.read_register").await;
    let session = case.attach().await;
    bounded(session.read_register("R0")).await.unwrap();
    let read = case.timed(SCALED.core, session.read_register("R0")).await;
    let error = read.expect_err("the lost read was answered");
    assert_eq!(code_of(&error), ErrorCode::OperationTimeout, "{error}");
    case.close(REBUILT_STARTS).await;
}

// Lost memory read answered after its recovery, inside its budget
#[tokio::test]
async fn a_lost_memory_read_is_answered_after_its_recovery_within_its_budget() {
    let case = LostCommand::start("timeout-on-read", "debug.read_memory").await;
    let session = case.attach().await;
    let read = case
        .timed(SCALED.memory, session.read_memory(RAM, 4, None))
        .await;
    let error = read.expect_err("the lost read was answered");
    assert_eq!(code_of(&error), ErrorCode::OperationTimeout, "{error}");
    case.close(REBUILT_STARTS).await;
}

// Lost detach released after the release bound and its restart
#[tokio::test]
async fn a_lost_detach_is_released_after_its_restart_within_its_budget() {
    let case = LostCommand::start("timeout-on-detach", "session.detach").await;
    let session = case.attach().await;
    let detached = case
        .timed(SCALED.release_bound(), session.detach())
        .await
        .unwrap();
    let detached = serde_json::to_value(detached).unwrap();
    assert_eq!(detached["outcome"], "released_unknown", "{detached}");
    assert_eq!(detached["reason"], "operation_timeout", "{detached}");
    case.close(RELEASE_STARTS).await;
}

// Lost status answered after recovery, the next one at once
#[tokio::test]
async fn a_lost_status_is_answered_after_its_recovery_and_the_next_one_at_once() {
    let case = LostCommand::start("timeout-on-later-status", "session.status").await;
    let session = case.attach().await;
    case.timed(SCALED.short, session.status()).await.unwrap();
    // Recovery drops control, without it a status never reaches the worker
    bounded(session.acquire_control()).await.unwrap();
    let asked = commands(&case.log, "status");
    let sent = Instant::now();
    bounded(session.status()).await.unwrap();
    let answered = sent.elapsed();
    assert_eq!(
        commands(&case.log, "status"),
        asked + 1,
        "{:?}",
        logged(&case.log)
    );
    assert!(
        answered < SCALED.short,
        "the replacement's status took {answered:?}: {:?}",
        logged(&case.log)
    );
    case.close(REBUILT_STARTS).await;
}

// Lost flash program answered after its recovery, inside its flash limit
#[tokio::test]
async fn a_lost_flash_program_is_answered_after_its_recovery_within_its_flash_limit() {
    let case = LostCommand::start("timeout-on-flash", "flash.program").await;
    let session = case.attach().await;
    let flash_idle = SCALED.flash_idle.unwrap();
    let programmed = case
        .timed(
            flash_idle,
            session.program(ImageFormat::Raw, vec![0xde, 0xad], Some(FLASH), None),
        )
        .await;
    let error = programmed.expect_err("the lost program was answered");
    assert_eq!(code_of(&error), ErrorCode::OperationTimeout, "{error}");
    case.close(REBUILT_STARTS).await;
}

// Observer read during flash waits for it, reads, flash still ends
#[tokio::test]
async fn an_observer_read_during_another_connections_flash_waits_for_it() {
    let release_dir = tempfile::tempdir().unwrap();
    let release = release_dir.path().join("release");
    let hub = hub_with(
        WorkerProgram::scripted(
            scripted_worker(),
            &["hold-progress", "--release", release.to_str().unwrap()],
        ),
        CommandDeadlines::FROZEN,
    )
    .await;
    let holder = client_named(&hub, Some("cli-0")).await;
    let observer = client_named(&hub, Some("cli-1")).await;
    let watcher = client_named(&hub, Some("watcher")).await;
    let (held, _) = bounded(holder.attach(SCRIPTED_PROBE, Some(FLASH_TARGET), None, true, None))
        .await
        .unwrap();
    let reader = observer.session(held.id());
    let (_, mut seen) = bounded(watcher.subscribe()).await.unwrap();
    let flash = bounded(held.program(ImageFormat::Raw, vec![0xAA], Some(FLASH), None));
    let read_during = async {
        next_where(&mut seen, issued).await;
        let read = bounded(reader.read_memory(RAM, 4, None));
        tokio::pin!(read);
        // Not refused at once: still waiting while the flash is held
        assert!(
            tokio::time::timeout(REFUSAL_BOUND, &mut read)
                .await
                .is_err()
        );
        std::fs::write(&release, b"").unwrap();
        read.await
    };
    let (flashed, read) = tokio::join!(flash, read_during);
    assert!(flashed.is_ok(), "{flashed:?}");
    assert_eq!(read.unwrap().data.len(), 4);
    for client in [holder, observer, watcher] {
        client.close().await;
    }
}

// Public error code list holds all 26 codes once
#[test]
fn the_public_error_code_list_holds_all_26_codes() {
    let codes: std::collections::BTreeSet<i32> =
        ErrorCode::ALL.iter().map(|code| code.code()).collect();
    assert_eq!(codes.len(), 26);
    assert!(codes.contains(&ErrorCode::OperationTimeout.code()));
}

// Short opi-hub and client waits with no flash idle override
// The step alone sets flash idle, client no-step bound stays 6 s
fn stepped_bounds() -> opi_protocol::HubBounds {
    let short = Duration::from_millis(250);
    opi_protocol::HubBounds {
        deadlines: CommandDeadlines {
            core: short,
            attach: short,
            memory: short,
            short,
            flash_idle: None,
        },
        worker_start: Duration::from_millis(50),
        worker_kill: Duration::from_millis(50),
        clock: opi_protocol::TransferClock::NONE,
    }
}

// Client on a hub with these bounds, the scripted worker given args
async fn stepped_hub(bounds: opi_protocol::HubBounds, args: &[&str]) -> (HubServerTask, Client) {
    let hub = hub_with(
        WorkerProgram::scripted(scripted_worker(), args),
        bounds.deadlines,
    )
    .await;
    let mut options = Options::default();
    options.bounds = bounds;
    "agent-a".clone_into(&mut options.name);
    let client = client_at(&hub, options).await;
    (hub, client)
}

fn millis(duration: Duration) -> String {
    duration.as_millis().to_string()
}

// Never-answering flash: hub deadline_exceeded reaches the client
// after step plus margin, before the client bound
#[tokio::test]
async fn a_lost_flash_is_the_hubs_answer_before_the_clients_bound() {
    let bounds = stepped_bounds();
    let step = Duration::from_secs(1);
    let idle = bounds.deadlines.flash_idle_for(Some(step)).unwrap();
    let client_bound = bounds.flash_call_bound(Some(step)).limit;
    let step_ms = millis(step);
    let args = ["timeout-on-flash", "--flash-step-ms", &step_ms];
    let (_hub, client) = stepped_hub(bounds, &args).await;
    let (session, _) = bounded(client.attach(SCRIPTED_PROBE, Some(FLASH_TARGET), None, true, None))
        .await
        .unwrap();
    let started = Instant::now();
    let lost = bounded(session.program(
        ImageFormat::Raw,
        vec![0xde, 0xad, 0xbe, 0xef],
        Some(FLASH),
        None,
    ))
    .await
    .expect_err("a silent flash answered");
    let took = started.elapsed();
    assert_eq!(code_of(&lost), ErrorCode::OperationTimeout, "{lost}");
    let data = data_of(&lost);
    assert_eq!(data.code.as_deref(), Some("deadline_exceeded"), "{lost}");
    assert!(took >= idle, "answered after {took:?}, idle {idle:?}");
    assert!(
        took < client_bound,
        "answered after {took:?}, bound {client_bound:?}"
    );
    client.close().await;
}

// A session whose worker reports no step: program is refused
// capability_unavailable no_flash_step through the typed client
#[tokio::test]
async fn program_on_a_session_with_no_step_is_refused_no_flash_step() {
    let args = ["success", "--flash-step-ms", "none"];
    let (_hub, client) = stepped_hub(stepped_bounds(), &args).await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    assert_eq!(bounded(session.status()).await.unwrap().flash_step_ms, None);
    let refused = bounded(session.program(
        ImageFormat::Raw,
        vec![0xde, 0xad, 0xbe, 0xef],
        Some(FLASH),
        None,
    ))
    .await
    .expect_err("a flash with no step ran");
    assert_eq!(
        code_of(&refused),
        ErrorCode::CapabilityUnavailable,
        "{refused}"
    );
    let data = data_of(&refused);
    assert_eq!(data.code.as_deref(), Some("no_flash_step"), "{refused}");
    assert_eq!(data.target_state_uncertain, Some(false), "{refused}");
    client.close().await;
}

// Read held past the compiled read bound completes with its data
// Client waits the hub bound
#[tokio::test]
async fn a_read_held_past_the_compiled_bound_completes_inside_the_hubs() {
    let hub_wait = Duration::from_secs(10);
    let bounds = stepped_bounds();
    let compiled = bounds
        .call_bound(opi_protocol::Method::DebugReadMemory)
        .unwrap()
        .limit;
    let held = compiled + Duration::from_secs(1);
    // Premise: hold outlasts the compiled bound and fits the hub wait
    assert!(held + Duration::from_secs(1) < hub_wait);
    let release_dir = tempfile::tempdir().unwrap();
    let release = release_dir.path().join("release");
    let release_arg = release.to_str().unwrap().to_owned();
    let hub = hub_with(
        WorkerProgram::scripted(
            scripted_worker(),
            &["slow-read", "--hold-read", &release_arg],
        ),
        CommandDeadlines::uniform(hub_wait),
    )
    .await;
    let mut options = Options::default();
    options.bounds = bounds;
    "agent-a".clone_into(&mut options.name);
    let client = client_at(&hub, options).await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let started = Instant::now();
    let releasing = tokio::spawn(async move {
        tokio::time::sleep(held).await;
        std::fs::write(&release, b"go").unwrap();
    });
    let block = bounded(session.read_memory(RAM, 4, None)).await;
    let took = started.elapsed();
    releasing.abort();
    let block = block.unwrap_or_else(|error| panic!("{error} after {took:?}"));
    assert_eq!((block.address, block.data.len()), (RAM, 4));
    assert!(took >= held, "{took:?}");
    assert!(took < CASE_BOUND, "{took:?}");
    client.close().await;
}

/// Probe clock the speed tests ask for in kHz
const ASKED_KHZ: u32 = 4000;

/// One past the largest kHz the hub takes (u32 max Hz over 1000)
const ONE_PAST_TOP_KHZ: u32 = 4_294_968;

// Params of the one attach request sent, which got its reply
fn the_one_attach(frames: &Mutex<Frames>) -> Value {
    let attaches = sent_methods(frames)
        .iter()
        .filter(|method| *method == "\"session.attach\"")
        .count();
    assert_eq!(attaches, 1, "attach requests sent");
    let frames = frames.lock().unwrap();
    let request = sent_request(&frames, "session.attach");
    assert!(received_reply(&frames, &request["id"]), "no attach reply");
    request["params"].clone()
}

// Speed sent, then the speed the attach and a later status read back
async fn speeds_seen(
    (session, attached): &(Session<'_>, SessionAttachResult),
    frames: &Mutex<Frames>,
) -> (Value, Option<u32>, Option<u32>) {
    let status = bounded(session.status()).await.unwrap();
    let sent = the_one_attach(frames)["speed_khz"].clone();
    (sent, attached.status.speed_khz, status.speed_khz)
}

// Attach with a speed sends it and the session holds it
#[tokio::test]
async fn an_attach_with_a_speed_sends_it_and_reads_it_back() {
    let (_hub, client, frames) = on_hub("success", "agent-a").await;
    let attach = bounded(client.attach(SCRIPTED_PROBE, None, None, false, Some(ASKED_KHZ)))
        .await
        .unwrap();
    let seen = speeds_seen(&attach, &frames).await;
    assert_eq!(seen, (ASKED_KHZ.into(), Some(ASKED_KHZ), Some(ASKED_KHZ)));
    client.close().await;
}

// Watch with a speed on a free probe sends it and the session holds it
#[tokio::test]
async fn a_watch_with_a_speed_on_a_free_probe_sends_it_and_reads_it_back() {
    let (_hub, client, frames) = on_hub("success", "agent-a").await;
    let watch = bounded(client.attach_to_watch(SCRIPTED_PROBE, None, None, Some(ASKED_KHZ)))
        .await
        .unwrap();
    let seen = speeds_seen(&watch, &frames).await;
    assert_eq!(seen, (ASKED_KHZ.into(), Some(ASKED_KHZ), Some(ASKED_KHZ)));
    client.close().await;
}

// Attach or watch with no speed sends no speed member and gets none
#[tokio::test]
async fn an_attach_or_watch_without_a_speed_sends_no_speed_member() {
    for watch in [false, true] {
        let (_hub, client, frames) = on_hub("success", "agent-a").await;
        let (_, attached) = if watch {
            bounded(client.attach_to_watch(SCRIPTED_PROBE, None, None, None)).await
        } else {
            bounded(client.attach(SCRIPTED_PROBE, None, None, false, None)).await
        }
        .unwrap();
        assert_eq!(attached.status.speed_khz, None, "watch {watch}");
        let params = the_one_attach(&frames);
        assert!(params.get("speed_khz").is_none(), "watch {watch}: {params}");
        client.close().await;
    }
}

// Speed out of range is refused as params and holds nothing
#[tokio::test]
async fn an_attach_with_a_speed_out_of_range_is_invalid_params_and_holds_nothing() {
    let (_hub, client, _) = on_hub("success", "agent-a").await;
    for speed in [0, ONE_PAST_TOP_KHZ] {
        let refused = bounded(client.attach(SCRIPTED_PROBE, None, None, false, Some(speed)))
            .await
            .expect_err("an out of range speed attached");
        assert_eq!(
            code_of(&refused),
            ErrorCode::InvalidParams,
            "{speed}: {refused}"
        );
        assert!(listed(&client).await.is_empty(), "{speed}");
    }
    client.close().await;
}

// Speed watch joining a held session is refused, session unchanged
#[tokio::test]
async fn a_watch_with_a_speed_joining_a_held_session_is_probe_in_session() {
    let (hub, holder, _) = on_hub("success", "agent-a").await;
    let (held, _) = bounded(holder.attach(SCRIPTED_PROBE, None, None, false, None))
        .await
        .unwrap();
    let before = bounded(held.status()).await.unwrap();
    let watcher = client_named(&hub, Some("agent-b")).await;
    let refused = bounded(watcher.attach_to_watch(SCRIPTED_PROBE, None, None, Some(ASKED_KHZ)))
        .await
        .expect_err("a watch with a speed joined");
    assert_eq!(code_of(&refused), ErrorCode::InvalidState, "{refused}");
    assert_eq!(
        data_of(&refused).code.as_deref(),
        Some(HubStateReason::ProbeInSession.as_str()),
        "{refused}"
    );
    assert_eq!(bounded(held.status()).await.unwrap(), before);
    for client in [holder, watcher] {
        client.close().await;
    }
}

// Start Deadline

/// Start window the real hub rows send (W)
const START_WITHIN: Duration = Duration::from_secs(2);

// Flash held at the scripted worker gate on a raw connection
// Plus the worker command log and the session
struct GatedFlash {
    hub: HubServerTask,
    raw: RawClient,
    session: SessionId,
    flash: i64,
    log: std::path::PathBuf,
    gate: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

// Program on a raw connection held before its safe point (logged)
async fn gated_flash() -> GatedFlash {
    let dir = tempfile::tempdir().unwrap();
    let (log, gate) = (dir.path().join("commands.log"), dir.path().join("gate"));
    std::fs::create_dir_all(&gate).unwrap();
    let hub = hub_with(
        WorkerProgram::scripted(
            scripted_worker(),
            &[
                "success",
                "--flash-gate",
                gate.to_str().unwrap(),
                "--command-log",
                log.to_str().unwrap(),
            ],
        ),
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut raw = RawClient::connect(&hub).await;
    let attached = raw
        .call::<SessionAttach>(attach_params("cli-0", true, true))
        .await;
    let session = attached.status.session_id;
    let flash = raw
        .send::<FlashProgram>(program_params(session, 0xAA))
        .await;
    poll_until(|| !held_at_gate(&gate).is_empty()).await;
    GatedFlash {
        hub,
        raw,
        session,
        flash,
        log,
        gate,
        _dir: dir,
    }
}

// Worker pids holding a flash at the gate
fn held_at_gate(gate: &Path) -> Vec<String> {
    std::fs::read_dir(gate)
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().into_string().unwrap();
            name.strip_suffix(".held").map(str::to_owned)
        })
        .collect()
}

// Let every held flash past its safe point and to its end
fn open_gate(gate: &Path) {
    for pid in held_at_gate(gate) {
        std::fs::write(gate.join(format!("{pid}.pass")), b"").unwrap();
        std::fs::write(gate.join(format!("{pid}.done")), b"").unwrap();
    }
}

// Command log lines naming this worker command
fn commands(log: &Path, command: &str) -> usize {
    logged(log).iter().filter(|line| *line == command).count()
}

fn assert_start_refused(reply: &Value) {
    assert_eq!(reply["error"]["code"], -32012, "{reply}");
    assert_eq!(
        reply["error"]["data"]["code"], "operation_in_flight",
        "{reply}"
    );
    assert_eq!(
        reply["error"]["data"]["target_state_uncertain"], false,
        "{reply}"
    );
}

fn within_ms(within: Duration) -> u64 {
    u64::try_from(within.as_millis()).unwrap()
}

// Program of one image byte at FLASH as client cli-0
fn program_params(session_id: SessionId, byte: u8) -> FlashProgramParams {
    FlashProgramParams {
        chip_erase: None,
        erase_token: None,
        session_id,
        client_id: Some("cli-0".to_owned()),
        format: ImageFormat::Raw,
        image: Some(vec![byte]),
        upload: None,
        base_address: Some(FLASH),
        verify: None,
        restore_unwritten: None,
        accept_failed_checks: None,
        preverify: None,
        disable_double_buffering: None,
        skip_sections: Vec::new(),
        reset: None,
    }
}

// Attach to the scripted probe, with FLASH_TARGET when it holds control
fn attach_params(client_id: &str, hold: bool, under_reset: bool) -> SessionAttachParams {
    SessionAttachParams {
        client_id: Some(client_id.to_owned()),
        probe: SCRIPTED_PROBE.to_owned(),
        target: hold.then(|| FLASH_TARGET.to_owned()),
        transport: None,
        hold,
        under_reset,
        speed_khz: None,
        semihosting: false,
    }
}

// Poll until done holds (bounded)
async fn poll_until(mut done: impl FnMut() -> bool) {
    bounded(async {
        while !done() {
            tokio::time::sleep(LOG_POLL).await;
        }
    })
    .await;
}

// Wait until the worker logged this command once
async fn wait_logged(log: &Path, command: &str) {
    poll_until(|| commands(log, command) > 0).await;
}

impl GatedFlash {
    // Request on the session queued behind the held flash
    async fn queue(&mut self, method: &str, start_within: Option<Duration>) -> i64 {
        let params = serde_json::json!({"session_id": self.session});
        self.raw
            .send_within(method, params, start_within.map(within_ms))
            .await
    }

    // Open the gate after this hold, then read the flash reply
    async fn release_after(&mut self, hold: Duration) {
        tokio::time::sleep(hold).await;
        open_gate(&self.gate);
        let flash = self.raw.reply(self.flash).await;
        assert!(flash["result"].is_object(), "{flash}");
    }

    // A reset without a start deadline, answered
    async fn reset_runs(&mut self) {
        let reset = self.queue("debug.reset", None).await;
        let reply = self.raw.reply(reset).await;
        assert!(reply["result"].is_object(), "{reply}");
    }
}

// Reset queued behind a flash past its start deadline is refused and
// never sent, a later reset runs
#[tokio::test]
async fn a_reset_queued_past_its_start_deadline_is_refused_and_never_sent() {
    let mut held = gated_flash().await;
    let reset = held.queue("debug.reset", Some(START_WITHIN)).await;
    held.release_after(START_WITHIN * 2).await;
    assert_start_refused(&held.raw.reply(reset).await);
    assert_eq!(commands(&held.log, "flash_program"), 1);
    assert_eq!(commands(&held.log, "reset"), 0, "{:?}", logged(&held.log));
    held.reset_runs().await;
    assert_eq!(commands(&held.log, "reset"), 1, "{:?}", logged(&held.log));
}

// Reset queued behind a flash that ends well inside its window runs
#[tokio::test]
async fn a_reset_released_before_its_start_deadline_runs() {
    let mut held = gated_flash().await;
    let reset = held.queue("debug.reset", Some(START_WITHIN)).await;
    held.release_after(START_WITHIN / 4).await;
    let reply = held.raw.reply(reset).await;
    assert!(reply["result"].is_object(), "{reply}");
    assert_eq!(commands(&held.log, "reset"), 1, "{:?}", logged(&held.log));
}

// A zero start deadline queued behind a held flash is refused and
// never sent
#[tokio::test]
async fn a_zero_start_deadline_is_refused_and_never_sent() {
    let mut held = gated_flash().await;
    let reset = held.queue("debug.reset", Some(Duration::ZERO)).await;
    held.release_after(Duration::ZERO).await;
    assert_start_refused(&held.raw.reply(reset).await);
    assert_eq!(commands(&held.log, "reset"), 0, "{:?}", logged(&held.log));
}

// A reset without the member, queued past W, still runs
#[tokio::test]
async fn a_reset_without_a_start_deadline_runs_late_as_before() {
    let mut held = gated_flash().await;
    let reset = held.queue("debug.reset", None).await;
    held.release_after(START_WITHIN * 2).await;
    let reply = held.raw.reply(reset).await;
    assert!(reply["result"].is_object(), "{reply}");
    assert_eq!(commands(&held.log, "reset"), 1, "{:?}", logged(&held.log));
}

// A program and a detach queued past their start deadline: both refused,
// neither sent, the session still attached (a reset then runs)
#[tokio::test]
async fn a_program_and_a_detach_queued_past_their_start_deadline_are_refused_and_never_sent() {
    let mut held = gated_flash().await;
    let params = serde_json::to_value(program_params(held.session, 0xBB)).unwrap();
    let program = held
        .raw
        .send_within("flash.program", params, Some(within_ms(START_WITHIN)))
        .await;
    let detach = held.queue("session.detach", Some(START_WITHIN)).await;
    held.release_after(START_WITHIN * 2).await;
    assert_start_refused(&held.raw.reply(program).await);
    assert_start_refused(&held.raw.reply(detach).await);
    assert_eq!(
        commands(&held.log, "flash_program"),
        1,
        "{:?}",
        logged(&held.log)
    );
    assert_eq!(commands(&held.log, "detach"), 0, "{:?}", logged(&held.log));
    held.reset_runs().await;
    assert_eq!(commands(&held.log, "reset"), 1, "{:?}", logged(&held.log));
}

// Busy Waits Behind the Held Flash

/// opi-hub busy wait cap per session (literal, the wire oracle)
const BUSY_WAITERS: usize = 16;

/// Time for the hub to take in a closed connection
const CLOSE_SETTLE: Duration = Duration::from_millis(250);

// Raw connection on the held flash session, without control
async fn observer_of(held: &GatedFlash, client_id: &str) -> RawClient {
    let mut raw = RawClient::connect(&held.hub).await;
    raw.call::<SessionAttach>(attach_params(client_id, false, false))
        .await;
    raw
}

fn read_params(session: SessionId) -> Value {
    serde_json::json!({"session_id": session, "address": RAM, "length": 4})
}

// Force control onto this connection (the held flash runs on)
async fn seize(raw: &mut RawClient, session: SessionId) {
    let params = serde_json::json!({
        "session_id": session,
        "approval": "interactive",
        "reason": "bench reset",
    });
    let forced = raw.send_within("session.force_control", params, None).await;
    let reply = raw.reply(forced).await;
    assert!(reply["result"].is_object(), "{reply}");
}

// A read from another connection, its start deadline ahead, waits for
// the held flash and runs once the flash ends, inside its window
#[tokio::test]
async fn a_read_waiting_behind_a_flash_runs_once_it_ends_inside_its_window() {
    let mut held = gated_flash().await;
    let mut reader = observer_of(&held, "cli-1").await;
    let reads = commands(&held.log, "read_memory");
    let sent = Instant::now();
    let read = reader
        .send_within(
            "debug.read_memory",
            read_params(held.session),
            Some(within_ms(START_WITHIN)),
        )
        .await;
    held.release_after(START_WITHIN / 4).await;
    let reply = reader.reply(read).await;
    let answered = sent.elapsed();
    assert!(reply["result"].is_object(), "{reply}");
    assert!(answered < START_WITHIN, "{answered:?}");
    assert_eq!(
        commands(&held.log, "read_memory"),
        reads + 1,
        "{:?}",
        logged(&held.log)
    );
}

// Read and seizer reset behind the flash past their start deadline
// both refused operation_in_flight while it runs, neither sent
#[tokio::test]
async fn waits_behind_a_flash_past_their_start_deadline_are_refused_while_it_runs() {
    let mut held = gated_flash().await;
    let mut reader = observer_of(&held, "cli-1").await;
    let mut seizer = observer_of(&held, "cli-2").await;
    seize(&mut seizer, held.session).await;
    let reads = commands(&held.log, "read_memory");
    let sent = Instant::now();
    let read = reader
        .send_within(
            "debug.read_memory",
            read_params(held.session),
            Some(within_ms(START_WITHIN)),
        )
        .await;
    let params = serde_json::json!({"session_id": held.session});
    let reset = seizer
        .send_within("debug.reset", params, Some(within_ms(START_WITHIN)))
        .await;
    for reply in [reader.reply(read).await, seizer.reply(reset).await] {
        let answered = sent.elapsed();
        assert_start_refused(&reply);
        assert!(answered >= START_WITHIN, "{answered:?}");
    }
    assert!(
        !held_at_gate(&held.gate).is_empty(),
        "the flash ended first"
    );
    held.release_after(Duration::ZERO).await;
    assert_eq!(
        commands(&held.log, "read_memory"),
        reads,
        "{:?}",
        logged(&held.log)
    );
    assert_eq!(commands(&held.log, "reset"), 0, "{:?}", logged(&held.log));
}

// Waiting reset seized from: no_controller while the flash runs
// Never sent, the new holder reset runs after the flash
#[tokio::test]
async fn a_waiting_reset_whose_control_is_seized_is_refused_no_controller() {
    let mut held = gated_flash().await;
    let mut first = observer_of(&held, "cli-1").await;
    let mut second = observer_of(&held, "cli-2").await;
    seize(&mut first, held.session).await;
    let params = serde_json::json!({"session_id": held.session});
    let sent = Instant::now();
    let reset = first
        .send_within("debug.reset", params.clone(), Some(within_ms(START_WITHIN)))
        .await;
    tokio::time::sleep(START_WITHIN / 4).await;
    seize(&mut second, held.session).await;
    let reply = first.reply(reset).await;
    let answered = sent.elapsed();
    assert_eq!(reply["error"]["code"], -32011, "{reply}");
    assert_eq!(reply["error"]["data"]["code"], "no_controller", "{reply}");
    assert!(answered < START_WITHIN, "{answered:?}");
    assert!(
        !held_at_gate(&held.gate).is_empty(),
        "the flash ended first"
    );
    held.release_after(Duration::ZERO).await;
    assert_eq!(commands(&held.log, "reset"), 0, "{:?}", logged(&held.log));
    let reset = second.send_within("debug.reset", params, None).await;
    let reply = second.reply(reset).await;
    assert!(reply["result"].is_object(), "{reply}");
    assert_eq!(commands(&held.log, "reset"), 1, "{:?}", logged(&held.log));
}

// Waiting read whose connection drops is never sent, frees its place
// BUSY_WAITERS more then wait (none queue_full), a later read runs
#[tokio::test]
async fn a_waiting_read_whose_connection_drops_is_never_sent_and_frees_its_place() {
    let mut held = gated_flash().await;
    let mut dropped = observer_of(&held, "cli-1").await;
    let reads = commands(&held.log, "read_memory");
    dropped
        .send_within(
            "debug.read_memory",
            read_params(held.session),
            Some(within_ms(START_WITHIN)),
        )
        .await;
    tokio::time::sleep(START_WITHIN / 4).await;
    drop(dropped);
    tokio::time::sleep(CLOSE_SETTLE).await;
    let sent = Instant::now();
    let mut waiters = Vec::new();
    for n in 0..BUSY_WAITERS {
        let mut waiter = observer_of(&held, &format!("cli-w{n}")).await;
        let read = waiter
            .send_within(
                "debug.read_memory",
                read_params(held.session),
                Some(within_ms(START_WITHIN / 2)),
            )
            .await;
        waiters.push((waiter, read));
    }
    // All counted before the first window ends
    assert!(sent.elapsed() < START_WITHIN / 2, "{:?}", sent.elapsed());
    for (mut waiter, read) in waiters {
        assert_start_refused(&waiter.reply(read).await);
    }
    assert!(
        !held_at_gate(&held.gate).is_empty(),
        "the flash ended first"
    );
    held.release_after(Duration::ZERO).await;
    let mut late = observer_of(&held, "cli-2").await;
    let read = late
        .send_within("debug.read_memory", read_params(held.session), None)
        .await;
    let reply = late.reply(read).await;
    assert!(reply["result"].is_object(), "{reply}");
    assert_eq!(
        commands(&held.log, "read_memory"),
        reads + 1,
        "{:?}",
        logged(&held.log)
    );
}

/// Start window of a change waiting behind an observer read
const BEHIND_READ_WITHIN: Duration = Duration::from_millis(500);

/// opi-hub read deadline of observer rows, far past their start window
const OBSERVER_READ_DEADLINE: Duration = Duration::from_secs(10);

// Controller and observer raw connections on one session
// Observer read held by the worker (logged)
struct HeldObserverRead {
    _hub: HubServerTask,
    controller: RawClient,
    observer: RawClient,
    session: SessionId,
    read: i64,
    release: std::path::PathBuf,
    log: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

async fn held_observer_read() -> HeldObserverRead {
    let dir = tempfile::tempdir().unwrap();
    let (log, release) = (dir.path().join("commands.log"), dir.path().join("release"));
    let hub = hub_with(
        WorkerProgram::scripted(
            scripted_worker(),
            &[
                "slow-read",
                "--hold-read",
                release.to_str().unwrap(),
                "--command-log",
                log.to_str().unwrap(),
            ],
        ),
        CommandDeadlines::uniform(OBSERVER_READ_DEADLINE),
    )
    .await;
    let mut controller = RawClient::connect(&hub).await;
    let session = controller
        .call::<SessionAttach>(attach_params("cli-0", true, false))
        .await
        .status
        .session_id;
    let mut observer = RawClient::connect(&hub).await;
    observer
        .call::<SessionAttach>(attach_params("cli-1", false, false))
        .await;
    let read = observer
        .send_within("debug.read_memory", read_params(session), None)
        .await;
    wait_logged(&log, "read_memory").await;
    HeldObserverRead {
        _hub: hub,
        controller,
        observer,
        session,
        read,
        release,
        log,
        _dir: dir,
    }
}

impl HeldObserverRead {
    // Change behind the held read is refused at its start deadline, long
    // before the read deadline, and never sent once the read ends
    async fn change_stops_at_its_start_deadline(
        mut self,
        method: &str,
        params: Value,
        command: &str,
    ) {
        let sent = Instant::now();
        let change = self
            .controller
            .send_within(method, params, Some(within_ms(BEHIND_READ_WITHIN)))
            .await;
        let reply = self.controller.reply(change).await;
        let answered = sent.elapsed();
        assert_start_refused(&reply);
        assert!(answered >= BEHIND_READ_WITHIN, "{answered:?}");
        assert!(answered < OBSERVER_READ_DEADLINE / 2, "{answered:?}");
        std::fs::write(&self.release, b"go").unwrap();
        let read = self.observer.reply(self.read).await;
        assert!(read["result"].is_object(), "{read}");
        assert_eq!(commands(&self.log, command), 0, "{:?}", logged(&self.log));
        assert_eq!(
            commands(&self.log, "read_memory"),
            1,
            "{:?}",
            logged(&self.log)
        );
    }
}

// Reset behind an observer read stops at its start deadline
// Refused as operation_in_flight
#[tokio::test]
async fn a_reset_waiting_behind_an_observer_read_stops_at_its_start_deadline() {
    let held = held_observer_read().await;
    let params = serde_json::json!({"session_id": held.session});
    held.change_stops_at_its_start_deadline("debug.reset", params, "reset")
        .await;
}

// The same for a program
#[tokio::test]
async fn a_program_waiting_behind_an_observer_read_stops_at_its_start_deadline() {
    let held = held_observer_read().await;
    let params = serde_json::to_value(program_params(held.session, 0xAA)).unwrap();
    held.change_stops_at_its_start_deadline("flash.program", params, "flash_program")
        .await;
}

// Typed client recording its frames, on a hub with these worker args
async fn recorded_client(
    args: &[&str],
    deadlines: CommandDeadlines,
) -> (HubServerTask, Client, Arc<Mutex<Frames>>) {
    let hub = hub_with(WorkerProgram::scripted(scripted_worker(), args), deadlines).await;
    recorded_on(hub, "agent-a").await
}

// A write sent in its start window whose connection closes once the
// worker logged it ends as a lost connection, not a start refusal
#[tokio::test]
async fn a_change_that_started_in_time_and_lost_its_reply_is_a_timeout_not_a_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("commands.log");
    let args = ["slow-write", "--command-log", log.to_str().unwrap()];
    let (_hub, client, frames) = recorded_client(&args, CommandDeadlines::FROZEN).await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let cutting = async {
        wait_logged(&log, "write_memory").await;
        client.close().await;
    };
    let (written, ()) = tokio::join!(
        bounded(session.write_memory(RAM, vec![7; 4], None)),
        cutting
    );
    let error = written.expect_err("the write answered over a cut connection");
    assert!(
        matches!(
            error,
            ClientError::Timeout | ClientError::Transport(_) | ClientError::Closed
        ),
        "{error}"
    );
    let write = sent_request(&frames.lock().unwrap(), "debug.write_memory");
    assert!(write["start_within_ms"].is_u64(), "{write}");
    assert_eq!(commands(&log, "write_memory"), 1, "{:?}", logged(&log));
}

// A read held until its worker deadline ends it, and a reset queued
// behind it on one connection: the reset runs, no client timeout
#[tokio::test]
async fn a_call_queued_behind_a_read_its_worker_deadline_ends_is_answered_not_timed_out() {
    let dir = tempfile::tempdir().unwrap();
    let (log, release) = (dir.path().join("commands.log"), dir.path().join("release"));
    let args = [
        "slow-read",
        "--hold-read",
        release.to_str().unwrap(),
        "--command-log",
        log.to_str().unwrap(),
    ];
    let (_hub, client, frames) =
        recorded_client(&args, CommandDeadlines::uniform(HUB_DEADLINE)).await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let read = bounded(session.read_memory(RAM, 4, None));
    let queued = async {
        wait_logged(&log, "read_memory").await;
        bounded(session.reset()).await
    };
    let (read, reset) = tokio::join!(read, queued);
    assert!(read.is_err(), "the held read answered: {read:?}");
    assert!(!matches!(reset, Err(ClientError::Timeout)), "{reset:?}");
    reset.unwrap();
    let sent = sent_request(&frames.lock().unwrap(), "debug.reset");
    assert!(
        sent["start_within_ms"].as_u64().is_some_and(|ms| ms > 0),
        "{sent}"
    );
    assert_eq!(commands(&log, "reset"), 1, "{:?}", logged(&log));
    client.close().await;
}

// Debug info load sends ELF as base64, returns worker length
// Non-ELF gives hub invalid_debug_info refusal unchanged
#[tokio::test]
async fn load_debug_info_sends_base64_and_returns_the_elf_length() {
    // Base64 of ELF bytes below
    const ELF_TEXT: &str = "f0VMRgEBAQClpaWl";
    let elf = b"\x7fELF\x01\x01\x01\x00\xa5\xa5\xa5\xa5";
    let (_hub, client, frames) = on_hub("success", "agent-a").await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let loaded = bounded(session.load_debug_info(elf)).await.unwrap();
    assert_eq!(loaded.elf_bytes, 12);
    let sent = sent_request(&frames.lock().unwrap(), "debug.load_debug_info");
    assert_eq!(sent["params"]["elf"], ELF_TEXT, "{sent}");
    assert_eq!(
        sent["params"]["session_id"],
        session.id().to_string(),
        "{sent}"
    );
    let refused = bounded(session.load_debug_info(b"not an ELF"))
        .await
        .expect_err("a non-ELF loaded");
    assert_eq!(code_of(&refused), ErrorCode::InvalidState, "{refused}");
    assert_eq!(
        data_of(&refused).code.as_deref(),
        Some("invalid_debug_info"),
        "{refused}"
    );
    assert!(data_of(&refused).detail.is_some(), "{refused}");
    client.close().await;
}

// Length of last request text of method the client sent
fn last_sent_len(frames: &Mutex<Frames>, method: &str) -> usize {
    frames
        .lock()
        .unwrap()
        .iter()
        .filter(|(direction, _)| *direction == Direction::Sent)
        .filter(|(_, text)| serde_json::from_str::<Value>(text).unwrap()["method"] == method)
        .map(|(_, text)| text.len())
        .next_back()
        .unwrap_or_else(|| panic!("no {method} request was sent"))
}

fn sent_of(frames: &Mutex<Frames>, method: &str) -> usize {
    frames
        .lock()
        .unwrap()
        .iter()
        .filter(|(direction, text)| {
            *direction == Direction::Sent
                && serde_json::from_str::<Value>(text).unwrap()["method"] == method
        })
        .count()
}

// Local refusal of an over-limit request (nothing sent)
fn assert_too_long(error: &ClientError, method: &str) {
    assert!(matches!(error, ClientError::Transport(_)), "{error:?}");
    let text = error.to_string();
    for part in [
        method.to_owned(),
        format!("{}", opi_protocol::MAX_REQUEST_MESSAGE_BYTES),
        "nothing was sent".to_owned(),
    ] {
        assert!(text.contains(&part), "{part:?} not in {text:?}");
    }
}

// Largest fitting load is answered, 3 bytes more and an over-limit
// program are refused locally, unsent, and the connection stays
#[tokio::test]
async fn a_request_over_the_message_limit_is_refused_before_sending_and_the_connection_stays() {
    use opi_protocol::MAX_REQUEST_MESSAGE_BYTES;
    // 12 bytes, 16 base64 chars
    let probe = b"\x7fELF\x01\x01\x01\x00\xa5\xa5\xa5\xa5";
    let (_hub, client, frames) = on_hub("success", "agent-a").await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    bounded(session.load_debug_info(probe)).await.unwrap();
    let around = last_sent_len(&frames, "debug.load_debug_info") - 16;
    // Base64 is 4 chars per 3 bytes
    let fit_bytes = (MAX_REQUEST_MESSAGE_BYTES - around) / 4 * 3;
    let mut elf = b"\x7fELF".to_vec();
    elf.resize(fit_bytes, 0x5a);
    let loaded = bounded(session.load_debug_info(&elf)).await.unwrap();
    assert_eq!(loaded.elf_bytes, u64::try_from(fit_bytes).unwrap());
    let fit_len = last_sent_len(&frames, "debug.load_debug_info");
    assert!(fit_len <= MAX_REQUEST_MESSAGE_BYTES, "{fit_len}");
    assert!(fit_len + 4 > MAX_REQUEST_MESSAGE_BYTES, "{fit_len}");

    elf.resize(fit_bytes + 3, 0x5a);
    let loads_before = sent_of(&frames, "debug.load_debug_info");
    let refused = bounded(session.load_debug_info(&elf))
        .await
        .expect_err("an over-limit load was sent");
    assert_too_long(&refused, "debug.load_debug_info");
    let image = vec![0x5a; MAX_REQUEST_MESSAGE_BYTES];
    let refused = bounded(session.program(ImageFormat::Raw, image, Some(FLASH), None))
        .await
        .expect_err("an over-limit program was sent");
    assert_too_long(&refused, "flash.program");
    // Program subscribes first, but refused texts are never sent
    assert_eq!(sent_of(&frames, "debug.load_debug_info"), loads_before);
    assert_eq!(sent_of(&frames, "flash.program"), 0);

    let block = bounded(session.read_memory(RAM, 4, None)).await.unwrap();
    assert_eq!(block.address, RAM);
    client.close().await;
}

// Image bytes and base address whose program text is len bytes, from
// a sent text of empty-ish image and FLASH (address digits fix length)
fn program_shape(sent_len: usize, len: usize) -> (usize, u64) {
    let flash_digits = FLASH.to_string().len();
    let rest = sent_len - 4 - flash_digits;
    let chars = (len - rest - flash_digits) / 4;
    let digits = len - rest - chars * 4;
    let address = 10_u64.pow(u32::try_from(digits - 1).unwrap());
    (chars * 3, address)
}

// Program text of exactly the limit is sent, one byte more is refused
// locally with nothing sent
#[tokio::test]
async fn a_program_one_byte_over_the_message_limit_is_refused_and_the_limit_is_sent() {
    use opi_protocol::MAX_REQUEST_MESSAGE_BYTES;
    let (_hub, client, frames) = on_hub("success", "agent-a").await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    // 3 bytes, 4 base64 chars
    bounded(session.program(ImageFormat::Raw, vec![0x5a; 3], Some(FLASH), None))
        .await
        .unwrap();
    let small = last_sent_len(&frames, "flash.program");

    let (bytes, address) = program_shape(small, MAX_REQUEST_MESSAGE_BYTES + 1);
    let refused =
        bounded(session.program(ImageFormat::Raw, vec![0x5a; bytes], Some(address), None))
            .await
            .expect_err("a program one byte over the limit was sent");
    assert_too_long(&refused, "flash.program");
    assert!(
        refused
            .to_string()
            .contains(&format!("{}", MAX_REQUEST_MESSAGE_BYTES + 1)),
        "{refused}"
    );
    assert_eq!(sent_of(&frames, "flash.program"), 1);

    let (bytes, address) = program_shape(small, MAX_REQUEST_MESSAGE_BYTES);
    let at_limit =
        bounded(session.program(ImageFormat::Raw, vec![0x5a; bytes], Some(address), None)).await;
    assert_eq!(sent_of(&frames, "flash.program"), 2, "{at_limit:?}");
    assert_eq!(
        last_sent_len(&frames, "flash.program"),
        MAX_REQUEST_MESSAGE_BYTES
    );
    let block = bounded(session.read_memory(RAM, 4, None)).await.unwrap();
    assert_eq!(block.address, RAM);
    client.close().await;
}

// Typed stack trace: max_frames sent only when given, client named
// Client without control may read it
#[tokio::test]
async fn stack_trace_returns_typed_frames_to_any_client() {
    let (hub, client, frames) = on_hub("success", "agent-a").await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let refused = bounded(session.stack_trace(None)).await.unwrap_err();
    assert_eq!(code_of(&refused), ErrorCode::InvalidState, "{refused}");
    assert_eq!(data_of(&refused).code.as_deref(), Some("no_debug_info"));
    let sent = sent_request(&frames.lock().unwrap(), "debug.stack_trace");
    assert_eq!(
        sent["params"],
        serde_json::json!({"session_id": session.id(), "client_id": "agent-a"})
    );
    bounded(session.load_debug_info(b"\x7fELF\x01\x01\x01\x00"))
        .await
        .unwrap();
    bounded(session.halt(None)).await.unwrap();
    let whole = bounded(session.stack_trace(None)).await.unwrap();
    assert_eq!((whole.frames.len(), whole.truncated), (3, false));
    assert_eq!(whole.frames[0].function, "scripted_leaf");
    let other = client_named(&hub, Some("agent-b")).await;
    let cut = bounded(other.session(session.id()).stack_trace(Some(2)))
        .await
        .unwrap();
    assert_eq!(cut.frames, whole.frames[..2]);
    assert!(cut.truncated);
    other.close().await;
    client.close().await;
}

// Uploads

// Hub staging images in <state_dir>/images, scripted worker with args
async fn image_hub(args: &[&str], state_dir: &Path) -> HubServerTask {
    image_hub_with(args, state_dir, &state_dir.join("no-user-targets")).await
}

// As image_hub, with the user target files of this folder
async fn image_hub_with(args: &[&str], state_dir: &Path, user_targets: &Path) -> HubServerTask {
    let catalog = HubTargetCatalog::load(&CatalogConfig {
        user_target_dir: user_targets.to_owned(),
    })
    .unwrap();
    let config = hub_config(
        WorkerProgram::scripted(scripted_worker(), args),
        CommandDeadlines::FROZEN,
    );
    HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(config, Arc::new(catalog)).with_image_dir(state_dir),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap()
}

// Files in the hub image folder (none for a missing folder)
fn image_files(state_dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(state_dir.join("images")).map_or_else(
        |_| Vec::new(),
        |entries| entries.flatten().map(|entry| entry.path()).collect(),
    )
}

// Offset of a sent upload.append text (read without parsing the piece)
fn append_offset(text: &str) -> Option<u64> {
    if !text.contains(r#""method":"upload.append""#) {
        return None;
    }
    let (_, rest) = text.split_once(r#""offset":"#)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// Wait bound of the 40 MiB upload (ten pieces, unoptimized test build)
const LARGE_UPLOAD_BOUND: Duration = Duration::from_mins(2);

// 40 MiB file, over one message, goes up in pieces at offsets 0, P, 2P..
// While the worker holds its flash the hub holds that one file, byte-equal
#[tokio::test]
async fn a_forty_mib_file_goes_up_in_ordered_pieces_and_reaches_the_worker_byte_equal() {
    const FILE_BYTES: usize = 40 << 20;
    // Bytes differ by position (period 251, prime to the piece size)
    // Made before the hub runs on this runtime
    let file: Vec<u8> = (0..FILE_BYTES)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect();
    const { assert!(FILE_BYTES > opi_protocol::MAX_REQUEST_MESSAGE_BYTES) };
    let dir = tempfile::tempdir().unwrap();
    let gate = dir.path().join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    let state_dir = dir.path().join("state");
    let hub = image_hub(
        &["success", "--flash-gate", gate.to_str().unwrap()],
        &state_dir,
    )
    .await;
    let offsets = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&offsets);
    let mut options = Options::default();
    options.observer = Some(Arc::new(move |direction, text: &str| {
        if direction == Direction::Sent
            && let Some(offset) = append_offset(text)
        {
            seen.lock().unwrap().push(offset);
        }
    }));
    let client = client_at(&hub, options).await;
    let upload = tokio::time::timeout(LARGE_UPLOAD_BOUND, client.upload(&file[..]))
        .await
        .expect("the upload never ended")
        .unwrap();
    assert_eq!(upload.length(), u64::try_from(FILE_BYTES).unwrap());
    let piece = u64::try_from(UPLOAD_PIECE_BYTES).unwrap();
    let pieces = u64::try_from(FILE_BYTES.div_ceil(UPLOAD_PIECE_BYTES)).unwrap();
    let ordered: Vec<u64> = (0..pieces).map(|at| at * piece).collect();
    assert_eq!(*offsets.lock().unwrap(), ordered);

    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let flash = bounded(session.program_upload(ImageFormat::Raw, &upload, Some(FLASH), None));
    let held = async {
        poll_until(|| !held_at_gate(&gate).is_empty()).await;
        let files = image_files(&state_dir);
        assert_eq!(files.len(), 1, "{files:?}");
        assert!(
            std::fs::read(&files[0]).unwrap() == file,
            "the file the worker holds differs from the one sent"
        );
        open_gate(&gate);
    };
    let (programmed, ()) = tokio::join!(flash, held);
    let programmed = programmed.unwrap();
    assert_eq!(
        programmed.bytes_written,
        Some(u64::try_from(FILE_BYTES).unwrap())
    );
    bounded(upload.discard()).await.unwrap();
    assert_eq!(image_files(&state_dir), Vec::<PathBuf>::new());
    client.close().await;
}

// Upload guards dropped without a discard are discarded first on the
// client's next request, so a create refused at the cap then opens
#[tokio::test]
async fn dropped_upload_guards_are_discarded_before_the_clients_next_request() {
    let (_hub, client, frames) = on_hub("success", "agent-a").await;
    let mut open = Vec::new();
    for _ in 0..MAX_OPEN_UPLOADS {
        open.push(bounded(client.upload(&b"x"[..])).await.unwrap());
    }
    let refused = bounded(client.upload(&b"x"[..]))
        .await
        .expect_err("an upload past the cap opened");
    assert_eq!(code_of(&refused), ErrorCode::InvalidParams, "{refused}");
    assert_eq!(sent_of(&frames, "upload.discard"), 0);
    drop(open);
    let upload = bounded(client.upload(&b"x"[..])).await.unwrap();
    assert_eq!(sent_of(&frames, "upload.discard"), MAX_OPEN_UPLOADS);
    bounded(upload.discard()).await.unwrap();
    client.close().await;
}

// program_upload_with_options names the upload and sends
// restore_unwritten and the acceptance with it
#[tokio::test]
async fn program_upload_with_options_sends_restore_unwritten_and_the_acceptance_with_the_upload() {
    let (_hub, client, frames) = on_hub("success", "agent-a").await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let upload = bounded(client.upload(&[0x5a_u8, 0xa5, 0x5a, 0xa5][..]))
        .await
        .unwrap();
    let acceptance = UserFileAcceptance {
        target: "STM32F072RB".into(),
        checks: vec![UserFileCheck::RegionsOverlap],
    };
    let accepted = serde_json::to_value(&acceptance).unwrap();
    let options = opi_client::ProgramOptions {
        restore_unwritten: Some(true),
        accept_failed_checks: Some(acceptance),
        ..Default::default()
    };
    // The answer does not matter here, only what was sent
    let _ = bounded(session.program_upload_with_options(
        ImageFormat::Raw,
        &upload,
        Some(FLASH),
        options,
    ))
    .await;
    let params = sent_request(&frames.lock().unwrap(), "flash.program")["params"].clone();
    assert!(params.get("image").is_none(), "{params}");
    assert_eq!(params["upload"], serde_json::to_value(upload.id()).unwrap());
    assert_eq!(params["restore_unwritten"], Value::Bool(true));
    assert_eq!(params["accept_failed_checks"], accepted);
    bounded(upload.discard()).await.unwrap();
    client.close().await;
}

// Each program call sends the verify it was given, and the acceptance if
// it takes one
#[tokio::test]
async fn every_program_call_sends_its_verify_and_its_acceptance() {
    let (_hub, client, frames) = on_hub("success", "agent-a").await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let image = [0x5a_u8, 0xa5, 0x5a, 0xa5];
    let upload = bounded(client.upload(&image[..])).await.unwrap();
    let raw = ImageFormat::Raw;
    let (base, verify) = (Some(FLASH), Some(false));
    let acceptance = || UserFileAcceptance {
        target: "STM32F072RB".into(),
        checks: vec![UserFileCheck::RegionsOverlap],
    };
    // The answers do not matter here, only what was sent
    let _ = bounded(session.program(raw, image.to_vec(), base, verify)).await;
    let _ = bounded(session.program_upload(raw, &upload, base, verify)).await;
    let _ =
        bounded(session.program_accepted(raw, image.to_vec(), base, verify, acceptance())).await;
    let _ =
        bounded(session.program_upload_accepted(raw, &upload, base, verify, acceptance())).await;
    let sent: Vec<(Value, Value)> = frames
        .lock()
        .unwrap()
        .iter()
        .filter(|(direction, _)| *direction == Direction::Sent)
        .map(|(_, text)| serde_json::from_str::<Value>(text).unwrap())
        .filter(|request| request["method"] == "flash.program")
        .map(|request| {
            let params = &request["params"];
            (
                params["verify"].clone(),
                params["accept_failed_checks"].clone(),
            )
        })
        .collect();
    let accepted = serde_json::to_value(acceptance()).unwrap();
    let unverified = |acceptance: &Value| (Value::Bool(false), acceptance.clone());
    assert_eq!(
        sent,
        [&Value::Null, &Value::Null, &accepted, &accepted].map(unverified)
    );
    bounded(upload.discard()).await.unwrap();
    client.close().await;
}

// A reader that fails at its first read
struct FailingReader;

impl tokio::io::AsyncRead for FailingReader {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::other("the disk went away")))
    }
}

// A read that fails part way discards the upload before upload returns
// (one piece sent, then the read of the second fails)
#[tokio::test]
async fn a_read_that_fails_part_way_discards_the_upload_and_names_the_read() {
    const TAIL_BYTES: usize = 10;
    let (_hub, client, frames) = on_hub("success", "agent-a").await;
    let file = vec![0x5A_u8; UPLOAD_PIECE_BYTES + TAIL_BYTES];
    let reader = tokio::io::AsyncReadExt::chain(&file[..], FailingReader);
    let failed = bounded(client.upload(reader))
        .await
        .expect_err("an upload with a failed read succeeded");
    assert!(
        failed
            .to_string()
            .contains("cannot read the file to upload"),
        "{failed}"
    );
    assert_eq!(sent_of(&frames, "upload.append"), 1);
    assert_eq!(sent_of(&frames, "upload.discard"), 1);
    client.close().await;
}

// STM32F0 correction whose NVM region lies over its RAM (regions_overlap)
fn overlapping_correction() -> String {
    include_str!("../../opi-target-catalog/tests/fixtures/catalog/corrected-family.yaml").replacen(
        "        cores: [main]\n",
        "        cores: [main]\n      - !Nvm\n        range:\n          start: 0x20000000\n          end: 0x20001000\n        cores: [main]\n",
        1,
    )
}

// Typed program by upload refused by a user file check runs once the
// checks are accepted with the same guard; a loaded upload is used up
// (no discard owed for it)
#[tokio::test]
async fn a_typed_upload_programs_once_accepted_and_a_loaded_one_is_used_up() {
    let dir = tempfile::tempdir().unwrap();
    let user_targets = dir.path().join("user-targets");
    std::fs::create_dir_all(&user_targets).unwrap();
    std::fs::write(
        user_targets.join("stm32f0-correction.yaml"),
        overlapping_correction(),
    )
    .unwrap();
    let state_dir = dir.path().join("state");
    let hub = image_hub_with(&["success"], &state_dir, &user_targets).await;
    let (_hub, client, frames) = recorded_on(hub, "agent-a").await;
    let (session, _) =
        bounded(client.attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None))
            .await
            .unwrap();
    let image = [0x5a_u8, 0xa5, 0x5a, 0xa5];
    let upload = bounded(client.upload(&image[..])).await.unwrap();
    let refused = bounded(session.program_upload(ImageFormat::Raw, &upload, Some(FLASH), None))
        .await
        .expect_err("a failing user file check was passed");
    assert_eq!(code_of(&refused), ErrorCode::FlashGateRejected, "{refused}");
    assert_eq!(
        data_of(&refused).code.as_deref(),
        Some("user_file_check_failed")
    );
    let acceptance = UserFileAcceptance {
        target: "STM32F072RB".into(),
        checks: vec![UserFileCheck::RegionsOverlap],
    };
    let programmed = bounded(session.program_upload_accepted(
        ImageFormat::Raw,
        &upload,
        Some(FLASH),
        None,
        acceptance,
    ))
    .await
    .unwrap();
    assert_eq!(programmed.bytes_written, Some(4));
    bounded(upload.discard()).await.unwrap();

    let elf = b"\x7fELF\x01\x01\x01\x00\xa5\xa5\xa5\xa5";
    let upload = bounded(client.upload(&elf[..])).await.unwrap();
    let loaded = bounded(session.load_debug_info_upload(upload))
        .await
        .unwrap();
    assert_eq!(loaded.elf_bytes, 12);
    let discards = sent_of(&frames, "upload.discard");
    bounded(session.read_memory(RAM, 4, None)).await.unwrap();
    assert_eq!(sent_of(&frames, "upload.discard"), discards);
    let kept = image_files(&state_dir);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(std::fs::read(&kept[0]).unwrap(), elf);
    client.close().await;
}

// Semihosting attach asks for it, its reads give text and exit
// Plain attach sends no semihosting member
#[tokio::test]
async fn semihosting_read_returns_console_text_to_the_exit() {
    use opi_protocol::{RttFrom, RttReadLimit, RttWaitMs, SemihostingStream};
    let (_hub, client, frames) = on_hub("semihosting-console", "agent-a").await;
    let (session, _) = client
        .attach_semihosting(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None)
        .await
        .unwrap();
    let attach = sent_request(&frames.lock().unwrap(), "session.attach");
    assert_eq!(attach["params"]["semihosting"], true, "{attach}");
    assert_eq!(attach["params"]["under_reset"], true, "{attach}");
    session.run().await.unwrap();
    let started = Instant::now();
    let mut from = 0;
    let (mut stdout, mut stderr) = (0, 0);
    let exit = loop {
        assert!(started.elapsed() < CASE_BOUND, "no exit");
        let read = session
            .semihosting_read(
                RttFrom::Offset(from),
                RttReadLimit::new(4).unwrap(),
                RttWaitMs::new(100).unwrap(),
                std::num::NonZeroU32::new(50),
            )
            .await
            .unwrap();
        assert!(read.text.len() <= 4, "{read:?}");
        match read.stream.known() {
            Some(SemihostingStream::Stdout) => stdout += read.text.len(),
            Some(SemihostingStream::Stderr) => stderr += read.text.len(),
            None => panic!("unknown stream"),
        }
        from = read.next;
        // The scripted run halts by status, no poll thread in this hub
        session.status().await.unwrap();
        if let Some(exit) = read.exit.filter(|_| read.text.is_empty()) {
            break exit;
        }
    };
    assert!(exit.success);
    assert!(stdout > 0 && stderr > 0, "{stdout} {stderr}");
    let reads = sent_request(&frames.lock().unwrap(), "semihosting.read");
    assert_eq!(
        reads["params"],
        serde_json::json!({"session_id": session.id(), "from": 0, "max_bytes": 4, "wait_ms": 100, "idle_ms": 50})
    );
    client.close().await;
}

#[tokio::test]
async fn a_plain_attach_sends_no_semihosting_member() {
    let (_hub, client, frames) = on_hub("success", "agent-a").await;
    client
        .attach(SCRIPTED_PROBE, Some("STM32F072RB"), None, true, None)
        .await
        .unwrap();
    let attach = sent_request(&frames.lock().unwrap(), "session.attach");
    assert!(attach["params"].get("semihosting").is_none(), "{attach}");
    client.close().await;
}
