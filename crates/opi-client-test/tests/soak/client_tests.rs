//! Walk client tests (a hung call names itself, a late reply is kept)
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use opi_hub::{HubLog, SupervisorConfig, TlsStandIn, install_hub_log};
use opi_protocol::{ErrorCode, TIMING_ENV};
use opi_spawn::{WorkerProgram, process_gone, scripted_worker};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use super::{
    Action, CALL_DEADLINE, CallError, Client, Failure, HubAt, HubNegotiateResult, RPC_API_VERSION,
    Soak, Who, mock_config, rtt, worker_config,
};

// Deadline of a call the fake opi-hub does not answer in time
const SHORT_DEADLINE: Duration = Duration::from_millis(200);
// Late error message as a discovery timeout reads
const LATE_MESSAGE: &str =
    "probe backend or driver failure: discovery did not finish within 5000 ms";
// Late replies past the bound in the bound test
const PAST_BOUND: usize = 3;
// Id of a reply that answers no call the client sent
const STRAY_ID: i64 = 9999;

type Requests = mpsc::UnboundedReceiver<(Value, u64)>;

// Fake TLS opi-hub that serves each connection a copy of answer
async fn fake_hub(
    answer: impl FnMut(&Value) -> Vec<Value> + Clone + Send + 'static,
) -> (HubAt, Requests) {
    let stand_in = TlsStandIn::bind().await.unwrap();
    let hub = stand_in.at.clone();
    let (seen, requests) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok(tls) = stand_in.accept_tls().await {
            tokio::spawn(serve(tls, answer.clone(), seen.clone()));
        }
    });
    (hub, requests)
}

// One fake hub connection
async fn serve(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    mut answer: impl FnMut(&Value) -> Vec<Value>,
    seen: mpsc::UnboundedSender<(Value, u64)>,
) {
    let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
    while let Some(Ok(Message::Text(text))) = socket.next().await {
        let request: Value = serde_json::from_str(&text).unwrap();
        let _ = seen.send((request.clone(), rtt::unix_ms()));
        let frames = if request["method"] == "hub.negotiate" {
            let result = HubNegotiateResult::for_client(RPC_API_VERSION);
            vec![json!({"jsonrpc": "2.0", "id": request["id"], "result": result})]
        } else {
            answer(&request)
        };
        for frame in frames {
            socket
                .send(Message::Text(frame.to_string().into()))
                .await
                .unwrap();
        }
    }
}

// Answers each call only once the next call comes
fn late_after_next() -> impl FnMut(&Value) -> Vec<Value> + Clone + Send + 'static {
    let mut hung_id: Option<Value> = None;
    move |request| match hung_id.replace(request["id"].clone()) {
        None => Vec::new(),
        Some(late) => vec![
            json!({"jsonrpc": "2.0", "id": late, "error": {"code": -32000, "message": LATE_MESSAGE,
                   "data": {"code": "probe_backend"}}}),
            json!({"jsonrpc": "2.0", "id": request["id"], "result": []}),
        ],
    }
}

// Next request of a method the fake hub read, with its read time
async fn read_of(requests: &mut Requests, method: &str) -> (Value, u64) {
    loop {
        let (request, read_ms) = requests.recv().await.unwrap();
        if request["method"] == method {
            return (request, read_ms);
        }
    }
}

// A hung call carries the id the hub read and its send time
#[tokio::test]
async fn a_hung_call_names_its_request_id_and_send_time() {
    let (url, mut requests) = fake_hub(|_| Vec::new()).await;
    let mut client = Client::connect(&url).await.unwrap();
    let before = rtt::unix_ms();
    let Err(CallError::Hang(hung)) = client.call("probe.list", Value::Null, SHORT_DEADLINE).await
    else {
        panic!("probe.list was answered or failed another way");
    };
    let (request, read_ms) = read_of(&mut requests, "probe.list").await;
    assert_eq!(request["id"], hung.id);
    assert_eq!(hung.method, "probe.list");
    assert!(
        before <= hung.sent_unix_ms && hung.sent_unix_ms <= read_ms,
        "sent {} not in {before}..={read_ms}",
        hung.sent_unix_ms
    );
}

// Only a hung call failure writes its request id and send time
#[test]
fn only_a_hung_call_failure_writes_its_request_id_and_send_time() {
    let failure = |hung| Failure {
        iteration: 1,
        scenario: "success".into(),
        action: "ProbeList".into(),
        step: "probe.list".into(),
        detail: "no response within 15s".into(),
        at_unix_ms: 20,
        call_sent_unix_ms: None,
        code: None,
        exchanges: Vec::new(),
        hung,
    };
    let named = failure(Some((7, 5))).to_json();
    assert_eq!(named["request_id"], 7);
    assert_eq!(named["sent_unix_ms"], 5);
    let other = failure(None).to_json();
    assert!(other.get("request_id").is_none(), "{other}");
    assert!(other.get("sent_unix_ms").is_none(), "{other}");
}

// A late reply is kept with the hung call it answers
#[tokio::test]
async fn a_late_reply_is_kept_with_the_hung_call_it_answers() {
    let (url, _requests) = fake_hub(late_after_next()).await;
    let mut client = Client::connect(&url).await.unwrap();
    let before = rtt::WRONG_ID_REPLIES.load(Ordering::Relaxed);
    let Err(CallError::Hang(hung)) = client.call("probe.list", Value::Null, SHORT_DEADLINE).await
    else {
        panic!("probe.list was answered or failed another way");
    };
    let hung_end = rtt::unix_ms();
    let answer = client
        .call("session.list", Value::Null, CALL_DEADLINE)
        .await;
    assert!(matches!(answer, Ok(ref response) if response.error.is_none()));
    assert_eq!(client.late_seen, 1);
    // Other tests only add to the process count
    assert!(rtt::WRONG_ID_REPLIES.load(Ordering::Relaxed) > before);
    let [late] = client.late.as_slice() else {
        panic!("one late reply expected, got {:?}", client.late);
    };
    assert_eq!(late.id, json!(hung.id));
    assert_eq!(late.outcome, "error -32000 probe_backend");
    assert_eq!(late.message.as_deref(), Some(LATE_MESSAGE));
    assert_eq!(
        late.hung,
        Some(("probe.list".to_owned(), hung.sent_unix_ms))
    );
    assert!(
        late.read_unix_ms >= hung_end,
        "{} < {hung_end}",
        late.read_unix_ms
    );
}

// A stray reply read after a hang is listed without the hung call
#[tokio::test]
async fn a_stray_reply_after_a_hang_is_not_tied_to_the_hung_call() {
    let mut answered = false;
    let (url, _requests) = fake_hub(move |request| {
        if !std::mem::replace(&mut answered, true) {
            return Vec::new();
        }
        vec![
            json!({"jsonrpc": "2.0", "id": STRAY_ID, "result": []}),
            json!({"jsonrpc": "2.0", "id": request["id"], "result": []}),
        ]
    })
    .await;
    let mut client = Client::connect(&url).await.unwrap();
    let Err(CallError::Hang(hung)) = client.call("probe.list", Value::Null, SHORT_DEADLINE).await
    else {
        panic!("probe.list was answered or failed another way");
    };
    assert_ne!(hung.id, STRAY_ID);
    let answer = client
        .call("session.list", Value::Null, CALL_DEADLINE)
        .await;
    assert!(matches!(answer, Ok(ref response) if response.error.is_none()));
    let [stray] = client.late.as_slice() else {
        panic!("one late reply expected, got {:?}", client.late);
    };
    assert_eq!(stray.id, json!(STRAY_ID));
    assert_eq!(stray.hung, None);
    let entry = stray.to_json();
    assert!(entry.get("method").is_none(), "{entry}");
    assert!(entry.get("sent_unix_ms").is_none(), "{entry}");
}

// The walk names a hung call in its failure and lists its late reply
#[tokio::test]
async fn the_walk_fails_a_hung_call_by_its_id_and_lists_its_late_reply() {
    let (url, mut requests) = fake_hub(late_after_next()).await;
    let mut config = mock_config(1, true, None);
    config.endpoint = Some(url.url.clone());
    config.key_file = Some(url.key_file);
    let mut soak = Soak::new(config).await;
    soak.rtt = Some(rtt::RttHooks::default());
    let before = rtt::unix_ms();
    let hung = soak
        .call(
            Who::Owner,
            Action::ProbeList,
            "probe.list",
            Value::Null,
            SHORT_DEADLINE,
        )
        .await;
    assert!(hung.is_none());
    let (request, read_ms) = read_of(&mut requests, "probe.list").await;
    let [failure] = soak.failures.as_slice() else {
        panic!("one failure expected, got {}", soak.failures.len());
    };
    let failure = failure.to_json();
    assert_eq!(failure["request_id"], request["id"], "{failure}");
    let sent = failure["sent_unix_ms"].as_u64().unwrap();
    assert!(
        before <= sent && sent <= read_ms,
        "sent {sent} not in {before}..={read_ms}"
    );
    let answer = soak
        .call(
            Who::Owner,
            Action::SessionList,
            "session.list",
            Value::Null,
            CALL_DEADLINE,
        )
        .await;
    assert!(matches!(answer, Some(ref response) if response.error.is_none()));
    let mut report = json!({});
    soak.rtt_report(&mut report);
    let late = report["late_replies"].as_array().unwrap();
    assert_eq!(late.len(), 1, "{report}");
    assert_eq!(late[0]["id"], request["id"]);
    assert_eq!(late[0]["method"], "probe.list");
    assert_eq!(late[0]["sent_unix_ms"], sent);
}

// A late reply read by an end step is listed with its hung call
#[tokio::test]
async fn a_late_reply_read_by_an_end_step_is_listed() {
    let (url, mut requests) = fake_hub(late_after_next()).await;
    let mut config = mock_config(1, true, None);
    config.endpoint = Some(url.url.clone());
    config.key_file = Some(url.key_file);
    let mut soak = Soak::new(config).await;
    soak.rtt = Some(rtt::RttHooks::default());
    let hung = soak
        .call(
            Who::Owner,
            Action::ProbeList,
            "probe.list",
            Value::Null,
            SHORT_DEADLINE,
        )
        .await;
    assert!(hung.is_none());
    let (request, _) = read_of(&mut requests, "probe.list").await;
    let answer = soak
        .finish_call("session.list", Value::Null, CALL_DEADLINE)
        .await;
    assert!(matches!(answer, Some(ref response) if response.error.is_none()));
    let mut report = json!({});
    soak.rtt_report(&mut report);
    let late = report["late_replies"].as_array().unwrap();
    assert_eq!(late.len(), 1, "{report}");
    assert_eq!(late[0]["id"], request["id"]);
    assert_eq!(late[0]["method"], "probe.list");
}

// Late replies past the bound are counted and not kept
#[tokio::test]
async fn late_replies_past_the_bound_are_counted_and_not_kept() {
    let sent = rtt::LATE_REPLY_KEEP + PAST_BOUND;
    let late =
        |n: usize| json!({"jsonrpc": "2.0", "id": 1000 + n, "result": {"probes": ["serial-1"]}});
    let (url, _requests) = fake_hub(move |request| {
        let mut frames: Vec<Value> = (0..sent).map(late).collect();
        frames.push(json!({"jsonrpc": "2.0", "id": request["id"], "result": []}));
        frames
    })
    .await;
    let mut client = Client::connect(&url).await.unwrap();
    let before = rtt::WRONG_ID_REPLIES.load(Ordering::Relaxed);
    let answer = client
        .call("session.list", Value::Null, CALL_DEADLINE)
        .await;
    assert!(matches!(answer, Ok(ref response) if response.error.is_none()));
    assert_eq!(client.late_seen, sent as u64);
    assert!(rtt::WRONG_ID_REPLIES.load(Ordering::Relaxed) >= before + sent as u64);
    assert_eq!(client.late.len(), rtt::LATE_REPLY_KEEP);
    let first = &client.late[0];
    assert_eq!(first.outcome, "ok");
    assert_eq!(first.bytes, late(0).to_string().len());
    assert_eq!((first.message.as_ref(), first.hung.as_ref()), (None, None));
    let mut keys: Vec<String> = first
        .to_json()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    keys.sort();
    assert_eq!(keys, ["bytes", "id", "outcome", "read_unix_ms"]);
}

// A hung call answer is kept past a full list of plain replies
#[test]
fn a_hung_call_answer_is_kept_past_a_full_list_of_plain_replies() {
    let reply = |n: usize, hung: Option<(String, u64)>| rtt::LateReply {
        id: json!(n),
        read_unix_ms: n as u64,
        outcome: "ok".into(),
        message: None,
        bytes: 1,
        hung,
    };
    let matched = |n| reply(n, Some(("probe.list".to_owned(), 5)));
    let mut list = Vec::new();
    for n in 0..rtt::LATE_REPLY_KEEP + PAST_BOUND {
        rtt::push_late(&mut list, reply(n, None));
    }
    rtt::push_late(&mut list, matched(1000));
    assert_eq!(list.len(), rtt::LATE_REPLY_KEEP + 1);
    assert_eq!(list.last().map(|kept| &kept.id), Some(&json!(1000)));
    for n in 0..rtt::LATE_MATCHED_KEEP + PAST_BOUND {
        rtt::push_late(&mut list, matched(2000 + n));
    }
    let kept = list.iter().filter(|kept| kept.hung.is_some()).count();
    assert_eq!(kept, rtt::LATE_MATCHED_KEEP);
    assert_eq!(list.len(), rtt::LATE_REPLY_KEEP + rtt::LATE_MATCHED_KEEP);
}

// A long late message is cut by characters and marked as cut
#[test]
fn a_late_message_past_the_bound_is_cut_and_marked() {
    let whole = "é".repeat(rtt::LATE_MESSAGE_CHARS);
    assert_eq!(rtt::cut_message(&whole), whole);
    let long = format!("{whole}tail");
    assert_eq!(rtt::cut_message(&long), format!("{whole}..."));
}

// Fake hub refusing each release with the given -32011 data
// session.list: session rebuilt, no controller, owner halt refused
fn release_refused(data: Value) -> impl FnMut(&Value) -> Vec<Value> + Clone + Send + 'static {
    move |request| {
        let id = &request["id"];
        let frame = match request["method"].as_str() {
            Some("session.release_control") => json!({"jsonrpc": "2.0", "id": id, "error": {
                "code": -32011, "message": "no controller", "data": data}}),
            Some("debug.halt") => json!({"jsonrpc": "2.0", "id": id, "error": {
                "code": -32011, "message": "not the controller"}}),
            Some("session.list") => json!({"jsonrpc": "2.0", "id": id, "result": {"sessions": [
                {"session_id": "sess-soak", "run_state": "halted", "controller": null}]}}),
            _ => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
        };
        vec![frame]
    }
}

// Walk runs ObserverTakesControl with the owner lease belief given
async fn acquire_control_step(data: Value, owner_controls: bool) -> Soak {
    let (url, _requests) = fake_hub(release_refused(data)).await;
    let mut config = mock_config(1, true, None);
    config.endpoint = Some(url.url.clone());
    config.key_file = Some(url.key_file);
    let mut soak = Soak::new(config).await;
    soak.session = Some(json!("sess-soak"));
    soak.owner_controls = owner_controls;
    soak.step(Action::ObserverTakesControl).await;
    soak
}

// A release refused because the hub dropped the lease on a loss
// reads as a rebuild that clears both beliefs and the walk goes on
#[tokio::test]
async fn a_release_of_a_lease_the_hub_dropped_reads_as_a_rebuild() {
    let soak = Box::pin(acquire_control_step(json!({"code": "no_controller"}), true)).await;
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    assert!(!soak.owner_controls && !soak.observer_controls);
    assert_eq!(soak.session, Some(json!("sess-soak")));
    assert_eq!(soak.fault_outcomes[&soak.scenario].rebuilt, 1);
}

// The observer release of a dropped lease also reads as a rebuild
#[tokio::test]
async fn an_observer_release_of_a_lease_the_hub_dropped_reads_as_a_rebuild() {
    let soak = Box::pin(acquire_control_step(
        json!({"code": "no_controller"}),
        false,
    ))
    .await;
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    assert!(!soak.owner_controls && !soak.observer_controls);
    assert_eq!(soak.fault_outcomes[&soak.scenario].rebuilt, 1);
}

// A release refused with a holder named still fails the step
// and leaves no lease belief held
#[tokio::test]
async fn a_release_refused_with_a_holder_named_fails_the_step() {
    let holder = json!({"code": "no_controller", "holder": {"client_id": "other"}});
    let soak = Box::pin(acquire_control_step(holder, true)).await;
    assert_eq!(soak.failures.len(), 1, "{:?}", soak.failures);
    assert!(!soak.owner_controls);
}

// Fake hub that answers attach with a session or refuses it
// and the walk register list as a killed worker would
fn reattach_answers(attached: bool) -> impl FnMut(&Value) -> Vec<Value> + Clone + Send + 'static {
    move |request| {
        let id = &request["id"];
        let frame = match request["method"].as_str() {
            Some("debug.list_registers") => json!({"jsonrpc": "2.0", "id": id, "error": {
                "code": WORKER_CRASHED, "message": "worker crashed"}}),
            Some("session.attach") if attached => {
                json!({"jsonrpc": "2.0", "id": id, "result": {"status": {"session_id": "sess-new"}}})
            }
            Some("session.attach") => json!({"jsonrpc": "2.0", "id": id, "error": {
                "code": -32010, "message": "probe busy"}}),
            Some("session.list") => json!({"jsonrpc": "2.0", "id": id, "result": {"sessions": []}}),
            _ => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
        };
        vec![frame]
    }
}

// Walk kill outcome names its reattach, not a hub rebuild recovery
// Kill gets one worker call before the detach, freeze none
#[tokio::test]
async fn the_walk_kill_outcome_names_its_reattach_not_a_recovery() {
    for (attached, expected) in [(true, "reattached in "), (false, "not reattached")] {
        let (url, mut requests) = fake_hub(reattach_answers(attached)).await;
        let mut config = mock_config(1, true, None);
        config.endpoint = Some(url.url.clone());
        config.key_file = Some(url.key_file);
        let mut soak = Soak::new(config).await;
        soak.session = Some(json!("sess-soak"));
        let outcome = soak.recover_after_kill(rtt::WorkerLoss::Kill).await;
        assert!(outcome.starts_with(expected), "{outcome}");
        assert!(!outcome.contains("recovered"), "{outcome}");
        let sent = sent_before_detach(&mut requests);
        assert_eq!(
            sent,
            [("debug.list_registers".to_owned(), json!("sess-soak"))]
        );
        let crashed: Vec<&Failure> = soak
            .failures
            .iter()
            .filter(|failure| failure.code == Some(WORKER_CRASHED))
            .collect();
        assert_eq!(crashed.len(), 1, "{:?}", soak.failures);
        assert!(crashed[0].call_sent_unix_ms.is_some(), "{:?}", crashed[0]);
    }
    let (url, mut requests) = fake_hub(reattach_answers(true)).await;
    let mut config = mock_config(1, true, None);
    config.endpoint = Some(url.url.clone());
    config.key_file = Some(url.key_file);
    let mut soak = Soak::new(config).await;
    soak.session = Some(json!("sess-soak"));
    soak.recover_after_kill(rtt::WorkerLoss::Freeze).await;
    assert_eq!(sent_before_detach(&mut requests), []);
}

// Code a call to a killed worker is answered with
const WORKER_CRASHED: i32 = ErrorCode::WorkerCrashed.code();

// Method and session of each call the fake hub read before the detach
fn sent_before_detach(requests: &mut Requests) -> Vec<(String, Value)> {
    let mut sent = Vec::new();
    while let Ok((request, _)) = requests.try_recv() {
        let method = request["method"].as_str().unwrap_or_default().to_owned();
        if method == "session.detach" {
            break;
        }
        if method != "hub.negotiate" {
            sent.push((method, request["params"]["session_id"].clone()));
        }
    }
    sent
}

// Child variable naming the kill test dir
const KILL_CHILD_DIR: &str = "OPI_SOAK_KILL_TEST_DIR";
const KILL_TEST: &str = "client_tests::a_killed_session_worker_is_rebuilt_before_the_walk_detach";
// Worker that ends with no command once its release file is written
const IDLE_EXIT: &str = "idle-exit-once";
// opi-hub child bound (one 2 s settle, a rebuild and a reattach)
const KILL_CHILD_BOUND: Duration = Duration::from_mins(1);
// Worker pid line, or the ended worker gone
const KILL_BOUND: Duration = Duration::from_secs(10);
const KILL_POLL: Duration = Duration::from_millis(5);
const KILLED: &str = "SOAK TEST KILLED at_unix_ms=";
const CRASHED: &str = "SOAK TEST CRASHED ";
const RUN_STATE: &str = "SOAK TEST RUN STATE ";
const RTT_COMMANDS: &str = "SOAK TEST RTT COMMANDS ";

// A session worker ends with no RTT subscriber and its core halted
// Walk call or halted poll meets dead worker, opi-hub rebuilds, detaches
#[tokio::test]
async fn a_killed_session_worker_is_rebuilt_before_the_walk_detach() {
    if let Some(dir) = std::env::var_os(KILL_CHILD_DIR) {
        Box::pin(kill_child(Path::new(&dir))).await;
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "opi-soak-kill-{}-{}",
        std::process::id(),
        rtt::unix_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let child = opi_spawn::rerun_test(
        KILL_TEST,
        &[
            (KILL_CHILD_DIR, dir.as_os_str()),
            (TIMING_ENV, "1".as_ref()),
        ],
    )
    .unwrap();
    let output = tokio::time::timeout(
        KILL_CHILD_BOUND,
        tokio::task::spawn_blocking(move || child.wait_with_output()),
    )
    .await
    .expect("the kill child did not finish")
    .unwrap()
    .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{stdout}\n{stderr}");
    let killed: u64 = stdout
        .lines()
        .find_map(|line| line.split(KILLED).nth(1)?.trim().parse().ok())
        .expect(&stdout);
    // Read from the hub at the kill, the core halted and no RTT command
    let state: Vec<&str> = stdout
        .lines()
        .filter_map(|line| line.split(RUN_STATE).nth(1))
        .collect();
    assert_eq!(state, ["halted"], "{stdout}");
    let counted: Vec<&str> = stdout
        .lines()
        .filter_map(|line| line.split(RTT_COMMANDS).nth(1))
        .collect();
    assert_eq!(counted.len(), 1, "{stdout}");
    assert!(counted[0].starts_with("0 of "), "{}", counted[0]);
    assert_ne!(
        counted[0], "0 of 0",
        "the opi-hub log holds no worker command"
    );
    let workers = timing_after(&stderr, "hub-worker", 0);
    let rtt: Vec<&str> = workers
        .iter()
        .map(|(_, line)| *line)
        .filter(|line| line.contains(" command=Rtt"))
        .collect();
    assert!(rtt.is_empty(), "{rtt:?}");
    let detach = timing_after(&stderr, "hub-rpc", killed)
        .into_iter()
        .find(|(_, line)| line.contains(" method=session.detach "))
        .expect(&stderr)
        .0;
    let rebuilt: Vec<(u64, &str)> = timing_after(&stderr, "hub-rebuild", killed)
        .into_iter()
        .filter(|(at, _)| *at <= detach)
        .collect();
    assert_eq!(rebuilt.len(), 1, "{stderr}");
    let line = rebuilt[0].1;
    assert!(
        line.contains(" cause=WorkerCrashed ") && line.ends_with(" outcome=rebuilt"),
        "{line}"
    );
    // First worker command after kill: walk call or halted poll
    // (opi-hub polls halted core once per second, so either finds the loss)
    let first = timing_after(&stderr, "hub-worker", killed);
    let crashed: Vec<&str> = stdout
        .lines()
        .filter_map(|line| line.split(CRASHED).nth(1))
        .collect();
    if first[0].1.contains(" command=ListRegisters ") {
        // Walk call met dead worker and reports crash
        eprintln!("kill found by the walk call");
        assert_eq!(crashed, ["debug.list_registers sent"], "{stdout}");
    } else if first[0].1.contains(" command=Status ") {
        // Poll met it first: no crash, walk call answers on rebuilt session
        eprintln!("kill found by the halted poll");
        assert!(crashed.is_empty(), "{stdout}");
        assert!(
            timing_after(&stderr, "hub-worker", rebuilt[0].0)
                .iter()
                .any(|(at, line)| *at <= detach
                    && line.contains(" command=ListRegisters ")
                    && line.contains(" outcome=ok")),
            "{stderr}"
        );
    } else {
        panic!("first worker command after kill: {}", first[0].1);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// opi-hub child: attach, end session worker, run walk kill path
async fn kill_child(dir: &Path) {
    install_hub_log(HubLog::open(dir).unwrap());
    let log = dir.join("commands");
    let release = dir.join("release");
    let (log_arg, release_arg) = (log.to_str().unwrap(), release.to_str().unwrap());
    let program = WorkerProgram::scripted(
        scripted_worker(),
        &[
            IDLE_EXIT,
            "--command-log",
            log_arg,
            "--release",
            release_arg,
        ],
    );
    let config = SupervisorConfig {
        program,
        ..worker_config(IDLE_EXIT)
    };
    let mut soak = Soak::new(mock_config(1, false, None)).await;
    // Labelled success so the walk runs strict
    soak.start_hub_with("success", config).await;
    soak.step(Action::Attach).await;
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    let pid = logged_pid(&log).await;
    let session = soak.session.clone().expect("attached");
    let status = soak
        .owner
        .call(
            "session.status",
            json!({"session_id": session}),
            CALL_DEADLINE,
        )
        .await
        .unwrap_or_else(|error| panic!("status: {}", error.describe()));
    let state = status.result.expect("status")["run_state"].clone();
    println!("{RUN_STATE}{}", state.as_str().unwrap_or("none"));
    // RTT commands the hub sent the worker so far (a subscriber makes some)
    let journal = std::fs::read_to_string(dir.join("hub.log")).unwrap();
    let commands: Vec<&str> = journal
        .lines()
        .filter(|line| line.contains("TIMING hub-worker "))
        .collect();
    let rtt = commands
        .iter()
        .filter(|line| line.contains(" command=Rtt"))
        .count();
    println!("{RTT_COMMANDS}{rtt} of {}", commands.len());
    println!("{KILLED}{}", rtt::unix_ms());
    std::fs::write(&release, b"").unwrap();
    let started = Instant::now();
    while !process_gone(pid).unwrap() {
        assert!(started.elapsed() < KILL_BOUND, "worker {pid} still runs");
        tokio::time::sleep(KILL_POLL).await;
    }
    soak.recover_after_kill(rtt::WorkerLoss::Kill).await;
    for failure in &soak.failures {
        if failure.code == Some(WORKER_CRASHED) {
            let sent = if failure.call_sent_unix_ms.is_some() {
                "sent"
            } else {
                "unsent"
            };
            println!("{CRASHED}{} {sent}", failure.step);
        }
    }
}

// Pid the idle-exit worker logs at its attach
async fn logged_pid(log: &Path) -> u32 {
    let started = Instant::now();
    loop {
        let text = std::fs::read_to_string(log).unwrap_or_default();
        if let Some(pid) = text
            .lines()
            .find_map(|line| line.split("pid ").nth(1)?.trim().parse().ok())
        {
            return pid;
        }
        assert!(started.elapsed() < KILL_BOUND, "no pid in {text}");
        tokio::time::sleep(KILL_POLL).await;
    }
}

// Time and text of each TIMING line of a kind after a time
// Strictly after, the status read line can share the kill ms
fn timing_after<'a>(stderr: &'a str, kind: &str, from: u64) -> Vec<(u64, &'a str)> {
    stderr
        .lines()
        .filter_map(|line| line.find("TIMING ").map(|at| &line[at..]))
        .filter(|line| line.split_whitespace().nth(1) == Some(kind))
        .map(|line| {
            let at = line
                .split_whitespace()
                .find_map(|part| part.strip_prefix("at_unix_ms="))
                .and_then(|ms| ms.parse().ok())
                .unwrap_or_else(|| panic!("no time in {line}"));
            (at, line)
        })
        .filter(|(at, _)| *at > from)
        .collect()
}
