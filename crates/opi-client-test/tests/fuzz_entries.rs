// Fuzz harness entries (opi-hub dispatch)

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use opi_hub::{
    CommandDeadlines, FuzzHub, RpcState, ScriptedDiscoverySource, StaticTargetCatalog,
    SupervisorConfig, dispatch_for_fuzzing,
};
use opi_protocol::{ErrorCode, RPC_API_VERSION, WORKER_IPC_VERSION};
use opi_spawn::WorkerProgram;
use serde_json::{Value, json};

const UNUSED_DEADLINE: Duration = Duration::from_secs(2);

// First id of the sequential session ids
const FIRST_SESSION: &str = "sess-00000000000000000000000000000001";

// Fuzz opi-hub state (discovery finds nothing and is never reached)
// Worker never started (dispatch_for_fuzzing drops every job unrun)
fn fuzz_state() -> RpcState {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(PathBuf::from("never-started"), &[]),
        queue_capacity: 4,
        startup_timeout: UNUSED_DEADLINE,
        deadlines: CommandDeadlines::uniform(UNUSED_DEADLINE),
        max_restarts: 0,
        discovery_deadline: UNUSED_DEADLINE,
    };
    let discovery = ScriptedDiscoverySource::probes(Vec::new());
    RpcState::with_discovery(
        config,
        Arc::new(StaticTargetCatalog::default()),
        Box::new(discovery),
    )
}

fn reply(state: &RpcState, negotiated: bool, text: &str) -> Value {
    let wire = dispatch_for_fuzzing(state, negotiated, text).expect("a reply, not a job");
    serde_json::from_str(&wire).unwrap()
}

#[test]
fn dispatch_for_fuzzing_answers_as_the_connection_would() {
    let state = fuzz_state();
    assert_eq!(
        dispatch_for_fuzzing(&state, false, "not json").as_deref(),
        Some(
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error","data":{"action":"fix_request","code":"parse_error","origin":"request","target_state_uncertain":false}}}"#
        )
    );
    let status = reply(
        &state,
        true,
        r#"{"jsonrpc":"2.0","id":1,"method":"hub.status"}"#,
    );
    assert_eq!(status["id"], 1, "{status}");
    assert!(
        status["result"].is_object() && status.get("error").is_none(),
        "{status}"
    );
    assert_eq!(
        dispatch_for_fuzzing(
            &state,
            false,
            r#"{"jsonrpc":"2.0","id":2,"method":"probe.list"}"#
        )
        .as_deref(),
        Some(
            r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32014,"message":"protocol negotiation required","data":{"action":"fix_request","code":"negotiation_required","origin":"hub","target_state_uncertain":false}}}"#
        )
    );
    // Attach is a job run later by connection (dropped, no reply)
    let attach = json!({"jsonrpc": "2.0", "id": 3, "method": "session.attach",
        "params": {"client_id": "fuzz", "probe": "any-probe"}});
    assert_eq!(
        dispatch_for_fuzzing(&state, true, &attach.to_string()),
        None
    );
}

fn request(id: u64, method: &str, params: &Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string()
}

fn negotiate() -> String {
    request(
        1,
        "hub.negotiate",
        &json!({"client_api_version": RPC_API_VERSION}),
    )
}

// Attach to probe p, the one probe of the fuzz opi-hub
fn attach() -> String {
    request(
        2,
        "session.attach",
        &json!({"client_id": "fuzz", "probe": "p"}),
    )
}

// Negotiate then attach then halt then detach on probe p
fn session_input() -> String {
    [
        negotiate(),
        attach(),
        request(3, "debug.halt", &json!({"session_id": FIRST_SESSION})),
        request(
            4,
            "session.detach",
            &json!({"session_id": FIRST_SESSION, "client_id": "fuzz"}),
        ),
    ]
    .join("\n")
}

fn parsed(replies: &[String]) -> Vec<Value> {
    replies
        .iter()
        .map(|reply| serde_json::from_str(reply).unwrap())
        .collect()
}

#[test]
fn a_fuzz_input_attaches_halts_and_detaches_on_a_fresh_hub() {
    let hub = FuzzHub::new().unwrap();
    let replies = parsed(&hub.run(&session_input()));
    assert_eq!(replies.len(), 4, "{replies:?}");
    assert_eq!(
        replies[1]["result"]["status"]["session_id"], FIRST_SESSION,
        "{}",
        replies[1]
    );
    assert_eq!(replies[2]["result"]["ok"], true, "{}", replies[2]);
    assert!(replies[3].get("result").is_some(), "{}", replies[3]);
}

#[test]
fn each_fuzz_input_runs_on_a_fresh_hub() {
    let hub = FuzzHub::new().unwrap();
    let input = session_input();
    assert_eq!(hub.run(&input), hub.run(&input));
}

#[test]
fn a_fuzz_input_answers_the_same_inside_a_tokio_runtime() {
    let hub = FuzzHub::new().unwrap();
    let input = session_input();
    let plain = hub.run(&input);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _entered = runtime.enter();
    assert_eq!(hub.run(&input), plain);
}

#[test]
fn a_fuzz_input_runs_at_most_the_request_cap() {
    let hub = FuzzHub::new().unwrap();
    let input = vec![negotiate(); FuzzHub::MAX_REQUESTS + 1].join("\n");
    assert_eq!(hub.run(&input).len(), FuzzHub::MAX_REQUESTS);
}

#[test]
fn an_empty_or_malformed_fuzz_input_answers_without_panicking() {
    let hub = FuzzHub::new().unwrap();
    assert_eq!(hub.run(""), Vec::<String>::new());
    let replies = parsed(&hub.run("not json"));
    assert_eq!(replies.len(), 1, "{replies:?}");
    assert_eq!(replies[0]["error"]["code"], -32700, "{}", replies[0]);
}

// Generation no tape worker runs on (tape workers run on 1)
const STALE_GENERATION: u64 = 2;
// RAM word the tape memory reads ask for
const MEMORY_ADDRESS: u64 = 0x2000_0000;
const MEMORY_LENGTH: u64 = 4;
// RTT read wait the fuzz opi-hub cannot answer inline
const WAITED_RTT_MS: u64 = 100;
// Up channel ring and bytes of the fuzz opi-hub default RTT
const FUZZ_RTT_SIZE: u64 = 1024;
const FUZZ_RTT_TEXT: &str = "fuzz rtt\n";

// One tape input from its lines
fn tape(lines: &[String]) -> String {
    lines.join("\n")
}

// Request line on connection 1
fn send(id: u64, method: &str, params: &Value) -> String {
    format!(">{}", request(id, method, params))
}

// Tape reply line of this IPC version after its prefix
fn reply_line(prefix: &str, body: &Value) -> String {
    let line = json!({"version": WORKER_IPC_VERSION, "body": body});
    format!("{prefix}{line}")
}

// Worker reply line (ids stamped by the tape worker)
fn worker(body: &Value) -> String {
    reply_line("<", body)
}

// Cancel reply line (ids of the cancel line the abort wrote)
fn cancel_reply(body: &Value) -> String {
    reply_line("<c ", body)
}

fn attached() -> Value {
    json!({"reply": "attached", "target": "STM32F072RB", "transport": "swd", "cortex_m": true,
        "probe_serial": "SER-P"})
}

fn halted() -> Value {
    json!({"reply": "status", "run_state": "halted", "reset_seen": false})
}

fn halt_ack() -> Value {
    json!({"reply": "ack", "stop_reason": "user_halt"})
}

fn cancel_ack(will_stop: bool) -> Value {
    json!({"reply": "cancel_ack", "target_request_id": 0, "will_stop": will_stop})
}

// Negotiate then attach on probe p (attach and status read the tape)
fn tape_session() -> Vec<String> {
    vec![
        format!(">{}", negotiate()),
        format!(">{}", attach()),
        worker(&attached()),
        "<-".to_owned(),
        worker(&halted()),
    ]
}

fn halt() -> String {
    send(3, "debug.halt", &json!({"session_id": FIRST_SESSION}))
}

fn read_memory() -> String {
    send(
        3,
        "debug.read_memory",
        &json!({"session_id": FIRST_SESSION, "address": MEMORY_ADDRESS, "length": MEMORY_LENGTH}),
    )
}

fn status() -> String {
    send(4, "session.status", &json!({"session_id": FIRST_SESSION}))
}

// Tape session then the given lines, run on a fresh fuzz opi-hub
fn run_session(lines: &[String]) -> (Vec<Value>, Vec<Value>) {
    let mut input = tape_session();
    input.extend_from_slice(lines);
    let (replies, written) = FuzzHub::new().unwrap().run_tape(&tape(&input));
    (parsed(&replies), parsed(&written))
}

// Memory read aborted at once, then the given lines
fn run_aborted_read(after: &[String]) -> (Vec<Value>, Vec<Value>) {
    let mut lines = vec![read_memory(), "<!abort".to_owned()];
    lines.extend_from_slice(after);
    run_session(&lines)
}

fn error_code(reply: &Value) -> &Value {
    &reply["error"]["data"]["code"]
}

// Status of a session the rebuild could not reattach
fn assert_reattach_failed(status: &Value) {
    assert_eq!(status["result"]["run_state"], "detached", "{status}");
    assert_eq!(
        status["result"]["detached_reason"], "reattach_failed",
        "{status}"
    );
}

#[test]
fn a_tape_attached_reply_to_halt_answers_an_error() {
    let (replies, _) = run_session(&[halt(), worker(&attached()), status()]);
    assert_eq!(replies.len(), 4, "{replies:?}");
    assert_eq!(error_code(&replies[2]), "malformed_reply", "{}", replies[2]);
    assert_eq!(replies[3]["id"], 4, "{}", replies[3]);
}

#[test]
fn a_closed_tape_mid_command_starts_recovery() {
    let mut lines = vec!["<-".to_owned(), worker(&halt_ack())];
    lines.extend([halt(), status()]);
    let (replies, _) = run_session(&lines);
    assert_eq!(error_code(&replies[2]), "worker_crashed", "{}", replies[2]);
    assert_reattach_failed(&replies[3]);
}

#[test]
fn a_wrong_ipc_version_line_answers_worker_ipc() {
    let other = json!({"version": WORKER_IPC_VERSION + 1, "body": halt_ack()});
    let (replies, _) = run_session(&[halt(), format!("<{other}"), status()]);
    assert_eq!(error_code(&replies[2]), "worker_ipc", "{}", replies[2]);
    assert_reattach_failed(&replies[3]);
}

#[test]
fn a_stale_generation_line_is_skipped() {
    let stale = json!({"version": WORKER_IPC_VERSION, "generation": STALE_GENERATION,
        "body": {"reply": "error", "code": "access_fault", "message": "stale",
            "target_state_uncertain": false}});
    let (replies, _) = run_session(&[halt(), format!("<{stale}"), worker(&halt_ack())]);
    assert_eq!(replies[2]["result"]["ok"], true, "{}", replies[2]);
}

#[test]
fn an_abort_answered_by_another_reply_is_malformed() {
    let (replies, written) = run_aborted_read(&[cancel_reply(&json!({"reply": "ack"}))]);
    assert_eq!(error_code(&replies[2]), "malformed_reply", "{}", replies[2]);
    let (command, cancel) = (&written[2], &written[3]);
    assert_eq!(command["body"]["command"], "read_memory", "{command}");
    assert_eq!(cancel["body"]["command"], "cancel", "{cancel}");
    assert_eq!(
        cancel["body"]["target_request_id"], command["request_id"],
        "{cancel}"
    );
    let cancels = written
        .iter()
        .filter(|line| line["body"]["command"] == "cancel")
        .count();
    assert_eq!(cancels, 1, "{written:?}");
}

#[test]
fn an_abort_acked_without_stop_is_aborted() {
    let (replies, _) = run_aborted_read(&[cancel_reply(&cancel_ack(false))]);
    assert_eq!(error_code(&replies[2]), "aborted", "{}", replies[2]);
}

#[test]
fn an_abort_acked_with_stop_then_a_reply_is_aborted() {
    let memory = json!({"reply": "memory", "address": MEMORY_ADDRESS, "data": "AAAAAA=="});
    let (replies, _) = run_aborted_read(&[cancel_reply(&cancel_ack(true)), worker(&memory)]);
    assert_eq!(error_code(&replies[2]), "aborted", "{}", replies[2]);
}

#[test]
fn an_abort_with_nothing_after_is_aborted_not_crashed() {
    let (replies, _) = run_aborted_read(&[]);
    assert_eq!(error_code(&replies[2]), "aborted", "{}", replies[2]);
}

#[test]
fn an_abort_on_halt_writes_no_cancel() {
    let (replies, written) = run_session(&[halt(), "<!abort".to_owned()]);
    assert_eq!(error_code(&replies[2]), "aborted", "{}", replies[2]);
    assert_eq!(written[2]["body"]["command"], "halt", "{}", written[2]);
    assert!(
        written
            .iter()
            .all(|line| line["body"]["command"] != "cancel"),
        "{written:?}"
    );
}

#[test]
fn a_cancel_reply_with_no_abort_is_skipped() {
    let refused = json!({"reply": "error", "code": "access_fault", "message": "not skipped",
        "target_state_uncertain": false});
    let lines = [halt(), cancel_reply(&refused), worker(&halt_ack())];
    let (replies, _) = run_session(&lines);
    assert_eq!(replies[2]["result"]["ok"], true, "{}", replies[2]);
}

#[test]
fn an_uncertain_typed_error_marks_the_session_uncertain() {
    let uncertain = json!({"reply": "error", "code": "access_fault", "message": "uncertain",
        "target_state_uncertain": true});
    let lines = [
        halt(),
        worker(&uncertain),
        "<-".to_owned(),
        worker(&attached()),
        "<-".to_owned(),
        worker(&halted()),
        status(),
    ];
    let (replies, written) = run_session(&lines);
    assert_eq!(
        replies[2]["error"]["code"],
        ErrorCode::CommandOutcomeUnknown.code(),
        "{}",
        replies[2]
    );
    assert_eq!(error_code(&replies[2]), "access_fault", "{}", replies[2]);
    assert_eq!(
        replies[2]["error"]["data"]["target_state_uncertain"], true,
        "{}",
        replies[2]
    );
    // Uncertain target is reattached, not asked for its status
    assert_eq!(written[3]["body"]["command"], "attach", "{}", written[3]);
    assert_eq!(replies[3]["result"]["target_epoch"], 2, "{}", replies[3]);
}

// Negotiate, attach, RTT subscribe, then run requests on FuzzHub
fn run_rtt(after: &[String]) -> Vec<Value> {
    let mut input = vec![
        negotiate(),
        attach(),
        request(3, "rtt.subscribe", &json!({"session_id": FIRST_SESSION})),
    ];
    input.extend_from_slice(after);
    parsed(&FuzzHub::new().unwrap().run(&input.join("\n")))
}

fn rtt_read(id: u64, wait_ms: u64) -> String {
    request(
        id,
        "rtt.read",
        &json!({"session_id": FIRST_SESSION, "channel": 0, "from": "oldest",
            "max_bytes": 64, "wait_ms": wait_ms}),
    )
}

#[test]
fn rtt_on_the_default_fuzz_hub_attaches() {
    let replies = run_rtt(&[]);
    assert_eq!(
        replies[2]["result"]["channels"],
        json!([{"number": 0, "size": FUZZ_RTT_SIZE, "mode": "trim"}]),
        "{}",
        replies[2]
    );
}

#[test]
fn a_second_connection_cannot_take_held_control() {
    let lines = [
        format!("@2>{}", negotiate()),
        format!(
            "@2>{}",
            request(
                2,
                "session.acquire_control",
                &json!({"session_id": FIRST_SESSION, "client_id": "second"}),
            )
        ),
    ];
    let (replies, _) = run_session(&lines);
    assert!(replies[3].get("error").is_some(), "{}", replies[3]);
    assert_eq!(
        replies[3]["error"]["data"]["holder"]["connection_id"], 1,
        "{}",
        replies[3]
    );
}

// Watched address of the tape watchpoint rows
const WATCHED: u64 = 0x2000_0010;

// Negotiate then attach to a target with two watchpoint units
fn watching_tape_session() -> Vec<String> {
    let mut attached = attached();
    attached["watchpoint_count"] = json!(2);
    vec![
        format!(">{}", negotiate()),
        format!(">{}", attach()),
        worker(&attached),
        "<-".to_owned(),
        worker(&json!({"reply": "status", "run_state": "running", "reset_seen": false})),
    ]
}

// A halt reply that names the matched watchpoint, then one refused status
// read: session.status still names it
#[test]
fn a_refused_status_read_after_a_watchpoint_halt_keeps_the_watchpoint_in_the_status() {
    let refused = json!({"reply": "error", "code": "core_state_unknown",
        "message": "status refused", "target_state_uncertain": false});
    let mut lines = watching_tape_session();
    lines.extend([
        send(
            3,
            "debug.set_watchpoint",
            &json!({"session_id": FIRST_SESSION, "address": WATCHED, "access": "write"}),
        ),
        worker(&json!({"reply": "ack"})),
        send(4, "debug.halt", &json!({"session_id": FIRST_SESSION})),
        worker(&json!({"reply": "ack", "stop_reason": "watchpoint", "watchpoints": [WATCHED]})),
        send(5, "session.status", &json!({"session_id": FIRST_SESSION})),
        worker(&refused),
    ]);
    let (replies, written) = FuzzHub::new().unwrap().run_tape(&tape(&lines));
    let (replies, written) = (parsed(&replies), parsed(&written));
    assert_eq!(replies.len(), 5, "{replies:?}");
    for set_or_halt in &replies[2..4] {
        assert_eq!(set_or_halt["result"]["ok"], true, "{set_or_halt}");
    }
    // The status request did read the worker after the halt
    let commands: Vec<&Value> = written
        .iter()
        .map(|line| &line["body"]["command"])
        .collect();
    let halt = commands.iter().position(|command| *command == "halt");
    assert!(
        halt.is_some_and(|halt| commands[halt..].iter().any(|command| *command == "status")),
        "{commands:?}"
    );
    let status = &replies[4]["result"];
    assert_eq!(status["run_state"], "halted", "{status}");
    assert_eq!(status["stop_reason"], "watchpoint", "{status}");
    assert_eq!(status["watchpoint_address"], WATCHED, "{status}");
}

#[test]
fn a_tape_input_answers_the_same_twice() {
    let hub = FuzzHub::new().unwrap();
    let mut lines = tape_session();
    lines.extend([halt(), worker(&halt_ack()), status()]);
    let input = tape(&lines);
    let (first, _) = hub.run_tape(&input);
    let _ = hub.run_tape(&tape(&tape_session()));
    let (again, _) = hub.run_tape(&input);
    assert_eq!(first, again);
}

#[test]
fn rtt_read_on_the_default_fuzz_hub_answers_at_once() {
    let replies = run_rtt(&[rtt_read(4, 0), rtt_read(5, WAITED_RTT_MS)]);
    // No poll runs inline, so the ring holds no bytes yet
    assert_eq!(replies.len(), 4, "{replies:?}");
    assert_eq!(replies[3]["result"]["attached"], true, "{}", replies[3]);
    assert_eq!(replies[3]["result"]["stopped"], "timeout", "{}", replies[3]);
    assert_eq!(replies[3]["result"]["text"], "", "{}", replies[3]);
}

#[test]
fn rtt_read_after_a_halt_returns_the_pending_bytes() {
    let halt = request(4, "debug.halt", &json!({"session_id": FIRST_SESSION}));
    let replies = run_rtt(&[halt, rtt_read(5, 0)]);
    // Halt catch-up drain fills the ring with no poll tick
    assert_eq!(replies[3]["result"]["ok"], true, "{}", replies[3]);
    assert_eq!(
        replies[4]["result"]["text"], FUZZ_RTT_TEXT,
        "{}",
        replies[4]
    );
}
