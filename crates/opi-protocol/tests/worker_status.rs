use opi_protocol::{
    CommandEnvelope, ReplyEnvelope, StopReason, WorkerCommand, WorkerReply, WorkerRunState,
};
use serde_json::{Value, json};

// Status reply: running, locked_up or halted with frozen reason
// Refuse other words, generated fixtures decode the same
#[test]
fn worker_status_replies_round_trip_and_refuse_values_outside_the_vocabulary() {
    let reply = |body: &Value| serde_json::from_value::<WorkerReply>(body.clone());
    let command = serde_json::to_value(WorkerCommand::Status).unwrap();
    assert_eq!(command, json!({"command": "status"}));
    assert_eq!(
        serde_json::from_value::<WorkerCommand>(command).unwrap(),
        WorkerCommand::Status
    );
    let running = WorkerReply::Status {
        run_state: WorkerRunState::Running,
        stop_reason: None,
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    };
    let body = json!({"reply": "status", "run_state": "running", "reset_seen": false});
    assert_eq!(serde_json::to_value(&running).unwrap(), body);
    assert_eq!(reply(&body).unwrap(), running);
    let locked_up = WorkerReply::Status {
        run_state: WorkerRunState::LockedUp,
        stop_reason: None,
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    };
    let body = json!({"reply": "status", "run_state": "locked_up", "reset_seen": false});
    assert_eq!(serde_json::to_value(&locked_up).unwrap(), body);
    assert_eq!(reply(&body).unwrap(), locked_up);
    let reasons = [
        (StopReason::UserHalt, "user_halt"),
        (StopReason::Breakpoint, "breakpoint"),
        (StopReason::Watchpoint, "watchpoint"),
        (StopReason::Fault, "fault"),
        (StopReason::Reset, "reset"),
        (StopReason::Step, "step"),
        (StopReason::Unknown, "unknown"),
    ];
    for (reason, wire) in reasons {
        let halted = WorkerReply::Status {
            run_state: WorkerRunState::Halted,
            stop_reason: Some(reason),
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        };
        let body = json!({"reply": "status", "run_state": "halted", "stop_reason": wire, "reset_seen": false});
        assert_eq!(serde_json::to_value(&halted).unwrap(), body, "{wire}");
        assert_eq!(reply(&body).unwrap(), halted, "{wire}");
    }
    let refused = [
        json!({"reply": "status", "run_state": "halted", "stop_reason": "halted", "reset_seen": false}),
        json!({"reply": "status", "run_state": "halted", "stop_reason": "running", "reset_seen": false}),
        json!({"reply": "status", "run_state": "halted", "stop_reason": "USER_HALT", "reset_seen": false}),
        json!({"reply": "status", "run_state": "halted", "stop_reason": "user-halt", "reset_seen": false}),
        json!({"reply": "status", "run_state": "halted", "stop_reason": "", "reset_seen": false}),
        json!({"reply": "status", "run_state": "halted", "stop_reason": 0, "reset_seen": false}),
        json!({"reply": "status", "run_state": "sleeping", "reset_seen": false}),
        json!({"reply": "status", "run_state": "unknown", "reset_seen": false}),
        json!({"reply": "status", "run_state": "Running", "reset_seen": false}),
        json!({"reply": "status", "run_state": "", "reset_seen": false}),
        json!({"reply": "status", "run_state": null, "reset_seen": false}),
        json!({"reply": "status"}),
        json!({"reply": "status", "stop_reason": "breakpoint", "reset_seen": false}),
    ];
    for body in &refused {
        assert!(reply(body).is_err(), "{body}");
    }
    let fixture = |name: &str| -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/fixtures")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    };
    let command = fixture("worker_cmd_status.json");
    let decoded: CommandEnvelope = serde_json::from_value(command.clone()).unwrap();
    assert_eq!(decoded.body, WorkerCommand::Status);
    assert_eq!(serde_json::to_value(&decoded).unwrap(), command);
    let positive = fixture("worker_reply_status.json");
    let decoded: ReplyEnvelope = serde_json::from_value(positive.clone()).unwrap();
    assert_eq!(
        decoded.body,
        WorkerReply::Status {
            run_state: WorkerRunState::Halted,
            stop_reason: Some(StopReason::Breakpoint),
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        }
    );
    assert_eq!(serde_json::to_value(&decoded).unwrap(), positive);
    let negative = fixture("neg_worker_status_unknown_reason.json");
    assert!(serde_json::from_value::<ReplyEnvelope>(negative).is_err());
}

// Ack reply: no stop reason or a frozen StopReason
// Refuse any other word, as in status
#[test]
fn worker_ack_replies_carry_a_frozen_stop_reason_or_none_and_refuse_any_other() {
    let reply = |body: &Value| serde_json::from_value::<WorkerReply>(body.clone());
    assert_eq!(
        reply(&json!({"reply": "ack"})).unwrap(),
        WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None
        }
    );
    let reasons = [
        (StopReason::UserHalt, "user_halt"),
        (StopReason::Breakpoint, "breakpoint"),
        (StopReason::Watchpoint, "watchpoint"),
        (StopReason::Fault, "fault"),
        (StopReason::Reset, "reset"),
        (StopReason::Step, "step"),
        (StopReason::Unknown, "unknown"),
    ];
    for (reason, wire) in reasons {
        let body = json!({"reply": "ack", "stop_reason": wire});
        assert_eq!(
            reply(&body).unwrap(),
            WorkerReply::Ack {
                stop_reason: Some(reason),
                watchpoints: Vec::new(),
                semihosting: None,
            },
            "{wire}"
        );
    }
    let refused = [
        json!({"reply": "ack", "stop_reason": "halted"}),
        json!({"reply": "ack", "stop_reason": "running"}),
        json!({"reply": "ack", "stop_reason": "USER_HALT"}),
        json!({"reply": "ack", "stop_reason": "user-halt"}),
        json!({"reply": "ack", "stop_reason": ""}),
        json!({"reply": "ack", "stop_reason": 0}),
    ];
    for body in &refused {
        assert!(reply(body).is_err(), "{body}");
    }
}

// Status reply reset_seen: required, boolean only
#[test]
fn a_status_reply_carries_reset_seen_and_is_refused_without_it() {
    let reply = |body: &Value| serde_json::from_value::<WorkerReply>(body.clone());
    let reset = WorkerReply::Status {
        run_state: WorkerRunState::Running,
        stop_reason: None,
        reset_seen: true,
        semihosting: None,
        watchpoints: Vec::new(),
    };
    let body = json!({"reply": "status", "run_state": "running", "reset_seen": true});
    assert_eq!(serde_json::to_value(&reset).unwrap(), body);
    assert_eq!(reply(&body).unwrap(), reset);
    let halted = WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::Reset),
        reset_seen: true,
        semihosting: None,
        watchpoints: Vec::new(),
    };
    let body = json!({"reply": "status", "run_state": "halted", "stop_reason": "reset", "reset_seen": true});
    assert_eq!(serde_json::to_value(&halted).unwrap(), body);
    assert_eq!(reply(&body).unwrap(), halted);
    for refused in [
        json!({"reply": "status", "run_state": "running"}),
        json!({"reply": "status", "run_state": "running", "reset_seen": null}),
        json!({"reply": "status", "run_state": "running", "reset_seen": 1}),
        json!({"reply": "status", "run_state": "running", "reset_seen": "true"}),
    ] {
        assert!(reply(&refused).is_err(), "{refused}");
    }
    // IPC version whose attach says the client had the core running, and
    // whose halt reply carries a semihosting report
    assert_eq!(opi_protocol::WORKER_IPC_VERSION, 28);
}
