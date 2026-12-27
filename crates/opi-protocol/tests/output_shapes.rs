use opi_protocol::{
    ControlHow, FlashProgressParams, Lenient, SessionControlChangedParams, SessionOperationParams,
    SessionStateChangedParams, SessionSubscriptionOverflowedParams, SessionTargetRecoveredParams,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

// opi-hub 0.1.0 event params, by hand so joint changes still fail
// Add new optional members to full shape, required ones break minimal

const SESSION: &str = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";

// Read shape as T, write it back and compare
//   written: shape plus null members this build always writes
fn reads_back<T: DeserializeOwned + Serialize>(event: &str, shape: Value, written: &Value) {
    let read: T = serde_json::from_value(shape)
        .unwrap_or_else(|error| panic!("{event}: the 0.1.0 shape no longer reads: {error}"));
    assert_eq!(
        &serde_json::to_value(read).unwrap(),
        written,
        "{event}: a member read back with another value"
    );
}

fn reads_back_unchanged<T: DeserializeOwned + Serialize>(event: &str, shape: &Value) {
    reads_back::<T>(event, shape.clone(), shape);
}

// Contract required members only, nullable ones null
#[test]
fn every_event_reads_its_minimal_0_1_0_shape() {
    let probe = json!({"selector": "dap:0", "serial": null, "kind": "cmsis_dap"});
    // Member of older hubs, skipped when read
    let mut old_probe = probe.clone();
    old_probe["connection_state"] = json!("in_use");
    reads_back::<SessionStateChangedParams>(
        "session.state_changed",
        json!({"event_seq": 9, "session_id": SESSION, "status": {
            "session_id": SESSION, "run_state": "running", "controller": null, "target": null,
            "probe": old_probe, "target_epoch": 1
        }}),
        &json!({"event_seq": 9, "session_id": SESSION, "status": {
            "session_id": SESSION, "run_state": "running", "controller": null, "target": null,
            "probe": probe, "target_epoch": 1,
            "stop_reason": null, "detached_reason": null,
            "gdb_address": null, "gdb_port_fallback": false
        }}),
    );
    reads_back::<SessionControlChangedParams>(
        "session.control_changed",
        json!({"event_seq": 42, "session_id": SESSION,
            "from": {"role": "controller", "connection_id": 7},
            "to": {"role": "controller", "connection_id": 9}}),
        &json!({"event_seq": 42, "session_id": SESSION,
            "from": {"role": "controller", "connection_id": 7, "client_id": null},
            "to": {"role": "controller", "connection_id": 9, "client_id": null},
            "reason": null}),
    );
    reads_back::<SessionControlChangedParams>(
        "session.control_changed with no owners",
        json!({"event_seq": 43, "session_id": SESSION, "from": null, "to": null}),
        &json!({"event_seq": 43, "session_id": SESSION, "from": null, "to": null, "reason": null}),
    );
    reads_back_unchanged::<SessionOperationParams>(
        "session.operation",
        &json!({"event_seq": 11, "session_id": SESSION,
            "operation": {"operation_id": 11, "kind": "debug.halt"}, "phase": "issued"}),
    );
    reads_back_unchanged::<SessionTargetRecoveredParams>(
        "session.target_recovered",
        &json!({"event_seq": 13, "session_id": SESSION, "target_epoch": 2, "reason": "target_lost"}),
    );
    reads_back_unchanged::<FlashProgressParams>(
        "flash.progress",
        &json!({"event_seq": 50, "session_id": SESSION, "operation_id": 11, "stage": "program",
            "bytes_done": 2048, "total_bytes": 4096}),
    );
    reads_back_unchanged::<SessionSubscriptionOverflowedParams>(
        "session.subscription_overflowed",
        &json!({"lost": {"first_event_seq": 7, "last_event_seq": 4200},
            "sessions": [{"session_id": SESSION, "halts": {}, "recoveries": 0}],
            "other_sessions": {"halts": {}, "recoveries": 0}}),
    );
}

// Every member set, pins nested types behind optional members
// target_recovered and flash.progress have no optional members
#[test]
fn every_event_reads_its_full_0_1_0_shape() {
    let state_changed = json!({"event_seq": 9, "session_id": SESSION, "status": {
        "session_id": SESSION, "run_state": "halted",
        "controller": {"role": "controller", "connection_id": 7, "client_id": "cli", "kind": "rpc"},
        "observers": 2,
        "target": {
            "probe_rs_target": "STM32F072RB", "transport": "swd", "provenance": "builtin",
            "identity_confidence": "explicit", "identity_warning": "identity_unverified"
        },
        "probe": {"selector": "dap:0", "serial": "DAP-0001", "kind": "cmsis_dap", "connection_state": "in_use"},
        "target_epoch": 1,
        "current_operation": {"operation_id": 11, "kind": "debug.halt"},
        "stop_reason": "breakpoint",
        "detached_reason": "reattach_failed"
    }});
    let mut written = state_changed.clone();
    written["status"]
        .as_object_mut()
        .unwrap()
        .remove("current_operation");
    // Member of older hubs, skipped when read
    written["status"]["probe"]
        .as_object_mut()
        .unwrap()
        .remove("connection_state");
    written["status"]["gdb_address"] = Value::Null;
    written["status"]["gdb_port_fallback"] = json!(false);
    reads_back::<SessionStateChangedParams>(
        "session.state_changed",
        state_changed.clone(),
        &written,
    );
    // Session GDB door
    let mut with_door = written;
    with_door["status"]["gdb_address"] = json!("127.0.0.1:50001");
    with_door["status"]["gdb_port_fallback"] = json!(false);
    reads_back_unchanged::<SessionStateChangedParams>("session.state_changed", &with_door);
    // System-chosen port though probe has a fixed one
    with_door["status"]["gdb_port_fallback"] = json!(true);
    reads_back_unchanged::<SessionStateChangedParams>("session.state_changed", &with_door);
    reads_back::<SessionControlChangedParams>(
        "session.control_changed",
        json!({"event_seq": 42, "session_id": SESSION,
            "from": {"role": "controller", "connection_id": 7, "client_id": "cli", "kind": "rpc"},
            "to": {"role": "controller", "connection_id": 9, "client_id": "gdb", "kind": "gdb"}}),
        &json!({"event_seq": 42, "session_id": SESSION,
            "from": {"role": "controller", "connection_id": 7, "client_id": "cli", "kind": "rpc"},
            "to": {"role": "controller", "connection_id": 9, "client_id": "gdb", "kind": "gdb"},
            "reason": null}),
    );
    // Force reason
    reads_back_unchanged::<SessionControlChangedParams>(
        "session.control_changed",
        &json!({"event_seq": 43, "session_id": SESSION,
            "from": {"role": "controller", "connection_id": 7, "client_id": "cli", "kind": "rpc"},
            "to": {"role": "controller", "connection_id": 9, "client_id": "gdb", "kind": "gdb"},
            "reason": "bench reset"}),
    );
    reads_back_unchanged::<SessionOperationParams>(
        "session.operation",
        &json!({"event_seq": 12, "session_id": SESSION,
        "operation": {"operation_id": 12, "kind": "debug.write_memory"}, "phase": "result",
        "origin": {"connection_id": 7, "client_id": "cli"},
        "error": {
            "code": "write_fault", "detail": "bus fault", "target_state_uncertain": true,
            "address": 536_870_912_u64, "completed_bytes": 256, "cpuid": 1_090_552_832_u64,
            "reads": [{"address": 3_758_157_056_u64, "width_bits": 32, "value": 1_090_552_832_u64}]
        }}),
    );
    // Memory summaries with client-named width
    for (kind, summary) in [
        (
            "debug.read_memory",
            json!({"address": 536_870_912_u64, "length": 256, "access_width": 16}),
        ),
        (
            "debug.write_memory",
            json!({"address": 536_870_912_u64, "length": 4, "data": "AQIDBA==", "access_width": 8}),
        ),
    ] {
        reads_back_unchanged::<SessionOperationParams>(
            "session.operation",
            &json!({"event_seq": 13, "session_id": SESSION,
            "operation": {"operation_id": 13, "kind": kind}, "phase": "issued",
            "origin": {"connection_id": 7, "client_id": "cli", "kind": "rpc"},
            "summary": summary}),
        );
    }
    reads_back_unchanged::<SessionSubscriptionOverflowedParams>(
        "session.subscription_overflowed",
        &json!({"lost": {"first_event_seq": 7, "last_event_seq": 4200},
            "sessions": [{"session_id": SESSION, "halts": {
                "user_halt": 1, "breakpoint": 2, "watchpoint": 3, "fault": 4, "reset": 5, "step": 6,
                "unknown": 7
            }, "recoveries": 1}],
            "other_sessions": {"halts": {
                "user_halt": 1, "breakpoint": 1, "watchpoint": 1, "fault": 1, "reset": 1, "step": 1,
                "unknown": 1
            }, "recoveries": 2}}),
    );
}

// Later hub summary and duration members read back unchanged
// Every summary member set, shapes above omit them
#[test]
fn an_operations_summary_and_duration_read_back_unchanged() {
    let event = |phase: &str, kind: &str, extra: Value| {
        let mut shape = json!({"event_seq": 14, "session_id": SESSION,
            "operation": {"operation_id": 14, "kind": kind}, "phase": phase,
            "origin": {"connection_id": 7, "client_id": "cli", "kind": "rpc"}});
        shape
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        shape
    };
    for shape in [
        event(
            "issued",
            "flash.program",
            json!({"summary": {
            "image_bytes": 57_344, "base_address": 134_217_728_u64, "format": "raw"}}),
        ),
        event(
            "issued",
            "flash.erase",
            json!({"summary": {"region": "main"}}),
        ),
        event(
            "issued",
            "debug.read_memory",
            json!({"summary": {
            "address": 536_870_912_u64, "length": 256}}),
        ),
        event(
            "issued",
            "debug.write_memory",
            json!({"summary": {
            "address": 536_870_912_u64, "length": 4, "data": "AQIDBA=="}}),
        ),
        event(
            "result",
            "flash.program",
            json!({"duration_ms": 6360, "summary": {
            "outcome": "verified", "bytes_written": 57_344}}),
        ),
        event(
            "result",
            "debug.read_memory",
            json!({"duration_ms": 3, "summary": {
            "data": "AAECAwQFBgcICQoLDA0ODw=="}}),
        ),
        event("cancelled", "flash.program", json!({"duration_ms": 41})),
    ] {
        reads_back_unchanged::<SessionOperationParams>("session.operation", &shape);
    }
}

// Debug summaries and key change how read back unchanged
// Missing how stays absent, unknown how reads as unknown
#[test]
fn a_key_changes_how_and_the_debug_summary_members_read_back_unchanged() {
    let event = |phase: &str, kind: &str, summary: Value| {
        json!({"event_seq": 15, "session_id": SESSION,
            "operation": {"operation_id": 15, "kind": kind}, "phase": phase,
            "origin": {"connection_id": 7, "client_id": "cli", "kind": "rpc"},
            "summary": summary})
    };
    for shape in [
        event(
            "issued",
            "debug.write_register",
            json!({"register": "r0", "value": 305_419_896_u64}),
        ),
        event("issued", "debug.read_register", json!({"register": "pc"})),
        event(
            "issued",
            "debug.set_breakpoint",
            json!({"address": 134_217_984_u64, "breakpoint_kind": "hardware"}),
        ),
        event(
            "issued",
            "debug.set_watchpoint",
            json!({"address": 536_870_928_u64, "access": "write"}),
        ),
        event(
            "issued",
            "debug.clear_watchpoint",
            json!({"address": 536_870_928_u64}),
        ),
        event(
            "result",
            "debug.read_register",
            json!({"value": 305_419_896_u64}),
        ),
        event(
            "result",
            "debug.reset_halt",
            json!({"stop_reason": "reset"}),
        ),
    ] {
        reads_back_unchanged::<SessionOperationParams>("session.operation", &shape);
    }
    let seized = |how: Option<&str>| {
        let mut shape = json!({"event_seq": 44, "session_id": SESSION,
            "from": {"role": "controller", "connection_id": 7, "client_id": "cli", "kind": "rpc"},
            "to": null, "reason": null});
        if let Some(how) = how {
            shape["how"] = how.into();
        }
        shape
    };
    for how in [
        "acquire",
        "release",
        "force",
        "disconnect",
        "loss",
        "teleport",
    ] {
        reads_back_unchanged::<SessionControlChangedParams>(
            "session.control_changed",
            &seized(Some(how)),
        );
    }
    reads_back_unchanged::<SessionControlChangedParams>("session.control_changed", &seized(None));
    let old: SessionControlChangedParams = serde_json::from_value(seized(None)).unwrap();
    assert_eq!(old.how, None);
    let forced: SessionControlChangedParams =
        serde_json::from_value(seized(Some("force"))).unwrap();
    assert_eq!(forced.how, Some(Lenient::Known(ControlHow::Force)));
    let unknown: SessionControlChangedParams =
        serde_json::from_value(seized(Some("teleport"))).unwrap();
    assert_eq!(unknown.how, Some(Lenient::Unknown("teleport".into())));
}

// Withheld door reads back with its holder and with none
#[test]
fn the_session_status_reads_back_a_withheld_door_with_and_without_its_holder() {
    for text in [
        include_str!("../../../contracts/fixtures/res_session_status_gdb_door_withheld.json"),
        include_str!(
            "../../../contracts/fixtures/res_session_status_gdb_door_withheld_unnamed.json"
        ),
    ] {
        let status = serde_json::from_str::<Value>(text).unwrap()["result"].clone();
        let read: opi_protocol::SessionStatus = serde_json::from_value(status.clone()).unwrap();
        let written = serde_json::to_value(&read).unwrap();
        assert_eq!(
            written["gdb_door_withheld"], status["gdb_door_withheld"],
            "{written}"
        );
        let withheld = read.gdb_door_withheld.expect("no withheld door");
        assert_eq!(withheld.port, 3333);
        assert_eq!(
            withheld.holder.as_deref(),
            status["gdb_door_withheld"]["holder"].as_str()
        );
    }
}
