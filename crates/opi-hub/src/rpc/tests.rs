use super::fuzz::probe_record;
use super::test_hub::{TestSocket, dial_task, dial_test_hub_over};
use super::upgrade::HubStream;
use super::*;
use crate::BreakpointRefusal;
use crate::ConnectionId;
use crate::action_log::tests::{held_action_log, lines_of, log_file};
use crate::action_log::{ActionLine, ActionLog, Event, Gate, Outcome, Settings};
use crate::lifecycle::LineKind;
use crate::sessions::closed_line;
use crate::sessions::command_policy;
use crate::sessions::test_driver;
use crate::sessions::test_driver::TestHub;
use crate::{
    CatalogConfig, CommandDeadlines, HubTargetCatalog, ProbeRecord, ScriptedDiscoverySource,
    ScriptedWorker, ScriptedWorkerFactory, StaticTargetCatalog, WatchpointRefusal, WorkerProgram,
};
use opi_protocol::{
    DetectionReason, FlashOutcome, MAX_IPC_LINE_BYTES, MutationRefusal, WorkerErrorCode,
};
use opi_spawn::scripted_worker;
use opi_target_catalog::TargetError;
use opi_test_dial::{reply_to, reply_with_id};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const USER_DEBUG: &str =
    include_str!("../../../opi-target-catalog/tests/fixtures/catalog/user-debug-only.yaml");
const USER_FLASH: &str =
    include_str!("../../../opi-target-catalog/tests/fixtures/catalog/user-flash-capable.yaml");
const CORRECTED: &str =
    include_str!("../../../opi-target-catalog/tests/fixtures/catalog/corrected-family.yaml");

// Sample lists guarded by exhaustive matches
// New enum variant fails to compile until listed
fn every_worker_error() -> Vec<WorkerError> {
    let typed = |code, uncertain: bool| WorkerError::Typed {
        code,
        message: String::new(),
        target_state_uncertain: uncertain.into(),
        flash_unchanged: false,
        verify_effect: None,
    };
    let samples = vec![
        WorkerError::QueueFull,
        WorkerError::Timeout,
        WorkerError::Malformed("x".into()),
        WorkerError::Crashed,
        WorkerError::Stopped,
        WorkerError::Aborted,
        WorkerError::Cancelled,
        WorkerError::Ipc("x".into()),
        typed(WorkerErrorCode::CoreNotHalted, false),
        typed(WorkerErrorCode::TargetLost, false),
        typed(WorkerErrorCode::ProbeFailed, true),
        typed(WorkerErrorCode::UnsupportedAccessWidth, false),
        write_fault(WorkerErrorCode::AccessFault, false),
        write_fault(WorkerErrorCode::ProbeFailed, true),
        WorkerError::ReadFault {
            code: WorkerErrorCode::AccessFault,
            message: "faulted".into(),
            target_state_uncertain: false.into(),
            address: 0x2000_0010,
        },
        WorkerError::ProbeMismatch {
            message: "x".into(),
        },
        WorkerError::LineTooLong { bytes: 0 },
        WorkerError::Catalog {
            message: "x".into(),
        },
        WorkerError::DeadlineStopped { completed_bytes: 0 },
        WorkerError::DeadlineStopped {
            completed_bytes: 1024,
        },
        WorkerError::CancelledAfterWrite { completed_bytes: 0 },
        WorkerError::CancelledAfterWrite {
            completed_bytes: 1024,
        },
        WorkerError::Expired,
    ];
    for sample in &samples {
        match sample {
            WorkerError::QueueFull
            | WorkerError::Timeout
            | WorkerError::Malformed(_)
            | WorkerError::Crashed
            | WorkerError::Stopped
            | WorkerError::Aborted
            | WorkerError::Cancelled
            | WorkerError::Ipc(_)
            | WorkerError::Typed { .. }
            | WorkerError::WriteFault { .. }
            | WorkerError::ReadFault { .. }
            | WorkerError::ProbeMismatch { .. }
            | WorkerError::Catalog { .. }
            | WorkerError::DeadlineStopped { .. }
            | WorkerError::CancelledAfterWrite { .. }
            | WorkerError::LineTooLong { .. }
            | WorkerError::Expired => {}
        }
    }
    samples
}

fn write_fault(code: WorkerErrorCode, uncertain: bool) -> WorkerError {
    WorkerError::WriteFault {
        code,
        message: "faulted".into(),
        target_state_uncertain: uncertain.into(),
        address: 0x2000_0010,
        completed_bytes: 16,
    }
}

#[test]
fn a_write_fault_maps_as_a_typed_failure_and_adds_where_and_how_much() {
    let typed = |code, uncertain: bool| WorkerError::Typed {
        code,
        message: "faulted".into(),
        target_state_uncertain: uncertain.into(),
        flash_unchanged: false,
        verify_effect: None,
    };
    // Same code rule as typed failure (survivable refusal, uncertain, lost)
    for (code, uncertain, rpc_code) in [
        (WorkerErrorCode::AccessFault, false, -32030),
        (WorkerErrorCode::ProbeFailed, true, -32010),
        (WorkerErrorCode::TargetLost, false, -32010),
        (WorkerErrorCode::TargetLost, true, -32010),
        (WorkerErrorCode::TargetOperationFailed, true, -32016),
    ] {
        let (typed_code, typed_data) = worker_failure(&typed(code, uncertain));
        let (fault_code, fault_data) = worker_failure(&write_fault(code, uncertain));
        assert_eq!(typed_code, rpc_code, "{code:?}");
        assert_eq!(fault_code, rpc_code, "{code:?}");
        let mut expected = typed_data.unwrap();
        // data.code is worker wire name
        assert_eq!(expected["code"], code.as_str(), "{code:?}");
        expected["address"] = json!(0x2000_0010);
        expected["completed_bytes"] = json!(16);
        assert_eq!(fault_data.unwrap(), expected, "{code:?}");
    }
    assert_eq!(
        command_loss(&write_fault(WorkerErrorCode::AccessFault, false)),
        None
    );
    assert_eq!(
        command_loss(&write_fault(WorkerErrorCode::ProbeFailed, true)),
        Some(crate::HubLoss::OutcomeUncertain)
    );
}

fn read_fault(code: WorkerErrorCode, uncertain: bool) -> WorkerError {
    WorkerError::ReadFault {
        code,
        message: "faulted".into(),
        target_state_uncertain: uncertain.into(),
        address: 0x2000_0400,
    }
}

#[test]
fn a_read_fault_maps_as_a_typed_failure_and_adds_where_only() {
    let typed = |code, uncertain: bool| WorkerError::Typed {
        code,
        message: "faulted".into(),
        target_state_uncertain: uncertain.into(),
        flash_unchanged: false,
        verify_effect: None,
    };
    for (code, uncertain, rpc_code) in [
        (WorkerErrorCode::AccessFault, false, -32030),
        (WorkerErrorCode::ProbeFailed, true, -32010),
        (WorkerErrorCode::TargetLost, false, -32010),
        (WorkerErrorCode::TargetLost, true, -32010),
        (WorkerErrorCode::ProbeDisconnected, true, -32010),
        (WorkerErrorCode::TargetOperationFailed, true, -32016),
    ] {
        let (typed_code, typed_data) = worker_failure(&typed(code, uncertain));
        let (fault_code, fault_data) = worker_failure(&read_fault(code, uncertain));
        assert_eq!(typed_code, rpc_code, "{code:?}");
        assert_eq!(fault_code, rpc_code, "{code:?}");
        let mut expected = typed_data.unwrap();
        expected["address"] = json!(0x2000_0400);
        assert_eq!(fault_data.unwrap(), expected, "{code:?}");
    }
    let (_, data) = worker_failure(&read_fault(WorkerErrorCode::AccessFault, false));
    let data = data.unwrap();
    let mut keys: Vec<&str> = data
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
            "address",
            "code",
            "detail",
            "origin",
            "target_state_uncertain"
        ]
    );
    assert_eq!(data["code"], "access_fault");
    assert_eq!(data["target_state_uncertain"], false);
    assert_eq!(
        command_loss(&read_fault(WorkerErrorCode::AccessFault, false)),
        None
    );
    assert_eq!(
        command_loss(&read_fault(WorkerErrorCode::ProbeFailed, true)),
        Some(crate::HubLoss::OutcomeUncertain)
    );
}

// One sample per SessionError variant
#[allow(clippy::too_many_lines)]
fn every_hub_error() -> Vec<SessionError> {
    let discovery = [
        DiscoveryFailure::NoDevice,
        DiscoveryFailure::Permission("x".into()),
        DiscoveryFailure::Busy("x".into()),
        DiscoveryFailure::Backend("x".into()),
        DiscoveryFailure::AmbiguousSelection {
            name: "p".into(),
            candidates: vec![],
        },
    ];
    for sample in &discovery {
        match sample {
            DiscoveryFailure::NoDevice
            | DiscoveryFailure::Permission(_)
            | DiscoveryFailure::Busy(_)
            | DiscoveryFailure::Backend(_)
            | DiscoveryFailure::AmbiguousSelection { .. } => {}
        }
    }
    let coordination = [
        CoordinationError::AlreadyAttached,
        CoordinationError::Reserved,
        CoordinationError::UnknownProbe,
        CoordinationError::StaleReservation,
        CoordinationError::ReservationsExhausted,
        CoordinationError::SessionIdUnavailable,
        CoordinationError::Releasing,
    ];
    for sample in &coordination {
        match sample {
            CoordinationError::AlreadyAttached
            | CoordinationError::Reserved
            | CoordinationError::UnknownProbe
            | CoordinationError::StaleReservation
            | CoordinationError::ReservationsExhausted
            | CoordinationError::SessionIdUnavailable
            | CoordinationError::Releasing => {}
        }
    }
    let lease = [
        crate::LeaseError::AlreadyOwned,
        crate::LeaseError::NotOwner,
        crate::LeaseError::Unowned,
    ];
    for sample in &lease {
        match sample {
            crate::LeaseError::AlreadyOwned
            | crate::LeaseError::NotOwner
            | crate::LeaseError::Unowned => {}
        }
    }
    let mut samples: Vec<SessionError> =
        discovery.into_iter().map(SessionError::Discovery).collect();
    samples.extend(coordination.into_iter().map(SessionError::Coordination));
    samples.extend(lease.into_iter().map(|error| SessionError::Lease {
        error,
        holder: None,
    }));
    samples.extend(every_worker_error().into_iter().map(SessionError::Worker));
    samples.extend([
        SessionError::UnknownSession,
        SessionError::ObserverMutation(crate::sessions::ControlHolder {
            owner: crate::ClientRef {
                connection_id: 1,
                client_id: None,
                kind: opi_protocol::OwnerKind::Rpc,
            },
            since_ms: 0,
            one_shot: None,
        }),
        SessionError::SnapshotRequired,
        SessionError::EventSequence,
        SessionError::OperationInFlight,
        SessionError::StatusInFlight,
        SessionError::ObserverReadInFlight,
        SessionError::NoOperationInFlight,
        SessionError::StaleGeneration,
        SessionError::SessionDetached {
            under_reset_hint: false,
        },
        SessionError::TargetRecovering,
        SessionError::MutationRefused(MutationRefusal::NoTarget),
        SessionError::MutationRefused(MutationRefusal::IdentityNotExact),
        SessionError::MutationRefused(MutationRefusal::QualificationStale),
        SessionError::MutationRefused(MutationRefusal::EraseTokenMismatch),
        SessionError::UserFileCheckFailed(Box::new(two_check_refusal())),
        SessionError::BreakpointRefused(crate::BreakpointRefusal::BreakpointUnitsExhausted {
            limit: 4,
        }),
        SessionError::BreakpointRefused(crate::BreakpointRefusal::BreakpointNotSet),
        SessionError::WatchpointRefused(WatchpointRefusal::WatchpointUnitsExhausted { limit: 2 }),
        SessionError::WatchpointRefused(WatchpointRefusal::WatchpointNotSet),
        SessionError::CapabilityRefused(crate::CapabilityRefusal::SoftwareBreakpoints),
        SessionError::CapabilityRefused(crate::CapabilityRefusal::Watchpoints),
        SessionError::RttBlockMismatch(crate::sessions::RttBlockRefusal {
            asked: opi_protocol::RttScan::Exact {
                address: 0x2000_1000,
            },
            held: opi_protocol::RttScan::Ram,
            found: Some(0x2000_0000),
        }),
        SessionError::RttChannelMissing,
        SessionError::RttNotSubscribed,
        SessionError::NoFlashStep("sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e".parse().unwrap()),
        SessionError::HubStopping,
        SessionError::ConnectionClosed,
        SessionError::BusyWaitersFull,
        SessionError::ProbeNeedsReplug {
            probe: "scripted-probe".into(),
            error: "probe open failed".into(),
        },
    ]);
    for sample in &samples {
        match sample {
            SessionError::Discovery(_)
            | SessionError::Coordination(_)
            | SessionError::Lease { .. }
            | SessionError::Worker(_)
            | SessionError::UnknownSession
            | SessionError::ObserverMutation(_)
            | SessionError::SnapshotRequired
            | SessionError::EventSequence
            | SessionError::OperationInFlight
            | SessionError::StatusInFlight
            | SessionError::ObserverReadInFlight
            | SessionError::NoOperationInFlight
            | SessionError::StaleGeneration
            | SessionError::SessionDetached { .. }
            | SessionError::TargetRecovering
            | SessionError::MutationRefused(_)
            | SessionError::UserFileCheckFailed(_)
            | SessionError::BreakpointRefused(_)
            | SessionError::WatchpointRefused(_)
            | SessionError::CapabilityRefused(_)
            | SessionError::RttBlockMismatch(_)
            | SessionError::RttChannelMissing
            | SessionError::RttNotSubscribed
            | SessionError::NoFlashStep(_)
            | SessionError::ProbeNeedsReplug { .. }
            | SessionError::HubStopping
            | SessionError::ConnectionClosed
            | SessionError::BusyWaitersFull => {}
        }
    }
    samples
}

// Codes stay in method error list or universal JSON-RPC codes
// Flash gate (check_mutation) runs only for flash commands
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one loop per declared error list, read side by side"
)]
fn session_command_failures_stay_inside_the_declared_error_lists() {
    use opi_protocol::{TARGET_OPERATION_ROUTES, method_errors, universal_errors};
    let code_of = |response: RpcResponse| i64::from(response.error.expect("a failure").code);
    let universal = universal_errors();
    assert!(universal.contains(&-32603));
    for (method, _) in TARGET_OPERATION_ROUTES {
        if matches!(method, Method::SessionAttach | Method::SessionDetach) {
            continue;
        }
        let declared = method_errors(method.name());
        assert!(!declared.is_empty(), "{method:?} declares no errors");
        let mut reachable = vec![i64::from(INVALID_PARAMS.0)];
        for error in every_hub_error() {
            if matches!(
                error,
                SessionError::MutationRefused(_)
                    | SessionError::UserFileCheckFailed(_)
                    | SessionError::NoFlashStep(_)
            ) && !method.name().starts_with("flash.")
            {
                continue;
            }
            // Replug refusal only answers an attach or a resolve
            if matches!(error, SessionError::ProbeNeedsReplug { .. }) {
                continue;
            }
            // Capability gate (check_breakpoint) only for break and watchpoints
            let capability_gated = matches!(
                method,
                Method::DebugSetBreakpoint
                    | Method::DebugSetWatchpoint
                    | Method::DebugClearWatchpoint
            );
            if matches!(error, SessionError::CapabilityRefused(_)) && !capability_gated {
                continue;
            }
            // Access width refusal only on memory commands
            let memory = matches!(method, Method::DebugReadMemory | Method::DebugWriteMemory);
            if matches!(
                error,
                SessionError::Worker(WorkerError::Typed {
                    code: WorkerErrorCode::UnsupportedAccessWidth,
                    ..
                })
            ) && !memory
            {
                continue;
            }
            reachable.push(code_of(hub_failure(RpcId::Null, &error)));
        }
        for code in reachable {
            assert!(
                declared.contains(&code) || universal.contains(&code),
                "{method:?}: {code} is reachable but not declared"
            );
        }
    }
    // Detach fails only before acceptance, no gate or recovering refusal
    // Later worker fault or rebuild gives released_unknown result
    let declared = method_errors("session.detach");
    assert_eq!(declared.len(), 5, "{declared:?}");
    let mut reachable = vec![i64::from(INVALID_PARAMS.0)];
    for error in every_hub_error() {
        match error {
            SessionError::Worker(_)
            | SessionError::StaleGeneration
            | SessionError::TargetRecovering
            | SessionError::Discovery(_)
            | SessionError::MutationRefused(_)
            | SessionError::UserFileCheckFailed(_)
            | SessionError::CapabilityRefused(_)
            | SessionError::BreakpointRefused(_)
            | SessionError::WatchpointRefused(_)
            | SessionError::NoFlashStep(_)
            | SessionError::ProbeNeedsReplug { .. } => {}
            _ => reachable.push(code_of(hub_failure(RpcId::Null, &error))),
        }
    }
    for code in reachable {
        assert!(
            declared.contains(&code) || universal.contains(&code),
            "session.detach: {code} is reachable but not declared"
        );
    }
    // session.attach param, catalog, reservation, observation, worker fault
    let declared = method_errors("session.attach");
    let mut reachable = vec![
        i64::from(INVALID_PARAMS.0),
        i64::from(UNKNOWN_TARGET.0),
        i64::from(DETECTION_FAILED.0),
        -32603,
    ];
    for error in every_hub_error() {
        match error {
            SessionError::Discovery(_)
            | SessionError::Coordination(_)
            | SessionError::ProbeNeedsReplug { .. } => {
                reachable.push(code_of(hub_failure(RpcId::Null, &error)));
            }
            SessionError::Worker(worker) => {
                reachable.push(code_of(attach_failure(RpcId::Null, &worker)));
            }
            _ => {}
        }
    }
    for code in reachable {
        assert!(
            declared.contains(&code) || universal.contains(&code),
            "session.attach: {code} is reachable but not declared"
        );
    }
}

#[test]
fn capability_and_parameter_guard_codes_are_declared() {
    use opi_protocol::method_errors;
    // Capability refusals (debug methods a unit may lack, no flash step)
    for method in [
        "debug.set_breakpoint",
        "debug.set_watchpoint",
        "debug.clear_watchpoint",
        "flash.program",
        "flash.erase",
    ] {
        assert!(
            method_errors(method).contains(&i64::from(CAPABILITY_UNAVAILABLE.0)),
            "{method}"
        );
    }
    // Every method refuses unlisted params member (declares InvalidParams)
    for method in Method::ALL {
        assert!(
            method_errors(method.name()).contains(&i64::from(INVALID_PARAMS.0)),
            "{method:?} guards its params but does not declare InvalidParams"
        );
    }
}

// Gate refusal answers -32019 naming its cause, nothing uncertain
#[test]
fn a_mutation_gate_refusal_carries_its_cause_as_data_code() {
    for (cause, code) in [
        (MutationRefusal::NoTarget, "no_target"),
        (MutationRefusal::IdentityNotExact, "identity_not_exact"),
        (
            MutationRefusal::UserFileCheckFailed,
            "user_file_check_failed",
        ),
        (MutationRefusal::QualificationStale, "qualification_stale"),
        (MutationRefusal::EraseTokenMismatch, "erase_token_mismatch"),
    ] {
        let response = hub_failure(RpcId::Number(5), &SessionError::MutationRefused(cause));
        let failure = response.error.expect("a failure");
        assert_eq!(
            failure.code,
            opi_protocol::ErrorCode::FlashGateRejected.code(),
            "{code}"
        );
        assert_eq!(
            failure.message,
            "A destructive flash op was refused by policy."
        );
        assert_eq!(
            failure.data,
            Some(serde_json::json!({
                "code": code,
                "action": if code == "user_file_check_failed" { "confirm" } else { "fix_request" },
                "origin": "hub",
                "target_state_uncertain": false,
            })),
            "{code}"
        );
    }
}

fn two_check_refusal() -> crate::sessions::UserFileRefusal {
    crate::sessions::UserFileRefusal {
        checks: vec![
            opi_protocol::UserFileCheck::AlgorithmOutsideRam,
            opi_protocol::UserFileCheck::SectorsDoNotTile,
        ],
        detail: "target MYCHIP in /targets/mychip.yaml: first. target MYCHIP in /targets/mychip.yaml: second.".into(),
        path: "/targets/mychip.yaml".into(),
    }
}

// User file refusal: -32019 naming every failing check and the first
// Plus failing file detail, both ways on, target state certain
#[test]
fn a_user_file_refusal_names_its_checks_the_file_and_both_ways_on() {
    let response = hub_failure(
        RpcId::Number(8),
        &SessionError::UserFileCheckFailed(Box::new(two_check_refusal())),
    );
    let failure = response.error.expect("a failure");
    assert_eq!(
        failure.code,
        opi_protocol::ErrorCode::FlashGateRejected.code()
    );
    assert_eq!(
        failure.message,
        "A destructive flash op was refused by policy."
    );
    let detail = format!(
        "target MYCHIP in /targets/mychip.yaml: first. target MYCHIP in /targets/mychip.yaml: second. {}",
        crate::rpc::reply::user_file_ways_on()
    );
    assert_eq!(
        failure.data,
        Some(json!({
            "code": "user_file_check_failed",
            "action": "confirm",
            "origin": "hub",
            "checks": ["algorithm_outside_ram", "sectors_do_not_tile"],
            "check": "algorithm_outside_ram",
            "detail": detail,
            "target_state_uncertain": false,
        }))
    );
    let ways_on = crate::rpc::reply::user_file_ways_on();
    for words in [
        "Fix the target file and restart opi-hub",
        "accept these checks for this one erase or program",
        "accept_failed_checks",
        "probe-rs then makes the last check",
        "the readback is the only check of what was written",
    ] {
        assert!(ways_on.contains(words), "{words}: {ways_on}");
    }
    assert!(!ways_on.contains("identity"), "{ways_on}");
}

// Hub refusal per failing user target: wire checks in check order
// Plus each failure text with a full stop, joined
#[test]
fn the_hub_refuses_each_failing_user_target_with_its_wire_checks_and_text() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("opi-hub-rpc-user-checks-{unique}"));
    std::fs::create_dir_all(&directory).unwrap();
    let failing = USER_FLASH
        .replace("OPI-USER-FLASH", "OPI-USER-BAD")
        .replace("OPI User Flash Family", "OPI User Bad Family")
        .replacen(
            "    default: true\n",
            "    default: true\n    load_address: 0x30000000\n",
            1,
        )
        .replacen("      page_size: 0x100\n", "      page_size: 0x0\n", 1);
    std::fs::write(directory.join("bad.yaml"), failing).unwrap();
    let catalog = HubTargetCatalog::load(&CatalogConfig {
        user_target_dir: directory.clone(),
    })
    .unwrap();
    let refusals = crate::rpc::user_file_refusals(&catalog);
    let _ = std::fs::remove_dir_all(&directory);
    assert_eq!(refusals.keys().collect::<Vec<_>>(), ["opi-user-bad"]);
    let refusal = &refusals["opi-user-bad"];
    assert_eq!(
        refusal.checks,
        [
            opi_protocol::UserFileCheck::AlgorithmOutsideRam,
            opi_protocol::UserFileCheck::SectorsDoNotTile
        ]
    );
    assert!(refusal.path.ends_with("bad.yaml"), "{refusal:?}");
    let file = refusal.path.display().to_string();
    assert_eq!(
        refusal.detail,
        format!(
            "target OPI-USER-BAD in {file}: flash algorithm opi_synthetic has no executable RAM for core main holding its load address 0x30000000. target OPI-USER-BAD in {file}: flash algorithm opi_synthetic sectors: the page size is 0."
        )
    );
    assert!(crate::rpc::user_file_refusals(&StaticTargetCatalog::default()).is_empty());
}

// Malformed accept_failed_checks is invalid params on both methods
// Well formed one, empty checks too, passes the param guard
#[test]
fn a_bad_accept_failed_checks_is_invalid_params_on_program_and_erase() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut ready = Negotiation::Accepted;
    let mut answer = |method: &str, acceptance: Value| {
        let mut params = json!({
            "session_id": "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e",
            "client_id": "cli",
            "accept_failed_checks": acceptance,
        });
        if method == "flash.erase" {
            params["region"] = json!("main");
        } else {
            params["image"] = json!("AAAA");
            params["format"] = json!("raw");
            params["base_address"] = json!(0x0800_0000);
        }
        call(&state, &mut ready, method, Some(params))["error"].clone()
    };
    let message = "accept_failed_checks must be {\"target\": string, \"checks\": a list of \"algorithm_outside_ram\", \"regions_overlap\" or \"sectors_do_not_tile\"}";
    for method in ["flash.program", "flash.erase"] {
        for bad in [
            Value::Null,
            json!(5),
            json!({"target": "MYCHIP"}),
            json!({"checks": ["regions_overlap"]}),
            json!({"target": "MYCHIP", "checks": ["identity_unverified"]}),
            json!({"target": "MYCHIP", "checks": ["identity_mismatch"]}),
            json!({"target": "MYCHIP", "checks": "regions_overlap"}),
            json!({"target": "MYCHIP", "checks": [], "file_digest": "00"}),
        ] {
            let error = answer(method, bad.clone());
            assert_eq!(error["code"], -32602, "{method} {bad}");
            assert_eq!(error["message"], message, "{method} {bad}");
        }
        for good in [
            json!({"target": "MYCHIP", "checks": []}),
            json!({"target": "MYCHIP", "checks": ["algorithm_outside_ram", "regions_overlap", "sectors_do_not_tile"]}),
        ] {
            let error = answer(method, good.clone());
            assert_ne!(error["code"], -32602, "{method} {good}: {error}");
        }
    }
}

// Unsupported access width is CapabilityUnavailable with worker code
// Worker message kept, target state known, memory methods only
#[test]
fn an_unsupported_access_width_is_capability_unavailable() {
    use opi_protocol::method_errors;
    let error = SessionError::Worker(WorkerError::Typed {
        code: WorkerErrorCode::UnsupportedAccessWidth,
        message: "the access port does no 16-bit transfers".into(),
        target_state_uncertain: false.into(),
        flash_unchanged: false,
        verify_effect: None,
    });
    let response = hub_failure(RpcId::Number(4), &error);
    let failure = response.error.expect("a failure");
    assert_eq!(i64::from(failure.code), i64::from(CAPABILITY_UNAVAILABLE.0));
    let data = failure.data.expect("data");
    assert_eq!(data["code"], "unsupported_access_width");
    assert_eq!(data["detail"], "the access port does no 16-bit transfers");
    assert_eq!(data["target_state_uncertain"], false);
    for method in ["debug.read_memory", "debug.write_memory"] {
        assert!(
            method_errors(method).contains(&i64::from(CAPABILITY_UNAVAILABLE.0)),
            "{method}"
        );
    }
    // Register methods do not declare it
    for method in ["debug.read_register", "debug.write_register"] {
        assert!(
            !method_errors(method).contains(&i64::from(CAPABILITY_UNAVAILABLE.0)),
            "{method}"
        );
    }
}

// No-params method refuses any params member, even empty or null
// Absent params member still answers
#[test]
fn a_method_that_takes_no_params_refuses_any_params_member() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut ready = Negotiation::Accepted;
    for method in [
        Method::HubStatus,
        Method::ProbeList,
        Method::SessionList,
        Method::SessionSubscribe,
        Method::HubDoctor,
        Method::TargetList,
    ] {
        for params in [json!({}), json!([]), Value::Null, json!({"x": 1})] {
            let response = call(&state, &mut ready, method.name(), Some(params.clone()));
            assert_eq!(response["error"]["code"], -32602, "{method:?} {params}");
            assert_eq!(
                response["error"]["message"],
                format!("{} takes no params", method.name()),
                "{params}"
            );
            assert_eq!(
                response["error"]["data"],
                json!({"code": "invalid_params", "action": "fix_request", "origin": "request", "target_state_uncertain": false}),
                "{response}"
            );
        }
        let answered = call(&state, &mut ready, method.name(), None);
        assert_ne!(answered["error"]["code"], -32602, "{method:?}: {answered}");
    }
}

// Accepted member names match contract per method
// 6 take no params, 40 take some, 24 of those list client_id
#[test]
fn every_method_s_member_names_are_the_contract_s() {
    let contract = opi_protocol::frozen_openrpc();
    let entries = contract["methods"].as_array().unwrap();
    let (mut none, mut some, mut labelled) = (0, 0, 0);
    for method in Method::ALL {
        let entry = entries
            .iter()
            .find(|entry| entry["name"] == method.name())
            .unwrap();
        match param_names(method) {
            None => {
                assert_eq!(entry["params"], json!([]), "{method:?}");
                none += 1;
            }
            Some(names) => {
                let listed: Vec<&String> = entry["params"][0]["schema"]["properties"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect();
                assert_eq!(names.iter().collect::<Vec<_>>(), listed, "{method:?}");
                some += 1;
                labelled += usize::from(names.iter().any(|name| name == "client_id"));
            }
        }
    }
    assert_eq!((none, some, labelled), (6, 41, 25));
}

// hub.stop bad params refused -32602, unnegotiated -32014
// Neither asks for stop, hub.status still answers after each
#[test]
fn a_refused_hub_stop_leaves_the_hub_running() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    for params in [json!({"force": "yes"}), json!({"x": 1}), json!([])] {
        let refused = call(
            &state,
            &mut Negotiation::Accepted,
            "hub.stop",
            Some(params.clone()),
        );
        assert_eq!(refused["error"]["code"], -32602, "{params}: {refused}");
        assert!(!*state.stop.borrow(), "{params}");
        let status = call(&state, &mut Negotiation::Accepted, "hub.status", None);
        assert_eq!(status["result"]["api_version"], RPC_API_VERSION, "{status}");
    }
    let mut negotiated = Negotiation::None;
    let refused = call(&state, &mut negotiated, "hub.stop", None);
    assert_eq!(refused["error"]["code"], -32014, "{refused}");
    assert!(!*state.stop.borrow());
    let status = call(&state, &mut negotiated, "hub.status", None);
    assert_eq!(status["result"]["api_version"], RPC_API_VERSION, "{status}");
}

// Dispatch answers hub.stop with open session count, raises no stop
// Connection raises stop once reply is written
#[test]
fn dispatch_answers_hub_stop_without_raising_the_stop() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let request = json!({"jsonrpc": "2.0", "id": 7, "method": "hub.stop"});
    let response = match dispatch(
        &state,
        &ConnectionCredential::issue(),
        &mut Negotiation::Accepted,
        &request.to_string(),
    ) {
        Dispatched::Shutdown { job, .. } => serde_json::to_value(job()).unwrap(),
        Dispatched::Reply(response) => panic!("not a shutdown reply: {response:?}"),
        Dispatched::Resolve(_) | Dispatched::Blocking { .. } | Dispatched::RttWait(_) => {
            panic!("not a shutdown reply")
        }
    };
    assert_eq!(
        response,
        json!({"jsonrpc": "2.0", "id": 7, "result": {"sessions": 0}})
    );
    assert!(!*state.stop.borrow());
}

// Wrong operator token on forced hub.stop: -32602, no stop
// Tokenless hub refuses any token, only exact token commits
#[test]
fn a_forced_stop_with_a_wrong_operator_token_is_refused_and_the_hub_runs() {
    let token = "0123456789abcdef".repeat(4);
    let tokened =
        rpc_state(Arc::new(StaticTargetCatalog::default())).with_operator_token(token.clone());
    let plain = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut changed = token.clone().into_bytes();
    changed[63] = b'0';
    let changed = String::from_utf8(changed).unwrap();
    for (state, sent) in [
        (&tokened, changed.as_str()),
        (&tokened, &token[..63]),
        (&tokened, &format!("{token}0")),
        (&tokened, ""),
        (&plain, token.as_str()),
        (&plain, ""),
    ] {
        let params = json!({"force": true, "operator_token": sent});
        let refused = call(state, &mut Negotiation::Accepted, "hub.stop", Some(params));
        assert_eq!(refused["error"]["code"], -32602, "{sent:?}: {refused}");
        assert_eq!(
            refused["error"]["message"],
            "operator_token is not this opi-hub's operator token"
        );
        assert!(!*state.stop.borrow(), "{sent:?}");
        let status = call(state, &mut Negotiation::Accepted, "hub.status", None);
        assert_eq!(status["result"]["api_version"], RPC_API_VERSION, "{status}");
    }
    let params = json!({"force": true, "operator_token": token});
    let stopped = call(
        &tokened,
        &mut Negotiation::Accepted,
        "hub.stop",
        Some(params),
    );
    assert_eq!(stopped["result"], json!({"sessions": 0, "cutting": []}));
}

// operator_token of another JSON type is refused, forced or not
#[test]
fn an_operator_token_that_is_not_a_string_is_refused() {
    let state =
        rpc_state(Arc::new(StaticTargetCatalog::default())).with_operator_token("ab".repeat(32));
    for params in [
        json!({"force": true, "operator_token": 42}),
        json!({"force": true, "operator_token": ["ab"]}),
        json!({"force": true, "operator_token": null}),
    ] {
        let refused = call(
            &state,
            &mut Negotiation::Accepted,
            "hub.stop",
            Some(params.clone()),
        );
        assert_eq!(refused["error"]["code"], -32602, "{params}: {refused}");
        assert_eq!(
            refused["error"]["message"], "operator_token must be a string",
            "{params}"
        );
        assert!(!*state.stop.borrow(), "{params}");
    }
}

// Unforced stop ignores any token (wrong or right) and has no cutting
// Forced with no token and no started flash commits, nothing to cut
#[test]
fn an_unforced_stop_ignores_the_operator_token() {
    for sent in ["wrong", &"ab".repeat(32)] {
        let state = rpc_state(Arc::new(StaticTargetCatalog::default()))
            .with_operator_token("ab".repeat(32));
        let params = json!({"operator_token": sent});
        let stopped = call(&state, &mut Negotiation::Accepted, "hub.stop", Some(params));
        assert_eq!(stopped["result"], json!({"sessions": 0}), "{sent}");
        let params = json!({"force": false, "operator_token": sent});
        let stopped = call(&state, &mut Negotiation::Accepted, "hub.stop", Some(params));
        assert_eq!(stopped["result"], json!({"sessions": 0}), "{sent}");
    }
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let stopped = call(
        &state,
        &mut Negotiation::Accepted,
        "hub.stop",
        Some(json!({"force": true})),
    );
    assert_eq!(stopped["result"], json!({"sessions": 0, "cutting": []}));
}

// Forced call after stop committed: same success shape, one audit line
// Audit line names caller and authority, unforced call writes none
#[test]
fn a_forced_stop_after_the_stop_committed_is_audited_as_already_stopping() {
    let hub_log = installed_hub_log();
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()))
        .with_operator_token(ROW_OPERATOR_TOKEN.to_owned());
    let operator = json!({"force": true, "operator_token": ROW_OPERATOR_TOKEN});
    let first = call(
        &state,
        &mut Negotiation::Accepted,
        "hub.stop",
        Some(operator.clone()),
    );
    assert_eq!(first["result"], json!({"sessions": 0, "cutting": []}));
    let asks = [
        (ConnectionCredential::issue(), operator, Some("operator")),
        (
            ConnectionCredential::issue(),
            json!({"force": true}),
            Some("none"),
        ),
        (ConnectionCredential::issue(), json!({"force": false}), None),
    ];
    for (credential, params, _) in &asks {
        let again = call_as(
            &state,
            credential,
            &mut Negotiation::Accepted,
            "hub.stop",
            Some(params.clone()),
        );
        let expected = if params["force"] == true {
            json!({"sessions": 0, "cutting": []})
        } else {
            json!({"sessions": 0})
        };
        assert_eq!(again["result"], expected, "{params}");
    }
    let logged = std::fs::read_to_string(hub_log).unwrap();
    for (credential, params, authority) in &asks {
        let prefix = format!(
            "stop: already stopping forced={} by connection {} (",
            params["force"],
            credential.connection_id().value()
        );
        let lines: Vec<&str> = logged
            .lines()
            .filter_map(|line| line.find(&prefix).map(|at| &line[at..]))
            .collect();
        match authority {
            Some(authority) => assert_eq!(
                lines,
                [format!("{prefix}-) authority={authority}")],
                "{logged}"
            ),
            None => assert!(lines.is_empty(), "{lines:?}"),
        }
    }
}

// State file at start: missing or bad gives none and is left alone
// Good file loads every record
#[test]
fn flash_records_load_from_the_state_folder_and_a_bad_file_is_left_alone() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("opi-hub-rpc-records-{unique}"));
    let file = dir.join(opi_protocol::FLASH_UNCERTAIN_FILE);
    let records = |dir: &Path| {
        rpc_state(Arc::new(StaticTargetCatalog::default()))
            .with_flash_records(dir)
            .lock()
            .hub
            .flash_records()
    };
    assert!(records(&dir).is_empty());
    assert!(!file.exists());

    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&file, b"{\"records\": [").unwrap();
    assert!(records(&dir).is_empty());
    assert_eq!(std::fs::read(&file).unwrap(), b"{\"records\": [");

    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    assert!(records(&dir).is_empty());
    assert!(file.is_dir());
    std::fs::remove_dir(&file).unwrap();

    let good = json!({"records": [
        {"selector": "stlink:0", "serial": "S1", "target": "STM32F072RB", "at_ms": 7,
         "reason": {"forced": true, "caller": {"kind": "connection", "connection_id": 3},
                    "authority": "operator"}},
        {"selector": "jlink:0", "at_ms": 9,
         "last_progress": {"stage": "erase", "bytes_done": 0, "total_bytes": 8},
         "reason": {"forced": false, "caller": {"kind": "signal"}, "authority": "none"}}
    ]});
    std::fs::write(&file, good.to_string()).unwrap();
    let loaded = records(&dir);
    assert_eq!(
        loaded
            .iter()
            .map(|record| (record.selector.as_str(), record.at_ms))
            .collect::<Vec<_>>(),
        [("stlink:0", 7), ("jlink:0", 9)]
    );
    assert_eq!(loaded[0].target.as_deref(), Some("STM32F072RB"));
    assert_eq!(loaded[1].target, None);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn hub_timing_lines_carry_every_part_and_the_outcome() {
    let timing = CommandTiming {
        lock: std::time::Duration::from_micros(3),
        wait: std::time::Duration::from_micros(3500),
        waiting: 2,
        exchanges: 3,
    };
    let ok = timing_line(
        1_700_000_000_123,
        "debug.run",
        opi_protocol::DeadlineClass::Core,
        std::time::Duration::from_micros(40),
        &timing,
        std::time::Duration::from_micros(3600),
        &RpcResponse::success(RpcId::Null, json!({"ok": true})),
    );
    assert_eq!(
        ok,
        "TIMING hub-rpc at_unix_ms=1700000000123 method=debug.run class=core sched_us=40 lock_us=3 wait_us=3500 total_us=3600 waiting=2 exchanges=3 outcome=ok"
    );
    let failed = timing_line(
        0,
        "debug.run",
        opi_protocol::DeadlineClass::Core,
        std::time::Duration::ZERO,
        &timing,
        std::time::Duration::ZERO,
        &RpcResponse::failure(RpcId::Null, OPERATION_TIMEOUT, "late"),
    );
    assert!(failed.ends_with("outcome=-32023"), "{failed}");
}

#[test]
fn rebuild_lines_carry_every_part_and_the_outcome() {
    let timing = RebuildTiming {
        start: std::time::Duration::from_micros(2500),
        reattach: std::time::Duration::from_micros(900),
    };
    let line = |outcome| {
        rebuild_line(
            1_700_000_000_123,
            crate::HubLoss::OperationTimedOut,
            &timing,
            std::time::Duration::from_micros(3600),
            outcome,
        )
    };
    assert_eq!(
        line(RebuildOutcome::Rebuilt),
        "TIMING hub-rebuild at_unix_ms=1700000000123 cause=OperationTimedOut start_us=2500 reattach_us=900 total_us=3600 outcome=rebuilt"
    );
    for (outcome, word) in [
        (RebuildOutcome::Failed, "failed"),
        (RebuildOutcome::StartFailed, "start-failed"),
        (RebuildOutcome::Closed, "closed"),
        (RebuildOutcome::Retrying, "try-failed"),
    ] {
        let text = line(outcome);
        assert!(text.ends_with(&format!(" outcome={word}")), "{text}");
    }
}

#[test]
fn session_ids_are_opaque_strings_and_memory_reads_are_capped() {
    let id: SessionId = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e".parse().unwrap();
    assert_eq!(id.to_string(), "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e");
    assert_eq!(
        session_id(Some(
            &json!({"session_id": "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e"})
        )),
        Some(id)
    );
    for bad in [
        "sess-1",
        "7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e",
        "sess-7F3B2C9D4E1A4B8C9D0E1F2A3B4C5D6E",
    ] {
        assert_eq!(session_id(Some(&json!({"session_id": bad}))), None, "{bad}");
    }
    assert_eq!(session_id(Some(&json!({"session_id": 1}))), None);
    let snapshot = |facts| crate::SessionSnapshot {
        session_id: id,
        attach_operation_id: 1,
        detached_reason: None,
        facts,
        probe_selector: "p".into(),
        probe_kind: opi_protocol::ProbeKind::CmsisDap,
        target: None,
        controller: None,
        observers: vec![],
        state: crate::SessionState::Connected,
        execution: crate::CoreExecution::Running,
        breakpoints: vec![],
        watchpoint_address: None,
        worker_generation: 1,
        event_seq: 0,
        gdb_address: None,
        gdb_port_fallback: false,
        gdb_door_withheld: None,
        flash_uncertain_since_ms: None,
        target_epoch: 1,
    };
    // Wire state follows derived execution while connected
    let running = session_status(&snapshot(None).status());
    assert_eq!(running["run_state"], "running");
    // GDB door always written (null without one, else its address)
    assert_eq!(running["gdb_address"], Value::Null);
    let mut with_door = snapshot(None).status();
    with_door.gdb_address = Some(std::net::SocketAddr::from(([127, 0, 0, 1], 50001)));
    assert_eq!(session_status(&with_door)["gdb_address"], "127.0.0.1:50001");
    assert_eq!(running["stop_reason"], Value::Null);
    let mut halted = snapshot(None);
    halted.execution = crate::CoreExecution::Halted {
        stop_reason: opi_protocol::StopReason::Breakpoint,
    };
    let status = session_status(&halted.status());
    assert_eq!(status["run_state"], "halted");
    assert_eq!(status["stop_reason"], "breakpoint");
    let mut locked = snapshot(None);
    locked.execution = crate::CoreExecution::LockedUp;
    let status = session_status(&locked.status());
    assert_eq!(status["run_state"], "locked_up");
    assert_eq!(status["stop_reason"], Value::Null);
    halted.state = crate::SessionState::Recovering;
    let status = session_status(&halted.status());
    assert_eq!(status["run_state"], "recovering");
    assert_eq!(status["stop_reason"], Value::Null);
    // No facts (nothing executable, opi-hub memory cap stands)
    let none = capabilities(&snapshot(None));
    assert_eq!(none["debug"], false);
    assert_eq!(none["hardware_breakpoints"], false);
    assert_eq!(none["swd"], false);
    assert_eq!(none["max_memory_block_bytes"], MAX_MEMORY_BLOCK_BYTES);
    // Facts (counts make booleans, limits intersect)
    // Worker capability reported false removes path
    let facts = crate::SessionFacts {
        chip_erase_step_ms: None,
        erase_all_regions: Vec::new(),
        target: "t".into(),
        transport: opi_protocol::TargetTransport::Jtag,
        cortex_m: true,
        under_reset: false,
        probe_serial: Some("S".into()),
        capabilities: Some(opi_protocol::WorkerCapabilities {
            debug: true,
            flash: false,
            hardware_breakpoints: true,
            watchpoints: false,
            trace: true,
        }),
        hardware_breakpoint_count: Some(6),
        watchpoint_count: Some(0),
        max_memory_block_bytes: Some(4096),
        flash_step_ms: None,
        ram_regions: Vec::new(),
        speed_khz: None,
        erase_sequence: false,
    };
    let some = capabilities(&snapshot(Some(facts)));
    assert_eq!(some["debug"], true);
    assert_eq!(some["flash"], false);
    assert_eq!(some["hardware_breakpoints"], true);
    assert_eq!(some["hardware_breakpoint_count"], 6);
    assert_eq!(some["watchpoints"], false);
    assert_eq!(some["trace"], false);
    assert_eq!(some["jtag"], true);
    assert_eq!(some["swd"], false);
    assert_eq!(some["max_memory_block_bytes"], 4096);
}

#[derive(Debug)]
struct FailingCatalog;

impl TargetCatalogService for FailingCatalog {
    fn list_targets(&self) -> Result<Vec<opi_protocol::TargetCatalogEntry>, TargetError> {
        Err(TargetError::NoBuiltinTargets)
    }

    fn search_targets(
        &self,
        _query: &str,
    ) -> Result<Vec<opi_protocol::TargetCatalogEntry>, TargetError> {
        Err(TargetError::NoBuiltinTargets)
    }
}

// No production worker beside test binary (worker start fails, no probe)
pub(crate) fn worker_config() -> SupervisorConfig {
    SupervisorConfig {
        program: WorkerProgram::production().unwrap(),
        queue_capacity: 4,
        startup_timeout: Duration::from_secs(1),
        deadlines: CommandDeadlines::uniform(Duration::from_secs(1)),
        max_restarts: 0,
        discovery_deadline: Duration::from_secs(1),
    }
}

// Discovery runs missing production worker too (so fails)
use crate::WorkerDiscoverySource;

fn rpc_state(catalog: Arc<dyn TargetCatalogService>) -> RpcState {
    RpcState::with_supervisor(worker_config(), catalog)
}

fn discovering_state(
    catalog: Arc<dyn TargetCatalogService>,
    discovery: ScriptedDiscoverySource,
) -> RpcState {
    RpcState::with_discovery(worker_config(), catalog, Box::new(discovery))
}

fn no_temperature() -> Value {
    json!({"millicelsius": null, "peak_millicelsius": null})
}

fn temperature_of(state: &RpcState, probe: &str) -> Value {
    call(
        state,
        &mut Negotiation::Accepted,
        "probe.temperature",
        Some(json!({"probe": probe})),
    )
}

// Result member of a probe.temperature reply (panics on an error)
fn temperature_result(state: &RpcState, probe: &str) -> Value {
    let read = temperature_of(state, probe);
    read.get("result")
        .cloned()
        .unwrap_or_else(|| panic!("no result: {read}"))
}

#[test]
fn an_unheld_jlink_gets_null_temperature_and_starts_no_voltage_read() {
    let source = voltage_source(&["swd", "jlink"], Ok(Some(3300)));
    let state = discovering_state(shipped_catalog(), source.clone());
    assert_eq!(temperature_result(&state, "v"), no_temperature());
    assert_eq!(source.voltage_calls(), 0);
}

// No probe kind reports a chip temperature, an unknown name is refused
#[test]
fn probe_temperature_answers_none_for_every_probe() {
    let state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![
            kind_record("dap", "SER-D", &["cmsis-dap"]),
            kind_record("j", "SER-J", &["jlink"]),
            kind_record("st", "SER-S", &["stlink"]),
            kind_record("none", "SER-N", &[]),
        ]),
    );
    for probe in ["dap", "j", "st", "none"] {
        assert_eq!(
            temperature_result(&state, probe),
            no_temperature(),
            "{probe}"
        );
    }
    let unknown = temperature_of(&state, "nobody");
    assert_eq!(unknown["error"]["code"], -32010, "{unknown}");
}

#[test]
fn probe_temperature_without_a_usable_probe_name_is_refused() {
    let state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![kind_record("dap", "DAP-T", &["cmsis-dap"])]),
    );
    for params in [None, Some(json!(["DAP-T"])), Some(json!({"probe": "  "}))] {
        let refused = call(
            &state,
            &mut Negotiation::Accepted,
            "probe.temperature",
            params.clone(),
        );
        assert_eq!(refused["error"]["code"], -32602, "{params:?}: {refused}");
        assert!(refused.get("result").is_none(), "{refused}");
    }
    // Handler refuses positional too (dispatch refuses arrays before it)
    let positional = json!(["DAP-T"]);
    let handled = probe::probe_temperature(&state, RpcId::Number(2), Some(&positional));
    assert!(handled.result.is_none(), "{handled:?}");
    assert_eq!(
        handled.error.as_ref().map(|error| error.code),
        Some(-32602),
        "{handled:?}"
    );
}

// Start bound a passing test never waits (OS scans new exe spawn)
// Slowest debug first start under load, times 1.5 rounded up
const SCRIPTED_WORKER_START: Duration = Duration::from_secs(27);

// Start lock, whole test, tokio mutex (no poison, held across await)
// Parallel first starts under load exceed the measured bound
static SCRIPTED_STARTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// Worker config with scripted worker in success scenario
fn scripted_worker_config() -> SupervisorConfig {
    SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &["success"]),
        startup_timeout: SCRIPTED_WORKER_START,
        discovery_deadline: SCRIPTED_WORKER_START,
        ..worker_config()
    }
}

fn listed_probe(state: &RpcState) -> Value {
    let listed = call(state, &mut Negotiation::Accepted, "probe.list", None);
    let probes = listed["result"]["probes"].as_array().unwrap().clone();
    assert_eq!(probes.len(), 1, "{listed}");
    probes[0].clone()
}

// Default worker CMSIS-DAP line lists with worker facts only
#[test]
fn a_usb_cmsis_dap_probe_lists_as_cmsis_dap_with_only_the_workers_facts() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let discovery = scripted_voltage_source(&["success"], SCRIPTED_WORKER_START);
    let state = RpcState::with_discovery(worker_config(), shipped_catalog(), Box::new(discovery));
    let probe = listed_probe(&state);
    assert_eq!(probe["kind"], "cmsis_dap", "{probe}");
    let mut members: Vec<&String> = probe.as_object().unwrap().keys().collect();
    members.sort();
    assert_eq!(
        members,
        [
            "access",
            "attaching",
            "capabilities",
            "firmware_version",
            "kind",
            "selector",
            "serial",
            "session_id"
        ]
    );
    assert_eq!(probe["firmware_version"], "scripted", "{probe}");
    assert_eq!(probe["capabilities"], json!(["cmsis-dap"]), "{probe}");
    assert_eq!(probe["serial"], "SCRIPTED", "{probe}");
}

// Probes p and q (also by serial) and one production-style selector
fn discovered_probes() -> ScriptedDiscoverySource {
    ScriptedDiscoverySource::probes(vec![
        probe_record("p", "SER-P"),
        probe_record("q", "SER-Q"),
        probe_record("usb:1:2:SER:-", "SER"),
    ])
}

fn call(
    state: &RpcState,
    negotiated: &mut Negotiation,
    method: &str,
    params: Option<Value>,
) -> Value {
    call_as(
        state,
        &ConnectionCredential::issue(),
        negotiated,
        method,
        params,
    )
}

// Call sent by a connection the test keeps
fn call_as(
    state: &RpcState,
    credential: &ConnectionCredential,
    negotiated: &mut Negotiation,
    method: &str,
    params: Option<Value>,
) -> Value {
    let mut request = json!({"jsonrpc": "2.0", "id": 1, "method": method});
    if let Some(params) = params {
        request["params"] = params;
    }
    run_text(state, credential, negotiated, &request.to_string())
}

// Dispatch one request text and run its job inline
fn run_text(
    state: &RpcState,
    credential: &ConnectionCredential,
    negotiated: &mut Negotiation,
    text: &str,
) -> Value {
    let dispatched = dispatch(state, credential, negotiated, text);
    let Ok(response) = session::run_inline(dispatched) else {
        panic!("{text} waits (call it through rtt_read)")
    };
    serde_json::to_value(response).unwrap()
}

// Before negotiation all but status and negotiate answer -32014
// Unknown name is -32014 before negotiation, -32601 after
#[test]
fn every_method_waits_for_negotiation_except_status_and_negotiate() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut negotiated = Negotiation::None;
    for method in Method::ALL {
        let reply = call(&state, &mut negotiated, method.name(), None);
        let refused = reply["error"]["code"] == -32014;
        assert_eq!(refused, method.needs_negotiation(), "{method:?}: {reply}");
    }
    let unknown = call(&state, &mut Negotiation::None, "debug.no_such", None);
    assert_eq!(unknown["error"]["code"], -32014, "{unknown}");
    let unknown = call(&state, &mut Negotiation::Accepted, "debug.no_such", None);
    assert_eq!(unknown["error"]["code"], -32601, "{unknown}");
    assert_eq!(
        Method::ALL
            .iter()
            .filter(|method| !method.needs_negotiation())
            .count(),
        2
    );
}

// The old stop name is an unknown method once negotiated
#[test]
fn the_old_stop_name_is_method_not_found_after_negotiation() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let reply = call(&state, &mut Negotiation::Accepted, "hub.shutdown", None);
    assert_eq!(reply["error"]["code"], -32601, "{reply}");
    assert!(!*state.stop.borrow());
}

// The old breakpoint and watchpoint names are unknown methods
#[test]
fn the_old_breakpoint_names_are_method_not_found_after_negotiation() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    for old in [
        "debug.breakpoint_set",
        "debug.breakpoint_clear",
        "debug.watchpoint_set",
        "debug.watchpoint_clear",
    ] {
        let reply = call(&state, &mut Negotiation::Accepted, old, None);
        assert_eq!(reply["error"]["code"], -32601, "{old}: {reply}");
    }
}

// The old acceptance key is refused before any other param is read
#[test]
fn an_old_acceptance_key_is_an_unknown_parameter() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let params = json!({"user_file_acceptance": {"target": "MYCHIP", "checks": []}});
    for method in ["flash.program", "flash.erase"] {
        let reply = call(
            &state,
            &mut Negotiation::Accepted,
            method,
            Some(params.clone()),
        );
        assert_eq!(reply["error"]["code"], -32602, "{method}: {reply}");
        assert_eq!(
            reply["error"]["message"], "unknown parameter user_file_acceptance",
            "{method}: {reply}"
        );
    }
}

// opi-hub accepts only caret-compatible clients
#[test]
fn negotiate_accepts_exactly_the_caret_compatible_versions() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut negotiated = Negotiation::None;
    let status = call(&state, &mut negotiated, "hub.status", None);
    assert_eq!(status["result"]["api_version"], RPC_API_VERSION);
    for (version, accepted) in [
        ("0.4.0", true),
        ("0.4.7", true),
        ("1.0.0", false),
        ("0.5.0", false),
        ("0.3.0", false),
        ("0.2.0", false),
        ("0.1.0", false),
        ("0.0.9", false),
        ("", false),
        ("garbage", false),
    ] {
        let reply = call(
            &state,
            &mut negotiated,
            "hub.negotiate",
            Some(json!({"client_api_version": version})),
        );
        let mut expected = json!({"accepted": accepted, "api_version": RPC_API_VERSION, "min_client_api_version": RPC_API_VERSION});
        if accepted {
            expected["budgets"] = advertised_budgets();
            expected["start_within"] = json!(true);
        }
        assert_eq!(reply["result"], expected, "{version:?}");
        assert_eq!(negotiated == Negotiation::Accepted, accepted, "{version:?}");
    }
}

// Reset count in worker commands after the first sent
fn resets_since(workers: &ScriptedWorkerFactory, sent: usize) -> usize {
    workers.script().commands()[sent..]
        .iter()
        .filter(|command| **command == WorkerCommand::Reset)
        .count()
}

// A worker command whose start deadline passed is answered by the
// dispatch itself, before any job, and nothing reaches the worker
#[test]
fn a_command_past_its_start_deadline_is_answered_before_any_job() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let sent = workers.script().commands().len();
    let text = json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "debug.reset",
        "params": {"session_id": session},
        "start_within_ms": 0,
    })
    .to_string();
    let Dispatched::Reply(reply) = dispatch(&state, &owner, &mut Negotiation::Accepted, &text)
    else {
        panic!("a job, not a direct reply");
    };
    let reply = serde_json::to_value(reply).unwrap();
    assert_eq!(reply["id"], 9, "{reply}");
    assert_refused(&reply, -32012, "operation_in_flight");
    assert_eq!(
        reply["error"]["data"]["target_state_uncertain"], false,
        "{reply}"
    );
    assert_eq!(workers.script().commands().len(), sent);
    // The same request without the member runs
    let text = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "debug.reset",
        "params": {"session_id": session},
    })
    .to_string();
    let reset = run_text(&state, &owner, &mut Negotiation::Accepted, &text);
    assert!(reset["result"].is_object(), "{reset}");
    assert_eq!(resets_since(&workers, sent), 1);
}

// Every method honouring start deadline refuses a zero window
// Answer is operation_in_flight, nothing sent
#[test]
fn every_honouring_method_refuses_a_zero_start_deadline() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let sent = workers.script().commands().len();
    let honouring: Vec<Method> = Method::ALL
        .into_iter()
        .filter(|method| opi_protocol::honours_start_within(*method))
        .collect();
    assert_eq!(honouring.len(), 21, "{honouring:?}");
    for method in honouring {
        let text = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method.name(),
            "params": {"session_id": session},
            "start_within_ms": 0,
        })
        .to_string();
        let reply = run_text(&state, &owner, &mut Negotiation::Accepted, &text);
        assert_eq!(reply["error"]["code"], -32012, "{}: {reply}", method.name());
        assert_eq!(
            reply["error"]["data"]["code"],
            "operation_in_flight",
            "{}: {reply}",
            method.name()
        );
    }
    assert_eq!(workers.script().commands().len(), sent);
}

// A start deadline that is not a whole ms count is no valid request
#[test]
fn a_malformed_start_deadline_is_an_invalid_request() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    for within in [json!(-1), json!(1.5), json!("2000"), json!(true), json!({})] {
        let text = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "hub.status",
            "start_within_ms": within,
        })
        .to_string();
        let reply: Value =
            serde_json::from_str(&dispatch_for_fuzzing(&state, true, &text).unwrap()).unwrap();
        assert_eq!(reply["error"]["code"], -32600, "{within}: {reply}");
        assert_eq!(
            reply["error"]["message"], "invalid request",
            "{within}: {reply}"
        );
        assert_eq!(reply["id"], 4, "{within}: {reply}");
    }
}

// JSON that is no request keeps an id that reads, else id null
// Text that is not JSON stays a parse error with id null
#[test]
fn json_that_is_no_request_is_an_invalid_request_and_keeps_an_id_that_reads() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let bad = |id: &str| {
        format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"hub.status","start_within_ms":-1}}"#)
    };
    let one = r#"{"jsonrpc":"2.0","id":4,"method":"hub.status"}"#;
    let invalid = (-32600, "invalid_request");
    for (text, (code, reason), id) in [
        (bad(r#""seven""#), invalid, json!("seven")),
        (bad("-3"), invalid, json!(-3)),
        (bad("1.5"), invalid, Value::Null),
        (bad("9223372036854775808"), invalid, Value::Null),
        (bad("true"), invalid, Value::Null),
        (bad("{}"), invalid, Value::Null),
        (one.replace(r#""id":4,"#, ""), invalid, Value::Null),
        (one.replace(r#""2.0""#, "2"), invalid, json!(4)),
        (
            one.replace(r#","method":"hub.status""#, ""),
            invalid,
            json!(4),
        ),
        (format!("[{one}]"), invalid, Value::Null),
        (r#"["2.0",4,"hub.status"]"#.to_owned(), invalid, Value::Null),
        (
            r#" ["2.0",4,"hub.status"]"#.to_owned(),
            invalid,
            Value::Null,
        ),
        ("[1,".to_owned(), (-32700, "parse_error"), Value::Null),
        ("7".to_owned(), invalid, Value::Null),
        (one.replace('}', ""), (-32700, "parse_error"), Value::Null),
    ] {
        let reply: Value =
            serde_json::from_str(&dispatch_for_fuzzing(&state, true, &text).unwrap()).unwrap();
        assert_eq!(reply["error"]["code"], code, "{text}: {reply}");
        assert_eq!(reply["error"]["data"]["code"], reason, "{text}: {reply}");
        assert_eq!(reply["id"], id, "{text}: {reply}");
    }
}

// A start deadline past what the clock can add runs as if absent
#[test]
fn a_start_deadline_too_large_for_the_clock_runs_as_absent() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let sent = workers.script().commands().len();
    let text = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "debug.reset",
        "params": {"session_id": session},
        "start_within_ms": u64::MAX,
    })
    .to_string();
    let reset = run_text(&state, &owner, &mut Negotiation::Accepted, &text);
    assert!(reset["result"].is_object(), "{reset}");
    assert_eq!(resets_since(&workers, sent), 1);
}

// A method that reaches no worker answers whatever its start deadline
#[test]
fn a_method_that_reaches_no_worker_ignores_the_start_deadline() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let text = json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "hub.status",
        "start_within_ms": 0,
    })
    .to_string();
    let reply: Value =
        serde_json::from_str(&dispatch_for_fuzzing(&state, true, &text).unwrap()).unwrap();
    assert!(reply["result"].is_object(), "{reply}");
    assert!(reply.get("error").is_none(), "{reply}");
}

// Budgets a hub on worker_config advertises (its own bounds, kill fixed)
fn advertised_budgets() -> Value {
    let config = worker_config();
    let bounds = opi_protocol::HubBounds {
        deadlines: config.deadlines,
        worker_start: config.startup_timeout,
        worker_kill: opi_protocol::WORKER_KILL_BOUND,
        clock: opi_protocol::TransferClock::NONE,
    };
    serde_json::to_value(bounds.budgets()).unwrap()
}

// Every accepted negotiate advertises the same budgets, its own bounds
// Refusal has no budgets member on the wire
#[test]
fn negotiate_advertises_the_same_budgets_every_time_and_none_on_refusal() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut negotiated = Negotiation::None;
    let accept = || Some(json!({"client_api_version": RPC_API_VERSION}));
    let first = call(&state, &mut negotiated, "hub.negotiate", accept());
    let second = call(&state, &mut negotiated, "hub.negotiate", accept());
    let other_connection = call(&state, &mut Negotiation::None, "hub.negotiate", accept());
    let budgets = advertised_budgets();
    assert_eq!(budgets["budgets_version"], opi_protocol::BUDGETS_VERSION);
    assert_eq!(
        budgets["methods"].as_array().unwrap().len(),
        Method::ALL.len()
    );
    for reply in [&first, &second, &other_connection] {
        assert_eq!(reply["result"]["accepted"], true, "{reply}");
        assert_eq!(reply["result"]["budgets"], budgets);
    }
    let refused = call(
        &state,
        &mut negotiated,
        "hub.negotiate",
        Some(json!({"client_api_version": "1.0.0"})),
    );
    assert_eq!(refused["result"]["accepted"], false, "{refused}");
    assert!(refused["result"].get("budgets").is_none(), "{refused}");
    let unparsed = call(&state, &mut Negotiation::None, "hub.negotiate", None);
    assert!(unparsed["result"].get("budgets").is_none(), "{unparsed}");
}

// Unparsable negotiate refused with all three fields (not negotiated)
#[test]
fn negotiate_params_that_do_not_parse_leave_the_client_unnegotiated() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    for params in [
        None,
        Some(json!({})),
        Some(json!({"client_api_version": null})),
        Some(json!({"client_api_version": 7})),
    ] {
        let mut negotiated = Negotiation::None;
        let reply = call(&state, &mut negotiated, "hub.negotiate", params.clone());
        assert_eq!(
            reply["result"],
            json!({
                "accepted": false,
                "api_version": RPC_API_VERSION,
                "min_client_api_version": RPC_API_VERSION,
            }),
            "{params:?}"
        );
        assert_ne!(negotiated, Negotiation::Accepted, "{params:?}");
        let list = call(&state, &mut negotiated, "probe.list", None);
        assert_eq!(list["error"]["code"], -32014, "{params:?}");
    }
}

// Missing, null or non-string required param: -32602 naming it
// A program with no image (missing or null) is asked for image or upload
// Valid control row on unknown session fails later, not -32602
#[test]
fn a_missing_or_non_string_param_is_invalid_params_naming_it() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut ready = Negotiation::Accepted;
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    let mut answer = |method: &str, mut params: Value| {
        params["session_id"] = json!(session);
        // Read lists no client_id
        if method != "debug.read_register" {
            params["client_id"] = json!("cli");
        }
        call(&state, &mut ready, method, Some(params))["error"].clone()
    };
    let sites = [
        ("debug.read_register", "name", json!({"name": "r0"})),
        (
            "debug.write_register",
            "name",
            json!({"name": "r0", "value": 1}),
        ),
        (
            "debug.set_breakpoint",
            "kind",
            json!({"kind": "hardware", "address": 0x0800_0000_u32}),
        ),
        (
            "debug.set_watchpoint",
            "access",
            json!({"access": "write", "address": 0x2000_0000_u32}),
        ),
        (
            "flash.program",
            "image",
            json!({"image": "AAAA", "format": "raw", "base_address": 0x0800_0000}),
        ),
        (
            "flash.program",
            "format",
            json!({"image": "AAAA", "format": "raw", "base_address": 0x0800_0000}),
        ),
        ("flash.erase", "region", json!({"region": "main"})),
    ];
    for (method, name, valid) in &sites {
        let control = answer(method, valid.clone());
        assert_ne!(control["code"], -32602, "{method}: {control}");
        for value in [None, Some(Value::Null), Some(json!(5))] {
            let mut params = valid.clone();
            match &value {
                None => {
                    params.as_object_mut().unwrap().remove(*name);
                }
                Some(value) => params[*name] = value.clone(),
            }
            let error = answer(method, params);
            assert_eq!(error["code"], -32602, "{method} {name}={value:?}");
            let absent = value.as_ref().is_none_or(Value::is_null);
            let expected = if (*method, *name, absent) == ("flash.program", "image", true) {
                "give exactly one of image or upload".to_owned()
            } else {
                format!("{name} must be a string")
            };
            assert_eq!(error["message"], expected, "{method} {name}={value:?}");
        }
    }
    // write_register reads value before name (missing both names value)
    assert_eq!(
        answer("debug.write_register", json!({}))["message"],
        "value must be a non-negative integer"
    );
    // String outside contract enum keeps enum message
    assert_eq!(
        answer(
            "debug.set_breakpoint",
            json!({"kind": "soft", "address": 0})
        )["message"],
        "kind must be \"hardware\" or \"software\""
    );
    assert_eq!(
        answer(
            "debug.set_watchpoint",
            json!({"access": "readwrite", "address": 0})
        )["message"],
        "access must be \"read\", \"write\" or \"access\""
    );
}

fn user_targets() -> (CatalogConfig, std::path::PathBuf) {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("opi-hub-rpc-targets-{unique}"));
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("a.yaml"), USER_DEBUG).unwrap();
    std::fs::write(directory.join("b.yaml"), CORRECTED).unwrap();
    let config = CatalogConfig {
        user_target_dir: directory.clone(),
    };
    (config, directory)
}

#[test]
fn target_list_requires_negotiation() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let response = call(&state, &mut Negotiation::None, "target.list", None);
    assert_eq!(response["error"]["code"], -32014);
    assert!(response.get("result").is_none());
}

#[test]
fn target_list_serves_the_loaded_catalog_without_workers_or_sessions() {
    let (config, directory) = user_targets();
    let catalog = HubTargetCatalog::load(&config).unwrap();
    let expected = catalog.list_targets().unwrap();
    let state = rpc_state(Arc::new(catalog));
    let mut ready = Negotiation::Accepted;
    let first = call(&state, &mut ready, "target.list", None);
    let again = call(&state, &mut ready, "target.list", None);
    assert_eq!(first, again);
    let listed: TargetListResult = serde_json::from_value(first["result"].clone()).unwrap();
    assert_eq!(listed.targets, expected);
    let provenance = |target: &str| {
        listed
            .targets
            .iter()
            .find(|entry| entry.target == target)
            .unwrap()
            .provenance
            .clone()
    };
    assert_eq!(
        provenance("OPI-USER-DEBUG"),
        opi_protocol::TargetProvenance::User
    );
    assert_eq!(
        provenance("STM32F072RB"),
        opi_protocol::TargetProvenance::OpiCorrection
    );
    assert_eq!(
        provenance("STM32F030C8"),
        opi_protocol::TargetProvenance::Builtin
    );
    assert!(state.lock().hub.snapshots().is_empty());
    assert_eq!(
        call(&state, &mut ready, "session.list", None)["result"]["sessions"],
        json!([])
    );
    // Discovery needs a worker it cannot start here
    // Proves listing above started none
    assert_eq!(
        call(&state, &mut ready, "probe.list", None)["error"]["code"],
        -32010
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_missing_or_non_integer_address_or_value_is_invalid_params() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut ready = Negotiation::Accepted;
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    // Each method, other params valid, on unknown session
    // Passing request fails later in job, not -32602
    let sites = [
        ("debug.read_memory", "address", json!({"length": 4})),
        ("debug.write_memory", "address", json!({"data": "AAAAAA=="})),
        ("debug.write_register", "value", json!({"name": "r0"})),
        (
            "debug.set_breakpoint",
            "address",
            json!({"kind": "hardware"}),
        ),
        (
            "debug.set_breakpoint",
            "address",
            json!({"kind": "software"}),
        ),
        ("debug.clear_breakpoint", "address", json!({})),
        (
            "debug.set_watchpoint",
            "address",
            json!({"access": "write"}),
        ),
        ("debug.clear_watchpoint", "address", json!({})),
    ];
    let mut code = |method: &str, base: &Value, value: Option<Value>, name: &str| {
        let mut params = base.clone();
        params["session_id"] = json!(session);
        // Read lists no client_id
        if method != "debug.read_memory" {
            params["client_id"] = json!("cli");
        }
        if let Some(value) = value {
            params[name] = value;
        }
        call(&state, &mut ready, method, Some(params))["error"]["code"].clone()
    };
    for (method, name, base) in &sites {
        // Missing or not u64 integer refused before worker and capability
        for value in [
            None,
            Some(json!("0x20000000")),
            Some(json!("20000000")),
            Some(json!(-4)),
            Some(json!(1.5)),
            Some(Value::Null),
            Some(json!(true)),
        ] {
            assert_eq!(
                code(method, base, value.clone(), name),
                -32602,
                "{method} {name}={value:?}"
            );
        }
        // Zero is ordinary address and value
        assert_ne!(
            code(method, base, Some(json!(0)), name),
            -32602,
            "{method} {name}=0"
        );
    }
    // Length guard reads no hex string
    assert_eq!(
        code(
            "debug.read_memory",
            &json!({"address": 0}),
            Some(json!("0x10")),
            "length"
        ),
        -32602
    );
    // Raw image base_address must be an integer, 0 included
    // Other types, absent or null refused
    let flash = json!({"image": "fw.bin", "format": "raw"});
    for value in [json!("0x08000000"), json!(-1), json!(1.5), json!(true)] {
        assert_eq!(
            code("flash.program", &flash, Some(value.clone()), "base_address"),
            -32602,
            "{value}"
        );
    }
    for value in [None, Some(Value::Null)] {
        assert_eq!(
            code("flash.program", &flash, value.clone(), "base_address"),
            -32602,
            "{value:?}"
        );
    }
    assert_ne!(
        code("flash.program", &flash, Some(json!(0)), "base_address"),
        -32602
    );
}

// debug.halt and debug.reset_halt refuse timeout_ms outside 0 to 4750
// Absent, 0 and 4750 pass, then fail later on the session
#[test]
fn a_halt_timeout_outside_0_to_4750_is_invalid_params() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut ready = Negotiation::Accepted;
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    let mut error = |method: &str, timeout: Option<Value>| {
        let mut params = json!({"session_id": session, "client_id": "cli"});
        if let Some(timeout) = timeout {
            params["timeout_ms"] = timeout;
        }
        call(&state, &mut ready, method, Some(params))["error"].clone()
    };
    for method in ["debug.halt", "debug.reset_halt"] {
        for value in [
            json!(-1),
            json!(1.5),
            json!("200"),
            Value::Null,
            json!(true),
            json!(4751),
        ] {
            let refused = error(method, Some(value.clone()));
            assert_eq!(refused["code"], -32602, "{method} {value}: {refused}");
            assert_eq!(
                refused["message"], "timeout_ms must be an integer from 0 to 4750",
                "{method} {value}"
            );
        }
        for value in [None, Some(json!(0)), Some(json!(4750))] {
            let passed = error(method, value.clone());
            assert_ne!(passed["code"], -32602, "{method} {value:?}: {passed}");
        }
    }
}

// Two bad params judge read length before address (any bad address)
#[test]
fn a_read_with_a_bad_length_and_a_bad_address_is_refused_for_the_length() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut ready = Negotiation::Accepted;
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    for length in [
        json!(0),
        json!(MAX_MEMORY_BLOCK_BYTES + 1),
        json!("4"),
        Value::Null,
    ] {
        for address in [None, Some(json!(-1)), Some(json!("0x2000"))] {
            let mut params = json!({"session_id": session, "length": length});
            if let Some(address) = &address {
                params["address"] = address.clone();
            }
            let refused =
                call(&state, &mut ready, "debug.read_memory", Some(params))["error"].clone();
            assert_eq!(refused["code"], -32602, "{length} {address:?}: {refused}");
            assert_eq!(
                refused["message"],
                format!("length must be between 1 and {MAX_MEMORY_BLOCK_BYTES}"),
                "{length} {address:?}"
            );
        }
    }
}

// Two bad params judge program base_address type before image
#[test]
fn a_program_with_a_bad_base_address_and_no_image_is_refused_for_the_base_address() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut ready = Negotiation::Accepted;
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    for base_address in [json!(-1), json!(1.5), json!("0x0800_0000"), json!(true)] {
        let params = json!({"session_id": session, "format": "raw", "base_address": base_address});
        let refused = call(&state, &mut ready, "flash.program", Some(params))["error"].clone();
        assert_eq!(refused["code"], -32602, "{base_address}: {refused}");
        assert_eq!(
            refused["message"], "base_address must be a non-negative integer or null",
            "{base_address}"
        );
    }
}

// Two bad params judge halt timeout_ms before session_id (both halts)
#[test]
fn a_halt_with_a_bad_timeout_and_no_session_is_refused_for_the_timeout() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut ready = Negotiation::Accepted;
    for method in ["debug.halt", "debug.reset_halt"] {
        for timeout in [json!(4751), json!(-1), json!("200"), Value::Null] {
            for session in [None, Some(json!(7)), Some(json!("not-a-session"))] {
                let mut params = json!({"timeout_ms": timeout});
                if let Some(session) = &session {
                    params["session_id"] = session.clone();
                }
                let refused = call(&state, &mut ready, method, Some(params))["error"].clone();
                assert_eq!(
                    refused["code"], -32602,
                    "{method} {timeout} {session:?}: {refused}"
                );
                assert_eq!(
                    refused["message"], "timeout_ms must be an integer from 0 to 4750",
                    "{method} {timeout} {session:?}"
                );
            }
        }
    }
}

#[test]
fn target_list_rejects_params_and_reports_catalog_failure() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut ready = Negotiation::Accepted;
    for params in [
        json!({"probe": "dap:0"}),
        json!(["dap:0"]),
        json!("x"),
        json!({}),
        json!([]),
        Value::Null,
    ] {
        let response = call(&state, &mut ready, "target.list", Some(params.clone()));
        assert_eq!(response["error"]["code"], -32602, "{params}");
        assert!(response.get("result").is_none(), "{params}");
    }
    assert_eq!(
        call(&state, &mut ready, "target.list", None)["result"],
        json!({"targets": []})
    );
    let failing = rpc_state(Arc::new(FailingCatalog));
    assert_eq!(
        call(&failing, &mut ready, "target.list", None)["error"]["code"],
        -32603
    );
    assert_eq!(
        call(&state, &mut ready, "target.unknown", None)["error"]["code"],
        -32601
    );
}

fn search(state: &RpcState, query: &str) -> Vec<opi_protocol::TargetCatalogEntry> {
    let response = call(
        state,
        &mut Negotiation::Accepted,
        "target.search",
        Some(json!({"query": query})),
    );
    let found: TargetListResult = serde_json::from_value(response["result"].clone())
        .unwrap_or_else(|_| panic!("{query:?}: {response}"));
    found.targets
}

fn names(entries: &[opi_protocol::TargetCatalogEntry]) -> Vec<&str> {
    entries.iter().map(|entry| entry.target.as_str()).collect()
}

#[test]
fn target_search_requires_negotiation() {
    let state = rpc_state(shipped_catalog());
    let response = call(
        &state,
        &mut Negotiation::None,
        "target.search",
        Some(json!({"query": "STM32F072RB"})),
    );
    assert_eq!(response["error"]["code"], -32014);
    assert!(response.get("result").is_none());
}

#[test]
fn target_search_serves_the_catalog_search_without_workers_or_sessions() {
    let catalog = shipped_catalog();
    let state = rpc_state(catalog.clone());
    let listed = catalog.list_targets().unwrap();
    for query in [
        "STM32F072RB",
        "stm32f072rbtx",
        "stm32f072",
        "f072rb",
        "stm32F0 series",
        "",
    ] {
        let found = search(&state, query);
        assert_eq!(found, catalog.search_targets(query).unwrap(), "{query:?}");
        assert_eq!(search(&state, query), found, "{query:?}");
        assert!(
            found.iter().all(|entry| listed.contains(entry)),
            "{query:?}"
        );
    }
    assert!(state.lock().hub.snapshots().is_empty());
    assert_eq!(
        call(&state, &mut Negotiation::Accepted, "probe.list", None)["error"]["code"],
        -32010
    );
}

#[test]
fn target_search_matches_exact_targets_and_aliases_once() {
    let state = rpc_state(shipped_catalog());
    for query in ["STM32F072RB", "stm32f072rb", " Stm32F072Rb\t"] {
        let found = search(&state, query);
        assert_eq!(found[0].target, "STM32F072RB", "{query:?}");
        assert_eq!(found[0].family, "STM32F0 Series");
    }
    for query in ["STM32F072RBTx", "stm32f072rbtx"] {
        let found = search(&state, query);
        assert_eq!(found[0].target, "STM32F072RB", "{query:?}");
        assert!(
            found
                .iter()
                .all(|entry| !entry.target.eq_ignore_ascii_case("STM32F072RBTx"))
        );
    }
    // STM32F072RB is exact target and prefix of own alias
    for query in ["STM32F072RB", "STM32F072RBTx", "stm32f0", "stm32F0 series"] {
        let found = search(&state, query);
        let mut unique = names(&found);
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), found.len(), "{query:?}");
    }
}

#[test]
fn target_search_matches_prefixes_substrings_and_families_in_rank_order() {
    let catalog = shipped_catalog();
    let state = rpc_state(catalog.clone());
    let listed = catalog.list_targets().unwrap();
    let prefix = search(&state, "stm32f072");
    assert!(prefix.len() > 1);
    assert!(
        prefix
            .iter()
            .all(|entry| entry.target.to_ascii_lowercase().starts_with("stm32f072"))
    );
    // Equal ranks keep target.list order
    let in_list_order: Vec<_> = listed
        .iter()
        .filter(|entry| prefix.contains(entry))
        .cloned()
        .collect();
    assert_eq!(prefix, in_list_order);
    let substring = search(&state, "f072rb");
    assert_eq!(substring[0].target, "STM32F072RB");
    let by_family = search(&state, "stm32F0 series");
    let in_family: Vec<_> = listed
        .iter()
        .filter(|entry| entry.family == "STM32F0 Series")
        .cloned()
        .collect();
    assert!(!in_family.is_empty());
    assert_eq!(by_family, in_family);
}

#[test]
fn target_search_blank_query_returns_target_list_and_no_match_is_empty() {
    let (config, directory) = user_targets();
    let state = rpc_state(Arc::new(HubTargetCatalog::load(&config).unwrap()));
    let mut ready = Negotiation::Accepted;
    let listed = call(&state, &mut ready, "target.list", None)["result"].clone();
    for query in ["", " ", "\t \n"] {
        let response = call(
            &state,
            &mut ready,
            "target.search",
            Some(json!({"query": query})),
        );
        assert_eq!(response["result"], listed, "{query:?}");
    }
    let user = search(&state, "opi-user-debug");
    assert_eq!(names(&user), ["OPI-USER-DEBUG"]);
    assert_eq!(user[0].provenance, opi_protocol::TargetProvenance::User);
    let corrected = search(&state, "STM32F072RB");
    assert_eq!(
        corrected[0].provenance,
        opi_protocol::TargetProvenance::OpiCorrection
    );
    let response = call(
        &state,
        &mut ready,
        "target.search",
        Some(json!({"query": "OPI-NO-SUCH-PART"})),
    );
    assert_eq!(response["result"], json!({"targets": []}));
    assert!(response.get("error").is_none());
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn target_search_rejects_invalid_params_and_reports_catalog_failure() {
    let state = rpc_state(shipped_catalog());
    let mut ready = Negotiation::Accepted;
    for params in [
        None,
        Some(Value::Null),
        Some(json!(["STM32F072RB"])),
        Some(json!("STM32F072RB")),
        Some(json!({})),
        Some(json!({"query": null})),
        Some(json!({"query": 7})),
        Some(json!({"query": ["STM32F072RB"]})),
    ] {
        let response = call(&state, &mut ready, "target.search", params.clone());
        assert_eq!(response["error"]["code"], -32602, "{params:?}");
        assert_eq!(response["error"]["message"], "Invalid method parameters.");
        assert_eq!(
            response["error"]["data"],
            invalid_params_data(),
            "{params:?}"
        );
        assert!(response.get("result").is_none(), "{params:?}");
    }
    for (params, member) in [
        (json!({"query": "STM32F072RB", "probe": "dap:0"}), "probe"),
        (json!({"Query": "STM32F072RB"}), "Query"),
    ] {
        let response = call(&state, &mut ready, "target.search", Some(params.clone()));
        assert_eq!(response["error"]["code"], -32602, "{params}");
        assert_eq!(
            response["error"]["message"],
            format!("unknown parameter {member}")
        );
        assert_eq!(response["error"]["data"], invalid_params_data(), "{params}");
        assert!(response.get("result").is_none(), "{params}");
    }
    let failing = rpc_state(Arc::new(FailingCatalog));
    let response = call(
        &failing,
        &mut ready,
        "target.search",
        Some(json!({"query": ""})),
    );
    assert_eq!(response["error"]["code"], -32603);
    assert!(response.get("result").is_none());
}

#[test]
fn target_resolve_rejects_invalid_params_before_touching_a_probe() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut ready = Negotiation::Accepted;
    for params in [
        None,
        Some(Value::Null),
        Some(json!(["scripted-probe"])),
        Some(json!("scripted-probe")),
        Some(json!({})),
        Some(json!({"probe": 7})),
        Some(json!({"probe": ""})),
        Some(json!({"probe": "  "})),
        Some(json!({"probe": null})),
        Some(json!({"probe": "p", "transport": "SWD"})),
        Some(json!({"probe": "p", "transport": "auto"})),
        Some(json!({"probe": "p", "transport": 1})),
    ] {
        let response = call(&state, &mut ready, "target.resolve", params.clone());
        assert_eq!(response["error"]["code"], -32602, "{params:?}");
        assert_eq!(response["error"]["message"], "Invalid method parameters.");
        assert!(response.get("result").is_none(), "{params:?}");
    }
    let params = json!({"probe": "p", "target": "STM32F072RB"});
    let response = call(&state, &mut ready, "target.resolve", Some(params));
    assert_eq!(response["error"]["code"], -32602);
    assert_eq!(response["error"]["message"], "unknown parameter target");
    assert!(response.get("result").is_none());
    assert_eq!(
        call(
            &state,
            &mut Negotiation::None,
            "target.resolve",
            Some(json!({"probe": "p"}))
        )["error"]["code"],
        -32014
    );
}

#[test]
fn native_clients_are_allowed_and_browser_origins_default_deny() {
    let policy = OriginPolicy::default();
    assert!(policy.allows(None));
    assert!(!policy.allows(Some("https://example.test")));
    let policy = OriginPolicy::new(["https://allowed.test".into()]);
    assert!(policy.allows(Some("https://allowed.test")));
}

use crate::{Aborter, DetectionChannel, ObservationError};
use std::sync::mpsc;

const ABORT_BOUND: Duration = Duration::from_secs(10);
const READ_FAILED: DetectionReason = DetectionReason::Worker(WorkerErrorCode::ReadFailed);
// Target the fake detector and the scripted workers detect by default
const F072: &str = "STM32F072RB";

#[derive(Debug, Default)]
struct DetectorLog {
    opened: Vec<String>,
    // Transport of each detect command, in order
    calls: Vec<Option<Transport>>,
    aborted: usize,
    closed: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reply {
    Perform,
    Fail,
    // Fail as read failed with this text
    FailWith(&'static str),
    // Wait until aborted (fails as not_aborted after bound)
    Block,
    // Fail as the worker channel fails a typed worker error
    Refuse(WorkerErrorCode),
}

// Scripted detection behind one probe (report overrides transport)
#[derive(Debug)]
struct FakeDetector {
    target: &'static str,
    open_error: Option<DetectionReason>,
    reply: Reply,
    report: Option<Transport>,
    log: Arc<Mutex<DetectorLog>>,
}

impl FakeDetector {
    fn new() -> Self {
        Self::detecting(F072)
    }

    fn detecting(target: &'static str) -> Self {
        Self {
            target,
            open_error: None,
            reply: Reply::Perform,
            report: None,
            log: Arc::default(),
        }
    }

    fn replying(reply: Reply) -> Self {
        Self {
            reply,
            ..Self::new()
        }
    }
}

#[derive(Debug)]
struct FakeChannel {
    target: &'static str,
    reply: Reply,
    report: Option<Transport>,
    log: Arc<Mutex<DetectorLog>>,
    abort: (mpsc::Sender<()>, mpsc::Receiver<()>),
}

impl Drop for FakeChannel {
    fn drop(&mut self) {
        self.log.lock().unwrap().closed += 1;
    }
}

impl crate::TargetDetector for FakeDetector {
    fn open(&self, probe: &str) -> Result<Box<dyn DetectionChannel>, ObservationError> {
        self.log.lock().unwrap().opened.push(probe.into());
        if let Some(code) = self.open_error {
            return Err(ObservationError::new(code));
        }
        Ok(Box::new(FakeChannel {
            target: self.target,
            reply: self.reply,
            report: self.report,
            log: Arc::clone(&self.log),
            abort: mpsc::channel(),
        }))
    }
}

impl DetectionChannel for FakeChannel {
    fn detect(
        &mut self,
        transport: Option<Transport>,
    ) -> Result<(String, Transport), ObservationError> {
        self.log.lock().unwrap().calls.push(transport);
        match self.reply {
            Reply::Fail => {
                return Err(ObservationError::new(DetectionReason::Hub(
                    DetectionWord::WorkerLost,
                )));
            }
            Reply::FailWith(text) => {
                return Err(ObservationError {
                    code: READ_FAILED,
                    detail: Some(text.into()),
                });
            }
            Reply::Block => {
                if self.abort.1.recv_timeout(ABORT_BOUND).is_err() {
                    // Not aborted in time (no assert reads the code)
                    return Err(ObservationError::new(DetectionReason::Hub(
                        DetectionWord::WorkerTimeout,
                    )));
                }
                self.log.lock().unwrap().aborted += 1;
                return Err(ObservationError::new(resolve::CANCELLED));
            }
            Reply::Refuse(code) => {
                return Err(resolve::worker_observation(&WorkerError::Typed {
                    code,
                    message: "refused".into(),
                    target_state_uncertain: TargetStateKnowledge::Known,
                    flash_unchanged: false,
                    verify_effect: None,
                }));
            }
            Reply::Perform => {}
        }
        let used = self.report.or(transport).unwrap_or(Transport::Swd);
        Ok((self.target.to_owned(), used))
    }

    fn aborter(&self) -> Aborter {
        let abort = self.abort.0.clone();
        Box::new(move || {
            let _ = abort.send(());
        })
    }
}

fn resolve_state(
    catalog: Arc<dyn TargetCatalogService>,
    detector: FakeDetector,
) -> (RpcState, Arc<Mutex<DetectorLog>>) {
    let log = Arc::clone(&detector.log);
    let mut state = discovering_state(catalog, discovered_probes());
    state.detector = Arc::new(detector);
    (state, log)
}

// opi-hub on in-process scripted workers (kept clone reads the script)
fn scripted_state() -> (RpcState, ScriptedWorkerFactory) {
    let (state, workers, _) = scripted_observed(FakeDetector::new());
    (state, workers)
}

// Scripted workers behind this detector (kept log reads detects)
// An unnamed attach on the workers detects STM32F072RB
fn scripted_observed(
    detector: FakeDetector,
) -> (RpcState, ScriptedWorkerFactory, Arc<Mutex<DetectorLog>>) {
    scripted_on(shipped_catalog(), detector)
}

// Scripted workers on this catalog behind this detector
fn scripted_on(
    catalog: Arc<dyn TargetCatalogService>,
    detector: FakeDetector,
) -> (RpcState, ScriptedWorkerFactory, Arc<Mutex<DetectorLog>>) {
    let log = Arc::clone(&detector.log);
    let workers = ScriptedWorkerFactory::default();
    workers.script().set_detection(Some(F072));
    let kept = workers.clone();
    let state = RpcState::with_scripted_workers(
        workers,
        catalog,
        Box::new(discovered_probes()),
        Arc::new(detector),
    )
    .unwrap();
    (state, kept, log)
}

// Target of each attach command the workers got (None: unnamed)
fn attach_targets(workers: &ScriptedWorkerFactory) -> Vec<Option<String>> {
    attach_commands(workers)
        .into_iter()
        .map(|(target, _)| target)
        .collect()
}

// Scripted workers got no detect command
fn assert_no_detect(workers: &ScriptedWorkerFactory) {
    let commands = workers.script().commands();
    assert!(
        !commands
            .iter()
            .any(|command| matches!(command, WorkerCommand::Detect { .. })),
        "{commands:?}"
    );
}

// Probe clock of every attach command the scripted workers got
fn attach_speeds(workers: &ScriptedWorkerFactory) -> Vec<Option<u32>> {
    attach_commands(workers)
        .into_iter()
        .map(|(_, speed_khz)| speed_khz)
        .collect()
}

// Target and clock of each attach command the scripted workers got
fn attach_commands(workers: &ScriptedWorkerFactory) -> Vec<(Option<String>, Option<u32>)> {
    workers
        .script()
        .commands()
        .into_iter()
        .filter_map(|command| match command {
            WorkerCommand::Attach {
                target, speed_khz, ..
            } => Some((target, speed_khz)),
            _ => None,
        })
        .collect()
}

// session.attach of probe p asking this clock (the response)
fn attach_at_speed(state: &RpcState, speed: &Value) -> Value {
    let params = json!({"client_id": "c", "probe": "p", "speed_khz": speed});
    rpc_as(
        state,
        &ConnectionCredential::issue(),
        "session.attach",
        params,
    )
}

// Status of a 4000 kHz attach after one rebuild (still connected)
//   between: runs after the attach and before the loss
fn rebuilt_at_speed(state: &RpcState, between: impl FnOnce()) -> Value {
    let attached = attach_at_speed(state, &json!(4000));
    let session = attached["result"]["status"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{attached}"))
        .to_owned();
    let id: SessionId = session.parse().unwrap();
    between();
    test_driver::handle_loss(state, id, crate::HubLoss::WorkerCrashed).unwrap();
    assert!(!state.lock().hub.is_detached(id).unwrap());
    status_of(state, &session)
}

// Attach on scripted state (returns its session id)
fn scripted_attach(state: &RpcState, owner: &ConnectionCredential) -> Value {
    let mut negotiated = Negotiation::None;
    let negotiate = call_as(
        state,
        owner,
        &mut negotiated,
        "hub.negotiate",
        Some(json!({"client_api_version": RPC_API_VERSION})),
    );
    assert_eq!(negotiate["result"]["accepted"], true, "{negotiate}");
    let attached = call_as(
        state,
        owner,
        &mut negotiated,
        "session.attach",
        Some(json!({"client_id": "owner", "probe": "p"})),
    );
    assert_eq!(
        attached["result"]["status"]["target"]["probe_rs_target"], "STM32F072RB",
        "{attached}"
    );
    attached["result"]["status"]["session_id"].clone()
}

// Scripted RPC state attaches and runs a control command
// No worker process: no supervisor config, in-process detector
#[test]
fn a_hub_with_scripted_workers_attaches_and_runs_a_controlled_command_in_process() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let halted = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "debug.halt",
        Some(json!({"session_id": session})),
    );
    assert_eq!(halted["result"]["ok"], true, "{halted}");
    let sent = workers.script().commands();
    assert!(
        sent.iter()
            .any(|command| matches!(command, WorkerCommand::Halt { .. })),
        "{sent:?}"
    );
    assert_eq!(workers.starts(), 1);
}

// Detach of scripted session shuts its worker down
#[test]
fn detaching_a_scripted_session_shuts_its_worker_down() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let before = workers.script().shutdowns();
    let detached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.detach",
        Some(json!({"session_id": session, "client_id": "owner"})),
    );
    assert!(detached.get("result").is_some(), "{detached}");
    assert_eq!(workers.script().shutdowns(), before + 1);
}

// Scripted state whose probe marks the test holds too
fn scripted_state_with_marks() -> (RpcState, ScriptedWorkerFactory, crate::worker::ProbeMarks) {
    let (state, workers) = scripted_state();
    let marks = crate::worker::ProbeMarks::default();
    {
        let mut held = state.lock();
        let empty = SessionHub::new();
        let hub = std::mem::replace(&mut held.hub, empty);
        held.hub = hub.with_probe_marks(marks.clone());
    }
    (state, workers, marks)
}

fn rpc_as(
    state: &RpcState,
    credential: &ConnectionCredential,
    method: &str,
    params: Value,
) -> Value {
    call_as(
        state,
        credential,
        &mut Negotiation::Accepted,
        method,
        Some(params),
    )
}

fn assert_refused(reply: &Value, code: i64, word: &str) {
    assert_eq!(reply["error"]["code"], code, "{reply}");
    assert_eq!(reply["error"]["data"]["code"], word, "{reply}");
}

// Session on the probe whose rebuild failed its repeated attach
// Its worker is stopped and its claim gone when this returns
fn scripted_record(
    state: &RpcState,
    workers: &ScriptedWorkerFactory,
    owner: &ConnectionCredential,
    probe: &str,
) -> (Value, SessionId) {
    let id = attach_probe(state, owner, probe);
    workers
        .script()
        .set_attach(crate::sessions::ScriptedAttach::OtherTarget);
    test_driver::handle_loss(state, id, crate::HubLoss::WorkerCrashed).unwrap();
    workers
        .script()
        .set_attach(crate::sessions::ScriptedAttach::Echo);
    (json!(id), id)
}

// Observers and controller of one listed session
fn held_by(state: &RpcState, session: &Value) -> (Value, Value) {
    let listed = call(state, &mut Negotiation::Accepted, "session.list", None);
    let entry = listed["result"]["sessions"]
        .as_array()
        .unwrap_or_else(|| panic!("{listed}"))
        .iter()
        .find(|entry| entry["session_id"] == *session)
        .unwrap_or_else(|| panic!("{listed}"))
        .clone();
    (entry["observers"].clone(), entry["controller"].clone())
}

// After a replug detach the next attach opens nothing until a probe list
#[test]
fn a_replug_detach_answers_replug_probe_until_a_probe_list() {
    let (state, workers, marks) = scripted_state_with_marks();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let id: SessionId = session.as_str().unwrap().parse().unwrap();
    // The kill left p wedged and its recovery open failed
    marks.killed("p", crate::worker::KillPath::Crash);
    marks.opened("p", &Err(WorkerError::Crashed));
    workers
        .script()
        .set_attach(crate::sessions::ScriptedAttach::Fails);
    test_driver::handle_loss(&state, id, crate::HubLoss::WorkerCrashed).unwrap();
    workers
        .script()
        .set_attach(crate::sessions::ScriptedAttach::Echo);
    let status = rpc_as(
        &state,
        &owner,
        "session.status",
        json!({"session_id": session}),
    );
    assert_eq!(
        status["result"]["detached_reason"], "probe_needs_replug",
        "{status}"
    );
    let starts = workers.starts();
    let other = ConnectionCredential::issue();
    let attach = json!({"client_id": "other", "probe": "p"});
    let refused = rpc_as(&state, &other, "session.attach", attach.clone());
    assert_refused(&refused, -32018, "probe_needs_replug");
    assert_eq!(
        refused["error"]["data"]["action"], "replug_probe",
        "{refused}"
    );
    assert_eq!(workers.starts(), starts);
    let listed = call(&state, &mut Negotiation::Accepted, "probe.list", None);
    assert!(listed.get("result").is_some(), "{listed}");
    let attached = rpc_as(&state, &other, "session.attach", attach);
    assert!(attached.get("result").is_some(), "{attached}");
    assert_eq!(workers.starts(), starts + 1);
}

// opi-hub time of the flash mark the record must keep
const FLASH_MARK_MS: u64 = 1234;

// Record keeps its reason facts and flash mark and refuses commands
#[test]
fn a_detached_session_stays_a_read_only_record() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let id: SessionId = session.as_str().unwrap().parse().unwrap();
    let before = rpc_as(
        &state,
        &owner,
        "session.status",
        json!({"session_id": session}),
    );
    let listed = listed_holds(&state);
    assert!(
        listed
            .as_array()
            .unwrap()
            .contains(&json!(["p", session, false])),
        "{listed}"
    );
    state
        .lock()
        .hub
        .mark_flash_uncertain(id, FLASH_MARK_MS)
        .unwrap();
    workers
        .script()
        .set_attach(crate::sessions::ScriptedAttach::OtherTarget);
    test_driver::handle_loss(&state, id, crate::HubLoss::WorkerCrashed).unwrap();
    let listed = listed_holds(&state);
    assert!(
        listed
            .as_array()
            .unwrap()
            .contains(&json!(["p", null, false])),
        "{listed}"
    );
    let status = rpc_as(
        &state,
        &owner,
        "session.status",
        json!({"session_id": session}),
    );
    let status = &status["result"];
    assert_eq!(status["run_state"], "detached", "{status}");
    assert_eq!(status["detached_reason"], "identity_mismatch", "{status}");
    assert_eq!(status["target"], before["result"]["target"], "{status}");
    assert_eq!(
        status["flash_step_ms"], before["result"]["flash_step_ms"],
        "{status}"
    );
    assert_eq!(
        status["flash_uncertain_since_ms"], FLASH_MARK_MS,
        "{status}"
    );
    let listed = call(&state, &mut Negotiation::Accepted, "session.list", None);
    let sessions = listed["result"]["sessions"].as_array().unwrap();
    assert!(
        sessions.iter().any(|entry| entry["session_id"] == session),
        "{listed}"
    );
    state.lock().hub.acquire_control(id, &owner).unwrap();
    let halted = rpc_as(&state, &owner, "debug.halt", json!({"session_id": session}));
    assert_refused(&halted, -32012, "session_detached");
}

// Clean detach: the probe lists free once the detach is answered
#[test]
fn a_cleanly_detached_session_leaves_its_probe_free() {
    let (state, _) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let detached = rpc_as(
        &state,
        &owner,
        "session.detach",
        json!({"session_id": session}),
    );
    assert!(detached.get("result").is_some(), "{detached}");
    let listed = listed_holds(&state);
    assert!(
        listed
            .as_array()
            .unwrap()
            .contains(&json!(["p", null, false])),
        "{listed}"
    );
}

// Record ends on detach, new session or hub stop, no worker stopped
#[test]
fn a_record_ends_on_detach_a_new_session_or_hub_stop() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    // Detach speaks to no worker and stops none
    let (session, id) = scripted_record(&state, &workers, &owner, "p");
    let (shutdowns, commands) = (
        workers.script().shutdowns(),
        workers.script().commands().len(),
    );
    state.lock().hub.acquire_control(id, &owner).unwrap();
    let detached = rpc_as(
        &state,
        &owner,
        "session.detach",
        json!({"session_id": session}),
    );
    assert_eq!(
        detached["result"]["reason"], "reattach_failed",
        "{detached}"
    );
    assert_eq!(workers.script().shutdowns(), shutdowns);
    assert_eq!(workers.script().commands().len(), commands);
    // A default attach from another client ends the record on its probe
    let (_, kept) = scripted_record(&state, &workers, &owner, "q");
    let (session, id) = scripted_record(&state, &workers, &owner, "p");
    let (_, mut subscription) = state.lock().hub.subscribe(&observer);
    let shutdowns = workers.script().shutdowns();
    let other = ConnectionCredential::issue();
    let attach = json!({"client_id": "other", "probe": "p"});
    let attached = rpc_as(&state, &other, "session.attach", attach.clone());
    assert!(attached.get("result").is_some(), "{attached}");
    let events = state.lock().hub.poll(&mut subscription).unwrap();
    let last = events
        .iter()
        .rev()
        .find(|event| event.session_id == id)
        .unwrap_or_else(|| panic!("{events:?}"));
    assert!(
        matches!(&last.kind, SessionEventKind::StateChanged { status }
            if status.state == crate::SessionState::Detached && status.detached_reason.is_none()),
        "{events:?}"
    );
    let gone = rpc_as(
        &state,
        &owner,
        "session.status",
        json!({"session_id": session}),
    );
    assert_refused(&gone, -32012, "unknown_session");
    let third = ConnectionCredential::issue();
    let refused = rpc_as(&state, &third, "session.attach", attach);
    assert_refused(&refused, -32012, "probe_in_session");
    assert_eq!(workers.script().shutdowns(), shutdowns);
    assert!(state.lock().hub.is_detached(kept).unwrap());
    state.lock().hub.close_session(kept).unwrap();
    // opi-hub stop closes the record and stops no worker of it
    let new: SessionId = attached["result"]["status"]["session_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mut held = state.lock();
    held.hub.close_session(new).unwrap();
    drop(held);
    let (_, id) = scripted_record(&state, &workers, &owner, "p");
    let (_, mut subscription) = state.lock().hub.subscribe(&observer);
    assert!(state.lock().hub.stop_slots().is_empty());
    drop(state.lock().hub.close_all_sessions());
    let events = state.lock().hub.poll(&mut subscription).unwrap();
    assert!(
        events.iter().any(|event| event.session_id == id
            && matches!(&event.kind, SessionEventKind::StateChanged { status }
                if status.detached_reason.is_none())),
        "{events:?}"
    );
    assert!(state.lock().hub.snapshots().is_empty());
}

// The idle poll thread and every poll interval leave a record alone
#[test]
fn a_record_outlives_every_hub_poll_interval() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let (session, _) = scripted_record(&state, &workers, &owner, "p");
    let poller = StatusPoller::start(state.clone(), STATUS_POLL_INTERVAL).unwrap();
    std::thread::sleep(HALTED_STATUS_POLL_INTERVAL + 2 * STATUS_POLL_INTERVAL);
    let status = rpc_as(
        &state,
        &owner,
        "session.status",
        json!({"session_id": session}),
    );
    assert_eq!(status["result"]["run_state"], "detached", "{status}");
    drop(poller);
}

// While the detached worker stops the probe stays claimed
#[test]
fn the_probe_stays_claimed_until_the_detached_worker_stops() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let id: SessionId = session.as_str().unwrap().parse().unwrap();
    let script = Arc::clone(workers.script());
    script.set_attach(crate::sessions::ScriptedAttach::OtherTarget);
    // The rebuild stops the old worker then the replacement (held)
    let before = script.shutdowns();
    script.hold_shutdown(Some(before + 2));
    let rebuild = {
        let state = state.clone();
        std::thread::spawn(move || {
            test_driver::handle_loss(&state, id, crate::HubLoss::WorkerCrashed)
        })
    };
    let until = std::time::Instant::now() + SCRIPTED_EXCHANGE;
    while script.shutdowns() < before + 2 {
        assert!(
            std::time::Instant::now() < until,
            "the replacement was never stopped"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    script.set_attach(crate::sessions::ScriptedAttach::Echo);
    let other = ConnectionCredential::issue();
    let before = held_by(&state, &session);
    assert!(before.0.is_u64(), "{before:?}");
    let join = json!({"client_id": "other", "probe": "p", "hold": false});
    let joined = rpc_as(&state, &other, "session.attach", join);
    assert_refused(&joined, -32012, "session_detached");
    assert_eq!(held_by(&state, &session), before);
    let attach = json!({"client_id": "other", "probe": "p"});
    let refused = rpc_as(&state, &other, "session.attach", attach.clone());
    assert_refused(&refused, -32012, "probe_in_session");
    let listed = listed_holds(&state);
    assert!(
        listed
            .as_array()
            .unwrap()
            .contains(&json!(["p", session, false])),
        "{listed}"
    );
    script.hold_shutdown(None);
    rebuild.join().unwrap().unwrap();
    let listed = listed_holds(&state);
    assert!(
        listed
            .as_array()
            .unwrap()
            .contains(&json!(["p", null, false])),
        "{listed}"
    );
    let attached = rpc_as(&state, &other, "session.attach", attach);
    assert!(attached.get("result").is_some(), "{attached}");
}

fn shipped_catalog() -> Arc<dyn TargetCatalogService> {
    Arc::new(test_hub::load_shipped_catalog_alone().unwrap())
}

fn resolve(state: &RpcState, params: Value) -> Value {
    call(
        state,
        &mut Negotiation::Accepted,
        "target.resolve",
        Some(params),
    )
}

// Failed resolve carries worker text (none when worker lost)
#[test]
fn a_failed_resolve_carries_the_worker_text_as_detail() {
    for (reply, data) in [
        (
            Reply::FailWith("probe said no"),
            json!({"code": "read_failed", "action": "stop", "detail": "probe said no", "target_state_uncertain": false}),
        ),
        (
            Reply::Fail,
            json!({"code": "worker_lost", "action": "stop", "target_state_uncertain": false}),
        ),
    ] {
        let (state, _log) = resolve_state(shipped_catalog(), FakeDetector::replying(reply));
        let response = resolve(&state, json!({"probe": "p"}));
        assert_eq!(response["error"]["code"], -32015, "{response}");
        assert_eq!(response["error"]["data"], data, "{response}");
        assert_no_claim_or_session(&state, "p");
    }
}

// Worker fault after accepted detach still releases session
// (uncertain released_unknown with fault reason)
#[test]
fn every_worker_fault_after_acceptance_gives_a_reason() {
    let typed = |uncertain: bool, code| WorkerError::Typed {
        code,
        message: "m".into(),
        target_state_uncertain: uncertain.into(),
        flash_unchanged: false,
        verify_effect: None,
    };
    for (error, reason) in [
        (WorkerError::Timeout, "operation_timeout"),
        (WorkerError::QueueFull, "queue_full"),
        (WorkerError::Aborted, "operation_cancelled"),
        (WorkerError::Crashed, "worker_crashed"),
        (WorkerError::Stopped, "worker_crashed"),
        (WorkerError::Malformed("x".into()), "worker_crashed"),
        (WorkerError::Ipc("x".into()), "worker_crashed"),
        (typed(true, WorkerErrorCode::ProbeFailed), "transport_loss"),
        (
            typed(true, WorkerErrorCode::TargetOperationFailed),
            "command_outcome_unknown",
        ),
        (typed(false, WorkerErrorCode::TargetLost), "transport_loss"),
        (
            typed(false, WorkerErrorCode::CoreNotHalted),
            "release_step_failed",
        ),
        (
            WorkerError::WriteFault {
                code: WorkerErrorCode::AccessFault,
                message: "m".into(),
                target_state_uncertain: TargetStateKnowledge::Known,
                address: 0,
                completed_bytes: 0,
            },
            "release_step_failed",
        ),
        (
            WorkerError::ProbeMismatch {
                message: "m".into(),
            },
            "release_step_failed",
        ),
        (WorkerError::LineTooLong { bytes: 0 }, "release_step_failed"),
    ] {
        let result = detach_result(
            3,
            DetachState::Unknown,
            DetachState::Unknown,
            Some(detach_reason(&error)),
            TargetStateKnowledge::Known,
        );
        assert_eq!(result["outcome"], "released_unknown", "{error:?}");
        assert_eq!(result["reason"], reason, "{error:?}");
        assert_eq!(result["target_state_uncertain"], true, "{error:?}");
    }
}

// One table, every code and knowledge (reply code, flag, detach reason)
// Expected answers are literals, not read from the table
#[test]
fn every_code_and_knowledge_keeps_todays_reply_and_detach_reason() {
    let losses = [
        WorkerErrorCode::TargetLost,
        WorkerErrorCode::ProbeFailed,
        WorkerErrorCode::ProbeDisconnected,
    ];
    for code in WorkerErrorCode::ALL {
        for knowledge in [TargetStateKnowledge::Known, TargetStateKnowledge::Uncertain] {
            let label = format!("{code:?} {knowledge:?}");
            let (want_code, want_reason) = if code == WorkerErrorCode::UnsupportedAccessWidth {
                (-32021, DetachResultReason::ReleaseStepFailed)
            } else if losses.contains(&code) {
                (-32010, DetachResultReason::TransportLoss)
            } else if knowledge.is_uncertain() {
                (-32016, DetachResultReason::CommandOutcomeUnknown)
            } else if code == WorkerErrorCode::FlashGateRejected {
                // Gate refusal before any erase keeps the policy code
                (-32019, DetachResultReason::ReleaseStepFailed)
            } else if code == WorkerErrorCode::TargetLocked {
                (-32029, DetachResultReason::ReleaseStepFailed)
            } else if code == WorkerErrorCode::AccessFault {
                (-32030, DetachResultReason::ReleaseStepFailed)
            } else if code == WorkerErrorCode::WatchpointUnitsExhausted {
                (-32031, DetachResultReason::ReleaseStepFailed)
            } else {
                (-32012, DetachResultReason::ReleaseStepFailed)
            };
            let error = WorkerError::Typed {
                code,
                message: "m".into(),
                target_state_uncertain: knowledge,
                flash_unchanged: false,
                verify_effect: None,
            };
            let (reply_code, data) = worker_failure(&error);
            let data = data.unwrap_or_else(|| panic!("{label}: no data"));
            if code == WorkerErrorCode::TargetNotDetected {
                // Always hub not_detected, worker word not sent
                assert_eq!(reply_code, -32015, "{label}");
                assert_eq!(data["code"], "not_detected", "{label}");
                assert_eq!(detach_reason(&error), want_reason, "{label}");
                continue;
            }
            if code == WorkerErrorCode::WatchpointRefused {
                // A refused watchpoint is a parameter error, its words the
                // message (no worker word sent)
                assert_eq!(reply_code, -32602, "{label}");
                assert_eq!(data["code"], "invalid_params", "{label}");
                assert_eq!(detach_reason(&error), want_reason, "{label}");
                continue;
            }
            if let WorkerErrorCode::ProbeBusy | WorkerErrorCode::ProbeOpenFailed = code {
                // Always a setup word (a probe not opened touched no target)
                let word = if code == WorkerErrorCode::ProbeBusy {
                    "busy_device"
                } else {
                    "driver"
                };
                assert_eq!(reply_code, -32010, "{label}");
                assert_eq!(data["code"], word, "{label}");
                assert_eq!(data["target_state_uncertain"], false, "{label}");
                assert_eq!(data["detail"], "m", "{label}");
                assert_eq!(detach_reason(&error), want_reason, "{label}");
                continue;
            }
            assert_eq!(reply_code, want_code, "{label}");
            assert_eq!(data["code"], code.as_str(), "{label}");
            assert_eq!(
                data["target_state_uncertain"],
                knowledge.is_uncertain(),
                "{label}"
            );
            assert_eq!(detach_reason(&error), want_reason, "{label}");
        }
    }
}

// Outcome names core state left (fields exactly as contract variant)
#[test]
fn detach_result_keeps_outcome_and_state_together() {
    let contract = opi_protocol::frozen_openrpc();
    let variants = contract["components"]["schemas"]["DetachResult"]["oneOf"]
        .as_array()
        .unwrap()
        .clone();
    for state in [
        DetachState::Running,
        DetachState::Halted,
        DetachState::LockedUp,
        DetachState::Unknown,
    ] {
        let reason = (state != DetachState::Running).then_some(DetachResultReason::ResumeFailed);
        let result = detach_result(
            1,
            DetachState::Halted,
            state,
            reason,
            TargetStateKnowledge::Known,
        );
        let name = result["resulting_state"].as_str().unwrap().to_owned();
        assert_eq!(result["outcome"], format!("released_{name}"));
        let variant = variants
            .iter()
            .find(|variant| variant["properties"]["outcome"]["const"] == result["outcome"])
            .unwrap();
        let properties = variant["properties"].as_object().unwrap();
        for (key, _) in result.as_object().unwrap() {
            assert!(properties.contains_key(key), "{name}: {key}");
        }
        for key in variant["required"].as_array().unwrap() {
            assert!(result.get(key.as_str().unwrap()).is_some(), "{name}: {key}");
        }
        assert_eq!(
            result["target_state_uncertain"],
            state == DetachState::Unknown,
            "{name}"
        );
    }
}

// Detach renders own result from worker detached reply
#[test]
fn detach_replies_render_as_the_detach_result() {
    let none = (None, None);
    let detached = |reason| WorkerReply::Detached {
        initial_state: DetachState::Halted,
        resulting_state: DetachState::Unknown,
        reason,
        target_state_uncertain: TargetStateKnowledge::Uncertain,
    };
    assert_eq!(
        render_reply(
            Method::SessionDetach,
            7,
            detached(Some(opi_protocol::WorkerDetachReason::ReleaseNotObserved)),
            &none
        )
        .unwrap(),
        json!({"ok": true, "operation_id": 7, "initial_state": "halted",
                   "resulting_state": "unknown", "outcome": "released_unknown",
                   "reason": "release_not_observed", "target_state_uncertain": true})
    );
    assert_eq!(
        render_reply(
            Method::SessionDetach,
            7,
            detached(Some(opi_protocol::WorkerDetachReason::ReleaseStepFailed)),
            &none
        )
        .unwrap(),
        json!({"ok": true, "operation_id": 7, "initial_state": "halted",
                   "resulting_state": "unknown", "outcome": "released_unknown",
                   "reason": "release_step_failed", "target_state_uncertain": true})
    );
    // Detach answers only detached (only running core may lack reason)
    assert!(render_reply(Method::SessionDetach, 7, detached(None), &none).is_err());
    assert!(
        render_reply(
            Method::SessionDetach,
            7,
            WorkerReply::Ack {
                stop_reason: None,
                watchpoints: Vec::new(),
                semihosting: None
            },
            &none
        )
        .is_err()
    );
    assert!(
        render_reply(
            Method::DebugHalt,
            7,
            detached(Some(opi_protocol::WorkerDetachReason::ReleaseNotObserved)),
            &none
        )
        .is_err()
    );
}

#[test]
fn worker_replies_render_as_their_frozen_results() {
    let none = (None, None);
    assert_eq!(
        render_reply(
            Method::DebugHalt,
            7,
            WorkerReply::Ack {
                stop_reason: None,
                watchpoints: Vec::new(),
                semihosting: None
            },
            &none
        )
        .unwrap(),
        json!({"ok": true, "operation_id": 7})
    );
    assert_eq!(
        render_reply(
            Method::DebugReadMemory,
            8,
            WorkerReply::Memory {
                address: 0x2000_0000,
                data: vec![0xde, 0xad, 0xbe, 0xef],
            },
            &none
        )
        .unwrap(),
        json!({"address": 0x2000_0000_u64, "data": "3q2+7w==", "truncated": false})
    );
    assert_eq!(
        render_reply(
            Method::DebugReadRegister,
            9,
            WorkerReply::Register {
                name: "pc".into(),
                value: 0x0800_0100,
                available: true,
            },
            &none
        )
        .unwrap(),
        json!({"name": "pc", "value": 0x0800_0100_u64, "available": true})
    );
    let program = (Some(0x0800_0000_u64), Some(FlashRegion::Main));
    for (outcome, expected) in [
        (FlashOutcome::Verified, "verified"),
        (FlashOutcome::Programmed, "programmed"),
        (FlashOutcome::VerifyFailed, "verify_failed"),
    ] {
        let rendered = render_reply(
            Method::FlashProgram,
            10,
            WorkerReply::FlashResult {
                bytes_written: 4096,
                outcome,
                restarted: false,
                rtt_control_block: None,
                lowest_address: None,
                warnings: Vec::new(),
                reset_halted: false,
                verify_effect: None,
            },
            &program,
        )
        .unwrap();
        assert_eq!(rendered["outcome"], expected, "{outcome:?}");
        assert_eq!(rendered["operation_id"], 10);
        assert_eq!(rendered["affected_address"], 0x0800_0000_u64);
        assert_eq!(rendered["affected_region"], "main");
        assert_eq!(rendered["bytes_written"], 4096);
    }
    let erased = render_reply(
        Method::FlashErase,
        11,
        WorkerReply::erased(Vec::new()),
        &(None, Some(FlashRegion::Main)),
    )
    .unwrap();
    assert_eq!(erased["outcome"], "erased", "{erased}");
    assert_eq!(erased["affected_region"], "main", "{erased}");
    assert_eq!(erased["bytes_written"], 0, "{erased}");
    assert!(matches!(
        render_reply(Method::DebugHalt, 11, WorkerReply::Shutdown, &none),
        Err(WorkerError::Malformed(_))
    ));
}

#[test]
fn replies_a_method_cannot_produce_are_protocol_faults() {
    // Reply method cannot produce is protocol fault, not another shape
    // (outcome outside vocabulary fails to parse in protocol tests)
    let none = (None, None);
    let memory = || WorkerReply::Memory {
        address: 0,
        data: vec![0],
    };
    assert!(matches!(
        render_reply(Method::DebugHalt, 12, memory(), &none),
        Err(WorkerError::Malformed(_))
    ));
    assert!(matches!(
        render_reply(Method::DebugReadRegister, 12, memory(), &none),
        Err(WorkerError::Malformed(_))
    ));
    assert!(matches!(
        render_reply(
            Method::FlashProgram,
            12,
            WorkerReply::Ack {
                stop_reason: None,
                watchpoints: Vec::new(),
                semihosting: None
            },
            &none
        ),
        Err(WorkerError::Malformed(_))
    ));
    assert_eq!(
        param_bytes(Some(&json!({"data": "AQID"})), "data"),
        Some(vec![1, 2, 3])
    );
    assert_eq!(param_bytes(Some(&json!({"data": [1, 2, 3]})), "data"), None);
    assert_eq!(param_bytes(Some(&json!({"data": "***"})), "data"), None);
}

// Lease taken or released by other connection refused as non-controller
#[test]
fn a_lease_refusal_is_answered_no_controller() {
    for error in [
        SessionError::Lease {
            error: crate::LeaseError::AlreadyOwned,
            holder: None,
        },
        SessionError::Lease {
            error: crate::LeaseError::NotOwner,
            holder: None,
        },
    ] {
        assert_eq!(
            hub_failure(RpcId::Number(1), &error).error.unwrap().code,
            -32011,
            "{error}"
        );
    }
}

// -32011 names key holder if any as frozen fixture (GDB holds by gdb)
#[test]
fn a_no_controller_refusal_names_its_holder() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../contracts/fixtures/err_no_controller.json"
    ))
    .unwrap();
    let holder = |kind, client_id: &str, connection_id| crate::sessions::ControlHolder {
        owner: crate::ClientRef {
            connection_id,
            client_id: Some(client_id.into()),
            kind,
        },
        since_ms: 1_710_000_000_000,
        one_shot: None,
    };
    let data = |error: &SessionError| {
        let error = hub_failure(RpcId::Number(7), error).error.unwrap();
        assert_eq!(error.code, -32011, "{error:?}");
        serde_json::to_value(error.data).unwrap()
    };
    let rpc = holder(opi_protocol::OwnerKind::Rpc, "cli", 7);
    for error in [
        SessionError::ObserverMutation(rpc.clone()),
        SessionError::Lease {
            error: crate::LeaseError::NotOwner,
            holder: Some(rpc.clone()),
        },
    ] {
        assert_eq!(data(&error), fixture["error"]["data"]);
    }
    let gdb = data(&SessionError::ObserverMutation(holder(
        opi_protocol::OwnerKind::Gdb,
        "gdb",
        9,
    )));
    assert_eq!(gdb["hold"], "gdb");
    assert_eq!(gdb["holder"]["kind"], "gdb");
    assert_eq!(gdb["holder"]["connection_id"], 9);
    for error in [
        SessionError::Lease {
            error: crate::LeaseError::Unowned,
            holder: None,
        },
        SessionError::Lease {
            error: crate::LeaseError::AlreadyOwned,
            holder: None,
        },
    ] {
        assert_eq!(
            data(&error),
            serde_json::json!({
                "code": "no_controller",
                "action": "acquire_control",
                "origin": "hub",
                "target_state_uncertain": false,
            })
        );
    }
}

// One-shot write by other client: write, acquire and release refused
// Data matches frozen one-shot fixture
#[test]
fn a_one_shot_refusal_names_the_writer_with_the_one_shot_hold() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../contracts/fixtures/err_no_controller_one_shot.json"
    ))
    .unwrap();
    let writer = crate::sessions::ControlHolder {
        owner: crate::ClientRef {
            connection_id: 7,
            client_id: Some("cli".into()),
            kind: opi_protocol::OwnerKind::Rpc,
        },
        since_ms: 1_710_000_000_000,
        one_shot: Some(Method::DebugWriteMemory),
    };
    for error in [
        SessionError::ObserverMutation(writer.clone()),
        SessionError::Lease {
            error: crate::LeaseError::AlreadyOwned,
            holder: Some(writer.clone()),
        },
        SessionError::Lease {
            error: crate::LeaseError::Unowned,
            holder: Some(writer.clone()),
        },
    ] {
        let refusal = hub_failure(RpcId::Number(7), &error).error.unwrap();
        assert_eq!(refusal.code, -32011, "{error:?}");
        assert_eq!(
            serde_json::to_value(refusal.data).unwrap(),
            fixture["error"]["data"],
            "{error:?}"
        );
    }
}

// Each -32010 fixture carries the message and data the hub answers with
#[test]
fn every_transport_loss_fixture_carries_the_hubs_message() {
    let selector = || String::from("dap:0");
    // Loss in a flash write, with the fixture's sample members
    let loss = |code| {
        SessionError::from(WorkerError::WriteFault {
            code,
            message: "scripted worker text".into(),
            target_state_uncertain: false.into(),
            address: 0x2000_0000,
            completed_bytes: 256,
        })
    };
    for (text, error) in [
        (
            include_str!("../../../../contracts/fixtures/err_32010_no_device.json"),
            SessionError::Discovery(DiscoveryFailure::NoDevice),
        ),
        (
            include_str!("../../../../contracts/fixtures/err_32010_permission.json"),
            SessionError::Discovery(DiscoveryFailure::Permission(selector())),
        ),
        (
            include_str!("../../../../contracts/fixtures/err_32010_busy_device.json"),
            SessionError::Discovery(DiscoveryFailure::Busy(selector())),
        ),
        (
            include_str!("../../../../contracts/fixtures/err_32010_driver.json"),
            SessionError::Discovery(DiscoveryFailure::Backend(selector())),
        ),
        (
            include_str!("../../../../contracts/fixtures/err_32010_ambiguous_probe.json"),
            SessionError::Discovery(DiscoveryFailure::AmbiguousSelection {
                name: "SCRIPTED".into(),
                candidates: vec![selector(), "dap:1".into()],
            }),
        ),
        (
            include_str!("../../../../contracts/fixtures/err_32010_probe_disconnected.json"),
            loss(WorkerErrorCode::ProbeDisconnected),
        ),
        (
            include_str!("../../../../contracts/fixtures/err_32010_probe_failed.json"),
            loss(WorkerErrorCode::ProbeFailed),
        ),
        (
            include_str!("../../../../contracts/fixtures/err_32010_target_lost.json"),
            loss(WorkerErrorCode::TargetLost),
        ),
    ] {
        let fixture: Value = serde_json::from_str(text).unwrap();
        let reply = session_reply(RpcId::Number(1), &error, Method::FlashProgram)
            .error
            .unwrap();
        assert_eq!(json!(reply.code), fixture["error"]["code"], "{error:?}");
        assert_eq!(
            json!(reply.message),
            fixture["error"]["message"],
            "{error:?}"
        );
        let data = reply.data.as_ref().unwrap();
        assert_eq!(data["code"], fixture["error"]["data"]["code"], "{error:?}");
        // ambiguous_probe: the probe selectors the hub names
        if data["code"] == "ambiguous_probe" {
            assert_eq!(
                data["candidates"], fixture["error"]["data"]["candidates"],
                "{error:?}"
            );
        }
    }
}

#[test]
fn hub_and_worker_failures_map_to_their_frozen_codes() {
    let no_step =
        SessionError::NoFlashStep("sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e".parse().unwrap());
    let typed = |uncertain: bool| WorkerError::Typed {
        code: WorkerErrorCode::TargetLost,
        message: "gone".into(),
        target_state_uncertain: uncertain.into(),
        flash_unchanged: false,
        verify_effect: None,
    };
    let cases: Vec<(SessionError, i32, &str, Option<bool>)> = vec![
        (
            WorkerError::Timeout.into(),
            -32023,
            "deadline_exceeded",
            Some(true),
        ),
        (
            WorkerError::QueueFull.into(),
            -32024,
            "queue_full",
            Some(false),
        ),
        (WorkerError::Aborted.into(), -32022, "aborted", Some(true)),
        (SessionError::HubStopping, -32022, "aborted", Some(false)),
        (
            WorkerError::Cancelled.into(),
            -32022,
            "cancelled",
            Some(false),
        ),
        (
            WorkerError::Crashed.into(),
            -32025,
            "worker_crashed",
            Some(true),
        ),
        (
            WorkerError::Stopped.into(),
            -32025,
            "worker_stopped",
            Some(true),
        ),
        (
            WorkerError::Malformed("x".into()).into(),
            -32025,
            "malformed_reply",
            Some(true),
        ),
        (
            WorkerError::Ipc("x".into()).into(),
            -32025,
            "worker_ipc",
            Some(true),
        ),
        (typed(true).into(), -32010, "target_lost", Some(true)),
        (typed(false).into(), -32010, "target_lost", Some(false)),
        (
            WorkerError::Typed {
                code: WorkerErrorCode::CoreNotHalted,
                message: "running".into(),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            }
            .into(),
            -32012,
            "core_not_halted",
            Some(false),
        ),
        // opi-hub own probe check keeps its reply
        (
            WorkerError::ProbeMismatch {
                message: "opened probe A, not B".into(),
            }
            .into(),
            -32012,
            "probe_mismatch",
            Some(false),
        ),
        (
            SessionError::StaleGeneration,
            -32016,
            "stale_generation",
            Some(true),
        ),
        (no_step, -32021, "no_flash_step", Some(false)),
    ];
    for (error, code, reason, uncertain) in cases {
        let response = hub_failure(RpcId::Number(1), &error);
        let failure = response.error.unwrap();
        assert_eq!(failure.code, code, "{error}");
        let data = failure.data.unwrap();
        assert_eq!(data["code"], reason, "{error}");
        match uncertain {
            Some(flag) => assert_eq!(data["target_state_uncertain"], flag, "{error}"),
            None => assert!(data.get("target_state_uncertain").is_none(), "{error}"),
        }
    }
}

// A start-cutoff wait refused at the session cap: -32024 queue_full,
// retry later, never started (target unchanged), on a read and a command
#[test]
fn a_wait_refused_at_the_busy_cap_is_queue_full_retry_later() {
    for method in [Method::DebugReadMemory, Method::DebugReset] {
        let failure = session_reply(RpcId::Number(4), &SessionError::BusyWaitersFull, method)
            .error
            .unwrap();
        assert_eq!(failure.code, -32024, "{method:?}");
        let data = failure.data.unwrap();
        assert_eq!(data["code"], "queue_full", "{method:?}");
        assert_eq!(data["action"], "retry_later", "{method:?}");
        assert_eq!(data["target_state_uncertain"], false, "{method:?}");
    }
}

// A flash on a session with no step: -32021 no_flash_step naming the
// session, target unchanged
#[test]
fn a_flash_with_no_step_is_refused_naming_the_session() {
    let session: SessionId = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e".parse().unwrap();
    let failure = hub_failure(RpcId::Number(3), &SessionError::NoFlashStep(session))
        .error
        .unwrap();
    assert_eq!(failure.code, CAPABILITY_UNAVAILABLE.0);
    let data = failure.data.unwrap();
    assert_eq!(data["code"], "no_flash_step");
    assert_eq!(data["target_state_uncertain"], false);
    let detail = data["detail"].as_str().unwrap();
    assert!(detail.contains(&session.to_string()), "{detail}");
}

// A command refused while the session recovers: -32017 with the
// contract message, retry later, target unchanged
#[test]
fn a_refusal_while_recovering_is_target_recovering_retry_later() {
    let failure = hub_failure(RpcId::Number(1), &SessionError::TargetRecovering)
        .error
        .unwrap();
    assert_eq!(
        failure.code,
        opi_protocol::ErrorCode::TargetRecovering.code()
    );
    assert_eq!(failure.message, "Debug-link recovery is in progress.");
    let data = failure.data.unwrap();
    assert_eq!(data["action"], "retry_later");
    assert_eq!(data["code"], "session_recovering");
    assert_eq!(data["target_state_uncertain"], false);
}

#[test]
fn session_state_and_attach_failures_map_to_their_frozen_codes() {
    for error in [
        SessionError::Coordination(CoordinationError::AlreadyAttached),
        SessionError::UnknownSession,
        SessionError::SessionDetached {
            under_reset_hint: false,
        },
    ] {
        assert_eq!(
            hub_failure(RpcId::Number(1), &error).error.unwrap().code,
            -32012,
            "{error}"
        );
    }
    // Attach timeout keeps command code and data, not detection_failed
    let attach = attach_failure(RpcId::Number(1), &WorkerError::Timeout);
    let failure = attach.error.unwrap();
    assert_eq!(failure.code, -32023);
    assert_eq!(failure.data.unwrap()["code"], "deadline_exceeded");
}

// Every hub -32012 names one reason per cause, target unchanged
// Message is the error text, SessionIdUnavailable has own code
#[test]
fn every_session_state_refusal_names_its_reason() {
    let cases = [
        (
            SessionError::OperationInFlight,
            "operation_in_flight",
            "retry_later",
        ),
        (
            SessionError::StatusInFlight,
            "status_in_flight",
            "retry_later",
        ),
        (
            SessionError::ObserverReadInFlight,
            "observer_read_in_flight",
            "retry_later",
        ),
        (
            SessionError::NoOperationInFlight,
            "no_operation_in_flight",
            "stop",
        ),
        (
            SessionError::SessionDetached {
                under_reset_hint: false,
            },
            "session_detached",
            "reattach",
        ),
        (
            SessionError::UnknownSession,
            "unknown_session",
            "fix_request",
        ),
        (
            CoordinationError::AlreadyAttached.into(),
            "probe_in_session",
            "fix_request",
        ),
        (
            CoordinationError::Reserved.into(),
            "probe_reserved",
            "retry_later",
        ),
        (
            CoordinationError::UnknownProbe.into(),
            "unknown_probe",
            "fix_request",
        ),
        (
            CoordinationError::StaleReservation.into(),
            "stale_reservation",
            "stop",
        ),
        (
            CoordinationError::ReservationsExhausted.into(),
            "reservations_exhausted",
            "fix_request",
        ),
        (
            SessionError::RttChannelMissing,
            "rtt_channel_missing",
            "fix_request",
        ),
        (
            SessionError::RttNotSubscribed,
            "rtt_not_subscribed",
            "fix_request",
        ),
    ];
    for (error, reason, action) in cases {
        let failure = hub_failure(RpcId::Number(1), &error).error.unwrap();
        assert_eq!(failure.code, -32012, "{error}");
        assert_eq!(failure.message, error.to_string(), "{error}");
        let mut expected =
            json!({"code": reason, "action": action, "target_state_uncertain": false});
        // Hub word that is also a worker word has no fixed origin
        if reason != "rtt_channel_missing" {
            expected["origin"] = json!("hub");
        }
        assert_eq!(failure.data, Some(expected), "{error}");
    }
}

// Every hub reason has one place, a distinct sorted name and its code
#[test]
fn every_state_refusal_has_one_place_and_a_distinct_sorted_name() {
    for (index, reason) in StateRefusal::ALL.into_iter().enumerate() {
        let place = match reason {
            StateRefusal::FlashInProgress => 0,
            StateRefusal::NoOperationInFlight => 1,
            StateRefusal::ObserverReadInFlight => 2,
            StateRefusal::OperationInFlight => 3,
            StateRefusal::ProbeInSession => 4,
            StateRefusal::ProbeReleasing => 5,
            StateRefusal::ProbeReserved => 6,
            StateRefusal::ReservationsExhausted => 7,
            StateRefusal::RttChannelMissing => 8,
            StateRefusal::RttNotSubscribed => 9,
            StateRefusal::SessionDetached => 10,
            StateRefusal::SessionRecovering => 11,
            StateRefusal::StaleReservation => 12,
            StateRefusal::StatusInFlight => 13,
            StateRefusal::UnknownProbe => 14,
            StateRefusal::UnknownSession => 15,
        };
        assert_eq!(place, index, "{reason:?}");
        let code = if reason == StateRefusal::SessionRecovering {
            -32017
        } else {
            -32012
        };
        assert_eq!(reason.code(), code, "{reason:?}");
    }
    let names: Vec<&str> = StateRefusal::ALL.iter().map(|r| r.as_str()).collect();
    for pair in names.windows(2) {
        assert!(pair[0] < pair[1], "{pair:?}");
    }
}

// One sample of every comparator refusal, by its wire code
fn comparator_codes() -> Vec<String> {
    let breakpoints = [
        BreakpointRefusal::BreakpointUnitsExhausted { limit: 1 },
        BreakpointRefusal::BreakpointNotSet,
    ];
    let watchpoints = [
        WatchpointRefusal::WatchpointUnitsExhausted { limit: 1 },
        WatchpointRefusal::WatchpointNotSet,
    ];
    // Each sample at its arm place, a new variant needs an arm
    // Sample lists kept by hand
    for (index, refusal) in breakpoints.iter().enumerate() {
        let place = match refusal {
            BreakpointRefusal::BreakpointUnitsExhausted { .. } => 0,
            BreakpointRefusal::BreakpointNotSet => 1,
        };
        assert_eq!(place, index, "{refusal:?}");
    }
    for (index, refusal) in watchpoints.iter().enumerate() {
        let place = match refusal {
            WatchpointRefusal::WatchpointUnitsExhausted { .. } => 0,
            WatchpointRefusal::WatchpointNotSet => 1,
        };
        assert_eq!(place, index, "{refusal:?}");
    }
    let codes = breakpoints.map(|refusal| serde_json::to_value(refusal).unwrap());
    codes
        .into_iter()
        .chain(watchpoints.map(|refusal| serde_json::to_value(refusal).unwrap()))
        .map(|value| value["code"].as_str().unwrap().to_owned())
        .collect()
}

// Every hub refusal reason is a reason row of the code it is sent under
#[test]
fn the_contract_hub_reasons_match_the_state_refusals_and_comparator_codes() {
    let contract = contract_file("openrpc.json");
    let mut listed = Vec::new();
    for entry in contract["x-error-codes"].as_array().unwrap() {
        for row in entry["reasons"].as_array().unwrap() {
            listed.push((entry["code"].as_i64().unwrap(), row["reason"].clone()));
        }
    }
    let mut sent: Vec<(i64, Value)> = StateRefusal::ALL
        .iter()
        .map(|reason| (i64::from(reason.code()), json!(reason.as_str())))
        .collect();
    let comparators = [
        SessionError::BreakpointRefused(BreakpointRefusal::BreakpointUnitsExhausted { limit: 1 }),
        SessionError::BreakpointRefused(BreakpointRefusal::BreakpointNotSet),
        SessionError::WatchpointRefused(WatchpointRefusal::WatchpointUnitsExhausted { limit: 1 }),
        SessionError::WatchpointRefused(WatchpointRefusal::WatchpointNotSet),
    ];
    for refusal in &comparators {
        let error = hub_failure(RpcId::Null, refusal).error.unwrap();
        sent.push((i64::from(error.code), error.data.unwrap()["code"].clone()));
    }
    assert_eq!(
        sent.len(),
        StateRefusal::ALL.len() + comparator_codes().len()
    );
    for reason in sent {
        assert!(listed.contains(&reason), "{reason:?} is not a contract row");
    }
}

#[test]
fn doctor_and_probe_list_report_each_discovery_outcome_with_a_stable_kind() {
    let cases = [
        (DiscoveryFailure::NoDevice, "no_device", ""),
        (
            DiscoveryFailure::Permission("udev rule 99".into()),
            "permission",
            "udev rule 99",
        ),
        (
            DiscoveryFailure::Busy("libusb busy".into()),
            "busy_device",
            "libusb busy",
        ),
        (
            DiscoveryFailure::Backend("backend text".into()),
            "driver",
            "backend text",
        ),
    ];
    for (failure, kind, detail) in cases {
        let state = discovering_state(shipped_catalog(), ScriptedDiscoverySource::failure(failure));
        let response = call(&state, &mut Negotiation::Accepted, "hub.doctor", None);
        let finding = &response["result"]["findings"][0];
        assert_eq!(finding["kind"], kind, "{response}");
        assert!(
            finding["message"].as_str().unwrap().ends_with('.'),
            "{response}"
        );
        if !detail.is_empty() {
            assert!(!response.to_string().contains(detail), "{kind}: {response}");
        }
        let listed = call(&state, &mut Negotiation::Accepted, "probe.list", None);
        assert_eq!(listed["error"]["code"], -32010, "{listed}");
        assert_eq!(listed["error"]["data"]["code"], kind, "{listed}");
        if kind == "driver" {
            assert_eq!(listed["error"]["data"]["detail"], detail, "{listed}");
        }
    }
    let none = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(Vec::new()),
    );
    let response = call(&none, &mut Negotiation::Accepted, "hub.doctor", None);
    assert_eq!(response["result"]["findings"][0]["kind"], "no_device");
    let some = discovering_state(shipped_catalog(), discovered_probes());
    let response = call(&some, &mut Negotiation::Accepted, "hub.doctor", None);
    let finding = &response["result"]["findings"][0];
    assert_eq!(finding["kind"], "ok", "{response}");
    assert!(finding["message"].as_str().unwrap().contains("available"));
    let refused = call(
        &some,
        &mut Negotiation::Accepted,
        "hub.doctor",
        Some(json!({})),
    );
    assert_eq!(refused["error"]["code"], -32602);
}

fn assert_no_claim_or_session(state: &RpcState, probe: &str) {
    assert!(state.lock().hub.snapshots().is_empty());
    let reservation = test_driver::reserve_probe(state, probe).unwrap();
    assert!(state.lock().hub.release_probe(reservation));
}

#[test]
fn target_resolve_detects_on_the_selected_probe_and_returns_the_listed_identity() {
    let (state, log) = resolve_state(shipped_catalog(), FakeDetector::new());
    let response = resolve(&state, json!({"probe": "usb:1:2:SER:-"}));
    let identity: opi_protocol::TargetIdentity =
        serde_json::from_value(response["result"].clone()).unwrap();
    assert_eq!(
        identity,
        opi_protocol::TargetIdentity {
            probe_rs_target: "STM32F072RB".into(),
            transport: opi_protocol::TargetTransport::Swd.into(),
            provenance: opi_protocol::TargetProvenance::Builtin,
            identity_confidence: Some(opi_protocol::IdentityConfidence::Resolved),
            identity_warning: None,
        }
    );
    let log = log.lock().unwrap();
    assert_eq!(log.opened, ["usb:1:2:SER:-"]);
    assert_eq!(log.closed, 1);
    // One detect with no transport asked
    assert_eq!(log.calls, [None]);
    drop(log);
    assert_no_claim_or_session(&state, "usb:1:2:SER:-");
}

#[test]
fn target_resolve_sends_exactly_one_detect_on_every_outcome() {
    let cases = [
        ("resolved", FakeDetector::new(), None),
        (
            "not detected",
            FakeDetector::replying(Reply::Refuse(WorkerErrorCode::TargetNotDetected)),
            Some("not_detected"),
        ),
        (
            "unlisted",
            FakeDetector::detecting("OPI-UNLISTED"),
            Some("not_detected"),
        ),
        (
            "worker failure",
            FakeDetector::replying(Reply::Fail),
            Some("worker_lost"),
        ),
    ];
    for (name, detector, failure) in cases {
        let (state, log) = resolve_state(shipped_catalog(), detector);
        let response = resolve(&state, json!({"probe": "p"}));
        assert_eq!(
            response["error"]["data"]["code"].as_str(),
            failure,
            "{name}: {response}"
        );
        let log = log.lock().unwrap();
        assert_eq!(log.calls.len(), 1, "{name}");
        assert_eq!(log.closed, 1, "{name}");
        drop(log);
        assert_no_claim_or_session(&state, "p");
    }
}

#[test]
fn target_resolve_passes_an_explicit_transport_and_returns_it_exactly() {
    for (params, expected) in [
        (json!({"probe": "p", "transport": null}), None),
        (
            json!({"probe": "p", "transport": "swd"}),
            Some(Transport::Swd),
        ),
        (
            json!({"probe": "p", "transport": "jtag"}),
            Some(Transport::Jtag),
        ),
    ] {
        let (state, log) = resolve_state(shipped_catalog(), FakeDetector::new());
        let result = resolve(&state, params.clone())["result"].clone();
        let wire = match expected {
            Some(Transport::Jtag) => "jtag",
            _ => "swd",
        };
        assert_eq!(result["transport"], wire, "{params}");
        assert!(
            log.lock()
                .unwrap()
                .calls
                .iter()
                .all(|transport| *transport == expected)
        );
    }
    // Probe reporting other than requested protocol fails
    let mut detector = FakeDetector::new();
    detector.report = Some(Transport::Swd);
    let (state, log) = resolve_state(shipped_catalog(), detector);
    let response = resolve(&state, json!({"probe": "p", "transport": "jtag"}));
    assert_eq!(response["error"]["code"], -32015);
    assert_eq!(response["error"]["data"]["code"], "transport_mismatch");
    assert_eq!(log.lock().unwrap().closed, 1);
}

#[test]
fn target_resolve_reports_correction_and_user_provenance() {
    let (config, directory) = user_targets();
    let catalog = Arc::new(HubTargetCatalog::load(&config).unwrap());
    std::fs::remove_dir_all(directory).unwrap();
    let (state, _) = resolve_state(catalog, FakeDetector::new());
    let swd = resolve(&state, json!({"probe": "p"}))["result"].clone();
    assert_eq!(swd["provenance"], "opi_correction");
    let jtag = resolve(&state, json!({"probe": "p", "transport": "jtag"}))["result"].clone();
    assert_eq!(jtag["provenance"], "opi_correction");
}

#[test]
fn target_resolve_observation_failures_fail_detection_and_clean_up() {
    let mut open_failure = FakeDetector::new();
    open_failure.open_error = Some(DetectionReason::Hub(DetectionWord::WorkerUnavailable));
    let cases = [
        (open_failure, "worker_unavailable", 0),
        (FakeDetector::replying(Reply::Fail), "worker_lost", 1),
    ];
    for (detector, reason, closed) in cases {
        let (state, log) = resolve_state(shipped_catalog(), detector);
        let response = resolve(&state, json!({"probe": "p"}));
        assert_eq!(response["error"]["code"], -32015, "{reason}");
        assert_eq!(response["error"]["data"]["code"], reason);
        assert_eq!(log.lock().unwrap().closed, closed, "{reason}");
        assert_no_claim_or_session(&state, "p");
    }
}

// Start resolution, return job without running it
fn accepted(state: &RpcState, probe: &str) -> ResolveJob {
    let request =
        json!({"jsonrpc": "2.0", "id": 1, "method": "target.resolve", "params": {"probe": probe}});
    match dispatch(
        state,
        &ConnectionCredential::issue(),
        &mut Negotiation::Accepted,
        &request.to_string(),
    ) {
        Dispatched::Resolve(job) => *job,
        Dispatched::Reply(response) => panic!("not accepted: {response:?}"),
        Dispatched::Blocking { .. } | Dispatched::Shutdown { .. } | Dispatched::RttWait(_) => {
            panic!("not a resolution")
        }
    }
}

#[test]
fn cancelling_an_outstanding_detection_aborts_it_and_releases_the_probe() {
    let (state, log) = resolve_state(shipped_catalog(), FakeDetector::replying(Reply::Block));
    let job = accepted(&state, "p");
    let cancel = job.cancel.clone();
    let running = std::thread::spawn(move || job.run().response);
    let started = std::time::Instant::now();
    while log.lock().unwrap().calls.is_empty() {
        assert!(started.elapsed() < ABORT_BOUND, "detection never started");
        std::thread::sleep(Duration::from_millis(1));
    }
    // Held while detection outstanding
    assert!(test_driver::reserve_probe(&state, "p").is_err());
    cancel.cancel();
    let response = serde_json::to_value(running.join().unwrap()).unwrap();
    assert_eq!(
        response["error"]["data"]["code"],
        resolve::CANCELLED.as_str()
    );
    let observed = log.lock().unwrap();
    assert_eq!(
        (observed.calls.len(), observed.aborted, observed.closed),
        (1, 1, 1)
    );
    drop(observed);
    assert_no_claim_or_session(&state, "p");
    // Resolution cancelled before probe open never detects
    let (state, log) = resolve_state(shipped_catalog(), FakeDetector::new());
    let job = accepted(&state, "p");
    job.cancel.cancel();
    let response = serde_json::to_value(job.run().response).unwrap();
    assert_eq!(
        response["error"]["data"]["code"],
        resolve::CANCELLED.as_str()
    );
    assert_eq!(log.lock().unwrap().calls.len(), 0);
    assert_eq!(log.lock().unwrap().closed, 1);
    assert_no_claim_or_session(&state, "p");
}

// Cancelled resolve reports its code alone
#[test]
fn a_cancelled_resolve_reports_its_code_alone() {
    let (state, _log) = resolve_state(shipped_catalog(), FakeDetector::new());
    let job = accepted(&state, "p");
    job.cancel.cancel();
    let response = serde_json::to_value(job.run().response).unwrap();
    assert_eq!(response["error"]["code"], -32015, "{response}");
    assert_eq!(
        response["error"]["data"],
        json!({"code": resolve::CANCELLED.as_str(), "action": "stop", "target_state_uncertain": false}),
        "{response}"
    );
}

#[test]
fn target_resolve_refuses_a_probe_held_by_a_session_or_another_resolution() {
    let (state, log) = resolve_state(shipped_catalog(), FakeDetector::new());
    let held = test_driver::reserve_probe(&state, "p").unwrap();
    let response = resolve(&state, json!({"probe": "p"}));
    assert_eq!(response["error"]["code"], -32015);
    assert_eq!(response["error"]["data"]["code"], "probe_reserved");
    assert!(log.lock().unwrap().opened.is_empty());
    // Refused request keeps other holder claim
    assert!(test_driver::reserve_probe(&state, "p").is_err());
    assert!(state.lock().hub.release_probe(held));
    // Other probe independent
    assert!(
        resolve(&state, json!({"probe": "q"}))
            .get("result")
            .is_some()
    );
    assert_eq!(log.lock().unwrap().opened, ["q"]);
}

#[test]
fn target_resolve_accepts_a_serial_and_observes_the_canonical_selector() {
    let (state, log) = resolve_state(shipped_catalog(), FakeDetector::new());
    let response = resolve(&state, json!({"probe": "SER-P"}));
    assert_eq!(response["result"]["probe_rs_target"], "STM32F072RB");
    assert_eq!(log.lock().unwrap().opened, ["p"]);
    assert_no_claim_or_session(&state, "SER-P");
}

#[test]
fn concurrent_claims_by_serial_and_selector_leave_exactly_one_owner() {
    let (state, _) = resolve_state(shipped_catalog(), FakeDetector::new());
    for _ in 0..32 {
        let start = Arc::new(std::sync::Barrier::new(2));
        let takers: Vec<_> = ["SER-P", "p"]
            .into_iter()
            .map(|name| {
                let (state, start) = (state.clone(), Arc::clone(&start));
                std::thread::spawn(move || {
                    start.wait();
                    ProbeClaim::take(&state, name, Method::TargetResolve)
                })
            })
            .collect();
        let results: Vec<_> = takers
            .into_iter()
            .map(|taker| taker.join().unwrap())
            .collect();
        let owners: Vec<_> = results
            .iter()
            .filter_map(|taken| taken.as_ref().ok())
            .collect();
        assert_eq!(owners.len(), 1);
        assert_eq!(owners[0].selector(), "p");
        assert!(results.iter().any(|taken| matches!(
            taken,
            Err(SessionError::Coordination(CoordinationError::Reserved))
        )));
        assert_eq!(state.lock().hub.reservations(), 1);
        drop(results);
        assert_eq!(state.lock().hub.reservations(), 0);
    }
}

// Discovery waiting while closed (as wedged USB scan)
#[derive(Debug)]
struct GatedDiscovery {
    probes: ScriptedDiscoverySource,
    // Gate closed flag and waiting discovery count
    gate: Mutex<(bool, usize)>,
    changed: std::sync::Condvar,
}

impl GatedDiscovery {
    fn closed(probes: ScriptedDiscoverySource) -> Self {
        Self {
            probes,
            gate: Mutex::new((true, 0)),
            changed: std::sync::Condvar::new(),
        }
    }

    fn wait_for_waiter(&self) {
        let gate = self.gate.lock().unwrap();
        let (gate, timeout) = self
            .changed
            .wait_timeout_while(gate, ABORT_BOUND, |(_, waiting)| *waiting == 0)
            .unwrap();
        drop(gate);
        assert!(!timeout.timed_out(), "discovery never started");
    }

    fn open(&self) {
        self.gate.lock().unwrap().0 = false;
        self.changed.notify_all();
    }
}

impl DiscoverySource for GatedDiscovery {
    fn discover(&self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        let mut gate = self.gate.lock().unwrap();
        gate.1 += 1;
        self.changed.notify_all();
        while gate.0 {
            gate = self.changed.wait(gate).unwrap();
        }
        gate.1 -= 1;
        drop(gate);
        self.probes.discover()
    }
}

#[test]
fn a_blocked_discovery_holds_neither_the_hub_lock_nor_a_reservation() {
    let gate = Arc::new(GatedDiscovery::closed(discovered_probes()));
    let mut state = RpcState::with_discovery(
        worker_config(),
        shipped_catalog(),
        Box::new(Arc::clone(&gate)),
    );
    state.detector = Arc::new(FakeDetector::new());
    let job = accepted(&state, "p");
    let running = std::thread::spawn(move || job.run().response);
    gate.wait_for_waiter();
    // Lock free and other requests answered (no hold for unselected probe)
    assert!(state.inner.try_lock().is_ok());
    assert_eq!(
        call(&state, &mut Negotiation::Accepted, "session.list", None)["result"]["sessions"],
        json!([])
    );
    assert_eq!(state.lock().hub.reservations(), 0);
    gate.open();
    let response = serde_json::to_value(running.join().unwrap()).unwrap();
    assert_eq!(response["result"]["probe_rs_target"], "STM32F072RB");
    assert_no_claim_or_session(&state, "p");
}

fn attach_reply(state: &RpcState, probe: &str) -> Value {
    call(
        state,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "c", "probe": probe})),
    )
}

// Reserved probe refuses second attach and resolve
#[test]
fn resolve_and_attach_contend_for_one_probe_whichever_name_they_use() {
    let (state, log) = resolve_state(shipped_catalog(), FakeDetector::new());
    // Resolve and attach claim alike (claim by either name blocks both)
    for (held, asked) in [("SER-P", "p"), ("p", "SER-P")] {
        let claim = ProbeClaim::take(&state, held, Method::TargetResolve).unwrap();
        assert_eq!(claim.selector(), "p");
        let refused = attach_reply(&state, asked);
        assert_eq!(refused["error"]["code"], -32012, "{held} then {asked}");
        assert_eq!(
            refused["error"]["message"],
            "probe is held by a standalone operation"
        );
        let refused = resolve(&state, json!({"probe": asked}));
        assert_eq!(
            refused["error"],
            json!({"code": -32015, "message": "Target auto-detection failed.", "data": {"code": "probe_reserved", "action": "retry_later", "target_state_uncertain": false}}),
            "{held} then {asked}"
        );
        // Other probe independent
        drop(ProbeClaim::take(&state, "SER-Q", Method::TargetResolve).unwrap());
        drop(claim);
        assert_no_claim_or_session(&state, asked);
    }
    assert!(log.lock().unwrap().opened.is_empty());
}

// Probe held by a standalone operation refuses attach and resolve
// Both go through once the holder releases it
#[test]
fn a_probe_reserved_refusal_clears_once_the_holder_releases_the_probe() {
    let (state, _workers) = scripted_state();
    let claim = ProbeClaim::take(&state, "p", Method::TargetResolve).unwrap();
    let busy =
        json!({"code": "probe_reserved", "action": "retry_later", "target_state_uncertain": false});
    let refused = attach_reply(&state, "p");
    assert_eq!(refused["error"]["code"], -32012, "{refused}");
    let mut attach_busy = busy.clone();
    attach_busy["origin"] = json!("hub");
    assert_eq!(refused["error"]["data"], attach_busy, "{refused}");
    let refused = resolve(&state, json!({"probe": "p"}));
    assert_eq!(refused["error"]["code"], -32015, "{refused}");
    assert_eq!(refused["error"]["data"], busy, "{refused}");
    drop(claim);
    let resolved = resolve(&state, json!({"probe": "p"}));
    assert_eq!(
        resolved["result"]["probe_rs_target"], "STM32F072RB",
        "{resolved}"
    );
    scripted_attach(&state, &ConnectionCredential::issue());
}

fn listed(selector: &str, connection_state: crate::ConnectionState) -> ProbeRecord {
    ProbeRecord {
        connection_state,
        ..probe_record(selector, &format!("SER-{selector}"))
    }
}

// Rights as the listing found them (only Linux checks the device node)
#[test]
fn probe_list_reports_each_probe_s_access() {
    let state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![
            listed("a", crate::ConnectionState::Available),
            listed("b", crate::ConnectionState::PermissionDenied),
        ]),
    );
    let response = call(&state, &mut Negotiation::Accepted, "probe.list", None);
    let access: Vec<&Value> = response["result"]["probes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|probe| &probe["access"])
        .collect();
    assert_eq!(access, [undenied_access(), "denied"], "{response}");
    for host in [
        opi_protocol::HostOs::Windows,
        opi_protocol::HostOs::Unsupported,
    ] {
        let probes = vec![
            listed("a", crate::ConnectionState::Available),
            listed("b", crate::ConnectionState::PermissionDenied),
        ];
        let shown = json!(probe::identities(
            probes,
            &std::collections::BTreeMap::new(),
            host
        ));
        let access = [&shown[0]["access"], &shown[1]["access"]];
        assert_eq!(access, ["not_checked", "denied"], "{host:?}");
    }
}

// Only Linux checks the rights when it lists a probe
fn undenied_access() -> &'static str {
    if opi_protocol::HostOs::current() == opi_protocol::HostOs::Linux {
        "allowed"
    } else {
        "not_checked"
    }
}

#[test]
fn a_denied_probe_is_refused_before_anything_starts() {
    let detector = FakeDetector::new();
    let log = Arc::clone(&detector.log);
    let mut state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![listed(
            "p",
            crate::ConnectionState::PermissionDenied,
        )]),
    );
    state.detector = Arc::new(detector);
    let data =
        json!({"code": "permission", "action": "fix_setup", "target_state_uncertain": false});
    let response = resolve(&state, json!({"probe": "p"}));
    assert_eq!(
        response["error"],
        json!({"code": -32015, "message": "Target auto-detection failed.", "data": data})
    );
    let response = attach_reply(&state, "p");
    assert_eq!(response["error"]["code"], -32010, "{response}");
    assert_eq!(response["error"]["data"], data);
    assert!(log.lock().unwrap().opened.is_empty());
    let inner = state.lock();
    assert_eq!(inner.hub.reservations(), 0);
    assert!(inner.hub.snapshots().is_empty());
}

// The open, not the listing, says why a probe cannot be used
// Nothing stays held and the next attach gets the probe
#[test]
fn a_failed_probe_open_answers_busy_or_driver_and_leaves_the_probe_free() {
    for (code, word) in [
        (WorkerErrorCode::ProbeBusy, "busy_device"),
        (WorkerErrorCode::ProbeOpenFailed, "driver"),
    ] {
        let (state, workers, _) = scripted_observed(FakeDetector::replying(Reply::Refuse(code)));
        let resolved = resolve(&state, json!({"probe": "p"}));
        assert_refused(&resolved, -32015, word);
        workers.script().fail_next_attaches(1, code);
        let named = json!({"client_id": "c", "probe": "p", "target": "STM32F072RB"});
        let owner = ConnectionCredential::issue();
        let refused = rpc_as(&state, &owner, "session.attach", named.clone());
        assert_refused(&refused, -32010, word);
        // The probe that is held, or the worker's reason
        let details = match word {
            "driver" => ["refused", "scripted failed attach"],
            _ => ["p", "p"],
        };
        for (reply, detail) in [&resolved, &refused].into_iter().zip(details) {
            assert_eq!(reply["error"]["data"]["detail"], detail, "{reply}");
        }
        if word == "driver" {
            assert_eq!(
                resolved["error"]["message"],
                "probe backend or driver failure: refused"
            );
        }
        let listed = listed_holds(&state);
        assert!(
            listed
                .as_array()
                .unwrap()
                .contains(&json!(["p", null, false])),
            "{listed}"
        );
        let attached = rpc_as(&state, &owner, "session.attach", named);
        assert!(attached.get("result").is_some(), "{attached}");
    }
}

#[test]
fn doctor_names_only_usable_probes_and_otherwise_the_denied_one() {
    let doctor = |probes: Vec<ProbeRecord>| {
        doctor_of(&discovering_state(
            shipped_catalog(),
            ScriptedDiscoverySource::probes(probes),
        ))
    };
    let denied = || listed("DENIED-1", crate::ConnectionState::PermissionDenied);
    let finding = doctor(vec![denied(), probe_record("free", "SER-F")]);
    assert_eq!(finding["kind"], "ok", "{finding}");
    assert_eq!(finding["message"], available(&["free"]));
    let finding = doctor(vec![denied()]);
    assert_eq!(finding["kind"], "permission", "{finding}");
    assert!(
        finding["message"]
            .as_str()
            .unwrap()
            .starts_with("Probe DENIED-1 is connected but "),
        "{finding}"
    );
}

// Each denied probe not held is named after the finding that decides
// The host's advice comes once, a held probe gets no permission finding
// Probes that share a selector give one finding, a free one no permission
#[test]
fn doctor_names_each_denied_probe_after_the_deciding_finding() {
    let ok = |free: &[&str]| json!({"kind": "ok", "message": available(free)});
    let held = json!({"kind": "busy_device", "message": doctor_text::HELD_ADVICE});
    let first = |selector: &str| {
        let host = opi_protocol::HostOs::current();
        let unnamed = doctor_text::finding(&DiscoveryFailure::Permission("p".into()), host).1;
        let named = unnamed.replacen("A probe", &format!("Probe {selector}"), 1);
        json!({"kind": "permission", "message": named})
    };
    let later = |selector: &str| {
        json!({"kind": "permission", "message": format!(
            "Probe {selector} is connected but this user cannot open it either: the fix above applies."
        )})
    };
    // f free, d and e denied, h held, x denied and held, F denied with the selector f
    for (probes, expected) in [
        ("fd", vec![ok(&["f"]), first("d")]),
        ("df", vec![ok(&["f"]), first("d")]),
        ("efd", vec![ok(&["f"]), first("e"), later("d")]),
        ("fh", vec![ok(&["f"])]),
        ("fx", vec![ok(&["f"])]),
        ("fxd", vec![ok(&["f"]), first("d")]),
        ("d", vec![first("d")]),
        ("de", vec![first("d"), later("e")]),
        ("dh", vec![first("d")]),
        ("hd", vec![held.clone(), first("d")]),
        ("hde", vec![held.clone(), first("d"), later("e")]),
        ("xh", vec![held.clone()]),
        ("dd", vec![first("d")]),
        ("ded", vec![first("d"), later("e")]),
        ("fF", vec![ok(&["f"])]),
        ("Ff", vec![ok(&["f"])]),
    ] {
        let records: Vec<ProbeRecord> = probes
            .chars()
            .map(|name| {
                let state = match name {
                    'd' | 'e' | 'x' | 'F' => crate::ConnectionState::PermissionDenied,
                    _ => crate::ConnectionState::Available,
                };
                listed(&name.to_ascii_lowercase().to_string(), state)
            })
            .collect();
        let state = discovering_state(
            shipped_catalog(),
            ScriptedDiscoverySource::probes(records.clone()),
        );
        let _held: Vec<_> = records
            .iter()
            .filter(|probe| matches!(probe.selector.as_str(), "h" | "x"))
            .map(|probe| state.lock().hub.reserve(probe).unwrap())
            .collect();
        let reply = call(&state, &mut Negotiation::Accepted, "hub.doctor", None);
        assert_eq!(reply["result"]["findings"], json!(expected), "{probes}");
    }
}

// Doctor message naming the free probes
fn available(probes: &[&str]) -> String {
    format!(
        "{} probe(s) available: {}. A program that has claimed a probe's USB interface shows only when the hub opens that probe.",
        probes.len(),
        probes.join(", ")
    )
}

// First doctor finding
fn doctor_of(state: &RpcState) -> Value {
    call(state, &mut Negotiation::Accepted, "hub.doctor", None)["result"]["findings"][0].clone()
}

// Doctor message for a listed first probe, then a failed discovery
// Each must match doctor_text on this host, the listed one names its probe
fn doctor_messages(
    listed_state: crate::ConnectionState,
    failure: &DiscoveryFailure,
) -> (Value, Value) {
    let listing = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![listed("FIRST", listed_state)]),
    );
    let failed = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::failure(failure.clone()),
    );
    let listed_text = doctor_of(&listing)["message"].clone();
    let failed_text = doctor_of(&failed)["message"].clone();
    let host = opi_protocol::HostOs::current();
    let expected = doctor_text::finding(failure, host).1;
    assert_eq!(listed_text, expected.replacen("A probe", "Probe FIRST", 1));
    assert_eq!(failed_text, expected);
    (listed_text, failed_text)
}

#[test]
fn doctor_gives_a_denied_probe_the_hosts_permission_text() {
    let (listed_text, _) = doctor_messages(
        crate::ConnectionState::PermissionDenied,
        &DiscoveryFailure::Permission("denied".into()),
    );
    if opi_protocol::HostOs::current() == opi_protocol::HostOs::Linux {
        assert!(
            listed_text.as_str().unwrap().contains("sudo tee"),
            "{listed_text}"
        );
    }
}

// Check held probe finding (busy device, selector not named)
fn assert_held_finding(finding: &Value, selector: &str) {
    assert_eq!(finding["kind"], "busy_device", "{finding}");
    let message = finding["message"].as_str().unwrap();
    assert!(
        message.contains("held by a session in this opi-hub"),
        "{finding}"
    );
    assert!(!message.contains("another program"), "{finding}");
    assert!(!message.contains(selector), "{finding}");
}

// Reserved probe not named available until released
#[test]
fn doctor_leaves_a_reserved_probe_out_until_it_is_released() {
    let state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![
            probe_record("p", "SER-P"),
            probe_record("q", "SER-Q"),
        ]),
    );
    let reservation = state
        .lock()
        .hub
        .reserve(&probe_record("p", "SER-P"))
        .unwrap();
    let finding = doctor_of(&state);
    assert_eq!(finding["kind"], "ok", "{finding}");
    assert_eq!(finding["message"], available(&["q"]));
    assert!(state.lock().hub.release_probe(reservation));
    assert_eq!(doctor_of(&state)["message"], available(&["p", "q"]));
}

// Only probe held by session busy until detached
#[test]
fn doctor_calls_the_only_probe_busy_while_a_session_holds_it() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let state = RpcState::with_discovery(
        scripted_worker_config(),
        shipped_catalog(),
        Box::new(ScriptedDiscoverySource::probes(vec![probe_record(
            SCRIPTED_PROBE,
            "SCRIPTED",
        )])),
    );
    let owner = ConnectionCredential::issue();
    let attached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "owner", "probe": SCRIPTED_PROBE})),
    );
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    assert_held_finding(&doctor_of(&state), SCRIPTED_PROBE);
    let detached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.detach",
        Some(json!({"session_id": session, "client_id": "owner"})),
    );
    assert!(detached.get("result").is_some(), "{detached}");
    let finding = doctor_of(&state);
    assert_eq!(finding["kind"], "ok", "{finding}");
    assert_eq!(finding["message"], available(&[SCRIPTED_PROBE]));
}

// Held first probe decides (whatever discovery saw)
#[test]
fn doctor_lets_a_held_first_probe_decide_the_finding() {
    let state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![
            listed("held-one", crate::ConnectionState::Available),
            listed("y", crate::ConnectionState::PermissionDenied),
        ]),
    );
    let _reservation = state
        .lock()
        .hub
        .reserve(&listed("held-one", crate::ConnectionState::Available))
        .unwrap();
    assert_held_finding(&doctor_of(&state), "held-one");
}

// Held probe is in use whatever discovery saw
#[test]
fn doctor_calls_a_held_probe_held_whatever_discovery_saw() {
    for discovered in [
        crate::ConnectionState::Available,
        crate::ConnectionState::PermissionDenied,
    ] {
        let state = discovering_state(
            shipped_catalog(),
            ScriptedDiscoverySource::probes(vec![listed("HELD-P", discovered)]),
        );
        let _reservation = state
            .lock()
            .hub
            .reserve(&listed("HELD-P", discovered))
            .unwrap();
        assert_held_finding(&doctor_of(&state), "HELD-P");
    }
}

// Every probe held names none of them
#[test]
fn doctor_calls_every_probe_held_without_naming_one() {
    let state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![
            probe_record("HELD-P", "SER-P"),
            probe_record("HELD-Q", "SER-Q"),
        ]),
    );
    let _p = state
        .lock()
        .hub
        .reserve(&probe_record("HELD-P", "SER-P"))
        .unwrap();
    let _q = state
        .lock()
        .hub
        .reserve(&probe_record("HELD-Q", "SER-Q"))
        .unwrap();
    let finding = doctor_of(&state);
    assert_held_finding(&finding, "HELD-P");
    assert_held_finding(&finding, "HELD-Q");
}

// Held second probe leaves the first to decide
#[test]
fn doctor_lets_the_first_probe_decide_when_the_second_is_held() {
    for (first, kind, message) in [
        (crate::ConnectionState::PermissionDenied, "permission", None),
        (
            crate::ConnectionState::Available,
            "ok",
            Some(available(&["a"])),
        ),
    ] {
        let state = discovering_state(
            shipped_catalog(),
            ScriptedDiscoverySource::probes(vec![
                listed("a", first),
                listed("h", crate::ConnectionState::Available),
            ]),
        );
        let _held = state
            .lock()
            .hub
            .reserve(&listed("h", crate::ConnectionState::Available))
            .unwrap();
        let finding = doctor_of(&state);
        assert_eq!(finding["kind"], kind, "{finding}");
        if let Some(message) = message {
            assert_eq!(finding["message"], message);
        }
    }
}

// Doctor names exactly the probes probe.list shows free (q is denied)
#[test]
fn doctor_names_the_probes_probe_list_shows_free() {
    let agree = |state: &RpcState| {
        let listed = listed_holds(state);
        let free: Vec<&str> = listed
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row[1].is_null() && row[2] == false && row[0] != "q")
            .map(|row| row[0].as_str().unwrap())
            .collect();
        let finding = doctor_of(state);
        assert_eq!(finding["kind"], "ok", "{finding}");
        assert_eq!(finding["message"], available(&free));
    };
    let state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![
            listed("p", crate::ConnectionState::Available),
            listed("q", crate::ConnectionState::PermissionDenied),
            listed("r", crate::ConnectionState::Available),
        ]),
    );
    let reservation = state
        .lock()
        .hub
        .reserve(&listed("p", crate::ConnectionState::Available))
        .unwrap();
    agree(&state);
    assert!(state.lock().hub.release_probe(reservation));
    agree(&state);
}

// Only first discovery waits until released (later answer at once)
#[derive(Debug)]
struct FirstDiscoveryGated {
    probes: ScriptedDiscoverySource,
    calls: std::sync::atomic::AtomicUsize,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl DiscoverySource for FirstDiscoveryGated {
    fn discover(&self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            self.release.lock().unwrap().recv().unwrap();
        }
        self.probes.discover()
    }

    fn target_voltage(
        &self,
        probe: &ProbeRecord,
        since: std::time::Instant,
    ) -> Result<Option<u64>, crate::worker::VoltageFailure> {
        self.probes.target_voltage(probe, since)
    }
}

// State whose first discovery stalls until release gets a message
fn gated_state(
    probes: ScriptedDiscoverySource,
) -> (RpcState, Arc<FirstDiscoveryGated>, mpsc::Sender<()>) {
    let (release, gate) = mpsc::channel();
    let source = Arc::new(FirstDiscoveryGated {
        probes,
        calls: std::sync::atomic::AtomicUsize::new(0),
        release: std::sync::Mutex::new(gate),
    });
    let state = RpcState::with_discovery(
        worker_config(),
        shipped_catalog(),
        Box::new(Arc::clone(&source)),
    );
    (state, source, release)
}

// probe.list on its own thread, its holds
fn listing_thread(state: &RpcState) -> std::thread::JoinHandle<Value> {
    let state = state.clone();
    std::thread::spawn(move || listed_holds(&state))
}

// Claim of selector on its own thread, its selector once claimed
fn claim_thread(
    state: &RpcState,
    selector: &str,
) -> std::thread::JoinHandle<Result<String, SessionError>> {
    let state = state.clone();
    let selector = selector.to_owned();
    std::thread::spawn(move || {
        ProbeClaim::take(&state, &selector, Method::TargetResolve)
            .map(|claim| claim.selector().to_owned())
    })
}

#[test]
fn an_attach_waits_only_for_voltage_reads_started_before_its_reservation() {
    let state = discovering_state(shipped_catalog(), discovered_probes());
    let reads = &state.voltage_reads;
    let hub = state.lock();
    let first = reads.mark(&hub);
    let earlier = reads.start(&hub);
    let mark = reads.mark(&hub);
    let later = reads.start(&hub);
    drop(hub);
    assert_eq!(
        reads.wait_before(first, Duration::ZERO),
        EarlierReads::NoneRunning
    );
    assert_eq!(
        reads.wait_before(mark, Duration::ZERO),
        EarlierReads::StillRunning
    );
    // Earlier one ends while the call waits
    let ender = {
        let reads = Arc::clone(reads);
        std::thread::spawn(move || {
            wait_for("the call never waited", || reads.waiters() == 1);
            drop(earlier);
        })
    };
    assert_eq!(reads.wait_before(mark, ABORT_BOUND), EarlierReads::Ended);
    ender.join().unwrap();
    assert_eq!(
        reads.wait_before(mark, Duration::ZERO),
        EarlierReads::NoneRunning
    );
    drop(later);
}

// Poll until done holds, panic with what after ABORT_BOUND
fn wait_for(what: &str, done: impl Fn() -> bool) {
    let until = std::time::Instant::now() + ABORT_BOUND;
    while !done() {
        assert!(std::time::Instant::now() < until, "{what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

// A discovery opens nothing, so an attach does not wait for it
// The listing it belongs to then shows the hold taken meanwhile
#[test]
fn a_claim_passes_a_running_listing_which_then_shows_it() {
    let (state, source, release) = gated_state(discovered_probes());
    let listing = listing_thread(&state);
    wait_for("the gated discovery never started", || {
        source.calls.load(Ordering::SeqCst) == 1
    });
    let claim = ProbeClaim::take(&state, "p", Method::TargetResolve).unwrap();
    release.send(()).unwrap();
    let listed = listing.join().unwrap();
    assert_eq!(listed[0], json!(["p", null, true]), "{listed}");
    assert_eq!(listed[1], json!(["q", null, false]), "{listed}");
    drop(claim);
}

#[test]
fn a_claim_passes_a_running_doctor_discovery() {
    let (state, source, release) = gated_state(discovered_probes());
    let doctor = {
        let state = state.clone();
        std::thread::spawn(move || call(&state, &mut Negotiation::Accepted, "hub.doctor", None))
    };
    wait_for("the gated discovery never started", || {
        source.calls.load(Ordering::SeqCst) == 1
    });
    let claim = ProbeClaim::take(&state, "p", Method::TargetResolve).unwrap();
    release.send(()).unwrap();
    let findings = doctor.join().unwrap();
    assert!(findings.get("result").is_some(), "{findings}");
    drop(claim);
}

// Discovery line gives every field, a failure its hub.doctor word
#[test]
fn discovery_lines_carry_every_field_and_the_failure_word() {
    let at = 1_700_000_000_123;
    let total = Duration::from_micros(4_200);
    let found = Ok(vec![probe_record("p", "SER-P"), probe_record("q", "SER-Q")]);
    assert_eq!(
        discovery_line(at, total, &found),
        "TIMING hub-discovery at_unix_ms=1700000000123 total_us=4200 probes=2 outcome=ok"
    );
    let failures = [
        (DiscoveryFailure::NoDevice, "no_device"),
        (DiscoveryFailure::Permission("x".into()), "permission"),
        (DiscoveryFailure::Busy("x".into()), "busy_device"),
        (DiscoveryFailure::Backend("x".into()), "driver"),
        (
            DiscoveryFailure::AmbiguousSelection {
                name: "p".into(),
                candidates: vec!["p".into(), "q".into()],
            },
            "ambiguous_probe",
        ),
    ];
    for (failure, word) in failures {
        assert_eq!(
            discovery_line(at, total, &Err(failure)),
            format!(
                "TIMING hub-discovery at_unix_ms=1700000000123 total_us=4200 probes=0 outcome={word}"
            )
        );
    }
}

// Reserve wait line says done or timed_out, none if nothing ran
#[test]
fn reserve_wait_lines_say_done_or_timed_out_and_nothing_when_none_ran() {
    let at = 1_700_000_000_123;
    let waited = Duration::from_micros(50_001);
    assert_eq!(
        reserve_wait_line(at, waited, EarlierReads::Ended).as_deref(),
        Some("TIMING hub-reserve-wait at_unix_ms=1700000000123 waited_us=50001 outcome=done")
    );
    assert_eq!(
        reserve_wait_line(at, waited, EarlierReads::StillRunning).as_deref(),
        Some("TIMING hub-reserve-wait at_unix_ms=1700000000123 waited_us=50001 outcome=timed_out")
    );
    assert_eq!(
        reserve_wait_line(at, waited, EarlierReads::NoneRunning),
        None
    );
}

// Set only in refusal-line child process (opi-hub lines on its stderr)
const REFUSAL_LINE_CHILD: &str = "OPI_HUB_TEST_REFUSAL_LINE_CHILD";

// Reserved refusal lines of one refusal-line child run of test
fn reserved_refusal_lines(test: &str) -> (String, Vec<String>) {
    let stderr = crate::test_child::child_stderr(
        test,
        REFUSAL_LINE_CHILD,
        crate::test_child::CHILD_BOUND,
        false,
    );
    let lines = lines_from(&stderr, "opi-hub: ")
        .into_iter()
        .filter(|line| line.contains("refused (probe_reserved)"))
        .map(str::to_owned)
        .collect();
    (stderr, lines)
}

// Line names refused method, probe, holder method and a whole ms count
fn assert_reserved_line(line: &str, refused: &str, holder: &str) {
    let head = format!("opi-hub: {refused} of p refused (probe_reserved): held by {holder} for ");
    let millis = line
        .strip_prefix(&head)
        .and_then(|rest| rest.strip_suffix(" ms"))
        .unwrap_or_else(|| panic!("{line}"));
    assert!(
        !millis.is_empty() && millis.bytes().all(|byte| byte.is_ascii_digit()),
        "{line}"
    );
}

// Attach refused by a resolve's claim logs one line per refusal, on both attach paths
// Claims that succeed and a probe_in_session refusal log none
#[test]
fn a_reserved_attach_refusal_logs_one_line_naming_both_methods_on_either_attach_path() {
    const TEST: &str = "rpc::tests::a_reserved_attach_refusal_logs_one_line_naming_both_methods_on_either_attach_path";
    if std::env::var_os(REFUSAL_LINE_CHILD).is_some() {
        let (state, _workers) = scripted_state();
        let claim = ProbeClaim::take(&state, "p", Method::TargetResolve).unwrap();
        drop(ProbeClaim::take(&state, "q", Method::TargetResolve).unwrap());
        // Attach with hold (default) and without: both refused while the claim holds p
        let held = attach_reply(&state, "p");
        assert_refused(&held, -32012, "probe_reserved");
        let joining = call(
            &state,
            &mut Negotiation::Accepted,
            "session.attach",
            Some(json!({"client_id": "c", "probe": "p", "hold": false})),
        );
        assert_refused(&joining, -32012, "probe_reserved");
        drop(claim);
        // Refusal other than probe_reserved (probe held by a session)
        let attach = json!({"client_id": "c", "probe": "p"});
        let opened = rpc_as(
            &state,
            &ConnectionCredential::issue(),
            "session.attach",
            attach.clone(),
        );
        assert!(
            opened["result"]["status"]["session_id"].is_string(),
            "{opened}"
        );
        let refused = rpc_as(
            &state,
            &ConnectionCredential::issue(),
            "session.attach",
            attach,
        );
        assert_refused(&refused, -32012, "probe_in_session");
        return;
    }
    let (stderr, lines) = reserved_refusal_lines(TEST);
    assert_eq!(lines.len(), 2, "{stderr}");
    for line in &lines {
        assert_reserved_line(line, "session.attach", "target.resolve");
    }
}

// Resolve refused by an attach's claim logs one line naming both
#[test]
fn a_reserved_resolve_refusal_logs_one_line_naming_the_attach_holder() {
    const TEST: &str =
        "rpc::tests::a_reserved_resolve_refusal_logs_one_line_naming_the_attach_holder";
    if std::env::var_os(REFUSAL_LINE_CHILD).is_some() {
        let (state, _workers) = scripted_state();
        let claim = ProbeClaim::take(&state, "p", Method::SessionAttach).unwrap();
        let refused = resolve(&state, json!({"probe": "p"}));
        assert_eq!(
            refused["error"]["data"]["code"], "probe_reserved",
            "{refused}"
        );
        drop(claim);
        return;
    }
    let (stderr, lines) = reserved_refusal_lines(TEST);
    assert_eq!(lines.len(), 1, "{stderr}");
    assert_reserved_line(&lines[0], "target.resolve", "session.attach");
}

// Refusal line counts whole ms from the holder's claim
// A holder without a method, or none known, is an unknown holder
#[test]
fn a_reserved_refusal_line_counts_ms_since_the_claim_and_names_an_unlabelled_holder_unknown() {
    let (state, _workers) = scripted_state();
    let before = std::time::Instant::now();
    let claim = ProbeClaim::take(&state, "p", Method::SessionAttach).unwrap();
    let after = std::time::Instant::now();
    let holder = state.lock().claim_holders.get("p").copied().unwrap();
    let waited = Duration::from_secs(5);
    let line = reserved_refusal_line(
        Some(Method::TargetResolve),
        "p",
        Some(&holder),
        after + waited,
    );
    let head = "opi-hub: target.resolve of p refused (probe_reserved): held by session.attach for ";
    let millis: u128 = line
        .strip_prefix(head)
        .and_then(|rest| rest.strip_suffix(" ms"))
        .unwrap_or_else(|| panic!("{line}"))
        .parse()
        .unwrap();
    // Claim taken between before and after
    let bounds = waited.as_millis()..=(waited + (after - before)).as_millis();
    assert!(bounds.contains(&millis), "{line} not in {bounds:?}");
    drop(claim);
    let unlabelled = test_driver::reserve_probe(&state, "q").unwrap();
    let holder = state.lock().claim_holders.get("q").copied();
    assert_eq!(
        reserved_refusal_line(None, "q", holder.as_ref(), after + waited),
        "opi-hub: claim of q refused (probe_reserved): held by an unknown holder"
    );
    assert_eq!(
        reserved_refusal_line(Some(Method::SessionAttach), "r", None, after),
        "opi-hub: session.attach of r refused (probe_reserved): held by an unknown holder"
    );
    drop(unlabelled);
}

// Set only in discovery-line child process (opi-hub lines on its stderr)
const DISCOVERY_LINE_CHILD: &str = "OPI_HUB_TEST_DISCOVERY_LINE_CHILD";
// Gate kept shut after the claim waits (lower bound of its times)
const GATE_HOLD: Duration = Duration::from_millis(50);

// opi-hub stderr of one discovery-line child run of test
fn discovery_child(test: &str, timing: bool) -> String {
    crate::test_child::child_stderr(
        test,
        DISCOVERY_LINE_CHILD,
        crate::test_child::CHILD_BOUND,
        timing,
    )
}

// List, doctor and vtref each write one line, a failure its word
#[test]
fn discoveries_write_one_hub_discovery_line_each_only_with_timing_on() {
    const TEST: &str =
        "rpc::tests::discoveries_write_one_hub_discovery_line_each_only_with_timing_on";
    if std::env::var_os(DISCOVERY_LINE_CHILD).is_some() {
        let state = discovering_state(shipped_catalog(), discovered_probes());
        let mut negotiated = Negotiation::Accepted;
        call(&state, &mut negotiated, "probe.list", None);
        call(&state, &mut negotiated, "hub.doctor", None);
        call(
            &state,
            &mut negotiated,
            "probe.vtref",
            Some(json!({"probe": "p"})),
        );
        let failing = discovering_state(
            shipped_catalog(),
            ScriptedDiscoverySource::failure(DiscoveryFailure::NoDevice),
        );
        call(&failing, &mut negotiated, "probe.list", None);
        return;
    }
    let stderr = discovery_child(TEST, true);
    let lines = lines_from(&stderr, "TIMING hub-discovery ");
    assert_eq!(
        values(&lines, "outcome="),
        ["ok", "ok", "ok", "no_device"],
        "{stderr}"
    );
    assert_eq!(values(&lines, "probes="), ["3", "3", "3", "0"], "{stderr}");
    let off = discovery_child(TEST, false);
    assert!(lines_from(&off, "TIMING hub-").is_empty(), "{off}");
}

// Claim that waited writes one wait line (at least the gate hold)
// Every discovery writes its line
#[test]
fn a_reserve_that_waited_writes_one_wait_line_only_with_timing_on() {
    const TEST: &str = "rpc::tests::a_reserve_that_waited_writes_one_wait_line_only_with_timing_on";
    if std::env::var_os(DISCOVERY_LINE_CHILD).is_some() {
        let (state, source, release) = voltage_gated_state();
        let vtref = vtref_thread(&state);
        wait_for("the gated voltage read never started", || {
            source.reads.load(Ordering::SeqCst) == 1
        });
        let claim = claim_thread(&state, "v");
        wait_for("the claim never waited", || {
            state.voltage_reads.waiters() == 1
        });
        std::thread::sleep(GATE_HOLD);
        release.send(()).unwrap();
        assert_eq!(claim.join().unwrap().unwrap(), "v");
        assert_eq!(vtref.join().unwrap(), 3300);
        // Nothing runs now, this claim does not wait
        drop(ProbeClaim::take(&state, "v", Method::TargetResolve).unwrap());
        return;
    }
    let stderr = discovery_child(TEST, true);
    let hold_us = GATE_HOLD.as_micros();
    let waits = lines_from(&stderr, "TIMING hub-reserve-wait ");
    assert_eq!(values(&waits, "outcome="), ["done"], "{stderr}");
    let waited: u128 = values(&waits, "waited_us=")[0].parse().unwrap();
    assert!(waited >= hold_us, "{stderr}");
    let discoveries = lines_from(&stderr, "TIMING hub-discovery ");
    assert_eq!(values(&discoveries, "outcome="), ["ok"; 3], "{stderr}");
    let off = discovery_child(TEST, false);
    assert!(lines_from(&off, "TIMING hub-").is_empty(), "{off}");
}

// Two fake-discovered probes, scripted worker behind attach
// First matches the scripted worker listing, so a session can hold it
fn holding_state() -> RpcState {
    RpcState::with_discovery(
        scripted_worker_config(),
        shipped_catalog(),
        Box::new(ScriptedDiscoverySource::probes(vec![
            probe_record(SCRIPTED_PROBE, "SCRIPTED"),
            probe_record("q", "SER-Q"),
        ])),
    )
}

// Scripted worker only probe (opens as serial SCRIPTED)
const SCRIPTED_PROBE: &str = "scripted-probe";

// Probe record with these capabilities
fn kind_record(selector: &str, serial: &str, capabilities: &[&str]) -> ProbeRecord {
    let mut probe = probe_record(selector, serial);
    probe.capabilities = capabilities.iter().map(|word| (*word).to_owned()).collect();
    probe
}

// Each listed probe named by its kind, never cmsis_dap by default
#[test]
fn probe_list_names_each_probe_by_its_kind() {
    let state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![
            kind_record("dap", "K", &["cmsis-dap"]),
            kind_record("st", "K", &["stlink"]),
            kind_record("blackmagic", "K", &["blackmagic"]),
            kind_record("xds110", "K", &["xds110"]),
            kind_record("ftdi", "K", &["ftdi"]),
            kind_record("wlink", "K", &["wlink"]),
            kind_record("ch347", "K", &["ch347"]),
            kind_record("tiicdi", "K", &["ti-icdi"]),
            kind_record("none", "K", &[]),
        ]),
    );
    let listed = call(&state, &mut Negotiation::Accepted, "probe.list", None);
    let kinds: Vec<_> = listed["result"]["probes"]
        .as_array()
        .unwrap_or_else(|| panic!("{listed}"))
        .iter()
        .map(|probe| json!([probe["selector"], probe["kind"]]))
        .collect();
    assert_eq!(
        kinds,
        vec![
            json!(["dap", "cmsis_dap"]),
            json!(["st", "stlink"]),
            json!(["blackmagic", "blackmagic"]),
            json!(["xds110", "xds110"]),
            json!(["ftdi", "ftdi"]),
            json!(["wlink", "wlink"]),
            json!(["ch347", "ch347"]),
            json!(["tiicdi", "ti_icdi"]),
            json!(["none", "other"]),
        ]
    );
}

// Attached session reports the kind of the probe it was attached on
#[test]
fn a_session_status_names_the_kind_of_its_probe() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    for (kind, capabilities) in [
        ("stlink", vec!["stlink"]),
        ("cmsis_dap", vec!["cmsis-dap"]),
        ("jlink", vec!["jlink"]),
        ("ti_icdi", vec!["ti-icdi"]),
        ("other", vec![]),
    ] {
        let state = RpcState::with_discovery(
            scripted_worker_config(),
            shipped_catalog(),
            Box::new(ScriptedDiscoverySource::probes(vec![kind_record(
                SCRIPTED_PROBE,
                "SCRIPTED",
                &capabilities,
            )])),
        );
        let owner = ConnectionCredential::issue();
        let attached = attach_scripted(&state, &owner);
        assert_eq!(
            attached["result"]["status"]["probe"]["kind"], kind,
            "{attached}"
        );
        let session = attached["result"]["status"]["session_id"].clone();
        let status = call_as(
            &state,
            &owner,
            &mut Negotiation::Accepted,
            "session.status",
            Some(json!({"session_id": session})),
        );
        assert_eq!(status["result"]["probe"]["kind"], kind, "{status}");
        let detached = call_as(
            &state,
            &owner,
            &mut Negotiation::Accepted,
            "session.detach",
            Some(json!({"session_id": session, "client_id": "cli"})),
        );
        assert!(detached.get("result").is_some(), "{detached}");
    }
}

// First protocol capability word gives the kind, none gives other
#[test]
fn the_first_protocol_word_names_the_kind() {
    let state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![
            kind_record("a", "K", &["swd", "stlink", "cmsis-dap"]),
            kind_record("b", "K", &["swd", "cmsis-dap", "stlink"]),
            kind_record("c", "K", &["management"]),
        ]),
    );
    let listed = call(&state, &mut Negotiation::Accepted, "probe.list", None);
    let kinds: Vec<_> = listed["result"]["probes"]
        .as_array()
        .unwrap_or_else(|| panic!("{listed}"))
        .iter()
        .map(|probe| json!([probe["selector"], probe["kind"]]))
        .collect();
    assert_eq!(
        kinds,
        vec![
            json!(["a", "stlink"]),
            json!(["b", "cmsis_dap"]),
            json!(["c", "other"]),
        ]
    );
}

// A probe of kind jlink names its protocol and lists as jlink
// Later cmsis-dap word does not win over it
#[test]
fn a_jlink_probe_lists_as_jlink() {
    let jlink = kind_record("j", "K", &["swd", "jlink", "cmsis-dap"]);
    assert_eq!(jlink.protocol(), Some(opi_protocol::ProbeProtocol::Jlink));
    assert_eq!(jlink.kind(), opi_protocol::ProbeKind::Jlink);
    let state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![jlink, kind_record("d", "K", &["cmsis-dap"])]),
    );
    let listed = call(&state, &mut Negotiation::Accepted, "probe.list", None);
    let kinds: Vec<_> = listed["result"]["probes"]
        .as_array()
        .unwrap_or_else(|| panic!("{listed}"))
        .iter()
        .map(|probe| json!([probe["selector"], probe["kind"]]))
        .collect();
    assert_eq!(
        kinds,
        vec![json!(["j", "jlink"]), json!(["d", "cmsis_dap"])]
    );
}

// Halt answer delay between the jlink and cmsis-dap driver cores
const HALT_DELAY_MS: &str = "2000";
// Factory opi-hub on these deadlines, its worker listing as args say
fn driver_state(deadlines: CommandDeadlines, listing: &[&str]) -> RpcState {
    let mut args = listing.to_vec();
    args.extend(["--halt-delay-ms", HALT_DELAY_MS]);
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &args),
        deadlines,
        ..scripted_worker_config()
    };
    RpcState::with_supervisor(config, shipped_catalog())
}

// One scripted probe whose capability word is this
fn one_probe(word: &str) -> [&str; 3] {
    ["success", "--probe-capability", word]
}

fn attach_probe(state: &RpcState, owner: &ConnectionCredential, probe: &str) -> crate::SessionId {
    let attached = call_as(
        state,
        owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": probe})),
    );
    attached["result"]["status"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{attached}"))
        .parse()
        .unwrap()
}

// Deadlines of the session worker and its answer to an untimed halt
fn halt_on(state: &RpcState, word: &str) -> (CommandDeadlines, Result<WorkerReply, WorkerError>) {
    let owner = ConnectionCredential::issue();
    let session = attach_probe(state, &owner, SCRIPTED_PROBE);
    let halt = WorkerCommand::Halt { timeout_ms: 0 };
    let pending = state
        .lock()
        .hub
        .begin_command(session, &owner, Method::DebugHalt, &halt)
        .unwrap_or_else(|error| panic!("{word}: {error:?}"));
    (pending.worker.deadlines(), pending.worker.request(halt))
}

// A session on frozen deadlines takes the driver class of its probe
// (a halt answered after 2 s is in time on cmsis-dap, late on jlink)
#[test]
fn a_session_takes_its_probes_driver_class() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let class = |protocol| CommandDeadlines::for_driver(Some(protocol));
    let state = driver_state(CommandDeadlines::FROZEN, &one_probe("cmsis-dap"));
    let (deadlines, halted) = halt_on(&state, "cmsis-dap");
    assert_eq!(deadlines, class(opi_protocol::ProbeProtocol::CmsisDap));
    assert!(matches!(halted, Ok(WorkerReply::Ack { .. })), "{halted:?}");
    drop(state);
    let state = driver_state(CommandDeadlines::FROZEN, &one_probe("jlink"));
    let (deadlines, halted) = halt_on(&state, "jlink");
    assert_eq!(deadlines, class(opi_protocol::ProbeProtocol::Jlink));
    assert!(matches!(halted, Err(WorkerError::Timeout)), "{halted:?}");
}

// A config with its own deadlines keeps its core on every driver
#[test]
fn a_config_with_its_own_deadlines_keeps_its_core() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let own = CommandDeadlines {
        core: Duration::from_millis(1250),
        ..CommandDeadlines::FROZEN
    };
    for word in ["cmsis-dap", "jlink"] {
        let state = driver_state(own, &one_probe(word));
        let (deadlines, halted) = halt_on(&state, word);
        assert_eq!(deadlines, own, "{word}");
        assert!(
            matches!(halted, Err(WorkerError::Timeout)),
            "{word}: {halted:?}"
        );
    }
}

// Flash pending on a cmsis-dap and on a jlink probe
type DriverFlashes = Vec<(SessionId, crate::sessions::PendingCommand<HubWorker>)>;

// opi-hub with one flash in flight on each of two drivers
fn two_driver_flashes() -> (RpcState, DriverFlashes) {
    let state = driver_state(
        CommandDeadlines::FROZEN,
        &[
            "--scripted-probes",
            "success,success",
            "--probe-capability",
            "cmsis-dap,jlink",
        ],
    );
    let owner = ConnectionCredential::issue();
    // Begun, never sent, so the worker never runs it
    let program = WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: "image.bin".into(),
        format: opi_protocol::ImageFormat::Raw,
        base_address: Some(0x0800_0000),
        verify: true,
        runs: Vec::new(),
        reset: opi_protocol::ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    };
    let mut pending = Vec::new();
    for probe in ["scripted-probe-0", "scripted-probe-1"] {
        let session = attach_probe(&state, &owner, probe);
        let flash = state
            .lock()
            .hub
            .begin_command(session, &owner, Method::FlashProgram, &program)
            .unwrap_or_else(|error| panic!("{probe}: {error:?}"));
        pending.push((session, flash));
    }
    (state, pending)
}

// End each pending flash as cancelled
fn cancel_flashes(state: &RpcState, pending: DriverFlashes) {
    for (session, flash) in pending {
        state
            .lock()
            .hub
            .complete_command(
                session,
                flash,
                crate::sessions::CommandOutcome::Cancelled(None),
            )
            .unwrap();
    }
}

// A stop over flashes on two drivers asks with the larger core
#[test]
fn a_stop_with_mixed_drivers_asks_with_the_larger_core() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let (state, pending) = two_driver_flashes();
    let place = state.lock().hub.queue_stop();
    let asked = state.lock().hub.begin_stop_at(place).unwrap();
    assert_eq!(asked.flashes.len(), 2, "{asked:?}");
    let core = asked.deadlines.map(|deadlines| deadlines.core);
    state.lock().hub.end_stop(asked.id, false);
    assert_eq!(
        core,
        Some(CommandDeadlines::for_driver(Some(opi_protocol::ProbeProtocol::CmsisDap)).core)
    );
    cancel_flashes(&state, pending);
}

// Refused stop hands the mark to the earliest waiting call
// Call leaving the queue passes a mark handed to it on
#[test]
fn a_refused_stop_hands_the_mark_to_the_earliest_waiting_call_in_arrival_order() {
    use crate::sessions::StopMark::{Deciding, Open};
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut held = state.lock();
    let hub = &mut held.hub;
    let begun = |asked: Option<crate::sessions::long_op::StopAsked>| asked.map(|asked| asked.id);

    let first = hub.queue_stop();
    assert_eq!(begun(hub.begin_stop_at(first)), Some(first));
    let second = hub.queue_stop();
    let third = hub.queue_stop();
    assert_eq!(
        begun(hub.begin_stop_at(third)),
        None,
        "third began while first decides"
    );
    hub.end_stop(first, false);
    assert_eq!(hub.stop_mark(), Deciding(second));
    assert_eq!(
        begun(hub.begin_stop_at(third)),
        None,
        "third began ahead of second"
    );
    assert_eq!(begun(hub.begin_stop_at(second)), Some(second));
    hub.end_stop(second, false);
    assert_eq!(hub.stop_mark(), Deciding(third));
    assert_eq!(begun(hub.begin_stop_at(third)), Some(third));
    hub.end_stop(third, false);
    assert_eq!(hub.stop_mark(), Open);

    // One call leaves while waiting, two after the mark is handed to them
    let fourth = hub.queue_stop();
    assert_eq!(begun(hub.begin_stop_at(fourth)), Some(fourth));
    let waiting = hub.queue_stop();
    let handed = hub.queue_stop();
    let behind = hub.queue_stop();
    hub.leave_stop_queue(waiting);
    hub.end_stop(fourth, false);
    assert_eq!(hub.stop_mark(), Deciding(handed));
    // A handed call that leaves passes the mark to the next waiting call
    hub.leave_stop_queue(handed);
    assert_eq!(hub.stop_mark(), Deciding(behind));
    hub.leave_stop_queue(behind);
    assert_eq!(hub.stop_mark(), Open);

    // On an open mark only the first waiting call begins
    let open_first = hub.queue_stop();
    let open_second = hub.queue_stop();
    assert_eq!(
        begun(hub.begin_stop_at(open_second)),
        None,
        "open_second began ahead of open_first"
    );
    assert_eq!(begun(hub.begin_stop_at(open_first)), Some(open_first));
    hub.end_stop(open_first, false);
    assert_eq!(hub.stop_mark(), Deciding(open_second));
    hub.leave_stop_queue(open_second);
    assert_eq!(hub.stop_mark(), Open);
}

// A will stop answer that comes while the mark is handed but not begun
// belongs to no decision, so the next call asks that flash again
#[test]
fn a_will_stop_answer_while_the_mark_is_handed_is_asked_again_by_the_next_call() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let (state, pending) = two_driver_flashes();
    let (session, operation_id) = (pending[0].0, pending[0].1.operation_id);
    let asked_again = {
        let mut held = state.lock();
        let hub = &mut held.hub;
        let a = hub.queue_stop();
        let asked = hub.begin_stop_at(a).unwrap();
        assert_eq!(asked.flashes.len(), 2, "{asked:?}");
        let b = hub.queue_stop();
        hub.end_stop(a, false);
        assert_eq!(hub.stop_mark(), crate::sessions::StopMark::Deciding(b));
        hub.record_cancel_answer(session, operation_id, true);
        assert_eq!(hub.cancel_answer(session, operation_id), Some(true));
        let asked = hub.begin_stop_at(b).unwrap();
        hub.end_stop(b, false);
        asked
    };
    assert!(
        asked_again
            .flashes
            .contains(&crate::sessions::long_op::AskedFlash {
                session,
                operation_id
            }),
        "{asked_again:?}"
    );
    cancel_flashes(&state, pending);
}

// State change to subscribers names the session probe kind
// Attach sends none, so detach last status is read
#[test]
fn a_state_change_names_the_kind_of_the_sessions_probe() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let state = RpcState::with_discovery(
        scripted_worker_config(),
        shipped_catalog(),
        Box::new(ScriptedDiscoverySource::probes(vec![kind_record(
            SCRIPTED_PROBE,
            "SCRIPTED",
            &["stlink"],
        )])),
    );
    let owner = ConnectionCredential::issue();
    let watcher = ConnectionCredential::issue();
    let (_, mut subscription) = state.lock().hub.subscribe(&watcher);
    let attached = attach_scripted(&state, &owner);
    let session = attached["result"]["status"]["session_id"].clone();
    let detached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.detach",
        Some(json!({"session_id": session, "client_id": "cli"})),
    );
    assert!(detached.get("result").is_some(), "{detached}");
    let changes: Vec<_> = state
        .lock()
        .hub
        .poll(&mut subscription)
        .unwrap()
        .iter()
        .map(|event| serde_json::to_value(notification(event)).unwrap())
        .filter(|sent| sent["method"] == "session.state_changed")
        .collect();
    assert!(!changes.is_empty(), "no state change sent");
    for sent in &changes {
        assert_eq!(
            sent["params"]["status"]["probe"]["kind"], "stlink",
            "{sent}"
        );
    }
}

// Listed probes as selector, session id and attach under way, in order
fn listed_holds(state: &RpcState) -> Value {
    let response = call(state, &mut Negotiation::Accepted, "probe.list", None);
    response["result"]["probes"]
        .as_array()
        .unwrap_or_else(|| panic!("{response}"))
        .iter()
        .map(|probe| json!([probe["selector"], probe["session_id"], probe["attaching"]]))
        .collect()
}

// Probe with a session lists its id, the other probe lists free
// Second client attach refused, after detach the probe lists free
#[test]
fn probe_list_names_a_probe_s_session_until_it_is_detached() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let state = holding_state();
    let unheld = json!([[SCRIPTED_PROBE, null, false], ["q", null, false]]);
    assert_eq!(listed_holds(&state), unheld);
    let owner = ConnectionCredential::issue();
    let attached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "owner", "probe": SCRIPTED_PROBE})),
    );
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    assert_eq!(
        listed_holds(&state),
        json!([[SCRIPTED_PROBE, session, false], ["q", null, false]])
    );
    let refused = call(
        &state,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "other", "probe": SCRIPTED_PROBE})),
    );
    assert_eq!(refused["error"]["code"], -32012, "{refused}");
    assert_eq!(
        refused["error"]["message"],
        "probe already has an authoritative session"
    );
    let detached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.detach",
        Some(json!({"session_id": session, "client_id": "owner"})),
    );
    assert!(detached.get("result").is_some(), "{detached}");
    assert_eq!(listed_holds(&state), unheld);
}

// Reserved probe listed attaching until reservation released
#[test]
fn probe_list_reports_a_reserved_probe_attaching_until_it_is_released() {
    let state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![
            probe_record("p", "SER-P"),
            probe_record("q", "SER-Q"),
        ]),
    );
    let reservation = state
        .lock()
        .hub
        .reserve(&probe_record("p", "SER-P"))
        .unwrap();
    assert_eq!(
        listed_holds(&state),
        json!([["p", null, true], ["q", null, false]])
    );
    assert!(state.lock().hub.release_probe(reservation));
    assert_eq!(
        listed_holds(&state),
        json!([["p", null, false], ["q", null, false]])
    );
}

// Held probe never lists free, whatever discovery saw
#[test]
fn a_held_probe_is_in_use_whatever_discovery_saw() {
    let cases = [
        (crate::ConnectionState::Available, undenied_access()),
        (crate::ConnectionState::PermissionDenied, "denied"),
    ];
    for (discovered, access) in cases {
        let state = discovering_state(
            shipped_catalog(),
            ScriptedDiscoverySource::probes(vec![listed("p", discovered), listed("q", discovered)]),
        );
        let _reservation = state.lock().hub.reserve(&listed("p", discovered)).unwrap();
        assert_eq!(
            listed_holds(&state),
            json!([["p", null, true], ["q", null, false]]),
            "{access}"
        );
        let response = call(&state, &mut Negotiation::Accepted, "probe.list", None);
        let unheld = &response["result"]["probes"][1];
        assert_eq!(unheld["access"], access, "{response}");
    }
}

#[test]
fn target_resolve_reports_each_discovery_failure_by_its_stable_code() {
    let cases = [
        (DiscoveryFailure::NoDevice, "no_device", "no matching probe"),
        (
            DiscoveryFailure::Permission("udev rule".into()),
            "permission",
            "udev rule",
        ),
        (DiscoveryFailure::Busy("p".into()), "busy_device", "p"),
        (
            DiscoveryFailure::Backend("WinUSB error 31".into()),
            "driver",
            "WinUSB error 31",
        ),
    ];
    for (failure, code, detail) in cases {
        let detector = FakeDetector::new();
        let log = Arc::clone(&detector.log);
        let mut state =
            discovering_state(shipped_catalog(), ScriptedDiscoverySource::failure(failure));
        state.detector = Arc::new(detector);
        let response = resolve(&state, json!({"probe": "p"}));
        // busy_device names its probe, driver its cause; other details stay out
        let mut data =
            json!({"code": code, "action": "fix_setup", "target_state_uncertain": false});
        if matches!(code, "busy_device" | "driver") {
            data["detail"] = json!(detail);
        } else {
            assert!(!response.to_string().contains(detail), "{code}");
        }
        assert_eq!(
            response["error"],
            json!({"code": -32015, "message": "Target auto-detection failed.", "data": data}),
            "{code}"
        );
        assert!(log.lock().unwrap().opened.is_empty(), "{code}");
        let inner = state.lock();
        assert_eq!(inner.hub.reservations(), 0, "{code}");
        assert!(inner.hub.snapshots().is_empty(), "{code}");
    }
    // Probe not listed by discovery
    let (state, log) = resolve_state(shipped_catalog(), FakeDetector::new());
    let response = resolve(&state, json!({"probe": "absent"}));
    assert_eq!(
        response["error"]["data"],
        json!({"code": "no_device", "action": "fix_setup", "target_state_uncertain": false})
    );
    // Two probes with one serial (selector match would have won)
    let detector = FakeDetector::new();
    let shared = Arc::clone(&detector.log);
    let mut state = discovering_state(
        shipped_catalog(),
        ScriptedDiscoverySource::probes(vec![probe_record("p", "DUP"), probe_record("q", "DUP")]),
    );
    state.detector = Arc::new(detector);
    let response = resolve(&state, json!({"probe": "DUP"}));
    assert_eq!(
        response["error"],
        json!({"code": -32015, "message": "Target auto-detection failed.", "data": {"code": "ambiguous_probe", "action": "fix_request", "target_state_uncertain": false, "candidates": ["p", "q"]}})
    );
    assert_eq!(state.lock().hub.reservations(), 0);
    for log in [log, shared] {
        assert!(log.lock().unwrap().opened.is_empty());
    }
}

#[test]
fn target_resolve_leaves_target_list_unchanged() {
    let catalog = shipped_catalog();
    let expected = catalog.list_targets().unwrap();
    let (state, _) = resolve_state(catalog, FakeDetector::new());
    let mut ready = Negotiation::Accepted;
    let before = call(&state, &mut ready, "target.list", None);
    assert!(
        resolve(&state, json!({"probe": "p"}))
            .get("result")
            .is_some()
    );
    let after = call(&state, &mut ready, "target.list", None);
    assert_eq!(before, after);
    let listed: TargetListResult = serde_json::from_value(after["result"].clone()).unwrap();
    assert_eq!(listed.targets, expected);
}

#[test]
fn session_attach_requires_negotiation() {
    let (state, log) = resolve_state(shipped_catalog(), FakeDetector::new());
    let response = call(
        &state,
        &mut Negotiation::None,
        "session.attach",
        Some(json!({"client_id": "c", "probe": "p"})),
    );
    assert_eq!(response["error"]["code"], -32014);
    assert!(log.lock().unwrap().opened.is_empty());
}

#[test]
fn session_attach_rejects_params_and_unknown_targets_before_touching_a_probe() {
    let (state, log) = resolve_state(shipped_catalog(), FakeDetector::new());
    let mut ready = Negotiation::Accepted;
    for params in [
        None,
        Some(Value::Null),
        Some(json!(["c", "p"])),
        Some(json!({})),
        Some(json!({"client_id": "c"})),
        Some(json!({"client_id": "c", "probe": 7})),
        Some(json!({"client_id": "c", "probe": "p", "target": 7})),
        Some(json!({"client_id": "c", "probe": "p", "transport": "auto"})),
        Some(json!({"client_id": "c", "probe": "p", "under_reset": null})),
    ] {
        let response = call(&state, &mut ready, "session.attach", params.clone());
        assert_eq!(response["error"]["code"], -32602, "{params:?}");
        assert_eq!(response["error"]["message"], "Invalid method parameters.");
        assert_eq!(
            response["error"]["data"],
            invalid_params_data(),
            "{params:?}"
        );
    }
    let params = json!({"client_id": "c", "probe": "p", "family": "STM32F0 Series"});
    let response = call(&state, &mut ready, "session.attach", Some(params));
    assert_eq!(response["error"]["code"], -32602);
    assert_eq!(response["error"]["message"], "unknown parameter family");
    assert_eq!(response["error"]["data"], invalid_params_data());
    // Names the probe-rs lookup refuses
    for target in ["auto", "STM32F0 Series", "STM32F072", ""] {
        let response = call(
            &state,
            &mut ready,
            "session.attach",
            Some(json!({"client_id": "c", "probe": "p", "target": target})),
        );
        assert_eq!(
            response["error"],
            json!({
                "code": -32013,
                "message": "The requested target is not in the catalog.",
                "data": {"code": "unknown_target", "action": "fix_request", "origin": "request", "target_state_uncertain": false},
            }),
            "{target:?}"
        );
    }
    // Listed or package name in any case reaches probe selection (no probe)
    for target in ["stm32f072rb", "stm32f072rbtx", "STM32F072RBTx"] {
        let response = call(
            &state,
            &mut ready,
            "session.attach",
            Some(json!({"client_id": "c", "probe": "absent", "target": target})),
        );
        assert_eq!(response["error"]["code"], -32010, "{target}");
    }
    assert!(log.lock().unwrap().opened.is_empty());
    assert_no_claim_or_session(&state, "p");
    let failing = rpc_state(Arc::new(FailingCatalog));
    let response = call(
        &failing,
        &mut ready,
        "session.attach",
        Some(json!({"client_id": "c", "probe": "p", "target": "STM32F072RB"})),
    );
    assert_eq!(response["error"]["code"], -32603);
}

// Accepted attach of probe p (no production worker, stops at selection)
fn attach_job(state: &RpcState, target: Option<&str>) -> ResolveJob {
    ResolveJob {
        id: RpcId::Number(1),
        state: state.clone(),
        probe: "p".into(),
        transport: None,
        cancel: Cancellation::default(),
        attach: Some(AttachChoice {
            credential: ConnectionCredential::issue(),
            target: target.map(|target| opi_protocol::TargetCatalogEntry {
                target: target.into(),
                family: "STM32F0 Series".into(),
                provenance: opi_protocol::TargetProvenance::Builtin,
            }),
            under_reset: true,
            speed_khz: None,
            hold: true,
            semihosting: false,
        }),
    }
}

// Speed out of range or not a whole number is refused before any probe
#[test]
fn an_attach_whose_speed_is_out_of_range_or_not_a_whole_number_touches_no_probe() {
    let (state, workers, log) = scripted_observed(FakeDetector::new());
    for speed in [
        json!(0),
        json!(4_294_968),
        json!(-1),
        json!("4000"),
        json!(4000.5),
        Value::Null,
    ] {
        let response = attach_at_speed(&state, &speed);
        assert_eq!(response["error"]["code"], -32602, "{speed}");
        assert_eq!(response["error"]["data"], invalid_params_data(), "{speed}");
    }
    assert!(log.lock().unwrap().opened.is_empty());
    assert!(workers.script().commands().is_empty());
    assert_no_claim_or_session(&state, "p");
}

// Asked speed rides on the attach command (no detection runs first)
#[test]
fn an_attach_carries_its_speed_on_the_attach_command() {
    for speed in [4000, 4_294_967] {
        let (state, workers, log) = scripted_observed(FakeDetector::new());
        let attached = attach_at_speed(&state, &json!(speed));
        assert!(attached["result"].is_object(), "{attached}");
        assert!(log.lock().unwrap().opened.is_empty());
        assert_no_detect(&workers);
        assert_eq!(attach_speeds(&workers), [Some(speed)]);
    }
}

// No asked speed: none on the attach command and none in the status
#[test]
fn an_attach_without_a_speed_sends_none_and_its_status_has_none() {
    let (state, workers, log) = scripted_observed(FakeDetector::new());
    let params = json!({"client_id": "c", "probe": "p"});
    let attached = rpc_as(
        &state,
        &ConnectionCredential::issue(),
        "session.attach",
        params,
    );
    let status = &attached["result"]["status"];
    assert!(status.is_object(), "{attached}");
    assert!(status.get("speed_khz").is_none(), "{status}");
    assert!(log.lock().unwrap().opened.is_empty());
    assert_eq!(attach_speeds(&workers), [None]);
}

// Status gives the clock the worker reported, not the one asked
#[test]
fn the_status_gives_the_speed_the_worker_reported_at_attach() {
    let (state, workers, _) = scripted_observed(FakeDetector::new());
    workers
        .script()
        .set_attach(crate::sessions::ScriptedAttach::Reports(3900));
    let attached = attach_at_speed(&state, &json!(4000));
    let status = &attached["result"]["status"];
    assert_eq!(status["speed_khz"], 3900, "{attached}");
    let later = status_of(&state, status["session_id"].as_str().unwrap());
    assert_eq!(later["speed_khz"], 3900, "{later}");
}

// Attach command refusing the speed fails detection the same way
#[test]
fn a_speed_refused_at_the_attach_command_fails_detection_with_unsupported_speed() {
    let (state, workers, _) = scripted_observed(FakeDetector::new());
    workers
        .script()
        .set_attach(crate::sessions::ScriptedAttach::RefusesSpeed);
    let refused = attach_at_speed(&state, &json!(4000));
    assert_refused(&refused, -32015, "unsupported_speed");
    assert_no_claim_or_session(&state, "p");
}

// Asked cJTAG form on a CMSIS-DAP probe: transport_select_failed with
// probe-rs's text, no claim or session left
#[test]
fn an_asked_cjtag_form_on_a_cmsis_dap_probe_is_refused_transport_select_failed() {
    for (transport, text) in [
        ("cjtag", "The probe does not support the cJTAG protocol."),
        (
            "cjtag_short",
            "The probe does not support the cJTAG (Short OAC) protocol.",
        ),
    ] {
        let (state, workers) = scripted_state();
        let params =
            json!({"client_id": "c", "probe": "p", "target": F072, "transport": transport});
        let refused = rpc_as(
            &state,
            &ConnectionCredential::issue(),
            "session.attach",
            params,
        );
        assert_refused(&refused, -32015, "transport_select_failed");
        assert!(refused.to_string().contains(text), "{refused}");
        assert_eq!(attach_targets(&workers), [Some(F072.to_owned())]);
        assert_no_claim_or_session(&state, "p");
    }
}

// cJTAG probe: status names the cJTAG form used; jtag and the other cJTAG
// form join a cJTAG session, swd is refused transport_mismatch
#[test]
fn a_cjtag_session_reports_its_form_and_takes_jtag_or_cjtag_joiners_only() {
    for (asked, used) in [
        ("cjtag", "cjtag"),
        ("cjtag_short", "cjtag_short"),
        ("jtag", "cjtag"),
    ] {
        let (state, workers) = scripted_state();
        workers
            .script()
            .set_attach(crate::sessions::ScriptedAttach::CjtagProbe);
        let params = json!({"client_id": "c", "probe": "p", "target": F072, "transport": asked});
        let attached = rpc_as(
            &state,
            &ConnectionCredential::issue(),
            "session.attach",
            params,
        );
        let status = &attached["result"]["status"];
        assert_eq!(status["target"]["transport"], used, "{attached}");
        let session = status["session_id"].clone();
        for joiner in ["jtag", "cjtag", "cjtag_short"] {
            let join =
                json!({"client_id": joiner, "probe": "p", "hold": false, "transport": joiner});
            let joined = rpc_as(
                &state,
                &ConnectionCredential::issue(),
                "session.attach",
                join,
            );
            assert_eq!(
                joined["result"]["status"]["session_id"], session,
                "{asked} {joiner}: {joined}"
            );
        }
        let before = held_by(&state, &session);
        let join = json!({"client_id": "s", "probe": "p", "hold": false, "transport": "swd"});
        let refused = rpc_as(
            &state,
            &ConnectionCredential::issue(),
            "session.attach",
            join,
        );
        assert_refused(&refused, -32015, "transport_mismatch");
        assert_eq!(held_by(&state, &session), before);
    }
}

// Join naming a speed is refused as an under-reset join is
#[test]
fn a_join_naming_a_speed_is_refused_as_probe_in_session() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let starts = workers.starts();
    let before = held_by(&state, &session);
    let join = json!({"client_id": "other", "probe": "p", "hold": false, "speed_khz": 4000});
    let refused = rpc_as(
        &state,
        &ConnectionCredential::issue(),
        "session.attach",
        join,
    );
    assert_refused(&refused, -32012, "probe_in_session");
    assert_eq!(workers.starts(), starts);
    assert_eq!(held_by(&state, &session), before);
}

// Rebuild repeats the stored attach command with its asked speed
#[test]
fn a_rebuilt_session_repeats_the_speed_it_asked_for() {
    let (state, workers, _) = scripted_observed(FakeDetector::new());
    let status = rebuilt_at_speed(&state, || {});
    assert!(status["detached_reason"].is_null(), "{status}");
    assert_eq!(attach_speeds(&workers), [Some(4000), Some(4000)]);
}

// Rebuild whose worker reports another clock stays connected
// Status takes the clock the rebuild attach reported
#[test]
fn a_rebuilt_session_whose_worker_reports_another_speed_stays_connected() {
    let (state, workers, _) = scripted_observed(FakeDetector::new());
    let script = workers.script();
    script.set_attach(crate::sessions::ScriptedAttach::Reports(3900));
    let status = rebuilt_at_speed(&state, || {
        script.set_attach(crate::sessions::ScriptedAttach::Reports(3800));
    });
    assert!(status["detached_reason"].is_null(), "{status}");
    assert_eq!(status["speed_khz"], 3800, "{status}");
}

#[test]
fn a_cancelled_attach_never_starts_a_session_and_releases_the_probe() {
    let (state, log) = resolve_state(shipped_catalog(), FakeDetector::new());
    let job = attach_job(&state, None);
    job.cancel.cancel();
    let response = serde_json::to_value(job.run().response).unwrap();
    assert_eq!(response["error"]["code"], -32015);
    assert_eq!(
        response["error"]["data"]["code"],
        resolve::CANCELLED.as_str()
    );
    assert_eq!(log.lock().unwrap().calls.len(), 0);
    assert_no_claim_or_session(&state, "p");
}

// A named attach sends the name with no detection first
// Confidence explicit, user and corrected entries warn unverified
#[test]
fn a_named_attach_sends_no_detection_and_warns_only_for_a_user_file_target() {
    let (config, directory) = user_targets();
    let catalog: Arc<dyn TargetCatalogService> = Arc::new(HubTargetCatalog::load(&config).unwrap());
    std::fs::remove_dir_all(directory).unwrap();
    for (target, provenance, warning) in [
        ("STM32F030C8", "builtin", Value::Null),
        ("OPI-USER-DEBUG", "user", json!("identity_unverified")),
        (
            "STM32F072RB",
            "opi_correction",
            json!("identity_unverified"),
        ),
    ] {
        let (state, workers, log) = scripted_on(Arc::clone(&catalog), FakeDetector::new());
        let attached = rpc_as(
            &state,
            &ConnectionCredential::issue(),
            "session.attach",
            json!({"client_id": "c", "probe": "p", "target": target}),
        );
        let identity = &attached["result"]["status"]["target"];
        assert_eq!(identity["probe_rs_target"], target, "{attached}");
        assert_eq!(identity["provenance"], provenance, "{attached}");
        assert_eq!(identity["identity_confidence"], "explicit", "{attached}");
        assert_eq!(
            identity.get("identity_warning").unwrap_or(&Value::Null),
            &warning,
            "{attached}"
        );
        assert_eq!(attach_targets(&workers), [Some(target.to_owned())]);
        assert_no_detect(&workers);
        assert!(log.lock().unwrap().opened.is_empty());
    }
}

// Child half of the user-target log line test
// Named attach of a user file target, then a built-in, between markers
pub(crate) fn user_and_builtin_attaches() {
    let (config, directory) = user_targets();
    let catalog: Arc<dyn TargetCatalogService> = Arc::new(HubTargetCatalog::load(&config).unwrap());
    std::fs::remove_dir_all(directory).unwrap();
    for target in ["OPI-USER-DEBUG", "STM32F030C8"] {
        let (state, _, _) = scripted_on(Arc::clone(&catalog), FakeDetector::new());
        eprintln!("case {target} start");
        let attached = rpc_as(
            &state,
            &ConnectionCredential::issue(),
            "session.attach",
            json!({"client_id": "c", "probe": "p", "target": target}),
        );
        let session = attached["result"]["status"]["session_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{attached}"));
        eprintln!("case {target} session {session}");
    }
}

// A detected package name maps to its target.list entry
#[test]
fn a_detected_package_name_maps_to_its_entry_on_resolve_and_unnamed_attach() {
    let (state, _) = resolve_state(shipped_catalog(), FakeDetector::detecting("STM32F072RBTx"));
    let resolved = resolve(&state, json!({"probe": "p"}));
    assert_eq!(resolved["result"]["probe_rs_target"], F072, "{resolved}");
    assert_eq!(
        resolved["result"]["identity_confidence"], "resolved",
        "{resolved}"
    );
    let (state, workers, _) = scripted_observed(FakeDetector::new());
    workers.script().set_detection(Some("STM32F072RBTx"));
    let attached = rpc_as(
        &state,
        &ConnectionCredential::issue(),
        "session.attach",
        json!({"client_id": "c", "probe": "p"}),
    );
    let target = &attached["result"]["status"]["target"];
    assert_eq!(target["probe_rs_target"], F072, "{attached}");
    assert_eq!(target["identity_confidence"], "resolved", "{attached}");
}

// Unnamed attach and target.resolve both take probe-rs detection
// No detection or unlisted name: not_detected, no session
#[test]
fn an_unnamed_attach_and_target_resolve_follow_the_probe_rs_detection() {
    // Detected STM32F072RB on jtag with no transport sent
    let (state, workers, log) = scripted_observed(FakeDetector::new());
    workers
        .script()
        .set_attach(crate::sessions::ScriptedAttach::OtherTransport);
    let attached = rpc_as(
        &state,
        &ConnectionCredential::issue(),
        "session.attach",
        json!({"client_id": "c", "probe": "p"}),
    );
    let target = attached["result"]["status"]["target"].clone();
    assert_eq!(target["probe_rs_target"], F072, "{attached}");
    assert_eq!(target["transport"], "jtag", "{attached}");
    assert_eq!(target["identity_confidence"], "resolved", "{attached}");
    assert_eq!(attach_targets(&workers), [None]);
    assert_no_detect(&workers);
    assert!(log.lock().unwrap().opened.is_empty());
    let mut detector = FakeDetector::new();
    detector.report = Some(Transport::Jtag);
    let (state, _, log) = scripted_observed(detector);
    let resolved = resolve(&state, json!({"probe": "p"}));
    assert_eq!(resolved["result"], target, "{resolved}");
    assert_eq!(log.lock().unwrap().calls, [None]);
    // Refusals on session.attach: -32015 not_detected naming a target
    let unlisted = "probe-rs detected OPI-UNLISTED, which target.list does not hold";
    for (detection, text) in [
        (None, "no scripted detection"),
        (Some("OPI-UNLISTED"), unlisted),
    ] {
        let (state, workers, _) = scripted_observed(FakeDetector::new());
        workers.script().set_detection(detection);
        let refused = rpc_as(
            &state,
            &ConnectionCredential::issue(),
            "session.attach",
            json!({"client_id": "c", "probe": "p"}),
        );
        assert_refused(&refused, -32015, "not_detected");
        assert_eq!(
            refused["error"]["data"]["detail"],
            format!("{text}; name a target"),
            "{refused}"
        );
        assert_eq!(attach_targets(&workers), [None]);
        assert_no_claim_or_session(&state, "p");
    }
    // The same refusals on target.resolve
    for (detector, text) in [
        (
            FakeDetector::replying(Reply::Refuse(WorkerErrorCode::TargetNotDetected)),
            "refused",
        ),
        (FakeDetector::detecting("OPI-UNLISTED"), unlisted),
    ] {
        let (state, log) = resolve_state(shipped_catalog(), detector);
        let refused = resolve(&state, json!({"probe": "p"}));
        assert_refused(&refused, -32015, "not_detected");
        assert_eq!(
            refused["error"]["data"]["detail"],
            format!("{text}; name a target"),
            "{refused}"
        );
        assert_eq!(log.lock().unwrap().closed, 1);
        assert_no_claim_or_session(&state, "p");
    }
}

// A failing target.list in an unnamed attach answers as target.resolve
#[test]
fn an_unnamed_attach_on_a_failing_catalog_answers_catalog_error_as_target_resolve_does() {
    let (state, workers, _) = scripted_on(Arc::new(FailingCatalog), FakeDetector::new());
    let refused = rpc_as(
        &state,
        &ConnectionCredential::issue(),
        "session.attach",
        json!({"client_id": "c", "probe": "p"}),
    );
    assert_refused(&refused, -32015, "catalog_error");
    assert_eq!(refused["error"]["message"], DETECTION_FAILED.1, "{refused}");
    assert_eq!(
        refused["error"]["data"]["detail"],
        format!("target.list failed: {}", TargetError::NoBuiltinTargets),
        "{refused}"
    );
    assert_eq!(attach_targets(&workers), [None]);
    assert_no_claim_or_session(&state, "p");
    let (state, _) = resolve_state(Arc::new(FailingCatalog), FakeDetector::detecting(F072));
    let resolved = resolve(&state, json!({"probe": "p"}));
    assert_eq!(
        resolved["error"]["code"], refused["error"]["code"],
        "{resolved}"
    );
    assert_eq!(
        resolved["error"]["data"]["code"], refused["error"]["data"]["code"],
        "{resolved}"
    );
    assert_eq!(
        resolved["error"]["message"], refused["error"]["message"],
        "{resolved}"
    );
}

// Attach session in scripted hub with real attach rollback
fn installed() -> (
    Arc<Mutex<TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>>>,
    Finished,
) {
    let probe = ProbeRecord {
        selector: "p".into(),
        serial: None,
        firmware: None,
        capabilities: Vec::new(),
        connection_state: crate::ConnectionState::Available,
    };
    let hub = Arc::new(Mutex::new(TestHub::new(
        ScriptedDiscoverySource::probes(vec![probe]),
        ScriptedWorkerFactory::default(),
    )));
    let target = opi_protocol::TargetIdentity {
        probe_rs_target: "STM32F072RB".into(),
        transport: opi_protocol::TargetTransport::Swd.into(),
        provenance: opi_protocol::TargetProvenance::Builtin,
        identity_confidence: Some(opi_protocol::IdentityConfidence::Resolved),
        identity_warning: None,
    };
    let session = {
        let reservation = test_driver::reserve_probe(&*hub, "p").unwrap();
        let probe = crate::select_probe(test_driver::discover(&*hub).unwrap(), "p").unwrap();
        let worker = test_driver::start_reserved_worker(&*hub, &reservation, &probe).unwrap();
        let attach = WorkerCommand::Attach {
            target: Some(target.probe_rs_target.clone()),
            transport: Some(opi_protocol::TargetTransport::Swd),
            under_reset: false,
            speed_khz: None,
            semihosting: false,
            client_running: false,
        };
        hub.lock()
            .unwrap()
            .install_reserved(
                reservation,
                probe,
                crate::Attachment {
                    target: Some(target),
                    command: Some(attach),
                    facts: None,
                    reported: None,
                },
                worker,
                &ConnectionCredential::issue(),
                true,
            )
            .unwrap()
    };
    assert!(hub.lock().unwrap().snapshots()[0].target.is_some());
    let closing = Arc::clone(&hub);
    let finished = Finished {
        response: RpcResponse::success(RpcId::Number(1), json!({"operation_id": 1})),
        rollback: Some(Rollback(Box::new(move || {
            closing.lock().unwrap().close_session(session).unwrap();
        }))),
        action: None,
    };
    (hub, finished)
}

// Open gate from another thread after a short hold
fn open_later(gate: &Arc<Gate>) -> std::thread::JoinHandle<()> {
    let gate = Arc::clone(gate);
    std::thread::spawn(move || {
        std::thread::sleep(STOP_HOLD);
        gate.open();
    })
}

#[tokio::test]
async fn an_attach_whose_reply_cannot_be_sent_is_written_failed_reply_unsent() {
    let (_hub, mut finished) = installed();
    let (dir, folder) = crate::action_log::tests::state_folder();
    let log = ActionLog::start_with(folder, Settings::default());
    let line = ActionLine::call(Event::Attach, Outcome::Done, Method::SessionAttach);
    finished.action = Some((log.clone(), line));
    assert!(!deliver(&mut gone_client(), finished).await);
    assert!(
        log.flush_until(std::time::Instant::now() + crate::lifecycle::SESSION_LOG_EXIT_WAIT)
            .ended
    );
    let lines = lines_of(&log_file(&dir));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["event"], "attach");
    assert_eq!(lines[0]["outcome"], "failed");
    assert_eq!(lines[0]["reason"], "reply_unsent");
}

#[tokio::test]
async fn an_attach_whose_reply_cannot_be_sent_closes_its_session() {
    let (hub, finished) = installed();
    // Every send fails (as socket with gone client)
    let mut gone = Box::pin(futures_util::sink::unfold((), |(), _: Message| async {
        Err::<(), ()>(())
    }));
    assert!(!deliver(&mut gone, finished).await);
    assert!(hub.lock().unwrap().snapshots().is_empty());
    // Probe free again
    test_driver::attach(&*hub, "p", &ConnectionCredential::issue()).unwrap();
}

// opi-hub with scripted session workers in success scenario
fn scripted_success_state() -> RpcState {
    RpcState::with_supervisor(scripted_worker_config(), shipped_catalog())
}

// Rolled back attach: subscribers see detached, no reason or client
// Last event after control_changed, no snapshot lists it after
#[tokio::test]
async fn a_rolled_back_attach_tells_its_subscribers_the_session_closed() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = scripted_success_state();
    let owner = ConnectionCredential::issue();
    let watcher = ConnectionCredential::issue();
    let (_, mut subscription) = state.lock().hub.subscribe(&watcher);
    let attached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": "scripted-probe"})),
    );
    assert!(attached["result"]["status"].is_object(), "{attached}");
    let session = state.lock().hub.snapshots()[0].session_id;
    Rollback::session(state.clone(), session).run().await;
    let events = state.lock().hub.poll(&mut subscription).unwrap();
    assert!(
        events.iter().all(|event| event.session_id == session),
        "{events:#?}"
    );
    let SessionEventKind::ControlChanged {
        from: None,
        to,
        reason: None,
        how: opi_protocol::ControlHow::Acquire,
    } = &events[0].kind
    else {
        panic!("the session did not open with control_changed: {events:#?}");
    };
    assert_eq!(
        to.as_ref().unwrap().connection_id,
        owner.connection_id().value()
    );
    let SessionEventKind::StateChanged { status } = &events.last().unwrap().kind else {
        panic!("the last event is not a state change: {events:#?}");
    };
    assert_eq!(status.state, crate::SessionState::Detached, "{events:#?}");
    assert_eq!(status.detached_reason, None);
    assert_eq!(&status.controller, to);
    assert!(state.lock().hub.snapshots().is_empty());
}

// Over-cap worker line refused at handle, worker lives (no restart)
// No client command reaches the cap (write max 16 KiB), test builds it
#[tokio::test]
async fn a_worker_line_over_the_cap_is_refused_and_the_worker_lives() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let marker = std::env::temp_dir().join(format!("opi-hub-line-cap-{}.exit", std::process::id()));
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            scripted_worker(),
            &["unknown-silicon", "--exit-marker", marker.to_str().unwrap()],
        ),
        ..scripted_worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog());
    let owner = ConnectionCredential::issue();
    let attached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": SCRIPTED_PROBE, "target": "stm32f030c8"})),
    );
    let session = attached["result"]["status"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{attached}"))
        .to_owned();
    // Identity worker writes marker on exit, clear it after attach
    let _ = std::fs::remove_file(&marker);
    let epoch = attached["result"]["status"]["target_epoch"].clone();
    assert!(epoch.is_u64(), "{attached}");
    let id: crate::SessionId = session.parse().unwrap();

    let pending = state
        .lock()
        .hub
        .begin_command(
            id,
            &owner,
            Method::DebugReadRegister,
            &WorkerCommand::ReadRegister { name: "pc".into() },
        )
        .unwrap();
    let over_cap = WorkerCommand::WriteMemory {
        address: 0x2000_0000,
        data: vec![0x5a; MAX_IPC_LINE_BYTES / 4 * 3 + 1],
        access_width: None,
    };
    let refused = pending.worker.request(over_cap);
    let Err(WorkerError::LineTooLong { bytes }) = refused else {
        panic!("{refused:?}");
    };
    assert!(bytes > MAX_IPC_LINE_BYTES, "{bytes}");
    let read = pending
        .worker
        .request(WorkerCommand::ReadRegister { name: "pc".into() });
    assert!(matches!(read, Ok(WorkerReply::Register { .. })), "{read:?}");
    state
        .lock()
        .hub
        .complete_command(
            id,
            pending,
            crate::sessions::CommandOutcome::Succeeded(None),
        )
        .unwrap();

    let status = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.status",
        Some(json!({"session_id": session})),
    );
    assert_eq!(status["result"]["run_state"], "running", "{status}");
    // Same epoch shows no worker restart
    assert_eq!(status["result"]["target_epoch"], epoch);
    let memory = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "debug.read_memory",
        Some(json!({"session_id": session, "address": 0x2000_0000_u32, "length": 4})),
    );
    assert!(memory["result"].is_object(), "{memory}");
    // Empty marker: worker has not exited
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap_or_default(),
        "",
        "the worker exited"
    );
    drop(state);
    let _ = std::fs::remove_file(&marker);
}

#[tokio::test]
async fn an_attach_whose_reply_is_sent_keeps_its_session() {
    let (hub, finished) = installed();
    let mut client = futures_util::sink::drain();
    assert!(deliver(&mut client, finished).await);
    assert_eq!(hub.lock().unwrap().snapshots().len(), 1);
}

// session.attach by credential, run up to its reply
// Reply left for the test to deliver
fn unsent_attach(state: &RpcState, credential: &ConnectionCredential, params: &Value) -> Finished {
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "session.attach", "params": params});
    match dispatch(
        state,
        credential,
        &mut Negotiation::Accepted,
        &request.to_string(),
    ) {
        Dispatched::Resolve(job) => job.run(),
        _ => panic!("session.attach did not resolve"),
    }
}

// Client with every send failing (as socket with gone client)
fn gone_client() -> impl futures_util::Sink<Message> + Unpin {
    Box::pin(futures_util::sink::unfold((), |(), _: Message| async {
        Err::<(), ()>(())
    }))
}

fn watching(client: &str) -> Value {
    json!({"client_id": client, "probe": "scripted-probe", "hold": false})
}

// Join with lost reply undoes only what it added
// Prior observer, controller, session and worker stay
#[tokio::test]
async fn a_join_whose_reply_cannot_be_sent_takes_back_only_the_join() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = scripted_success_state();
    let owner = ConnectionCredential::issue();
    let attached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": "scripted-probe"})),
    );
    assert!(attached["result"]["status"].is_object(), "{attached}");
    let before = state.lock().hub.snapshots();
    let session = before[0].session_id;
    let joiner = ConnectionCredential::issue();
    let finished = unsent_attach(&state, &joiner, &watching("w"));
    let reply = serde_json::to_value(&finished.response).unwrap();
    assert_eq!(
        reply["result"]["status"]["session_id"],
        json!(session),
        "{reply}"
    );
    assert_eq!(
        state.lock().hub.snapshots()[0].observers,
        [joiner.connection_id().value()]
    );
    assert!(!deliver(&mut gone_client(), finished).await);
    assert_eq!(state.lock().hub.snapshots(), before);

    let observer = ConnectionCredential::issue();
    state.lock().hub.subscribe(&observer);
    let observing = state.lock().hub.snapshots();
    // Each sends own client id (request client id relabels connection)
    for (caller, client) in [(&observer, "w"), (&owner, "cli")] {
        let finished = unsent_attach(&state, caller, &watching(client));
        assert!(finished.response.error.is_none());
        assert!(!deliver(&mut gone_client(), finished).await);
        assert_eq!(state.lock().hub.snapshots(), observing);
    }
    assert_eq!(observing[0].observers, [observer.connection_id().value()]);
    assert_eq!(
        state.lock().hub.snapshots()[0].controller,
        before[0].controller
    );
    Rollback::session(state.clone(), session).run().await;
}

// Non-holding attach with new session closes it on lost reply
// Probe free again, as for a default attach
#[tokio::test]
async fn a_free_attach_whose_reply_cannot_be_sent_closes_its_session() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = scripted_success_state();
    let caller = ConnectionCredential::issue();
    let finished = unsent_attach(&state, &caller, &watching("w"));
    let snapshot = state.lock().hub.snapshots()[0].clone();
    assert_eq!(snapshot.controller, None);
    assert_eq!(snapshot.observers, [caller.connection_id().value()]);
    assert!(!deliver(&mut gone_client(), finished).await);
    assert!(state.lock().hub.snapshots().is_empty());
    let attached = call(
        &state,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": "scripted-probe"})),
    );
    assert!(attached["result"]["status"].is_object(), "{attached}");
    let session = state.lock().hub.snapshots()[0].session_id;
    Rollback::session(state.clone(), session).run().await;
}

// Session without identity refuses join naming target or transport
// Join naming neither joins
#[tokio::test]
async fn a_join_of_a_session_without_a_target_takes_only_an_absent_target_and_transport() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = scripted_success_state();
    let owner = ConnectionCredential::issue();
    let session = {
        let reservation = test_driver::reserve_probe(&state, "scripted-probe").unwrap();
        let probe =
            crate::select_probe(test_driver::discover(&state).unwrap(), "scripted-probe").unwrap();
        let worker = test_driver::start_reserved_worker(&state, &reservation, &probe).unwrap();
        let attachment = crate::Attachment {
            target: None,
            command: None,
            facts: None,
            reported: None,
        };
        state
            .lock()
            .hub
            .install_reserved(reservation, probe, attachment, worker, &owner, true)
            .unwrap()
    };
    let before = state.lock().hub.snapshots();
    let joiner = ConnectionCredential::issue();
    let mut params = watching("w");
    params["target"] = "STM32F072RB".into();
    let refused = serde_json::to_value(unsent_attach(&state, &joiner, &params).response).unwrap();
    assert_eq!(refused["error"]["code"], -32015, "{refused}");
    assert_eq!(
        refused["error"]["data"],
        json!({"code": "target_mismatch", "action": "stop", "target_state_uncertain": false, "candidates": []})
    );
    let mut params = watching("w");
    params["transport"] = "swd".into();
    let refused = serde_json::to_value(unsent_attach(&state, &joiner, &params).response).unwrap();
    assert_eq!(refused["error"]["code"], -32015, "{refused}");
    assert_eq!(
        refused["error"]["data"],
        json!({"code": "transport_mismatch", "action": "stop", "target_state_uncertain": false})
    );
    assert_eq!(state.lock().hub.snapshots(), before);
    let mut params = watching("w");
    params["target"] = Value::Null;
    params["transport"] = Value::Null;
    let agreed = serde_json::to_value(unsent_attach(&state, &joiner, &params).response).unwrap();
    assert_eq!(
        agreed["result"]["status"]["session_id"],
        json!(session),
        "{agreed}"
    );
    assert_eq!(
        state.lock().hub.snapshots()[0].observers,
        [joiner.connection_id().value()]
    );
    Rollback::session(state.clone(), session).run().await;
}

// Recorded wire of one scripted session (relative to crate)
const SESSION_WIRE: &str = "tests/fixtures/session-wire.jsonl";

// Renumber connection ids by first appearance (process-wide counter)
fn renumber_connections(wire: &str) -> String {
    const KEY: &str = "\"connection_id\":";
    let mut seen = Vec::new();
    let mut renumbered = String::with_capacity(wire.len());
    let mut rest = wire;
    while let Some(at) = rest.find(KEY) {
        let (head, tail) = rest.split_at(at + KEY.len());
        renumbered.push_str(head);
        let digits = tail.len() - tail.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let id = &tail[..digits];
        let rank = seen
            .iter()
            .position(|known| *known == id)
            .unwrap_or_else(|| {
                seen.push(id);
                seen.len() - 1
            });
        renumbered.push_str(&(rank + 1).to_string());
        rest = &tail[digits..];
    }
    renumbered.push_str(rest);
    renumbered
}

// Unread event notifications, then session status replies
// Scripted hub snapshots stand in for the supervised worker
fn read_wire(
    hub: &mut SessionHub<ScriptedWorker>,
    subscription: &mut Subscription,
    kinds: &mut HashSet<std::mem::Discriminant<SessionEventKind>>,
    wire: &mut Vec<String>,
) {
    for event in hub.poll(subscription).unwrap() {
        kinds.insert(std::mem::discriminant(&event.kind));
        // Zero event time, duration and holder key time (clock varies)
        let mut sent = serde_json::to_value(notification(&event)).unwrap();
        for member in ["time_ms", "duration_ms"] {
            if let Some(time) = sent["params"].get_mut(member) {
                *time = json!(0);
            }
        }
        if let Some(since) = sent["params"]
            .get_mut("error")
            .and_then(|error| error.get_mut("since_ms"))
        {
            *since = json!(0);
        }
        wire.push(serde_json::to_string(&sent).unwrap());
    }
    let snapshots = hub.snapshots();
    let reply = |result: Value| {
        serde_json::to_string(&RpcResponse::success(RpcId::Number(1), result)).unwrap()
    };
    for snapshot in &snapshots {
        wire.push(reply(json!({
            "operation_id": snapshot.attach_operation_id,
            "status": session_status(&snapshot.status()),
        })));
    }
    let event_seq = hub.last_event_seq();
    let sessions = snapshots
            .iter()
            .map(|snapshot| {
                json!({"status": session_status(&snapshot.status()), "capabilities": capabilities(snapshot)})
            })
            .collect::<Vec<_>>();
    wire.push(reply(
        json!({"generated_at_ms": 0, "sessions": sessions, "event_seq": event_seq}),
    ));
    let sessions = snapshots
        .iter()
        .map(|snapshot| session_status(&snapshot.status()))
        .collect::<Vec<_>>();
    wire.push(reply(json!({"sessions": sessions})));
}

// Session notifications and status replies match record byte for byte
// Eight event kinds, missing record is written and test fails
#[test]
#[allow(clippy::too_many_lines)]
fn session_wire_matches_the_recorded_bytes() {
    let probe = ProbeRecord {
        selector: "p".into(),
        serial: Some("SER-P".into()),
        firmware: None,
        capabilities: vec!["cmsis-dap".into()],
        connection_state: crate::ConnectionState::Available,
    };
    let workers = ScriptedWorkerFactory::default();
    let script = Arc::clone(workers.script());
    let mut hub = TestHub::new(ScriptedDiscoverySource::probes(vec![probe]), workers)
        .with_session_ids(Box::new(crate::SequentialSessionIds::default()));
    let owner = ConnectionCredential::issue();
    let other = ConnectionCredential::issue();
    let watcher = ConnectionCredential::issue();
    hub.set_label(owner.connection_id(), "owner");
    hub.set_label(other.connection_id(), "other");
    hub.set_label(watcher.connection_id(), "watcher");
    // Subscribed before session exists (every event read)
    let (_, mut subscription) = hub.subscribe(&watcher);
    let target = opi_protocol::TargetIdentity {
        probe_rs_target: "STM32F072RB".into(),
        transport: opi_protocol::TargetTransport::Swd.into(),
        provenance: opi_protocol::TargetProvenance::Builtin,
        identity_confidence: Some(opi_protocol::IdentityConfidence::Resolved),
        identity_warning: None,
    };
    let attach = WorkerCommand::Attach {
        target: Some(target.probe_rs_target.clone()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: false,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    };
    let reservation = test_driver::reserve_probe(&mut hub, "p").unwrap();
    let record = select_probe(test_driver::discover(&mut hub).unwrap(), "p").unwrap();
    let worker = test_driver::start_reserved_worker(&mut hub, &reservation, &record).unwrap();
    let reply = worker.execute(attach.clone()).unwrap();
    let facts = crate::SessionFacts::from_attached(&attach, &reply);
    let session = hub
        .install_reserved(
            reservation,
            record,
            crate::Attachment {
                target: Some(target),
                command: Some(attach),
                facts,
                reported: Some(crate::CoreExecution::Running),
            },
            worker,
            &owner,
            true,
        )
        .unwrap();
    // Now session observer too
    hub.subscribe(&other);
    let mut kinds = HashSet::new();
    let mut wire = Vec::new();
    read_wire(&mut hub, &mut subscription, &mut kinds, &mut wire);
    // Forced takeover cancels old owner queued work
    let first = hub
        .queue_operation(
            session,
            &owner,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
        )
        .unwrap();
    hub.queue_operation(
        session,
        &owner,
        Method::FlashErase,
        command_policy(&WorkerCommand::FlashErase {
            erase_all: false,
            region: FlashRegion::Main,
            authorize_destructive: true,
            range: None,
        }),
    )
    .unwrap();
    assert_eq!(
        hub.start_next(session).unwrap().unwrap().operation_id,
        first
    );
    hub.force_control(session, &other, Some("bench reset".into()))
        .unwrap();
    let generation = hub.generation(session).unwrap();
    hub.complete_in_flight(session, generation, &CommandOutcome::Succeeded(None))
        .unwrap();
    test_driver::execute_command(
        &mut hub,
        session,
        &other,
        Method::DebugHalt,
        WorkerCommand::Halt { timeout_ms: 100 },
    )
    .unwrap();
    read_wire(&mut hub, &mut subscription, &mut kinds, &mut wire);
    // Old owner halt refused without key
    assert!(matches!(
        hub.queue_operation(
            session,
            &owner,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
        ),
        Err(SessionError::ObserverMutation(_))
    ));
    read_wire(&mut hub, &mut subscription, &mut kinds, &mut wire);
    // Flash with one worker report (report reaches wire)
    script.set_flash_progress(vec![opi_protocol::WorkerReply::FlashProgress {
        stage: opi_protocol::FlashStage::Program,
        bytes_done: 1,
        total_bytes: 1,
    }]);
    test_driver::execute_image(
        &mut hub,
        session,
        &other,
        WorkerCommand::FlashProgram {
            chip_erase: false,
            image_path: "image.bin".into(),
            format: opi_protocol::ImageFormat::Raw,
            base_address: Some(0x0800_0000),
            verify: true,
            runs: Vec::new(),
            reset: opi_protocol::ResetAfterProgram::Run,
            skip_erase: false,
            restore_unwritten: false,
            preverify: false,
            disable_double_buffering: false,
            skip_sections: Vec::new(),
        },
        1,
    )
    .unwrap();
    read_wire(&mut hub, &mut subscription, &mut kinds, &mut wire);
    // Rebuild that reconnects, then one that cannot verify attach
    test_driver::handle_loss(&mut hub, session, crate::HubLoss::WorkerCrashed).unwrap();
    read_wire(&mut hub, &mut subscription, &mut kinds, &mut wire);
    script.set_attach(crate::sessions::ScriptedAttach::OtherTarget);
    test_driver::handle_loss(&mut hub, session, crate::HubLoss::WorkerCrashed).unwrap();
    read_wire(&mut hub, &mut subscription, &mut kinds, &mut wire);
    // Each of eight SessionEventKind variants reached wire
    assert_eq!(kinds.len(), 8, "{wire:#?}");

    let wire = renumber_connections(&(wire.join("\n") + "\n"));
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(SESSION_WIRE);
    let recorded = match std::fs::read_to_string(&path) {
        Ok(recorded) => recorded,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &wire).unwrap();
            panic!("recorded {}; run again", path.display());
        }
        Err(error) => panic!("{}: {error}", path.display()),
    };
    for (number, (now, then)) in wire.lines().zip(recorded.lines()).enumerate() {
        assert_eq!(now, then, "line {}", number + 1);
    }
    assert_eq!(wire, recorded);
}

// Far-behind subscriber gets all pending events in capped ordered runs
#[tokio::test]
async fn publishing_sends_every_pending_event_across_capped_batches() {
    let (hub, _finished) = installed();
    let reader = ConnectionCredential::issue();
    let mine = ConnectionCredential::issue();
    let (mut subscription, session, start) = {
        let mut hub = hub.lock().unwrap();
        let (snapshots, subscription) = hub.subscribe(&reader);
        (subscription, snapshots[0].session_id, hub.last_event_seq())
    };
    let pending = (2 * crate::sessions::MAX_EVENTS_PER_POLL + 1) as u64;
    {
        let mut hub = hub.lock().unwrap();
        hub.force_control(session, &mine, Some("bench reset".into()))
            .unwrap();
        while hub.last_event_seq() - start < pending {
            hub.release_control(session, &mine).unwrap();
            hub.acquire_control(session, &mine).unwrap();
        }
    }
    let last = hub.lock().unwrap().last_event_seq();
    let mut sent: Vec<Message> = Vec::new();
    let mut client = Box::pin(futures_util::sink::unfold(
        &mut sent,
        |sent, message: Message| async move {
            sent.push(message);
            Ok::<_, ()>(sent)
        },
    ));
    assert!(send_pending(|| hub.lock().unwrap().read(&mut subscription), &mut client).await);
    drop(client);
    let seqs: Vec<_> = sent
        .iter()
        .map(|message| {
            let notification: Value = serde_json::from_str(message.to_text().unwrap()).unwrap();
            notification["params"]["event_seq"].as_u64().unwrap()
        })
        .collect();
    assert_eq!(seqs, (start + 1..=last).collect::<Vec<_>>());
    assert!(
        hub.lock()
            .unwrap()
            .poll(&mut subscription)
            .unwrap()
            .is_empty()
    );
}

fn contract_file(path: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts")
        .join(path);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

// Overflow notice equals contract fixture value for value
// send_pending sends it as last subscription message
#[tokio::test]
async fn an_overflow_notice_matches_the_contract_fixture() {
    let fixture = contract_file("fixtures/ntf_session_subscription_overflowed.json");
    let listed = &fixture["params"]["sessions"][0];
    let notice = OverflowNotice {
        first_lost: 7,
        last_lost: 4200,
        sessions: vec![crate::sessions::MissedInSession {
            session_id: session_id(Some(listed)).unwrap(),
            missed: Missed {
                halts: vec![
                    (opi_protocol::StopReason::UserHalt, 2),
                    (opi_protocol::StopReason::Breakpoint, 1),
                ],
                recoveries: 1,
            },
        }],
        other_sessions: Missed::default(),
    };
    let mut deliveries = vec![
        Ok(Delivery::Overflowed(notice)),
        Ok(Delivery::Events(Vec::new())),
    ]
    .into_iter();
    let mut sent: Vec<Message> = Vec::new();
    let mut client = Box::pin(futures_util::sink::unfold(
        &mut sent,
        |sent, message: Message| async move {
            sent.push(message);
            Ok::<_, ()>(sent)
        },
    ));
    assert!(send_pending(|| deliveries.next().unwrap(), &mut client).await);
    drop(client);
    assert_eq!(sent.len(), 1);
    let notification: Value = serde_json::from_str(sent[0].to_text().unwrap()).unwrap();
    assert_eq!(notification, fixture);
    let contract = contract_file("openrpc.json");
    let schema = contract["x-notifications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "session.subscription_overflowed")
        .unwrap();
    assert_eq!(
        schema["params"][0]["schema"]["properties"]["sessions"]["maxItems"],
        crate::sessions::MAX_OVERFLOW_SESSIONS
    );
}

// Broken sequence: send_pending sends nothing and ends
#[tokio::test]
async fn send_pending_sends_nothing_and_ends_on_a_broken_sequence() {
    let mut sent: Vec<Message> = Vec::new();
    let mut client = Box::pin(futures_util::sink::unfold(
        &mut sent,
        |sent, message: Message| async move {
            sent.push(message);
            Ok::<_, ()>(sent)
        },
    ));
    assert!(!send_pending(|| Err(SessionError::EventSequence), &mut client).await);
    drop(client);
    assert!(sent.is_empty(), "{sent:?}");
}

// opi-hub server that is only asked to bind, never spawned
fn scan_server() -> HubServer {
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let state = RpcState::with_supervisor(worker_config(), shipped_catalog());
    HubServer::for_test(endpoint, OriginPolicy::new([]), state).unwrap()
}

// The scan binds past a port in use and reports the one it took
#[tokio::test]
async fn the_port_scan_binds_past_a_port_in_use_and_reports_it() {
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (taken, open) = (held.local_addr().unwrap(), free.local_addr().unwrap());
    drop(free);
    let bound = scan_server()
        .bind_first(vec![taken, open], false)
        .await
        .unwrap();
    assert_eq!(bound.local_addr().unwrap(), open);
}

// With every candidate in use the scan fails as AddrInUse by name
#[tokio::test]
async fn the_port_scan_with_every_port_in_use_fails_as_addr_in_use() {
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let error = scan_server()
        .bind_first(vec![held.local_addr().unwrap()], false)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
    assert_eq!(error.to_string(), "no opi-hub port available");
}

// Scripted hub with an attached owner client (holds control)
async fn attached_owner_hub() -> (RpcState, HubServerTask, TestSocket, Value) {
    let state = RpcState::with_supervisor(scripted_worker_config(), shipped_catalog());
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state.clone())
        .unwrap()
        .spawn()
        .await
        .unwrap();
    let mut owner = negotiated_client(&task).await;
    let attached = {
        let _one_start = SCRIPTED_STARTS.lock().await;
        reply_to(
            &mut owner,
            2,
            "session.attach",
            Some(
                json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": true,
                "target": "stm32f072rb"}),
            ),
        )
        .await
    };
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    (state, task, owner, session)
}

// Subscribe a client, return its start event seq
async fn subscribed_start(client: &mut TestSocket) -> u64 {
    let subscribed = reply_to(client, 3, "session.subscribe", None).await;
    subscribed["result"]["event_seq"]
        .as_u64()
        .unwrap_or_else(|| panic!("no start event_seq: {subscribed}"))
}

// Frames read until the socket ends (false: open after the bound)
async fn frames_until_end(client: &mut TestSocket) -> (Vec<Value>, bool) {
    let deadline = tokio::time::Instant::now() + ACCEPT_TEST_BOUND;
    let mut frames = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, client.next()).await {
            Err(_) => return (frames, false),
            Ok(Some(Ok(Message::Text(text)))) => frames.push(serde_json::from_str(&text).unwrap()),
            Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) => return (frames, true),
            Ok(Some(Ok(_))) => {}
        }
    }
}

// Event notifications among frames, by event seq
fn event_seqs(frames: &[Value]) -> Vec<u64> {
    frames
        .iter()
        .filter_map(|frame| frame["params"]["event_seq"].as_u64())
        .collect()
}

// Owner changes control (one event to the subscriber, seq expected)
async fn control_event_delivered(
    owner: &mut TestSocket,
    subscriber: Option<&mut TestSocket>,
    (id, method): (u64, &str),
    session: &Value,
    expected: u64,
) {
    let changed = reply_to(owner, id, method, Some(json!({"session_id": session}))).await;
    assert!(changed.get("result").is_some(), "{changed}");
    let reader = subscriber.unwrap_or(owner);
    let delivered = tokio::time::timeout(ACCEPT_TEST_BOUND, async {
        loop {
            let Some(Ok(Message::Text(text))) = reader.next().await else {
                panic!("control events delivered: the socket ended first");
            };
            let frame: Value = serde_json::from_str(&text).unwrap();
            if let Some(seq) = frame["params"]["event_seq"].as_u64() {
                return seq;
            }
        }
    })
    .await
    .expect("control events delivered: none within the bound");
    assert_eq!(delivered, expected, "control events delivered");
}

const RELEASE: (u64, &str) = (4, "session.release_control");
const ACQUIRE: (u64, &str) = (5, "session.acquire_control");
// Request id of the release that hits the gap
const RELEASE_AT_GAP: u64 = 6;

// After the break: no event at or past the gap, no overflow notice
fn assert_nothing_past_the_gap(frames: &[Value], skipped: u64) {
    assert!(
        event_seqs(frames).iter().all(|seq| *seq < skipped),
        "an event at or past the gap was sent: {frames:?}"
    );
    assert!(
        frames
            .iter()
            .all(|frame| frame["method"] != "session.subscription_overflowed"),
        "an overflow notice was sent: {frames:?}"
    );
}

// Gap on the subscriber own reply path ends its connection
// Release reply delivered first, nothing at or past gap sent
#[tokio::test]
async fn a_broken_event_sequence_closes_the_subscriber_that_caused_it() {
    let (state, task, mut owner, session) = attached_owner_hub().await;
    let start = subscribed_start(&mut owner).await;
    control_event_delivered(&mut owner, None, RELEASE, &session, start + 1).await;
    control_event_delivered(&mut owner, None, ACQUIRE, &session, start + 2).await;
    let skipped = state.lock().hub.skip_event_seq();
    send_request(
        &mut owner,
        RELEASE_AT_GAP,
        "session.release_control",
        json!({"session_id": session}),
    )
    .await;
    let (frames, ended) = frames_until_end(&mut owner).await;
    assert!(
        ended,
        "the subscriber's connection was still open after the bound: {frames:?}"
    );
    assert!(
        frames
            .iter()
            .any(|frame| frame["id"] == RELEASE_AT_GAP && frame.get("result").is_some()),
        "no release reply before the close: {frames:?}"
    );
    assert_nothing_past_the_gap(&frames, skipped);
    task.shutdown().await;
}

// Gap caused by another client ends the subscriber connection
#[tokio::test]
async fn a_broken_event_sequence_closes_a_subscriber_another_client_caused_it_for() {
    let (state, task, mut owner, session) = attached_owner_hub().await;
    let mut subscriber = negotiated_client(&task).await;
    let start = subscribed_start(&mut subscriber).await;
    for (request, expected) in [(RELEASE, start + 1), (ACQUIRE, start + 2)] {
        let reader = Some(&mut subscriber);
        control_event_delivered(&mut owner, reader, request, &session, expected).await;
    }
    let skipped = state.lock().hub.skip_event_seq();
    let released = reply_to(
        &mut owner,
        RELEASE_AT_GAP,
        "session.release_control",
        Some(json!({"session_id": session})),
    )
    .await;
    assert!(released.get("result").is_some(), "{released}");
    let (frames, ended) = frames_until_end(&mut subscriber).await;
    assert!(
        ended,
        "the subscriber's connection was still open after the bound: {frames:?}"
    );
    assert_nothing_past_the_gap(&frames, skipped);
    task.shutdown().await;
}

// opi-hub halt timeout range and default match contract on both methods
#[test]
fn the_halt_timeout_range_and_default_match_the_contract() {
    let contract = contract_file("openrpc.json");
    for method in ["debug.halt", "debug.reset_halt"] {
        let entry = contract["methods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == method)
            .unwrap();
        let timeout = &entry["params"][0]["schema"]["properties"]["timeout_ms"];
        assert_eq!(timeout["minimum"], 0, "{method}: {timeout}");
        assert_eq!(
            timeout["maximum"],
            opi_protocol::max_halt_timeout_ms(),
            "{method}: {timeout}"
        );
        assert_eq!(
            timeout["default"], DEFAULT_HALT_TIMEOUT_MS,
            "{method}: {timeout}"
        );
    }
}

// opi-hub force reason cap matches contract
#[test]
fn force_reason_cap_matches_the_contract() {
    let contract = opi_protocol::frozen_openrpc();
    let entry = contract["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "session.force_control")
        .unwrap();
    let reason = &entry["params"][0]["schema"]["properties"]["reason"];
    let description = reason["description"].as_str().unwrap();
    let cap = format!(
        "at most {} UTF-8 bytes",
        crate::sessions::MAX_FORCE_REASON_BYTES
    );
    assert!(description.contains(&cap), "{reason}");
}

// Contract builder copy of operation summary data cap matches opi-hub
#[test]
fn operation_value_cap_matches_the_contract() {
    let contract = opi_protocol::frozen_openrpc();
    let data = &contract["components"]["schemas"]["OperationSummary"]["properties"]["data"];
    let description = data["description"].as_str().unwrap();
    let cap = format!("at most {} bytes", opi_protocol::OPERATION_VALUE_BYTES);
    assert!(description.contains(&cap), "{data}");
}

// opi-hub stop waits for running status poll
// Poller shutdown ends only after poll thread ended
#[tokio::test]
async fn status_poller_shutdown_waits_for_the_poll_in_progress() {
    let (entered, polling) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let poller = StatusPoller::spawn(Duration::ZERO, move || {
        let _ = entered.send(());
        let _ = released.recv();
    })
    .unwrap();
    polling.recv_timeout(LINK_TEST_BOUND).unwrap();
    let mut shutdown = Box::pin(poller.shutdown());
    assert!((&mut shutdown).now_or_never().is_none());
    release.send(()).unwrap();
    shutdown.await;
    assert_eq!(
        polling.recv(),
        Err(std::sync::mpsc::RecvError),
        "the poll thread still holds its closure"
    );
}

// Margin for poll report bound (as the opi-client-test one)
const POLL_REPORT_SLACK: Duration = Duration::from_millis(400);

// Poll closure blocking session A until released (then never again)
fn blocking_poll(
    a: crate::SessionId,
    interval: Duration,
) -> (
    impl Fn(crate::SessionId, &mut std::time::Instant) -> Option<Duration> + Clone + Send + 'static,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (entered, polling) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Arc::new(Mutex::new(released));
    let poll = move |session, _next: &mut std::time::Instant| {
        if session == a {
            let _ = entered.send(());
            let _ = released.lock().unwrap().recv();
        }
        Some(interval)
    };
    (poll, polling, release)
}

// Test hub with one running session (next status breakpoint halt)
fn halting_test_hub() -> (
    Arc<Mutex<TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>>>,
    crate::SessionId,
) {
    let probe = ProbeRecord {
        selector: "p".into(),
        serial: None,
        firmware: None,
        capabilities: Vec::new(),
        connection_state: crate::ConnectionState::Available,
    };
    let workers = ScriptedWorkerFactory::default();
    let script = Arc::clone(workers.script());
    let hub = Arc::new(Mutex::new(TestHub::new(
        ScriptedDiscoverySource::probes(vec![probe]),
        workers,
    )));
    let attach = WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: false,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    };
    let session =
        test_driver::attach_target(&*hub, "p", &ConnectionCredential::issue(), attach).unwrap();
    assert_eq!(execution(&hub, session), crate::CoreExecution::Running);
    script.set_status(Ok(WorkerReply::Status {
        run_state: opi_protocol::WorkerRunState::Halted,
        stop_reason: Some(opi_protocol::StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    (hub, session)
}

fn execution(
    hub: &Mutex<TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>>,
    session: crate::SessionId,
) -> crate::CoreExecution {
    hub.lock()
        .unwrap()
        .snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap()
        .execution
}

// Hung poll of A (no Status answer, failing rebuild) delays no other
// B halt reported within interval, B exchange and slack while A hangs
#[tokio::test]
async fn a_hung_session_poll_never_delays_another_sessions_halt_report() {
    let (hub, b) = halting_test_hub();
    let a = crate::SessionId::from_be_bytes([0xff; 16]);
    let (blocked, hung, release) = blocking_poll(a, STATUS_POLL_INTERVAL);
    let exchange = Arc::new(Mutex::new(Duration::ZERO));
    let shared = Arc::clone(&hub);
    let took = Arc::clone(&exchange);
    let poll = move |session, next: &mut std::time::Instant| {
        if session == b {
            let started = std::time::Instant::now();
            let _ = crate::sessions::exchange_poll(&mut &*shared, session);
            let mut took = took.lock().unwrap();
            *took = (*took).max(started.elapsed());
            return Some(STATUS_POLL_INTERVAL);
        }
        blocked(session, next)
    };
    let poller =
        StatusPoller::spawn_sessions(STATUS_POLL_INTERVAL, move || vec![a, b], poll).unwrap();
    hung.recv_timeout(LINK_TEST_BOUND).unwrap();
    let entered = std::time::Instant::now();
    let halted = crate::CoreExecution::Halted {
        stop_reason: opi_protocol::StopReason::Breakpoint,
    };
    while execution(&hub, b) != halted {
        let bound = STATUS_POLL_INTERVAL + *exchange.lock().unwrap() + POLL_REPORT_SLACK;
        assert!(
            entered.elapsed() <= bound,
            "no halt report for B {:?} after A hung",
            entered.elapsed()
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(hung.try_recv().is_err(), "A's poll returned while hung");
    release.send(()).unwrap();
    drop(release);
    poller.shutdown().await;
}

// Session A poll ten intervals long never stretches B poll gap
// Each of five gaps at most interval, B call and slack
#[tokio::test]
async fn a_slow_session_poll_never_stretches_another_sessions_poll_gap() {
    let (a, b) = (
        crate::SessionId::from_be_bytes(1_u128.to_be_bytes()),
        crate::SessionId::from_be_bytes(2_u128.to_be_bytes()),
    );
    let calls = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&calls);
    let poll = move |session, _next: &mut std::time::Instant| {
        if session == a {
            std::thread::sleep(STATUS_POLL_INTERVAL * 10);
        } else {
            let started = std::time::Instant::now();
            recorded.lock().unwrap().push((started, started.elapsed()));
        }
        Some(STATUS_POLL_INTERVAL)
    };
    let poller =
        StatusPoller::spawn_sessions(STATUS_POLL_INTERVAL, move || vec![a, b], poll).unwrap();
    let deadline = std::time::Instant::now() + LINK_TEST_BOUND;
    while calls.lock().unwrap().len() < 6 {
        assert!(
            std::time::Instant::now() < deadline,
            "B was not polled 6 times"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    poller.shutdown().await;
    let calls = calls.lock().unwrap();
    for pair in calls[..6].windows(2) {
        let ((first, took), (next, _)) = (pair[0], pair[1]);
        let gap = next - first;
        assert!(
            gap <= STATUS_POLL_INTERVAL + took + POLL_REPORT_SLACK,
            "B poll gap {gap:?}"
        );
    }
}

// opi-hub stop joins every session poll thread, one in exchange too
#[tokio::test]
async fn status_poller_shutdown_joins_every_session_poll() {
    let (a, b) = (
        crate::SessionId::from_be_bytes(1_u128.to_be_bytes()),
        crate::SessionId::from_be_bytes(2_u128.to_be_bytes()),
    );
    let (poll, polling, release) = blocking_poll(a, Duration::ZERO);
    let poller = StatusPoller::spawn_sessions(Duration::ZERO, move || vec![a, b], poll).unwrap();
    polling.recv_timeout(LINK_TEST_BOUND).unwrap();
    let sessions = Arc::clone(&poller.sessions);
    let mut shutdown = Box::pin(poller.shutdown());
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut shutdown)
            .await
            .is_err(),
        "opi-hub stopped while A's poll was in its exchange"
    );
    release.send(()).unwrap();
    drop(release);
    shutdown.await;
    assert!(sessions.lock().unwrap().is_empty());
    while polling.try_recv().is_ok() {}
    assert_eq!(
        polling.recv(),
        Err(std::sync::mpsc::RecvError),
        "a poll thread still holds its closure"
    );
}

// Link test times (no ping before read timeout, client frames count)
const UNPINGED: Liveness = Liveness {
    ping_interval: Duration::from_mins(1),
    read_timeout: Duration::from_millis(300),
    close_bound: Duration::from_millis(200),
};
// Frame size filling socket of non-reading client at once
const BIG_FRAME_BYTES: usize = 1 << 20;
const LINK_TEST_BOUND: Duration = Duration::from_secs(10);
// Link times wide enough for a loaded PC (no hub ping)
const LOADED_PINGS: Liveness = Liveness {
    read_timeout: Duration::from_secs(2),
    ..UNPINGED
};
// Client pings spanning more than the loaded read timeout
const LOADED_CLIENT_PINGS: u32 = 30;

// Plain client of a link test (no hub listener in between)
type PlainClient = WebSocketStream<TcpStream>;

// opi-hub link and raw client on loopback socket
async fn linked(liveness: Liveness) -> (Link, PlainClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (connected, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    let (server, client) = tokio::join!(
        tokio_tungstenite::accept_async(HubStream::Plain(accepted.unwrap().0)),
        tokio_tungstenite::client_async(format!("ws://{address}"), connected.unwrap()),
    );
    (Link::new(server.unwrap(), liveness), client.unwrap().0)
}

// Send big frames until send fails, return why
async fn fill(link: &mut Link) -> Ended {
    loop {
        let frame = Message::Text("x".repeat(BIG_FRAME_BYTES).into());
        if let Err(ended) = link.send(frame).await {
            return ended;
        }
    }
}

// Send to silent client waits on full socket until read timeout
#[tokio::test]
async fn a_send_to_a_client_silent_both_ways_gives_up_at_the_read_timeout() {
    // Before linked(): the link's silence clock starts inside it
    let started = tokio::time::Instant::now();
    let (mut link, _client) = linked(UNPINGED).await;
    let ended = tokio::time::timeout(LINK_TEST_BOUND, fill(&mut link))
        .await
        .expect("a send stuck on a full socket never timed out");
    assert_eq!(ended, Ended::Silent);
    assert!(started.elapsed() >= UNPINGED.read_timeout);
}

// Non-reading client still sending is not timed out
// Send waits, each frame restarts the clock
#[tokio::test]
async fn a_send_to_a_client_that_still_sends_keeps_waiting() {
    let (mut link, mut client) = linked(LOADED_PINGS).await;
    let pinging = async {
        for _ in 0..LOADED_CLIENT_PINGS {
            client
                .send(Message::Ping(tungstenite::Bytes::new()))
                .await
                .unwrap();
            tokio::time::sleep(LOADED_PINGS.read_timeout / 20).await;
        }
    };
    tokio::select! {
        ended = fill(&mut link) => panic!("the send gave up: {ended:?}"),
        () = pinging => {}
    }
    assert_eq!(link.ended, None);
}

// Runtime block past read timeout (well above timer jitter)
const STALL: Duration = Duration::from_millis(200);

#[test]
fn the_cut_line_names_the_reason_and_its_numbers() {
    let silent = Cut::Silent {
        quiet: Duration::from_millis(512),
        late: Duration::from_millis(212),
    };
    assert_eq!(
        cut_line(7, &silent),
        "opi-hub: connection 7 ended: silent, no frame for 512 ms; the silence timer fired 212 ms late"
    );
    assert_eq!(
        cut_line(7, &Cut::Flooded { waiting: 64 }),
        "opi-hub: connection 7 ended: flooded, 64 requests waiting (limit 64)"
    );
    assert_eq!(
        cut_line(7, &Cut::Lost("connection reset".into())),
        "opi-hub: connection 7 ended: lost, connection reset"
    );
}

// Stalled hub notices silence late and records lateness
// Lateness tells a quiet client from a late hub
#[tokio::test]
async fn a_link_that_hears_nothing_is_cut_silent_with_its_lateness() {
    let (mut link, _client) = linked(UNPINGED).await;
    std::thread::sleep(UNPINGED.read_timeout + STALL);
    let kept = tokio::time::timeout(LINK_TEST_BOUND, link.read())
        .await
        .expect("a silent link was never cut");
    assert!(!kept);
    assert_eq!(link.ended, Some(Ended::Silent));
    let Some(Cut::Silent { quiet, late }) = link.cut.clone() else {
        panic!("not cut as silent: {:?}", link.cut);
    };
    assert!(late >= STALL, "{late:?}");
    assert_eq!(quiet, UNPINGED.read_timeout + late);
}

// Read until link ends
async fn read_to_end(link: &mut Link) {
    while tokio::time::timeout(LINK_TEST_BOUND, link.read())
        .await
        .expect("the link never ended")
    {}
}

// Client gone without close frame is lost, one that closes is not
#[tokio::test]
async fn a_link_whose_client_vanishes_is_cut_lost_and_one_that_closes_is_not() {
    let (mut link, client) = linked(UNPINGED).await;
    drop(client);
    read_to_end(&mut link).await;
    assert_eq!(link.ended, Some(Ended::Left));
    assert!(matches!(link.cut, Some(Cut::Lost(_))), "{:?}", link.cut);

    let (mut link, mut client) = linked(UNPINGED).await;
    client.close(None).await.unwrap();
    read_to_end(&mut link).await;
    assert_eq!(link.ended, Some(Ended::Left));
    assert_eq!(link.cut, None);
}

// A send after the client's Close frame ends the link with no cut
#[tokio::test]
async fn a_send_after_the_clients_close_frame_is_no_cut() {
    let (mut link, mut client) = linked(UNPINGED).await;
    client.close(None).await.unwrap();
    read_to_end(&mut link).await;
    assert_eq!(fill(&mut link).await, Ended::Left);
    assert_eq!(link.cut, None);
}

type Exits = Arc<Mutex<Vec<(String, i32)>>>;

// Record line and exit code of each internal failure exit
fn recording_exits(state: RpcState) -> (RpcState, Exits) {
    let exits = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&exits);
    let state = state.on_internal_failure(move |line, code| {
        recorded.lock().unwrap().push((line.to_owned(), code));
    });
    (state, exits)
}

fn exited(exits: &Exits, what: &str) {
    assert_eq!(
        *exits.lock().unwrap(),
        [(
            format!("opi-hub: internal failure: {what}; exiting"),
            INTERNAL_FAILURE_EXIT_CODE
        )]
    );
}

// Poison opi-hub lock past its guard (only later lock sees it)
fn poison_unguarded(state: &RpcState) {
    let inner = Arc::clone(&state.inner);
    let poisoner = std::thread::spawn(move || {
        let _held = inner.lock().unwrap();
        panic!("poisoning the opi-hub lock");
    });
    assert!(poisoner.join().is_err());
    assert!(state.inner.is_poisoned());
}

#[test]
fn a_panic_under_the_hub_lock_runs_the_exit_action_once_and_serves_nothing() {
    let (state, exits) = recording_exits(rpc_state(shipped_catalog()));
    let held = state.clone();
    assert!(
        std::thread::spawn(move || held.panic_under_lock())
            .join()
            .is_err()
    );
    exited(&exits, "a panic while the opi-hub lock was held");
    let served = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        call(&state, &mut Negotiation::Accepted, "session.list", None)
    }));
    assert!(served.is_err(), "{served:?}");
    exited(&exits, "a panic while the opi-hub lock was held");
}

#[test]
fn a_hub_lock_found_poisoned_runs_the_exit_action() {
    let (state, exits) = recording_exits(rpc_state(shipped_catalog()));
    poison_unguarded(&state);
    assert!(exits.lock().unwrap().is_empty());
    let locked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(state.lock())));
    assert!(locked.is_err());
    exited(&exits, "the opi-hub lock was found poisoned");
}

#[test]
fn the_status_poller_runs_the_exit_action_on_a_poisoned_hub_lock() {
    let (state, exits) = recording_exits(rpc_state(shipped_catalog()));
    poison_unguarded(&state);
    let poller = StatusPoller::start(state, Duration::from_millis(5)).unwrap();
    // Bounded wait (poller serving poisoned state never ends)
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while !poller.starter.thread.is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "the status poller is still running 1 s after the opi-hub lock was poisoned"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(poller.starter.thread.join().is_err());
    exited(&exits, "the opi-hub lock was found poisoned");
}

// Session poll thread finds poisoned lock too (exit action once)
#[tokio::test]
async fn a_session_poll_thread_runs_the_exit_action_on_a_poisoned_hub_lock() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let (state, exits) = recording_exits(scripted_success_state());
    let owner = ConnectionCredential::issue();
    let session = attached_session_id(&state, &owner);
    let run = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "debug.run",
        Some(json!({"session_id": session.to_string()})),
    );
    assert!(run.get("result").is_some(), "{run}");
    let poller = StatusPoller::start(state.clone(), Duration::from_millis(5)).unwrap();
    poll_started(&poller, session);
    // Hold poll map against sweep (later poll thread may panic)
    let mut polls = poller.sessions.lock().unwrap();
    poison_unguarded(&state);
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while !polls[&session].thread.is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "the session poll thread is still running 1 s after the opi-hub lock was poisoned"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let ended = polls.remove(&session).unwrap();
    drop(polls);
    assert!(ended.thread.join().is_err());
    exited(&exits, "the opi-hub lock was found poisoned");
}

// Bound of one scripted status exchange (worker_config deadline)
const SCRIPTED_EXCHANGE: Duration = Duration::from_secs(1);

// Session id of scripted attach by owner
fn attached_session_id(state: &RpcState, owner: &ConnectionCredential) -> crate::SessionId {
    let attached = attach_scripted(state, owner);
    attached["result"]["status"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{attached}"))
        .parse()
        .unwrap()
}

// Wait (bounded) until poller holds poll thread for session
fn poll_started(poller: &StatusPoller, session: crate::SessionId) {
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while !poller.sessions.lock().unwrap().contains_key(&session) {
        assert!(
            std::time::Instant::now() < deadline,
            "no poll thread for {session} after 1 s"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

// Detach ends session poll thread (interval, one exchange, slack)
#[tokio::test]
async fn a_detached_sessions_poll_thread_ends() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = scripted_success_state();
    let owner = ConnectionCredential::issue();
    let session = attached_session_id(&state, &owner);
    let interval = Duration::from_millis(5);
    let poller = StatusPoller::start(state.clone(), interval).unwrap();
    poll_started(&poller, session);
    let detached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.detach",
        Some(json!({"session_id": session.to_string(), "client_id": "cli"})),
    );
    assert!(detached.get("result").is_some(), "{detached}");
    let deadline = std::time::Instant::now() + interval + SCRIPTED_EXCHANGE + POLL_REPORT_SLACK;
    let ended = || {
        poller
            .sessions
            .lock()
            .unwrap()
            .get(&session)
            .is_none_or(|polled| polled.thread.is_finished())
    };
    while !ended() {
        assert!(
            std::time::Instant::now() < deadline,
            "the poll thread of detached {session} still runs"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    poller.shutdown().await;
}

// Session left detached by loss keeps its idle poll thread
// Until client detaches or hub closes it
#[tokio::test]
async fn a_session_detached_by_a_loss_keeps_its_idle_poll_thread() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    // Every rebuild opens other probe, so read loss leaves it detached
    // Worker sees earlier attach in command log
    let log =
        std::env::temp_dir().join(format!("opi-hub-loss-detached-{}.log", std::process::id()));
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            scripted_worker(),
            &[
                "probe-swapped-on-restart",
                "--command-log",
                log.to_str().unwrap(),
            ],
        ),
        ..scripted_worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog());
    let owner = ConnectionCredential::issue();
    let session = attached_session_id(&state, &owner);
    let read = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "debug.read_memory",
        Some(json!({"session_id": session.to_string(), "address": 0x2000_0000_u32, "length": 4})),
    );
    assert_eq!(read["error"]["code"], -32010, "{read}");
    let listed = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.list",
        None,
    );
    assert_eq!(
        listed["result"]["sessions"][0]["run_state"], "detached",
        "{listed}"
    );
    let interval = Duration::from_millis(5);
    let poller = StatusPoller::start(state.clone(), interval).unwrap();
    poll_started(&poller, session);
    // Same thread still running (not one ended and started again)
    let thread_of = || {
        poller
            .sessions
            .lock()
            .unwrap()
            .get(&session)
            .map(|polled| (polled.thread.thread().id(), polled.thread.is_finished()))
    };
    let (first, _) = thread_of().unwrap();
    std::thread::sleep(interval * 5);
    assert_eq!(thread_of(), Some((first, false)));
    poller.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[test]
fn a_probe_claim_on_a_poisoned_hub_lock_releases_nothing_and_runs_the_exit_action() {
    let (state, _) = resolve_state(shipped_catalog(), FakeDetector::new());
    let (state, exits) = recording_exits(state);
    let claim = ProbeClaim::take(&state, "p", Method::TargetResolve).unwrap();
    poison_unguarded(&state);
    drop(claim);
    exited(&exits, "a probe claim found the opi-hub lock poisoned");
    let inner = state
        .inner
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(inner.hub.reservations(), 1);
}

// Take opi-hub lock on drop (as while thread unwinds)
struct LocksOnDrop(RpcState);

impl Drop for LocksOnDrop {
    fn drop(&mut self) {
        drop(self.0.lock());
    }
}

#[test]
fn a_guard_taken_while_unwinding_from_another_panic_keeps_the_hub_running() {
    let (state, exits) = recording_exits(rpc_state(shipped_catalog()));
    let locks = LocksOnDrop(state.clone());
    let unwinding = std::thread::spawn(move || {
        let _locks = locks;
        panic!("a panic without the opi-hub lock");
    });
    assert!(unwinding.join().is_err());
    assert!(exits.lock().unwrap().is_empty());
    assert!(!state.inner.is_poisoned());
    assert!(state.lock().hub.snapshots().is_empty());
}

#[test]
fn a_session_id_that_cannot_be_drawn_answers_internal_error() {
    let response = hub_failure(
        RpcId::Null,
        &SessionError::Coordination(CoordinationError::SessionIdUnavailable),
    );
    let error = response.error.expect("a failure");
    assert_eq!(error.code, -32603);
    assert_eq!(
        error.data,
        Some(json!({"code": "internal_error", "action": "stop", "target_state_uncertain": false}))
    );
}

// probe.vtref without usable probe name refused
// No params, empty, null, number, blank or positional params
#[test]
fn probe_vtref_without_a_probe_name_is_refused() {
    let source = voltage_source(&["jlink"], Ok(Some(3300)));
    let state = discovering_state(shipped_catalog(), source.clone());
    for params in [
        None,
        Some(json!({})),
        Some(json!({"probe": null})),
        Some(json!({"probe": 7})),
        Some(json!({"probe": "  "})),
    ] {
        let reply = call(
            &state,
            &mut Negotiation::Accepted,
            "probe.vtref",
            params.clone(),
        );
        assert_eq!(reply["error"]["code"], -32602, "{params:?}: {reply}");
        assert_eq!(
            reply["error"]["message"], "probe required",
            "{params:?}: {reply}"
        );
    }
    let positional = call(
        &state,
        &mut Negotiation::Accepted,
        "probe.vtref",
        Some(json!(["DAP-T"])),
    );
    assert_eq!(positional["error"]["code"], -32602, "{positional}");
    assert_eq!(source.voltage_calls(), 0);
}

// Reported watchpoint comparators make watchpoints executable
// Count passes through
#[test]
fn reported_watchpoint_comparators_make_watchpoints_executable() {
    let facts = crate::SessionFacts {
        chip_erase_step_ms: None,
        erase_all_regions: Vec::new(),
        target: "t".into(),
        transport: opi_protocol::TargetTransport::Swd,
        cortex_m: true,
        under_reset: false,
        probe_serial: None,
        capabilities: None,
        hardware_breakpoint_count: Some(4),
        watchpoint_count: Some(2),
        max_memory_block_bytes: None,
        flash_step_ms: None,
        ram_regions: Vec::new(),
        speed_khz: None,
        erase_sequence: false,
    };
    let snapshot = crate::SessionSnapshot {
        session_id: SessionId::from_be_bytes(1_u128.to_be_bytes()),
        attach_operation_id: 1,
        detached_reason: None,
        facts: Some(facts),
        probe_selector: "p".into(),
        probe_kind: opi_protocol::ProbeKind::CmsisDap,
        target: None,
        controller: None,
        observers: vec![],
        state: crate::SessionState::Connected,
        execution: crate::CoreExecution::Running,
        breakpoints: vec![],
        watchpoint_address: None,
        worker_generation: 1,
        event_seq: 0,
        gdb_address: None,
        gdb_port_fallback: false,
        gdb_door_withheld: None,
        flash_uncertain_since_ms: None,
        target_epoch: 1,
    };
    let wire = capabilities(&snapshot);
    assert_eq!(wire["watchpoints"], true);
    assert_eq!(wire["watchpoint_count"], 2);
}

// session.status names the matched watchpoint only while a watchpoint is
// what stopped the core of a connected session
#[test]
fn the_status_names_the_matched_watchpoint_only_for_a_watchpoint_stop() {
    let matched = 0x2000_0010_u64;
    let wire = |state, execution| {
        session_status(
            &crate::SessionSnapshot {
                session_id: SessionId::from_be_bytes(1_u128.to_be_bytes()),
                attach_operation_id: 1,
                detached_reason: None,
                facts: None,
                probe_selector: "p".into(),
                probe_kind: opi_protocol::ProbeKind::CmsisDap,
                target: None,
                controller: None,
                observers: vec![],
                state,
                execution,
                breakpoints: vec![],
                watchpoint_address: Some(matched),
                worker_generation: 1,
                event_seq: 0,
                gdb_address: None,
                gdb_port_fallback: false,
                gdb_door_withheld: None,
                flash_uncertain_since_ms: None,
                target_epoch: 1,
            }
            .status(),
        )
    };
    let halted = |stop_reason| crate::CoreExecution::Halted { stop_reason };
    let connected = crate::SessionState::Connected;
    let named = wire(connected, halted(opi_protocol::StopReason::Watchpoint));
    assert_eq!(named["stop_reason"], "watchpoint", "{named}");
    assert_eq!(named["watchpoint_address"], matched, "{named}");
    for (state, execution) in [
        (connected, halted(opi_protocol::StopReason::Breakpoint)),
        (connected, halted(opi_protocol::StopReason::UserHalt)),
        (connected, crate::CoreExecution::Running),
        (
            crate::SessionState::Recovering,
            halted(opi_protocol::StopReason::Watchpoint),
        ),
    ] {
        let status = wire(state, execution);
        assert_eq!(
            status.get("watchpoint_address"),
            None,
            "{state:?} {execution:?}: {status}"
        );
    }
}

// Well-formed session id naming no session
const NO_SUCH_SESSION: &str = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";

// gdb.info label string or null (else invalid params before lookup)
#[test]
fn a_gdb_client_id_that_is_not_a_string_is_invalid_params() {
    let state = scripted_success_state();
    for label in [json!(7), json!(true), json!([]), json!({})] {
        let response = call(
            &state,
            &mut Negotiation::Accepted,
            "gdb.info",
            Some(json!({"session_id": NO_SUCH_SESSION, "gdb_client_id": label})),
        );
        assert_eq!(response["error"]["code"], -32602, "{label}: {response}");
        assert_eq!(
            response["error"]["message"], "gdb_client_id must be a string",
            "{label}"
        );
    }
    for label in [json!("bench-gdb"), Value::Null] {
        let response = call(
            &state,
            &mut Negotiation::Accepted,
            "gdb.info",
            Some(json!({"session_id": NO_SUCH_SESSION, "gdb_client_id": label})),
        );
        assert_eq!(response["error"]["code"], -32012, "{label}: {response}");
    }
}

// Set only in bind-failure child test process
const DOOR_BIND_CHILD: &str = "OPI_HUB_TEST_GDB_DOOR_BIND_CHILD";
const DOOR_BIND_TEST: &str =
    "rpc::tests::an_attach_whose_gdb_door_cannot_bind_succeeds_with_no_address";

// Attach scripted probe as owner, reply as JSON
fn attach_scripted(state: &RpcState, owner: &ConnectionCredential) -> Value {
    call_as(
        state,
        owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": SCRIPTED_PROBE})),
    )
}

// Unbindable door: attach succeeds, gdb_address null, gdb.info none
// Log names cause, read from a child process stderr
#[test]
fn an_attach_whose_gdb_door_cannot_bind_succeeds_with_no_address() {
    if std::env::var_os(DOOR_BIND_CHILD).is_some() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut state = scripted_success_state();
                state.gdb.fault = Some(crate::gdb::DoorFault::Bind);
                let owner = ConnectionCredential::issue();
                let attached = attach_scripted(&state, &owner);
                let status = &attached["result"]["status"];
                assert!(status.is_object(), "{attached}");
                assert_eq!(status["gdb_address"], Value::Null, "{attached}");
                let info = call_as(
                    &state,
                    &owner,
                    &mut Negotiation::Accepted,
                    "gdb.info",
                    Some(json!({"session_id": status["session_id"]})),
                );
                assert_eq!(
                    info["result"],
                    json!({"enabled": false, "connection_string": null}),
                    "{info}"
                );
            });
        return;
    }
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let child = opi_spawn::rerun_test(DOOR_BIND_TEST, &[(DOOR_BIND_CHILD, "1".as_ref())]).unwrap();
    let output = opi_spawn::wait_rerun(child, SCRIPTED_WORKER_START * 2)
        .expect("the bind-failure child did not finish");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{}{stderr}",
        String::from_utf8_lossy(&output.stdout)
    );
    let cause = std::io::Error::from(std::io::ErrorKind::AddrNotAvailable);
    assert!(
        stderr.lines().any(|line| line.starts_with("gdb: session ")
            && line.ends_with(&format!(": no GDB door: {cause}"))),
        "{stderr}"
    );
}

// Session id and door address of fresh attach with fault at first accept
fn attach_with_door_fault(fault: crate::gdb::DoorFault) -> (RpcState, Value, std::net::SocketAddr) {
    let mut state = scripted_success_state();
    state.gdb.fault = Some(fault);
    let attached = attach_scripted(&state, &ConnectionCredential::issue());
    let address = attached["result"]["status"]["gdb_address"]
        .as_str()
        .unwrap_or_else(|| panic!("the attach opened no door: {attached}"))
        .parse()
        .unwrap();
    (
        state,
        attached["result"]["status"]["session_id"].clone(),
        address,
    )
}

// Loopback exchange or hub reaction bound on busy host, never waited
const DOOR_REACTION: Duration = Duration::from_secs(10);

// Per-connection accept error leaves door open
// Next connection served, refused here as the attacher holds
#[tokio::test]
async fn a_connection_level_accept_error_leaves_the_door_accepting() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    for kind in [
        std::io::ErrorKind::ConnectionAborted,
        std::io::ErrorKind::ConnectionReset,
        std::io::ErrorKind::Interrupted,
    ] {
        let (state, _, address) = attach_with_door_fault(crate::gdb::DoorFault::Accept(kind));
        let mut gdb = tokio::time::timeout(DOOR_REACTION, TcpStream::connect(address))
            .await
            .unwrap()
            .unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut gdb, b"$?#3f")
            .await
            .unwrap();
        let mut reply = Vec::new();
        let read = tokio::time::timeout(
            DOOR_REACTION,
            tokio::io::AsyncReadExt::read_to_end(&mut gdb, &mut reply),
        )
        .await;
        let reply = String::from_utf8_lossy(&reply);
        assert!(read.is_ok(), "{kind:?}: the door did not answer: {reply}");
        assert!(
            reply.starts_with("+$E.held by cli (rpc) for "),
            "{kind:?}: {reply}"
        );
        assert_eq!(
            state.lock().hub.snapshots()[0].gdb_address,
            Some(address),
            "{kind:?}"
        );
    }
}

// Other accept error keeps door open, accepts again after pause
// Next connection served, status and gdb.info keep the door
#[tokio::test]
async fn a_resource_accept_error_keeps_the_door_accepting() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let (state, session, address) = attach_with_door_fault(crate::gdb::DoorFault::Accept(
        std::io::ErrorKind::OutOfMemory,
    ));
    let mut gdb = tokio::time::timeout(DOOR_REACTION, TcpStream::connect(address))
        .await
        .unwrap()
        .unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut gdb, b"$?#3f")
        .await
        .unwrap();
    let mut reply = Vec::new();
    let read = tokio::time::timeout(
        DOOR_REACTION,
        tokio::io::AsyncReadExt::read_to_end(&mut gdb, &mut reply),
    )
    .await;
    let reply = String::from_utf8_lossy(&reply);
    assert!(read.is_ok(), "the door did not answer: {reply}");
    assert!(reply.starts_with("+$E.held by cli (rpc) for "), "{reply}");
    assert_eq!(state.lock().hub.snapshots()[0].gdb_address, Some(address));
    let info = call(
        &state,
        &mut Negotiation::Accepted,
        "gdb.info",
        Some(json!({"session_id": session})),
    );
    assert_eq!(info["result"]["enabled"], json!(true), "{info}");
}

// opi-hub events storm the door during its accept pause
const EVENT_STORM: Duration = Duration::from_millis(1500);
const EVENT_GAP: Duration = Duration::from_millis(10);

// opi-hub events during the accept pause do not end it early
// Lasting resource error retries once per pause, not per event
#[tokio::test]
async fn hub_events_during_the_accept_pause_do_not_end_it() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let kind = std::io::ErrorKind::OutOfMemory;
    let pause = transport::accept_pause(kind).unwrap();
    let (state, _, address) = attach_with_door_fault(crate::gdb::DoorFault::AcceptEvery(kind));
    let started = std::time::Instant::now();
    while started.elapsed() < EVENT_STORM {
        state.events.send_modify(|seq| *seq += 1);
        tokio::time::sleep(EVENT_GAP).await;
    }
    let accepts = state.gdb.accepts.load(std::sync::atomic::Ordering::Relaxed);
    // One at the start, one a pause, one of slack for the door start
    let most = 2 + usize::try_from(started.elapsed().as_millis() / pause.as_millis()).unwrap();
    assert!(accepts >= 1, "the door never tried to accept");
    assert!(
        accepts <= most,
        "{accepts} accept calls in {EVENT_STORM:?}, at most {most}"
    );
    assert_eq!(state.lock().hub.snapshots()[0].gdb_address, Some(address));
}

// GDB entry bounds for negatives below (short, still long for loopback)
const SHORT_GDB_BOUND: Duration = Duration::from_millis(300);

// Fresh attach by cli with GDB bounds first_packet and refusal_ack
// Returns hub, door address and caught-up subscription
fn attach_with_gdb_bounds(
    first_packet: Duration,
    refusal_ack: Duration,
) -> (RpcState, std::net::SocketAddr, Subscription) {
    let mut state = scripted_success_state();
    state.gdb.first_packet = first_packet;
    state.gdb.refusal_ack = refusal_ack;
    attach_on(state, &ConnectionCredential::issue())
}

// Fresh attach by owner: hub, door address, caught-up subscription
fn attach_on(
    state: RpcState,
    owner: &ConnectionCredential,
) -> (RpcState, std::net::SocketAddr, Subscription) {
    let attached = attach_scripted(&state, owner);
    let address = attached["result"]["status"]["gdb_address"]
        .as_str()
        .unwrap_or_else(|| panic!("the attach opened no door: {attached}"))
        .parse()
        .unwrap();
    let (_, mut subscription) = state.lock().hub.subscribe(&ConnectionCredential::issue());
    state.lock().hub.poll(&mut subscription).unwrap();
    (state, address, subscription)
}

// Fresh attach by owner whose doors ask accounts
fn attach_with_accounts(
    accounts: Arc<dyn crate::gdb::peer::PeerAccounts>,
    owner: &ConnectionCredential,
) -> (RpcState, std::net::SocketAddr, Subscription) {
    let mut state = scripted_success_state();
    state.gdb.accounts = accounts;
    attach_on(state, owner)
}

// Read until opi-hub closes socket (data and close time from started)
async fn read_until_closed(gdb: &mut TcpStream, started: std::time::Instant) -> (String, Duration) {
    let mut reply = Vec::new();
    tokio::time::timeout(
        DOOR_REACTION,
        tokio::io::AsyncReadExt::read_to_end(gdb, &mut reply),
    )
    .await
    .expect("opi-hub did not close the GDB socket")
    .unwrap();
    (
        String::from_utf8_lossy(&reply).into_owned(),
        started.elapsed(),
    )
}

// Controller and events unchanged since subscription last poll
fn nothing_moved(state: &RpcState, subscription: &mut Subscription, owner: Option<&ClientRef>) {
    let events = state.lock().hub.poll(subscription).unwrap();
    assert!(events.is_empty(), "{events:#?}");
    assert_eq!(state.lock().hub.snapshots()[0].controller.as_ref(), owner);
}

// Silent connection closed at first-packet bound, not before
// Nothing sent, nothing moved
#[tokio::test]
async fn a_connection_that_sends_nothing_is_closed_at_the_first_packet_bound() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let (state, address, mut subscription) = attach_with_gdb_bounds(SHORT_GDB_BOUND, DOOR_REACTION);
    let owner = state.lock().hub.snapshots()[0].controller.clone();
    let started = std::time::Instant::now();
    let mut gdb = TcpStream::connect(address).await.unwrap();
    let (reply, took) = read_until_closed(&mut gdb, started).await;
    assert_eq!(reply, "");
    assert!(took >= SHORT_GDB_BOUND, "closed after {took:?}");
    nothing_moved(&state, &mut subscription, owner.as_ref());
}

// Refused client without ack closed at refusal bound, not before
// Told who holds, nothing moved
#[tokio::test]
async fn a_refused_client_that_never_acknowledges_is_closed_at_its_bound() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let (state, address, mut subscription) = attach_with_gdb_bounds(DOOR_REACTION, SHORT_GDB_BOUND);
    let owner = state.lock().hub.snapshots()[0].controller.clone();
    let mut gdb = TcpStream::connect(address).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut gdb, b"$?#3f")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let (reply, took) = read_until_closed(&mut gdb, started).await;
    assert!(reply.starts_with("+$E.held by cli (rpc) for "), "{reply}");
    assert!(took >= SHORT_GDB_BOUND, "closed after {took:?}");
    nothing_moved(&state, &mut subscription, owner.as_ref());
}

// Refused client sending ack closed then, long before refusal bound
// Refusal is one packet naming holder, ends in seconds
#[tokio::test]
async fn a_refused_client_that_acknowledges_is_closed_at_once() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let (state, address, mut subscription) = attach_with_gdb_bounds(DOOR_REACTION, DOOR_REACTION);
    let owner = state.lock().hub.snapshots()[0].controller.clone();
    let mut gdb = TcpStream::connect(address).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut gdb, b"$?#3f")
        .await
        .unwrap();
    let mut refusal = Vec::new();
    while !refusal.contains(&b'#') {
        let mut byte = [0u8; 1];
        tokio::time::timeout(
            DOOR_REACTION,
            tokio::io::AsyncReadExt::read_exact(&mut gdb, &mut byte),
        )
        .await
        .expect("no refusal came")
        .unwrap();
        refusal.push(byte[0]);
    }
    let mut checksum = [0u8; 2];
    tokio::io::AsyncReadExt::read_exact(&mut gdb, &mut checksum)
        .await
        .unwrap();
    let refusal = String::from_utf8(refusal).unwrap();
    let body = refusal
        .strip_prefix("+$")
        .and_then(|rest| rest.strip_suffix('#'))
        .unwrap_or_else(|| panic!("not `+` and one packet: {refusal}"));
    assert!(body.starts_with("E.held by cli (rpc) for "), "{body}");
    assert!(body.ends_with(" s"), "{body}");
    let sum = body.bytes().fold(0u8, u8::wrapping_add);
    assert_eq!(
        std::str::from_utf8(&checksum).unwrap(),
        format!("{sum:02x}")
    );
    tokio::io::AsyncWriteExt::write_all(&mut gdb, b"+")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let (rest, took) = read_until_closed(&mut gdb, started).await;
    assert_eq!(rest, "");
    assert!(took < DOOR_REACTION / 2, "closed after {took:?}");
    nothing_moved(&state, &mut subscription, owner.as_ref());
}

// target.resolve reads params only as object (resolver called directly)
// Positional array probe is invalid params though serde would read it
#[test]
fn target_resolve_refuses_its_params_as_an_array() {
    let state = scripted_success_state();
    for params in [json!([SCRIPTED_PROBE]), json!([SCRIPTED_PROBE, "swd"])] {
        let Dispatched::Reply(response) =
            super::target::resolve_request(&state, RpcId::Null, Some(&params))
        else {
            panic!("{params}: the resolver took an array");
        };
        let response = serde_json::to_value(response).unwrap();
        assert_eq!(response["error"]["code"], -32602, "{params}: {response}");
    }
}

// Ports per test, reserved across processes, below system ranges
// GDB tests take theirs below 26000
fn free_ports(count: u16) -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(26_000);
    crate::test_ports::free_ports(&NEXT, 27_000, count)
}

// Fresh empty folder per GDB port table
fn port_table_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("opi-hub-rpc-gdb-ports-{label}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// Hub listing probes with scripted worker behind attach
// GDB port table in dir on count ports from first
fn ported_state(probes: Vec<ProbeRecord>, dir: &Path, first: u16, count: u16) -> RpcState {
    ported_state_with(scripted_worker_config(), probes, dir, first, count)
}

// Ported state over a given worker config
fn ported_state_with(
    config: SupervisorConfig,
    probes: Vec<ProbeRecord>,
    dir: &Path,
    first: u16,
    count: u16,
) -> RpcState {
    RpcState::with_discovery(
        config,
        shipped_catalog(),
        Box::new(ScriptedDiscoverySource::probes(probes)),
    )
    .with_gdb_ports_in(dir, first, count)
}

// Scripted worker probe as discovery lists it with serial
fn scripted_probe(serial: Option<&str>) -> ProbeRecord {
    ProbeRecord {
        serial: serial.map(str::to_owned),
        ..probe_record(SCRIPTED_PROBE, "SCRIPTED")
    }
}

fn gdb_ports_in(dir: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join("gdb-ports.json")).unwrap()).unwrap()
}

// Attach reply door address and fallback flag
fn door_of(attached: &Value) -> (std::net::SocketAddr, bool) {
    let status = &attached["result"]["status"];
    let address = status["gdb_address"]
        .as_str()
        .unwrap_or_else(|| panic!("the attach opened no door: {attached}"))
        .parse()
        .unwrap();
    let fallback = status["gdb_port_fallback"]
        .as_bool()
        .unwrap_or_else(|| panic!("no gdb_port_fallback: {attached}"));
    (address, fallback)
}

// Port table puts door on probe fixed port saved by serial, no fallback
// gdb.info names it, tableless hub uses system port, no fallback
#[tokio::test]
async fn an_attach_opens_the_door_on_the_probes_fixed_port() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let dir = port_table_dir(&format!("fixed-{}", std::process::id()));
    let first = free_ports(2);
    let state = ported_state(vec![scripted_probe(Some("SCRIPTED"))], &dir, first, 2);
    let owner = ConnectionCredential::issue();
    let attached = attach_scripted(&state, &owner);
    let (address, fallback) = door_of(&attached);
    assert_eq!(address, ([127, 0, 0, 1], first).into(), "{attached}");
    assert!(!fallback, "{attached}");
    assert_eq!(gdb_ports_in(&dir), json!({"SCRIPTED": first}));
    let info = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "gdb.info",
        Some(json!({"session_id": attached["result"]["status"]["session_id"]})),
    );
    assert_eq!(
        info["result"]["connection_string"],
        format!("127.0.0.1:{first}"),
        "{info}"
    );
    tokio::time::timeout(DOOR_REACTION, TcpStream::connect(address))
        .await
        .unwrap()
        .unwrap();
    drop(state);
    let without = scripted_success_state();
    let attached = attach_scripted(&without, &ConnectionCredential::issue());
    let (address, fallback) = door_of(&attached);
    assert!(!fallback, "{attached}");
    assert!(address.port() >= 32_768, "{attached}");
    std::fs::remove_dir_all(dir).unwrap();
}

// Child attaches for test above (ports first to first + 4)
// Tag names folders, panics on any wrong reply
fn port_fallback_attaches(tag: &str, first: u16) {
    let held_port = first + 3;
    let attach_on = |probes, label: &str, port, saved: Option<&str>| {
        let dir = port_table_dir(&format!("{label}-{tag}"));
        if let Some(saved) = saved {
            std::fs::write(dir.join("gdb-ports.json"), saved).unwrap();
        }
        let state = ported_state(probes, &dir, port, 1);
        let attached = attach_scripted(&state, &ConnectionCredential::issue());
        (state, door_of(&attached), dir)
    };
    let (_a, (address, fallback), dir) =
        attach_on(vec![scripted_probe(None)], "missing", first, None);
    assert!(fallback && address.port() != first, "{address}");
    assert!(!dir.join("gdb-ports.json").exists());
    let twins = vec![
        scripted_probe(Some("SCRIPTED")),
        probe_record("twin", "SCRIPTED"),
    ];
    let (_b, (address, fallback), dir) = attach_on(twins, "shared", first + 1, None);
    assert!(fallback && address.port() != first + 1, "{address}");
    assert!(!dir.join("gdb-ports.json").exists());
    let other = format!("{{\"OTHER\": {}}}", first + 2);
    let (_c, (address, fallback), dir) = attach_on(
        vec![scripted_probe(Some("SCRIPTED"))],
        "full",
        first + 2,
        Some(&other),
    );
    assert!(fallback && address.port() != first + 2, "{address}");
    assert_eq!(
        std::fs::read_to_string(dir.join("gdb-ports.json")).unwrap(),
        other
    );
    let holder = std::net::TcpListener::bind(("127.0.0.1", held_port)).unwrap();
    let (_d, (address, fallback), dir) = attach_on(
        vec![scripted_probe(Some("SCRIPTED"))],
        "held",
        held_port,
        None,
    );
    assert!(fallback && address.port() != held_port, "{address}");
    assert_eq!(gdb_ports_in(&dir), json!({"SCRIPTED": held_port}));
    drop(holder);
    let (_e, (address, fallback), dir) = attach_on(
        vec![scripted_probe(Some("SCRIPTED"))],
        "malformed",
        first + 4,
        Some("not json"),
    );
    assert!(!fallback, "{address}");
    assert_eq!(address, ([127, 0, 0, 1], first + 4).into());
    assert_eq!(gdb_ports_in(&dir), json!({"SCRIPTED": first + 4}));
}

// Set only in fallback log child process, value tag:first
const PORT_FALLBACK_CHILD: &str = "OPI_HUB_TEST_GDB_PORT_FALLBACK_CHILD";
const PORT_FALLBACK_TEST: &str =
    "rpc::tests::every_port_fallback_is_one_hub_log_line_and_a_flag_in_the_status";

// Each fixed-port miss: door elsewhere, flag set, one log line
// Unparsable table: one start line, attach takes first range port
#[test]
fn every_port_fallback_is_one_hub_log_line_and_a_flag_in_the_status() {
    let child = std::env::var(PORT_FALLBACK_CHILD).ok();
    let (tag, first) = match &child {
        Some(value) => {
            let (tag, first) = value.split_once(':').unwrap();
            (tag.to_owned(), first.parse::<u16>().unwrap())
        }
        None => (std::process::id().to_string(), free_ports(5)),
    };
    let dir =
        |label: &str| std::env::temp_dir().join(format!("opi-hub-rpc-gdb-ports-{label}-{tag}"));
    let held_port = first + 3;
    if child.is_some() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async { port_fallback_attaches(&tag, first) });
        return;
    }
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let value = format!("{tag}:{first}");
    let child = opi_spawn::rerun_test(PORT_FALLBACK_TEST, &[(PORT_FALLBACK_CHILD, value.as_ref())])
        .unwrap();
    let output = opi_spawn::wait_rerun(child, SCRIPTED_WORKER_START * 6)
        .expect("the port fallback child did not finish");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{}{stderr}",
        String::from_utf8_lossy(&output.stdout)
    );
    let fallback_lines: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("gdb: session ") && line.contains(": port fallback: "))
        .collect();
    assert_eq!(fallback_lines.len(), 4, "{stderr}");
    let probe = format!(": probe {SCRIPTED_PROBE}: port fallback: ");
    for reason in [
        "no probe serial".to_owned(),
        "probe serial shared".to_owned(),
        "port range full".to_owned(),
        format!("port {held_port} refused: "),
    ] {
        let named = format!("{probe}{reason}");
        assert_eq!(
            fallback_lines
                .iter()
                .filter(|line| line.contains(&named))
                .count(),
            1,
            "{reason}: {stderr}"
        );
    }
    let malformed = format!(
        "gdb: port table {}: malformed, starting empty: ",
        dir("malformed").join("gdb-ports.json").display()
    );
    assert_eq!(
        stderr
            .lines()
            .filter(|line| line.starts_with(&malformed))
            .count(),
        1,
        "{stderr}"
    );
    for label in ["missing", "shared", "full", "held", "malformed"] {
        std::fs::remove_dir_all(dir(label)).unwrap();
    }
}

// Internal failure writes held session-log lines before exit action
// 20,000 queued lines outlast the panic path, so the wait is needed
#[test]
fn an_internal_failure_writes_the_queued_session_lines_before_the_exit_action() {
    const QUEUED: usize = 20_000;
    let dir = std::env::temp_dir().join(format!("opi-hub-exit-drain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let log: &'static crate::lifecycle::HubLog =
        Box::leak(Box::new(crate::lifecycle::HubLog::open(&dir).unwrap()));
    let sessions = dir.join("sessions");
    let written_at_exit = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&written_at_exit);
    let folder = sessions.clone();
    // main.rs order (writer reaches exit handler set after it)
    let state = rpc_state(shipped_catalog())
        .with_hub_log(log)
        .on_internal_failure(move |_, _| {
            *seen.lock().unwrap() = Some(session_file_lines(&folder));
        });
    let writer = Arc::clone(state.session_logs.as_ref().unwrap());
    let session = opi_protocol::SessionId::from_be_bytes(0xe1_u128.to_be_bytes());
    for n in 0..QUEUED {
        let seq = u64::try_from(n).unwrap() + 1;
        let line = format!("{{\"n\":{n},\"pad\":\"{}\"}}", "x".repeat(80));
        writer.line(session, seq, 2_000_000_000_000, line, LineKind::Other, true);
    }
    let held = state.clone();
    assert!(
        std::thread::spawn(move || held.panic_under_lock())
            .join()
            .is_err()
    );
    // Plus the segment header line
    assert_eq!(*written_at_exit.lock().unwrap(), Some(QUEUED + 1));
    writer.drain();
    let _ = std::fs::remove_dir_all(dir);
}

// Internal failure flushes a held action log before the exit action
#[test]
fn an_internal_failure_flushes_the_action_log_before_the_exit_action() {
    let (dir, folder, settings, gate) = held_action_log();
    let file = log_file(&dir);
    let written_at_exit = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&written_at_exit);
    let state = rpc_state(shipped_catalog())
        .with_action_log_settings(folder, settings)
        .on_internal_failure(move |_, _| {
            *seen.lock().unwrap() = Some(std::fs::read_to_string(&file).unwrap_or_default());
        });
    state.actions().send(ActionLine::call(
        Event::ControlAcquire,
        Outcome::Done,
        Method::SessionAcquireControl,
    ));
    let opener = open_later(&gate);
    let held = state.clone();
    assert!(
        std::thread::spawn(move || held.panic_under_lock())
            .join()
            .is_err()
    );
    opener.join().unwrap();
    let written = written_at_exit.lock().unwrap().clone().unwrap();
    assert_eq!(written.lines().count(), 1, "{written}");
    assert!(written.contains("control_acquire"), "{written}");
}

// Loaded host slack on SESSION_LOG_EXIT_WAIT
const EXIT_WAIT_SLACK: Duration = Duration::from_secs(2);

fn session_file_lines(folder: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return 0;
    };
    entries
        .map(|entry| {
            std::fs::read_to_string(entry.unwrap().path())
                .unwrap()
                .lines()
                .count()
        })
        .sum()
}

#[test]
fn an_internal_failure_with_a_held_writer_runs_the_exit_action_within_the_bound_and_leaves_the_lines()
 {
    // Exit waits at most SESSION_LOG_EXIT_WAIT for held writer
    // Held lines not written by then
    const QUEUED: usize = 100;
    let dir = std::env::temp_dir().join(format!("opi-hub-exit-held-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let log: &'static crate::lifecycle::HubLog =
        Box::leak(Box::new(crate::lifecycle::HubLog::open(&dir).unwrap()));
    let sessions = dir.join("sessions");
    let at_exit = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&at_exit);
    let folder = sessions.clone();
    let state = rpc_state(shipped_catalog())
        .on_internal_failure(move |_, _| {
            *seen.lock().unwrap() = Some((std::time::Instant::now(), session_file_lines(&folder)));
        })
        .with_hub_log(log);
    let writer = Arc::clone(state.session_logs.as_ref().unwrap());
    let session = opi_protocol::SessionId::from_be_bytes(0xe2_u128.to_be_bytes());
    let held_files = writer.hold_files();
    for n in 0..QUEUED {
        let seq = u64::try_from(n).unwrap() + 1;
        let line = format!("{{\"n\":{n}}}");
        writer.line(session, seq, 2_000_000_000_000, line, LineKind::Other, true);
    }
    let held = state.clone();
    let failed_at = std::time::Instant::now();
    assert!(
        std::thread::spawn(move || held.panic_under_lock())
            .join()
            .is_err()
    );
    let (exit_at, lines) = at_exit.lock().unwrap().take().expect("exit action ran");
    let waited = exit_at.duration_since(failed_at);
    assert!(
        waited <= crate::lifecycle::SESSION_LOG_EXIT_WAIT + EXIT_WAIT_SLACK,
        "the exit action waited {waited:?}"
    );
    assert_eq!(lines, 0);
    drop(held_files);
    writer.drain();
    // Plus the segment header line
    assert_eq!(session_file_lines(&sessions), QUEUED + 1);
    let _ = std::fs::remove_dir_all(dir);
}

// Attach max wait for scripted worker (held writer must not add to it)
const HELD_SINK_WAIT: Duration = Duration::from_secs(2 * SCRIPTED_WORKER_START.as_secs());

#[test]
fn a_held_session_file_writer_never_holds_up_an_attach_or_a_detach() {
    // Attach, detach and close events reach held session file writer
    // Via sink, both calls still answer
    let dir = std::env::temp_dir().join(format!("opi-hub-held-sink-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let log: &'static crate::lifecycle::HubLog =
        Box::leak(Box::new(crate::lifecycle::HubLog::open(&dir).unwrap()));
    let state = scripted_success_state().with_hub_log(log);
    let writer = Arc::clone(state.session_logs.as_ref().unwrap());
    let held_files = writer.hold_files();
    let (done, answered) = std::sync::mpsc::channel();
    let hub = state.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let replies = runtime.block_on(async {
            let owner = ConnectionCredential::issue();
            let attached = attach_scripted(&hub, &owner);
            let session = attached["result"]["status"]["session_id"].clone();
            let detached = call_as(
                &hub,
                &owner,
                &mut Negotiation::Accepted,
                "session.detach",
                Some(json!({"session_id": session, "client_id": "cli"})),
            );
            (attached, detached)
        });
        let _ = done.send(replies);
    });
    let (attached, detached) = answered
        .recv_timeout(HELD_SINK_WAIT)
        .expect("the attach or the detach waited on the held writer");
    assert!(attached.get("result").is_some(), "{attached}");
    assert!(detached.get("result").is_some(), "{detached}");
    assert_eq!(session_file_lines(&dir.join("sessions")), 0);
    drop(held_files);
    writer.drain();
    assert!(session_file_lines(&dir.join("sessions")) > 0);
    let _ = std::fs::remove_dir_all(dir);
}

// File hold after stop starts (non-waiting stop path would return first)
const STOP_HOLD: Duration = Duration::from_millis(200);

// Every line of every file under folder as JSON
fn session_file_json(folder: &Path) -> Vec<Value> {
    let mut lines = Vec::new();
    for entry in std::fs::read_dir(folder).unwrap() {
        for line in std::fs::read_to_string(entry.unwrap().path())
            .unwrap()
            .lines()
        {
            lines.push(serde_json::from_str(line).unwrap());
        }
    }
    lines
}

// Stop commit line held at the writer, the drain waits for it
#[test]
fn the_stop_path_drains_a_held_action_log_before_it_returns() {
    let (dir, folder, settings, gate) = held_action_log();
    let state = rpc_state(shipped_catalog()).with_action_log_settings(folder, settings);
    assert!(super::hub::decide_as_signal(&state).is_empty());
    let opener = open_later(&gate);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(state.drain_session_logs());
    let lines = lines_of(&log_file(&dir));
    opener.join().unwrap();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["event"], "hub_stop");
    assert_eq!(lines[0]["authority"], "signal");
}

// Both writers held, the drain ends inside one wait and counts the lost
#[test]
fn a_stop_drain_with_the_writer_held_ends_inside_one_exit_wait_and_counts_the_lost_lines() {
    const WAIT: Duration = Duration::from_millis(500);
    const SLACK: Duration = Duration::from_millis(250);
    let (dir, folder, settings, gate) = held_action_log();
    let actions = ActionLog::start_with(folder, settings);
    for _ in 0..3 {
        actions.send(ActionLine::call(
            Event::ControlAcquire,
            Outcome::Done,
            Method::SessionAcquireControl,
        ));
    }
    let log: &'static crate::lifecycle::HubLog = Box::leak(Box::new(
        crate::lifecycle::HubLog::open(&dir.path().join("logs")).unwrap(),
    ));
    let state = rpc_state(shipped_catalog()).with_hub_log(log);
    let writer = Arc::clone(state.session_logs.as_ref().unwrap());
    let held = writer.hold_files();
    let session = opi_protocol::SessionId::from_be_bytes(0xe4_u128.to_be_bytes());
    writer.line(
        session,
        1,
        2_000_000_000_000,
        "{}".to_owned(),
        LineKind::Other,
        true,
    );
    let started = std::time::Instant::now();
    let (session_flush, actions_flush) =
        super::hub::flush_logs_before_exit(Some(&writer), &actions, WAIT);
    let took = started.elapsed();
    drop(held);
    gate.open();
    assert!(took < WAIT + SLACK, "{took:?}");
    assert!(!session_flush.unwrap().ended);
    assert_eq!((actions_flush.ended, actions_flush.left), (false, 3));
    assert_eq!(actions.doctor_view().unwrap().1, 3);
}

#[test]
fn the_stop_path_writes_every_line_a_held_writer_queued_and_its_folds_before_it_returns() {
    // Release hold from another thread after stop starts
    const QUEUED: usize = 100;
    let dir = std::env::temp_dir().join(format!("opi-hub-stop-drain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let log: &'static crate::lifecycle::HubLog =
        Box::leak(Box::new(crate::lifecycle::HubLog::open(&dir).unwrap()));
    let state = rpc_state(shipped_catalog()).with_hub_log(log);
    let writer = Arc::clone(state.session_logs.as_ref().unwrap());
    let session = opi_protocol::SessionId::from_be_bytes(0xe3_u128.to_be_bytes());
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let holder = Arc::clone(&writer);
    let hold = std::thread::spawn(move || {
        let held = holder.hold_files();
        held_tx.send(()).unwrap();
        stop_rx.recv().unwrap();
        std::thread::sleep(STOP_HOLD);
        drop(held);
    });
    held_rx.recv().unwrap();
    for n in 0..QUEUED {
        let seq = u64::try_from(n).unwrap() + 1;
        let line = format!("{{\"n\":{n}}}");
        writer.line(session, seq, 2_000_000_000_000, line, LineKind::Other, true);
    }
    // Two reads of one value (second folds, only stop ends it)
    for (operation_id, seq) in [(1, 101), (2, 103)] {
        let issued = LineKind::ReadIssued {
            operation_id,
            address: 0x2000_0000,
            length: 4,
            access_width: None,
            origin: json!({"client_id": null, "connection_id": 3, "kind": "gdb"}),
        };
        let result = LineKind::ReadResult {
            operation_id,
            data: Some(vec![1, 2, 3, 4]),
            duration_ms: Some(1),
        };
        let at = 2_000_000_000_000 + seq;
        writer.line(
            session,
            seq,
            at,
            json!({"issued": seq}).to_string(),
            issued,
            true,
        );
        writer.line(
            session,
            seq + 1,
            at + 1,
            json!({"result": seq}).to_string(),
            result,
            true,
        );
    }
    stop_tx.send(()).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(state.drain_session_logs());
    let lines = session_file_json(&dir.join("sessions"));
    let methods: Vec<&str> = lines
        .iter()
        .filter_map(|line| line["method"].as_str())
        .collect();
    assert_eq!(lines.len(), 1 + QUEUED + 2, "{methods:?}");
    assert_eq!(methods, ["log.segment", "log.read", "log.read_repeated"]);
    assert_eq!(lines[QUEUED + 2]["params"]["count"], 1);
    hold.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

// Stop slack over the stop bound (test scheduling, 1 s)
const STOP_TEST_SLACK: Duration = Duration::from_secs(1);

// Stop with a writer held past the drain cap waits the cap only
// Logs the lines it lost and one stop line with each stage time
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stop_with_a_writer_held_past_the_drain_cap_ends_inside_the_stop_bound_and_logs_the_lost_lines()
 {
    // Count no other test queues (names the lost line of this test)
    const QUEUED: usize = 137;
    let hub_log = installed_hub_log();
    let dir = std::env::temp_dir().join(format!("opi-hub-stop-cap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let log: &'static crate::lifecycle::HubLog =
        Box::leak(Box::new(crate::lifecycle::HubLog::open(&dir).unwrap()));
    let state = rpc_state(shipped_catalog()).with_hub_log(log);
    let writer = Arc::clone(state.session_logs.as_ref().unwrap());
    let session = opi_protocol::SessionId::from_be_bytes(0xe4_u128.to_be_bytes());
    let bound = opi_protocol::HubBounds::FROZEN.stop_bound();
    // Holder ends on release by the test or past a stop that waits it
    let hold_limit = bound + STOP_TEST_SLACK + crate::lifecycle::SESSION_LOG_EXIT_WAIT;
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = Arc::clone(&writer);
    let hold = std::thread::spawn(move || {
        let held = holder.hold_files();
        held_tx.send(()).unwrap();
        let _ = release_rx.recv_timeout(hold_limit);
        drop(held);
    });
    held_rx.recv().unwrap();
    for n in 0..QUEUED {
        let seq = u64::try_from(n).unwrap() + 1;
        let line = format!("{{\"n\":{n}}}");
        writer.line(session, seq, 2_000_000_000_000, line, LineKind::Other, true);
    }
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let stop_line = Arc::new(OnceLock::new());
    let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state)
        .unwrap()
        .stop_line(Arc::clone(&stop_line))
        .spawn()
        .await
        .unwrap();
    let logged_before = std::fs::read_to_string(hub_log).unwrap().len();
    let started = std::time::Instant::now();
    task.shutdown().await;
    let took = started.elapsed();
    let logged = std::fs::read_to_string(hub_log).unwrap();
    release_tx.send(()).unwrap();
    hold.join().unwrap();
    assert!(
        took >= crate::lifecycle::SESSION_LOG_EXIT_WAIT,
        "the stop did not wait for the writer: {took:?}"
    );
    assert!(took <= bound + STOP_TEST_SLACK, "{took:?} over {bound:?}");
    let lost = format!("stop: {QUEUED} session-file lines not written within 5 s; they are lost");
    assert_eq!(
        logged.lines().filter(|line| line.ends_with(&lost)).count(),
        1,
        "{logged}"
    );
    let stages = [
        "decision",
        "flash wait",
        "abort",
        "workers",
        "commands",
        "sessions",
        "poller",
        "replies",
        "notice",
        "server",
        "drain",
    ];
    let line = own_stop_line(&stop_line, &logged[logged_before..]);
    let drained = {
        line.contains("stop: decision ")
            && stages
                .iter()
                .all(|stage| line.contains(&format!("{stage} ")) && line.contains(" ms"))
            && line.contains(" ms (aborted ")
            && line.find("notice ") < line.find("server ")
            && line
                .rsplit("drain ")
                .next()
                .and_then(|ms| ms.strip_suffix(" ms"))
                .and_then(|ms| ms.parse::<u128>().ok())
                .is_some_and(|ms| ms >= crate::lifecycle::SESSION_LOG_EXIT_WAIT.as_millis())
    };
    assert!(
        drained,
        "no stop line with every stage and the capped drain: {line}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

// Methods after which session files read every address in full again
const RESETTING_METHODS: [Method; 10] = [
    Method::DebugWriteMemory,
    Method::DebugWriteRegister,
    Method::FlashProgram,
    Method::FlashVerify,
    Method::FlashErase,
    Method::DebugReset,
    Method::DebugResetHalt,
    Method::DebugRun,
    Method::DebugStep,
    Method::RttWrite,
];

fn logged_event(kind: crate::sessions::SessionEventKind) -> crate::sessions::SessionEvent {
    crate::sessions::SessionEvent {
        session_id: opi_protocol::SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        event_seq: 7,
        worker_generation: 1,
        kind,
        time_ms: 2_000_000_000_000,
        target_epoch: 1,
    }
}

fn gdb_client() -> crate::ClientRef {
    crate::ClientRef {
        connection_id: 3,
        client_id: None,
        kind: opi_protocol::OwnerKind::Gdb,
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one table of every method and session event, so a new one shows up beside the rest"
)]
fn line_kind_sorts_every_method_and_event_for_the_session_files() {
    use crate::sessions::SessionEventKind as Kind;
    let read = opi_protocol::OperationSummary {
        address: Some(0x2000_0000),
        length: Some(4),
        ..Default::default()
    };
    let answer = opi_protocol::OperationSummary {
        data: Some(vec![1, 2, 3, 4]),
        ..Default::default()
    };
    let issued_as = |method: Method, summary: Option<opi_protocol::OperationSummary>| {
        hub::line_kind(&logged_event(Kind::OperationIssued {
            operation_id: 9,
            kind: method,
            origin: Some(gdb_client()),
            summary,
        }))
    };
    let result_as = |method: Method, refusal, summary| {
        hub::line_kind(&logged_event(Kind::OperationResult {
            operation_id: 9,
            kind: method,
            origin: Some(gdb_client()),
            refusal,
            error: None,
            summary,
            duration_ms: Some(2),
        }))
    };
    for method in Method::ALL {
        let issued = issued_as(method, Some(read.clone()));
        let result = result_as(method, None, Some(answer.clone()));
        if method == Method::DebugReadMemory {
            let LineKind::ReadIssued {
                operation_id: 9,
                address: 0x2000_0000,
                length: 4,
                access_width: None,
                origin,
            } = &issued
            else {
                panic!("{issued:?}");
            };
            assert_eq!(
                *origin,
                json!({"client_id": null, "connection_id": 3, "kind": "gdb"})
            );
            assert!(
                matches!(&result, LineKind::ReadResult { operation_id: 9, data: Some(data),
                    duration_ms: Some(2) } if data == &[1, 2, 3, 4]),
                "{result:?}"
            );
        } else if RESETTING_METHODS.contains(&method) {
            assert!(matches!(issued, LineKind::Resets), "{method:?}: {issued:?}");
            assert!(matches!(result, LineKind::Other), "{method:?}: {result:?}");
        } else {
            assert!(matches!(issued, LineKind::Other), "{method:?}: {issued:?}");
            assert!(matches!(result, LineKind::Other), "{method:?}: {result:?}");
        }
    }

    let read_method = Method::DebugReadMemory;
    let no_pair = issued_as(read_method, None);
    assert!(matches!(no_pair, LineKind::Other), "{no_pair:?}");
    let long = result_as(read_method, None, None);
    assert!(
        matches!(
            long,
            LineKind::ReadResult {
                operation_id: 9,
                data: None,
                duration_ms: Some(2)
            }
        ),
        "{long:?}"
    );
    let refused = result_as(read_method, Some(crate::WorkerError::Timeout), None);
    assert!(matches!(refused, LineKind::Other), "{refused:?}");
    let cancelled = hub::line_kind(&logged_event(Kind::OperationCancelled {
        operation_id: 9,
        kind: read_method,
        origin: Some(gdb_client()),
        duration_ms: None,
        stop: None,
    }));
    assert!(matches!(cancelled, LineKind::Other), "{cancelled:?}");
    let not_holder = hub::line_kind(&logged_event(Kind::OperationRefused {
        kind: read_method,
        origin: Some(gdb_client()),
        holder: None,
    }));
    assert!(matches!(not_holder, LineKind::Other), "{not_holder:?}");
    let recovery = hub::line_kind(&logged_event(Kind::Recovery {
        cause: crate::HubLoss::TargetLost,
    }));
    assert!(matches!(recovery, LineKind::Resets), "{recovery:?}");

    let target = opi_protocol::TargetIdentity {
        probe_rs_target: "STM32F072RB".into(),
        transport: opi_protocol::TargetTransport::Swd.into(),
        provenance: opi_protocol::TargetProvenance::Builtin,
        identity_confidence: Some(opi_protocol::IdentityConfidence::Resolved),
        identity_warning: None,
    };
    let status = crate::SessionSnapshot {
        session_id: opi_protocol::SessionId::from_be_bytes(0xa1_u128.to_be_bytes()),
        attach_operation_id: 1,
        detached_reason: None,
        facts: None,
        probe_selector: "usb:0483:374b:SER:-".into(),
        probe_kind: opi_protocol::ProbeKind::CmsisDap,
        target: Some(target.clone()),
        controller: None,
        observers: vec![],
        state: crate::SessionState::Connected,
        execution: crate::CoreExecution::Running,
        breakpoints: vec![],
        watchpoint_address: None,
        worker_generation: 1,
        event_seq: 0,
        gdb_address: None,
        gdb_port_fallback: false,
        gdb_door_withheld: None,
        flash_uncertain_since_ms: None,
        target_epoch: 1,
    }
    .status();
    let fed = session_status(&status);
    let state = hub::line_kind(&logged_event(Kind::StateChanged {
        status: Box::new(status),
    }));
    let LineKind::State {
        target: Some(seen_target),
        probe: Some(seen_probe),
    } = &state
    else {
        panic!("{state:?}");
    };
    assert_eq!(**seen_target, target);
    assert_eq!(serde_json::to_value(&**seen_probe).unwrap(), fed["probe"]);
}

// Session file read line takes only a known access width
#[test]
fn line_kind_takes_only_a_known_access_width_from_the_summary() {
    use crate::sessions::SessionEventKind as Kind;
    let issued_at = |access_width| {
        hub::line_kind(&logged_event(Kind::OperationIssued {
            operation_id: 9,
            kind: Method::DebugReadMemory,
            origin: Some(gdb_client()),
            summary: Some(opi_protocol::OperationSummary {
                address: Some(0x2000_0000),
                length: Some(4),
                access_width: Some(access_width),
                ..Default::default()
            }),
        }))
    };
    for (width, expected) in [
        (
            opi_protocol::Lenient::Known(opi_protocol::AccessWidth::Bits16),
            Some(opi_protocol::AccessWidth::Bits16),
        ),
        (opi_protocol::Lenient::Unknown(64), None),
    ] {
        let line = issued_at(width);
        assert!(
            matches!(&line, LineKind::ReadIssued { access_width, .. } if *access_width == expected),
            "{line:?}"
        );
    }
}

// opi-hub log file name in its log dir
const HUB_LOG_FILE: &str = "hub.log";
// Test wait bound for one client exchange (only reached on failure)
const ACCEPT_TEST_BOUND: Duration = Duration::from_secs(10);

// opi-hub log of this test binary (installed once, rows read it back)
fn installed_hub_log() -> &'static Path {
    static FILE: OnceLock<PathBuf> = OnceLock::new();
    FILE.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("opi-hub-accept-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::install_hub_log(crate::HubLog::open(&dir).unwrap());
        dir.join(HUB_LOG_FILE)
    })
}

// Stop line the hub stored, also a whole line of the logged text
// Each log line starts with its time in ms and a space
fn own_stop_line<'a>(slot: &'a OnceLock<String>, logged: &str) -> &'a str {
    let stored = slot.get().expect("no stop line stored");
    assert!(
        logged
            .lines()
            .any(|line| line.split_once(' ').is_some_and(|(_, rest)| rest == stored)),
        "stored stop line not in the opi-hub log: {stored}\n{logged}"
    );
    stored
}

// New client negotiates and asks status (the hub accepted it)
async fn status_of_new_client(task: &HubServerTask) -> Value {
    let mut client = dial_task(task).await.unwrap();
    let negotiated = reply_to(
        &mut client,
        1,
        "hub.negotiate",
        Some(json!({"client_api_version": RPC_API_VERSION})),
    )
    .await;
    assert_eq!(negotiated["result"]["accepted"], true, "{negotiated}");
    reply_to(&mut client, 2, "hub.status", None).await
}

// Loopback opi-hub on a static catalog with no Origin allowed
async fn static_catalog_hub() -> HubServerTask {
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    HubServer::for_test(
        endpoint.unwrap(),
        OriginPolicy::new([]),
        rpc_state(Arc::new(StaticTargetCatalog::default())),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap()
}

// Call helper skips the reply to an earlier id and returns its own
// Answered in order, so the id 2 params refusal comes first
#[tokio::test]
async fn reply_to_skips_an_earlier_reply_and_returns_its_own() {
    let task = static_catalog_hub().await;
    let mut client = negotiated_client(&task).await;
    send_request(&mut client, 2, "hub.status", json!({})).await;
    let status = reply_to(&mut client, 3, "hub.status", None).await;
    assert_eq!(status["id"], 3, "{status}");
    assert!(status["result"].is_object(), "{status}");
    task.shutdown().await;
}

// Accept error of each kind is logged and the next client is served
// Connection error retries at once, any other after the pause
#[tokio::test]
async fn a_failed_accept_is_logged_and_the_hub_serves_the_next_client() {
    let log = installed_hub_log();
    for (kind, retry) in [
        (std::io::ErrorKind::ConnectionRefused, "retrying"),
        (std::io::ErrorKind::ConnectionAborted, "retrying"),
        (std::io::ErrorKind::ConnectionReset, "retrying"),
        (std::io::ErrorKind::Interrupted, "retrying"),
        (std::io::ErrorKind::Other, "retrying after the pause"),
    ] {
        let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
        let task = HubServer::for_test(
            endpoint.unwrap(),
            OriginPolicy::new([]),
            rpc_state(Arc::new(StaticTargetCatalog::default())),
        )
        .unwrap()
        .accept_fault(kind)
        .spawn()
        .await
        .unwrap();
        let status = tokio::time::timeout(ACCEPT_TEST_BOUND, status_of_new_client(&task))
            .await
            .unwrap_or_else(|_| panic!("{kind:?}: no status within ACCEPT_TEST_BOUND"));
        assert_eq!(
            status["result"]["api_version"], RPC_API_VERSION,
            "{kind:?}: {status}"
        );
        let logged = std::fs::read_to_string(log).unwrap();
        let failed = format!("opi-hub: accept failed ({kind:?}): ");
        let lines: Vec<_> = logged
            .lines()
            .filter(|line| line.contains(&failed))
            .collect();
        assert_eq!(lines.len(), 1, "{kind:?}: {logged}");
        assert!(lines[0].ends_with(&format!("; {retry}")), "{}", lines[0]);
        task.shutdown().await;
    }
}

// Non-loopback peer dropped unserved, the next is served
#[tokio::test]
async fn a_connection_from_a_non_loopback_peer_is_dropped_unserved_and_the_next_is_served() {
    // TEST-NET-1 documentation address (never loopback)
    let outside = SocketAddr::from(([192, 0, 2, 1], 40000));
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let task = HubServer::for_test(
        endpoint.unwrap(),
        OriginPolicy::new([]),
        rpc_state(Arc::new(StaticTargetCatalog::default())),
    )
    .unwrap()
    .accept_peer(outside)
    .spawn()
    .await
    .unwrap();
    let handshake = tokio::time::timeout(ACCEPT_TEST_BOUND, dial_task(&task))
        .await
        .expect("no end within the bound");
    match handshake {
        Ok(_) => panic!("the non-loopback peer was served"),
        // An HTTP refusal is an answer, not a drop
        Err(error) => assert!(
            !matches!(
                error.downcast_ref(),
                Some(tokio_tungstenite::tungstenite::Error::Http(_))
            ),
            "the non-loopback peer got an HTTP refusal: {error:?}"
        ),
    }
    let status = tokio::time::timeout(ACCEPT_TEST_BOUND, status_of_new_client(&task))
        .await
        .expect("no status within ACCEPT_TEST_BOUND");
    assert_eq!(status["result"]["api_version"], RPC_API_VERSION, "{status}");
    task.shutdown().await;
}

// Staged image already gone at drop: failed delete logged with its path
#[test]
fn a_staged_image_whose_file_is_already_gone_logs_the_failed_delete_with_its_path() {
    let log = installed_hub_log();
    let dir = tempfile::tempdir().unwrap();
    let staged =
        super::flash::stage(dir.path(), super::flash::ImageSource::Base64("AAEC".into())).unwrap();
    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let path = &entries[0];
    std::fs::remove_file(path).unwrap();
    drop(staged);
    let logged = std::fs::read_to_string(log).unwrap();
    let shown = format!("{path:?}");
    let lines: Vec<_> = logged
        .lines()
        .filter(|line| line.contains("image file not deleted") && line.contains(&shown))
        .collect();
    assert_eq!(lines.len(), 1, "{shown}\n{logged}");
}

// Upload file already gone at drop: failed delete logged with its path
#[test]
fn an_upload_whose_file_is_already_gone_logs_the_failed_delete_with_its_path() {
    let log = installed_hub_log();
    let dir = tempfile::tempdir().unwrap();
    let uploads = upload::Uploads::default();
    let connection = ConnectionCredential::issue().connection_id();
    let Ok(id) = uploads.create(dir.path(), connection) else {
        panic!("no upload made");
    };
    let Ok(upload) = uploads.get(connection, id) else {
        panic!("the upload is gone");
    };
    let (path, _) = upload.snapshot();
    drop(upload);
    std::fs::remove_file(&path).unwrap();
    assert!(uploads.discard(connection, id).is_ok());
    let logged = std::fs::read_to_string(log).unwrap();
    let shown = format!("{path:?}");
    let lines: Vec<_> = logged
        .lines()
        .filter(|line| line.contains("upload file not deleted") && line.contains(&shown))
        .collect();
    assert_eq!(lines.len(), 1, "{shown}\n{logged}");
}

// Positional vtref params refused before any voltage read
#[test]
fn probe_vtref_with_positional_params_is_refused_and_starts_no_read() {
    let source = voltage_source(&["jlink"], Ok(Some(3300)));
    let state = discovering_state(shipped_catalog(), source.clone());
    let refused = call(
        &state,
        &mut Negotiation::Accepted,
        "probe.vtref",
        Some(json!(["v"])),
    );
    assert_eq!(refused["error"]["code"], -32602, "{refused}");
    assert!(refused.get("result").is_none(), "{refused}");
    assert_eq!(source.voltage_calls(), 0);
    // Handler refuses too (dispatch refuses arrays before it)
    let positional = json!(["v"]);
    let handled = probe::probe_vtref(&state, RpcId::Number(2), Some(&positional));
    assert!(handled.result.is_none(), "{handled:?}");
    assert_eq!(
        handled.error.as_ref().map(|error| error.code),
        Some(-32602),
        "{handled:?}"
    );
    assert_eq!(source.voltage_calls(), 0);
    let unknown = call(
        &state,
        &mut Negotiation::Accepted,
        "probe.vtref",
        Some(json!({"probe": "nobody"})),
    );
    assert_eq!(unknown["error"]["code"], -32010, "{unknown}");
    assert_eq!(source.voltage_calls(), 0);
    let read = call(
        &state,
        &mut Negotiation::Accepted,
        "probe.vtref",
        Some(json!({"probe": "v"})),
    );
    assert_eq!(read["result"]["target_voltage_mv"], 3300, "{read}");
    assert_eq!(source.voltage_calls(), 1);
}

// Scripted workers in the rtt scenario (up channel 0 terminal, 1 echo)
fn rtt_config(extra: &[&str]) -> SupervisorConfig {
    let mut args = vec!["rtt"];
    args.extend_from_slice(extra);
    SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &args),
        ..scripted_worker_config()
    }
}

fn rtt_state() -> RpcState {
    RpcState::with_supervisor(rtt_config(&[]), shipped_catalog())
}

// Dispatch as a connection would (Reply or the wait it runs)
async fn rtt_request(
    state: &RpcState,
    who: &ConnectionCredential,
    method: &str,
    params: Value,
) -> Value {
    let response = match session::run_inline(dispatched(state, who, method, &params)) {
        Ok(response) => response,
        Err(wait) => wait.run().await,
    };
    serde_json::to_value(response).unwrap()
}

// Refused at dispatch with -32602 (no worker job, no wait)
fn refused_at_once(state: &RpcState, who: &ConnectionCredential, method: &str, params: &Value) {
    let response = answered_at_once(state, who, method, params);
    assert_eq!(
        response["error"]["code"], -32602,
        "{method} {params}: {response}"
    );
}

fn subscribe_rtt(state: &RpcState, who: &ConnectionCredential, session: &str, channel: u32) {
    let reply = call_as(
        state,
        who,
        &mut Negotiation::Accepted,
        "rtt.subscribe",
        Some(json!({"session_id": session, "channel": channel})),
    );
    assert_eq!(reply["result"]["channel"], channel, "{reply}");
}

// Ring of a subscribed channel (bytes a drain would add go here)
fn rtt_feed_of(
    state: &RpcState,
    who: &ConnectionCredential,
    session: crate::SessionId,
    channel: u32,
) -> Arc<crate::sessions::RttFeed> {
    state
        .lock()
        .hub
        .rtt_feed(session, who.connection_id(), channel)
        .unwrap()
        .0
}

async fn read_rtt_at(state: &RpcState, who: &ConnectionCredential, params: Value) -> Value {
    let reply = rtt_request(state, who, "rtt.read", params.clone()).await;
    assert!(reply["result"].is_object(), "{params}: {reply}");
    reply["result"].clone()
}

// Read bounds and cross-member checks answer -32602 at dispatch
// No worker job runs, no wait starts
#[tokio::test]
async fn rtt_bounds_are_refused_at_dispatch_before_any_worker_call() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let session = attached_session_id(&state, &owner).to_string();
    subscribe_rtt(&state, &owner, &session, 0);
    let read = |members: Value| {
        with_members(
            json!({"session_id": session, "channel": 0, "from": 0, "max_bytes": 8}),
            &members,
        )
    };
    for members in [
        json!({"max_bytes": 0}),
        json!({"max_bytes": 65_537}),
        json!({"wait_ms": 10_001}),
        json!({"idle_ms": 0}),
        json!({"wait_ms": 10, "idle_ms": 11}),
        json!({"idle_ms": 1}),
        json!({"from": 1}),
        json!({"from": "newest"}),
        json!({"channel": -1}),
    ] {
        refused_at_once(&state, &owner, "rtt.read", &read(members));
    }
    let start = 0x2000_0000_u64;
    for block in [
        json!({"start": start, "end": start}),
        json!({"start": start, "end": start + 0x100_0001}),
        json!({"address": start, "start": start, "end": start + 4}),
    ] {
        refused_at_once(
            &state,
            &owner,
            "rtt.subscribe",
            &json!({"session_id": session, "control_block": block}),
        );
    }
    // Other block than the session has (first subscriber scanned RAM)
    let other = rtt_request(
        &state,
        &ConnectionCredential::issue(),
        "rtt.subscribe",
        json!({"session_id": session, "control_block": {"address": start}}),
    )
    .await;
    assert_eq!(other["error"]["code"], -32602, "{other}");
    refused_at_once(
        &state,
        &owner,
        "rtt.unsubscribe",
        &json!({"session_id": session, "channel": -1}),
    );
}

// Over RPC an exact block equal to the one the session's RAM scan found
// joins; another block answers -32602 naming the session's scan and block
#[tokio::test(flavor = "multi_thread")]
async fn rtt_subscribe_at_the_found_block_joins_and_another_block_is_refused_naming_it() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let session = attached_session_id(&state, &owner).to_string();
    subscribe_rtt(&state, &owner, &session, 0);
    // The scripted worker's RAM scan finds its block here
    let found = 0x2000_0400_u64;
    let joined = rtt_request(
        &state,
        &ConnectionCredential::issue(),
        "rtt.subscribe",
        json!({"session_id": session, "channel": 0, "control_block": {"address": found}}),
    )
    .await;
    assert_eq!(joined["result"]["channel"], 0, "{joined}");
    let other = rtt_request(
        &state,
        &ConnectionCredential::issue(),
        "rtt.subscribe",
        json!({"session_id": session, "channel": 0, "control_block": {"address": 0x2000_0000_u64}}),
    )
    .await;
    assert_eq!(other["error"]["code"], -32602, "{other}");
    assert_eq!(
        other["error"]["message"],
        "control_block exact 0x20000000 differs from the RTT block of this session: \
         RAM scan, found at 0x20000400",
        "{other}"
    );
    assert_eq!(other["error"]["data"]["code"], "invalid_params", "{other}");
    assert_eq!(other["error"]["data"]["action"], "fix_request", "{other}");
}

// Each stopped value only in its case, wait 0 answers at once
// A window never spans an epoch start or a gap
#[tokio::test(flavor = "multi_thread")]
async fn rtt_read_stops_for_bytes_epoch_idle_or_timeout_only_in_its_case() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let id = attached_session_id(&state, &owner);
    let session = id.to_string();
    subscribe_rtt(&state, &owner, &session, 1);
    let feed = rtt_feed_of(&state, &owner, id, 1);
    let read = |from: Value, max: u32, wait: u32, idle: Option<u32>| {
        let mut params = json!({"session_id": session, "channel": 1, "from": from,
            "max_bytes": max, "wait_ms": wait});
        if let Some(idle) = idle {
            params["idle_ms"] = idle.into();
        }
        params
    };
    // Nothing yet: wait 0 answers at once, a wait answers at its end
    let started = std::time::Instant::now();
    let empty = read_rtt_at(&state, &owner, read("latest".into(), 8, 0, None)).await;
    assert_eq!(
        (&empty["text"], &empty["stopped"]),
        (&json!(""), &json!("timeout"))
    );
    assert!(started.elapsed() < Duration::from_millis(100));
    let started = std::time::Instant::now();
    let waited = read_rtt_at(&state, &owner, read("latest".into(), 8, 200, Some(50))).await;
    assert_eq!(waited["stopped"], "timeout", "idle needs a byte first");
    assert!(started.elapsed() >= Duration::from_millis(200));
    feed.push(1, 0, b"abcdef");
    let bytes = read_rtt_at(&state, &owner, read(0.into(), 4, 0, None)).await;
    assert_eq!(
        (
            &bytes["text"],
            &bytes["next"],
            &bytes["stopped"],
            &bytes["epoch"]
        ),
        (&json!("abcd"), &json!(4), &json!("bytes"), &json!(1))
    );
    feed.push(2, 0, b"gh");
    let ends = read_rtt_at(&state, &owner, read(4.into(), 100, 0, None)).await;
    assert_eq!(
        (
            &ends["text"],
            &ends["next"],
            &ends["stopped"],
            &ends["epoch"]
        ),
        (&json!("ef"), &json!(6), &json!("epoch"), &json!(1))
    );
    let later = read_rtt_at(&state, &owner, read(6.into(), 100, 0, None)).await;
    assert_eq!(
        (
            &later["text"],
            &later["epoch"],
            &later["stopped"],
            &later["lost"]
        ),
        (&json!("gh"), &json!(2), &json!("timeout"), &json!(0))
    );
    // Gap: window before it stops at it, the read after reports it
    feed.push(2, 3, b"ij");
    let before = read_rtt_at(&state, &owner, read(6.into(), 100, 0, None)).await;
    assert_eq!(
        (&before["text"], &before["stopped"]),
        (&json!("gh"), &json!("epoch"))
    );
    let after = read_rtt_at(&state, &owner, read(8.into(), 100, 0, None)).await;
    assert_eq!(
        (&after["text"], &after["lost"], &after["next"]),
        (&json!("ij"), &json!(3), &json!(13))
    );
    // Bytes during a wait: max reached answers at once
    let pushing = Arc::clone(&feed);
    let late = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        pushing.push(2, 0, b"klm");
    });
    let started = std::time::Instant::now();
    let full = read_rtt_at(&state, &owner, read(13.into(), 3, 5_000, None)).await;
    assert_eq!(
        (&full["text"], &full["stopped"]),
        (&json!("klm"), &json!("bytes"))
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    late.await.unwrap();
    // One byte, then quiet: idle
    let pushing = Arc::clone(&feed);
    let late = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        pushing.push(2, 0, b"n");
    });
    let started = std::time::Instant::now();
    let idle = read_rtt_at(&state, &owner, read(16.into(), 100, 5_000, Some(100))).await;
    assert_eq!(
        (&idle["text"], &idle["stopped"]),
        (&json!("n"), &json!("idle"))
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    late.await.unwrap();
    assert_eq!(idle["attached"], true);
}

// Split character held back whole, a broken byte is replaced
#[tokio::test]
async fn rtt_read_never_splits_a_character_across_two_drains() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let id = attached_session_id(&state, &owner);
    let session = id.to_string();
    subscribe_rtt(&state, &owner, &session, 1);
    let feed = rtt_feed_of(&state, &owner, id, 1);
    let euro = "\u{20ac}".as_bytes();
    let read =
        |from: u64| json!({"session_id": session, "channel": 1, "from": from, "max_bytes": 64});
    feed.push(1, 0, &[b'a', euro[0], euro[1]]);
    let first = read_rtt_at(&state, &owner, read(0)).await;
    assert_eq!((&first["text"], &first["next"]), (&json!("a"), &json!(1)));
    feed.push(1, 0, &euro[2..]);
    let second = read_rtt_at(&state, &owner, read(1)).await;
    assert_eq!(
        (&second["text"], &second["next"]),
        (&json!("\u{20ac}"), &json!(4))
    );
    feed.push(1, 0, &[0xff, b'b']);
    let broken = read_rtt_at(&state, &owner, read(4)).await;
    assert_eq!(broken["text"], "\u{fffd}b");
}

// Idle equal to wait is in bounds: it must not exceed it
#[tokio::test]
async fn rtt_read_accepts_an_idle_equal_to_its_wait() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let session = attached_session_id(&state, &owner).to_string();
    subscribe_rtt(&state, &owner, &session, 0);
    let params = json!({"session_id": session, "channel": 0, "from": "latest",
        "max_bytes": 8, "wait_ms": 50, "idle_ms": 50});
    read_rtt_at(&state, &owner, params).await;
}

// Idle counts from the last byte: two quick pushes come in one answer
#[tokio::test]
async fn rtt_read_idle_waits_for_quiet_after_the_last_byte() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let id = attached_session_id(&state, &owner);
    let session = id.to_string();
    subscribe_rtt(&state, &owner, &session, 1);
    let pushing = rtt_feed_of(&state, &owner, id, 1);
    let late = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        pushing.push(1, 0, b"a");
        tokio::time::sleep(Duration::from_millis(50)).await;
        pushing.push(1, 0, b"b");
    });
    let started = std::time::Instant::now();
    let params = json!({"session_id": session, "channel": 1, "from": 0,
        "max_bytes": 100, "wait_ms": 5_000, "idle_ms": 200});
    let idle = read_rtt_at(&state, &owner, params).await;
    assert_eq!(
        (&idle["text"], &idle["stopped"]),
        (&json!("ab"), &json!("idle"))
    );
    assert!(started.elapsed() >= Duration::from_millis(300));
    late.await.unwrap();
}

// Split character at window end held back while it can still finish
// Replaced at a run end or when it alone fills the window
#[tokio::test]
async fn rtt_read_holds_a_split_character_back_only_while_it_can_finish() {
    type Case<'a> = (&'a [(u64, &'a [u8])], u32, &'a str, u64);
    let _one_start = SCRIPTED_STARTS.lock().await;
    let euro = "\u{20ac}".as_bytes();
    let run_end: Case = (
        &[(1, &[b'a', euro[0], euro[1]]), (2, b"x")],
        64,
        "a\u{fffd}",
        3,
    );
    let cases = [
        run_end,
        (&[(1, b"a\xe2\x82\xac")], 3, "a", 1),
        (&[(1, &euro[..2])], 64, "", 0),
        (&[(1, euro)], 2, "\u{fffd}", 2),
    ];
    for (pushes, max, text, next) in cases {
        let state = rtt_state();
        let owner = ConnectionCredential::issue();
        let id = attached_session_id(&state, &owner);
        let session = id.to_string();
        subscribe_rtt(&state, &owner, &session, 1);
        let feed = rtt_feed_of(&state, &owner, id, 1);
        for (epoch, bytes) in pushes {
            feed.push(*epoch, 0, bytes);
        }
        let params = json!({"session_id": session, "channel": 1, "from": 0, "max_bytes": max});
        let read = read_rtt_at(&state, &owner, params).await;
        assert_eq!(
            (&read["text"], &read["next"]),
            (&json!(text), &json!(next)),
            "{pushes:?} max {max}"
        );
        if pushes.len() > 1 {
            assert_eq!(read["stopped"], "epoch");
        }
    }
}

// Raw read gives the written bytes at once, the tail too, text is the
// lossy text of the same bytes, without raw the tail is held back
#[tokio::test]
async fn rtt_read_raw_returns_the_written_bytes_at_once() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let id = attached_session_id(&state, &owner);
    let session = id.to_string();
    subscribe_rtt(&state, &owner, &session, 1);
    let feed = rtt_feed_of(&state, &owner, id, 1);
    // NUL, newline, a byte no UTF-8 holds, then an unfinished euro sign
    let written = [0x00, b'a', 0x0A, 0xFF, 0xE2, 0x82];
    feed.push(1, 0, &written);
    let read = json!({"session_id": session, "channel": 1, "from": 0, "max_bytes": 64});
    let raw = read_rtt_at(
        &state,
        &owner,
        with_members(read.clone(), &json!({"raw": true})),
    )
    .await;
    assert_eq!(raw["data"], base64_of(&written), "{raw}");
    assert_eq!(raw["next"], 6, "{raw}");
    assert_eq!(
        raw["text"],
        String::from_utf8_lossy(&written).as_ref(),
        "{raw}"
    );
    let plain = read_rtt_at(&state, &owner, read).await;
    assert_eq!(plain["next"], 4, "{plain}");
    assert!(plain.get("data").is_none(), "{plain}");
}

// Without raw (or with raw false) the reply is today's, with no data
// key, with raw it is the same reply plus data
#[tokio::test]
async fn rtt_read_without_raw_has_no_data_key() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let id = attached_session_id(&state, &owner);
    let session = id.to_string();
    subscribe_rtt(&state, &owner, &session, 1);
    let feed = rtt_feed_of(&state, &owner, id, 1);
    feed.push(1, 0, b"boot ok\n");
    let read = json!({"session_id": session, "channel": 1, "from": 0, "max_bytes": 64});
    let plain = read_rtt_at(&state, &owner, read.clone()).await;
    let off = read_rtt_at(
        &state,
        &owner,
        with_members(read.clone(), &json!({"raw": false})),
    )
    .await;
    assert_eq!(off, plain);
    assert!(plain.get("data").is_none(), "{plain}");
    assert_eq!(plain["text"], "boot ok\n", "{plain}");
    let mut raw = read_rtt_at(&state, &owner, with_members(read, &json!({"raw": true}))).await;
    let data = raw.as_object_mut().unwrap().remove("data");
    assert_eq!(data, Some(json!(base64_of(b"boot ok\n"))));
    assert_eq!(raw, plain);
}

// Raw reads from next to next give every byte once, none lost, a split
// character at a read boundary included, lost is the same with raw
#[tokio::test]
async fn rtt_read_raw_from_next_to_next_repeats_and_loses_nothing() {
    // Window size that puts the euro sign across a boundary
    const WINDOW: u64 = 7;
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let id = attached_session_id(&state, &owner);
    let session = id.to_string();
    subscribe_rtt(&state, &owner, &session, 1);
    let feed = rtt_feed_of(&state, &owner, id, 1);
    let mut written: Vec<u8> = (0..=255).collect();
    let boundary = usize::try_from(6 * WINDOW).unwrap();
    written.splice(boundary - 1..boundary - 1, "\u{20ac}".bytes());
    written.resize(300, b'z');
    feed.push(1, 0, &written);
    let mut got = Vec::new();
    let mut from = 0_u64;
    loop {
        let read = json!({"session_id": session, "channel": 1, "from": from,
            "max_bytes": WINDOW, "raw": true});
        let reply = read_rtt_at(&state, &owner, read).await;
        assert_eq!(reply["lost"], 0, "{reply}");
        let next = reply["next"].as_u64().unwrap();
        let data = reply["data"].as_str().unwrap();
        if next == from {
            assert_eq!(data, "", "{reply}");
            break;
        }
        assert!(next - from <= WINDOW, "{reply}");
        got.extend_from_slice(
            &written[usize::try_from(from).unwrap()..usize::try_from(next).unwrap()],
        );
        assert_eq!(
            data,
            base64_of(&written[usize::try_from(from).unwrap()..usize::try_from(next).unwrap()]),
            "{reply}"
        );
        from = next;
    }
    assert_eq!(got, written);

    // Gap of 3 lost bytes: the read after it reports them with and
    // without raw, and the replies differ only by data
    let state = rtt_state();
    let id = attached_session_id(&state, &owner);
    let session = id.to_string();
    subscribe_rtt(&state, &owner, &session, 1);
    let feed = rtt_feed_of(&state, &owner, id, 1);
    feed.push(1, 0, b"ab");
    feed.push(1, 3, b"cd");
    for from in [0, 2] {
        let read = json!({"session_id": session, "channel": 1, "from": from, "max_bytes": 64});
        let plain = read_rtt_at(&state, &owner, read.clone()).await;
        let mut raw = read_rtt_at(&state, &owner, with_members(read, &json!({"raw": true}))).await;
        let data = raw.as_object_mut().unwrap().remove("data");
        assert_eq!(raw, plain, "from {from}");
        let text = plain["text"].as_str().unwrap();
        assert_eq!(data, Some(json!(base64_of(text.as_bytes()))), "from {from}");
    }
    let after = read_rtt_at(
        &state,
        &owner,
        json!({"session_id": session, "channel": 1, "from": 2, "max_bytes": 64, "raw": true}),
    )
    .await;
    assert_eq!(
        (&after["lost"], &after["next"], &after["data"]),
        (&json!(3), &json!(7), &json!(base64_of(b"cd")))
    );
}

// Raw read with nothing new gives empty data, a raw window stops at an
// epoch start like a text one and holds only the first epoch's bytes
#[tokio::test]
async fn rtt_read_raw_gives_empty_data_when_nothing_is_new_and_stops_at_an_epoch() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let id = attached_session_id(&state, &owner);
    let session = id.to_string();
    subscribe_rtt(&state, &owner, &session, 1);
    let feed = rtt_feed_of(&state, &owner, id, 1);
    let read = |from: u64| json!({"session_id": session, "channel": 1, "from": from, "max_bytes": 64, "raw": true});
    let empty = read_rtt_at(&state, &owner, read(0)).await;
    assert_eq!((&empty["data"], &empty["next"]), (&json!(""), &json!(0)));
    feed.push(1, 0, b"ab");
    feed.push(2, 0, b"cd");
    let first = read_rtt_at(&state, &owner, read(0)).await;
    assert_eq!(
        (&first["data"], &first["next"], &first["stopped"]),
        (&json!(base64_of(b"ab")), &json!(2), &json!("epoch"))
    );
}

// Semihosting read is untouched: raw is an unknown member there, and its
// replies have no data
#[tokio::test]
async fn semihosting_read_refuses_raw_and_never_answers_data() {
    use opi_protocol::SemihostingStream::Stdout;
    let _one_start = SCRIPTED_STARTS.lock().await;
    let owner = ConnectionCredential::issue();
    let (state, id) = semihosting_state(&owner);
    push_console(&state, id, Stdout, b"a\xff");
    let read = json!({"session_id": id.to_string(), "from": 0, "max_bytes": 8});
    for raw in [true, false] {
        refused_at_once(
            &state,
            &owner,
            "semihosting.read",
            &with_members(read.clone(), &json!({"raw": raw})),
        );
    }
    let reply = read_console(&state, &owner, read).await;
    assert!(reply.get("data").is_none(), "{reply}");
}

// First subscribe after a worker restart attaches on the new worker
#[tokio::test]
async fn rtt_subscribe_after_a_worker_restart_attaches() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let config = SupervisorConfig {
        max_restarts: 1,
        ..rtt_config(&[])
    };
    let state = RpcState::with_supervisor(config, shipped_catalog());
    let owner = ConnectionCredential::issue();
    let id = attached_session_id(&state, &owner);
    test_driver::handle_loss(&state, id, crate::HubLoss::WorkerCrashed).unwrap();
    subscribe_rtt(&state, &owner, &id.to_string(), 0);
}

// Read needs a subscription of this connection
// attached is false from a handle drop until the next attach
#[tokio::test]
async fn rtt_read_needs_a_subscription_and_reports_whether_a_handle_exists() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let id = attached_session_id(&state, &owner);
    let session = id.to_string();
    let params = json!({"session_id": session, "channel": 0, "from": "oldest", "max_bytes": 8});
    let refused = rtt_request(&state, &owner, "rtt.read", params.clone()).await;
    assert_eq!(refused["error"]["code"], -32012, "{refused}");
    assert_eq!(refused["error"]["data"]["code"], "rtt_not_subscribed");
    subscribe_rtt(&state, &owner, &session, 0);
    let other = rtt_request(
        &state,
        &ConnectionCredential::issue(),
        "rtt.read",
        params.clone(),
    )
    .await;
    assert_eq!(
        other["error"]["data"]["code"], "rtt_not_subscribed",
        "{other}"
    );
    assert_eq!(
        read_rtt_at(&state, &owner, params.clone()).await["attached"],
        true
    );
    let reset = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "debug.reset",
        Some(json!({"session_id": session})),
    );
    assert!(reset["result"].is_object(), "{reset}");
    assert_eq!(
        read_rtt_at(&state, &owner, params.clone()).await["attached"],
        false
    );
    let _ = crate::sessions::exchange_poll(&mut &state, id);
    let again = read_rtt_at(&state, &owner, params.clone()).await;
    assert_eq!(
        (&again["attached"], &again["epoch"]),
        (&json!(true), &json!(2))
    );
    // Channel the block does not list
    let missing = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "rtt.subscribe",
        Some(json!({"session_id": session, "channel": 5})),
    );
    assert_eq!(missing["error"]["code"], -32012, "{missing}");
    assert_eq!(missing["error"]["data"]["code"], "rtt_channel_missing");
    let unsubscribed = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "rtt.unsubscribe",
        Some(json!({"session_id": session})),
    );
    assert_eq!(unsubscribed["result"], json!({"channel": 0}));
    let gone = rtt_request(&state, &owner, "rtt.read", params).await;
    assert_eq!(
        gone["error"]["data"]["code"], "rtt_not_subscribed",
        "{gone}"
    );
}

// Waiting read (10 s) answers within 100 ms of its session ending:
// detached after a failed rebuild, or closed (session.detach too)
#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_rtt_read_answers_within_100_ms_of_its_session_ending() {
    const WAKE: Duration = Duration::from_millis(100);
    let _one_start = SCRIPTED_STARTS.lock().await;
    for ending in ["detached", "closed", "session.detach"] {
        let state = rtt_state();
        let owner = ConnectionCredential::issue();
        let id = attached_session_id(&state, &owner);
        let session = id.to_string();
        subscribe_rtt(&state, &owner, &session, 1);
        let params = json!({"session_id": session, "channel": 1, "from": "latest",
            "max_bytes": 8, "wait_ms": 10_000});
        let waiting = {
            let (state, owner) = (state.clone(), owner.clone());
            tokio::spawn(async move {
                let reply = rtt_request(&state, &owner, "rtt.read", params).await;
                (reply, std::time::Instant::now())
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished(), "{ending}: answered before the end");
        let (expected, ended) = match ending {
            // Failed rebuild as recovery runs it
            "detached" => {
                let mut hub = state.lock();
                hub.hub.abandon_rebuild(id, &WorkerError::Crashed).unwrap();
                hub.hub.rtt_end_if_detached(id);
                ("session_detached", std::time::Instant::now())
            }
            "closed" => {
                let worker = state.lock().hub.close_session(id).unwrap();
                drop(worker);
                ("unknown_session", std::time::Instant::now())
            }
            _ => {
                let state = state.clone();
                let owner = owner.clone();
                let session = session.clone();
                let detached = tokio::task::spawn_blocking(move || {
                    call_as(
                        &state,
                        &owner,
                        &mut Negotiation::Accepted,
                        "session.detach",
                        Some(json!({"session_id": session})),
                    )
                })
                .await
                .unwrap();
                assert!(detached["result"].is_object(), "{detached}");
                ("unknown_session", std::time::Instant::now())
            }
        };
        let (reply, answered) = tokio::time::timeout(Duration::from_secs(2), waiting)
            .await
            .unwrap_or_else(|_| panic!("{ending}: still waiting"))
            .unwrap();
        assert_eq!(reply["error"]["code"], -32012, "{ending}: {reply}");
        assert_eq!(reply["error"]["data"]["code"], expected, "{ending}");
        assert!(
            answered.saturating_duration_since(ended) < WAKE,
            "{ending}: {:?}",
            answered.saturating_duration_since(ended)
        );
    }
}

// Negotiated client of a running hub
async fn negotiated_client(task: &HubServerTask) -> TestSocket {
    let mut client = dial_task(task).await.unwrap();
    let negotiated = reply_to(
        &mut client,
        1,
        "hub.negotiate",
        Some(json!({"client_api_version": RPC_API_VERSION})),
    )
    .await;
    assert_eq!(negotiated["result"]["accepted"], true, "{negotiated}");
    client
}

async fn send_request(client: &mut TestSocket, id: u64, method: &str, params: Value) {
    let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    client
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
}

// Twenty waiting reads hold no blocking thread of a pool of 4
// Read on the one scripted probe session still answers in normal time
#[test]
fn twenty_waiting_rtt_reads_hold_no_blocking_thread_or_the_hub() {
    const WAITERS: u64 = 20;
    const POOL: usize = 4;
    const NORMAL: Duration = Duration::from_secs(2);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(POOL)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let _one_start = SCRIPTED_STARTS.lock().await;
        let state = rtt_state();
        let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
        let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state)
            .unwrap()
            .spawn()
            .await
            .unwrap();
        let mut owner = negotiated_client(&task).await;
        let attached = reply_to(
            &mut owner,
            2,
            "session.attach",
            Some(json!({"client_id": "cli", "probe": SCRIPTED_PROBE})),
        )
        .await;
        let watched = attached["result"]["status"]["session_id"].clone();
        assert!(watched.is_string(), "{attached}");
        let mut waiters = Vec::new();
        for _ in 0..WAITERS {
            let mut client = negotiated_client(&task).await;
            let subscribed = reply_to(
                &mut client,
                2,
                "rtt.subscribe",
                Some(json!({"session_id": watched, "channel": 1})),
            )
            .await;
            assert_eq!(subscribed["result"]["channel"], 1, "{subscribed}");
            send_request(
                &mut client,
                3,
                "rtt.read",
                json!({"session_id": watched, "channel": 1, "from": "latest",
                    "max_bytes": 8, "wait_ms": 10_000}),
            )
            .await;
            waiters.push(client);
        }
        // Settle so every read is in its wait
        tokio::time::sleep(Duration::from_millis(300)).await;
        let started = std::time::Instant::now();
        let read = tokio::time::timeout(
            NORMAL,
            reply_to(
                &mut owner,
                3,
                "debug.read_memory",
                Some(json!({"session_id": watched, "address": 0x2000_0000_u32, "length": 4})),
            ),
        )
        .await
        .expect("memory read starved while reads wait");
        assert!(read["result"].is_object(), "{read}");
        assert!(started.elapsed() < NORMAL);
        for client in &mut waiters {
            assert!(
                tokio::time::timeout(Duration::ZERO, client.next())
                    .await
                    .is_err(),
                "a read stopped waiting"
            );
        }
        drop(waiters);
        task.shutdown().await;
    });
}

// Client closing mid-wait ends the wait and its subscriptions
#[tokio::test(flavor = "multi_thread")]
async fn a_client_closing_mid_wait_ends_its_wait_and_its_subscriptions() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state.clone())
        .unwrap()
        .spawn()
        .await
        .unwrap();
    let mut client = negotiated_client(&task).await;
    let attached = reply_to(
        &mut client,
        2,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": "scripted-probe"})),
    )
    .await;
    let session = attached["result"]["status"]["session_id"].clone();
    let id: crate::SessionId = session.as_str().unwrap().parse().unwrap();
    let mut reader = negotiated_client(&task).await;
    let subscribed = reply_to(
        &mut reader,
        2,
        "rtt.subscribe",
        Some(json!({"session_id": session, "channel": 1})),
    )
    .await;
    assert_eq!(subscribed["result"]["channel"], 1, "{subscribed}");
    send_request(
        &mut reader,
        3,
        "rtt.read",
        json!({"session_id": session, "channel": 1, "from": "latest", "max_bytes": 8,
            "wait_ms": 10_000}),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(state.lock().hub.rtt_subscribed(id));
    reader.close(None).await.unwrap();
    drop(reader);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while state.lock().hub.rtt_subscribed(id) {
        assert!(
            std::time::Instant::now() < deadline,
            "subscription kept after close"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    task.shutdown().await;
}

// Session file: subscribe and unsubscribe lines, no target byte
// At most one summary per second, plus one when last subscriber leaves
#[test]
fn the_session_log_has_rtt_lines_and_summaries_but_no_rtt_bytes() {
    const MARKER: &str = "tick 1";
    const RUN: Duration = Duration::from_millis(2_500);
    let dir = std::env::temp_dir().join(format!("opi-hub-rtt-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let log: &'static crate::lifecycle::HubLog =
        Box::leak(Box::new(crate::lifecycle::HubLog::open(&dir).unwrap()));
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let state = rtt_state().with_hub_log(log);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let id = attached_session_id(&state, &owner);
    let session = id.to_string();
    subscribe_rtt(&state, &owner, &session, 0);
    subscribe_rtt(&state, &observer, &session, 1);
    let started = std::time::Instant::now();
    // Reset makes the scripted target write its text again
    let mut drains = 0;
    while started.elapsed() < RUN {
        let _ = crate::sessions::exchange_poll(&mut &state, id);
        let _ = crate::sessions::exchange_poll(&mut &state, id);
        let reset = call_as(
            &state,
            &owner,
            &mut Negotiation::Accepted,
            "debug.reset",
            Some(json!({"session_id": session})),
        );
        assert!(reset["result"].is_object(), "{reset}");
        drains += 1;
        std::thread::sleep(Duration::from_millis(50));
    }
    let ran = started.elapsed();
    assert!(drains > 6, "{drains} drains");
    // The ring has the marker the file must not
    let feed = rtt_feed_of(&state, &owner, id, 0);
    let drained = feed.with_ring(|ring| ring.window(0, 64).bytes);
    assert!(String::from_utf8_lossy(&drained).contains(MARKER));
    let unsubscribed = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "rtt.unsubscribe",
        Some(json!({"session_id": session})),
    );
    assert!(unsubscribed["result"].is_object(), "{unsubscribed}");
    state
        .lock()
        .hub
        .disconnect(observer.connection_id())
        .unwrap();
    state.session_logs.as_ref().unwrap().drain();
    let lines = session_file_json(&dir.join("sessions"));
    let text: Vec<String> = lines.iter().map(Value::to_string).collect();
    assert!(text.iter().all(|line| !line.contains(MARKER)), "{text:#?}");
    let rtt: Vec<&Value> = lines
        .iter()
        .filter(|line| line["method"] == "log.rtt")
        .collect();
    let count = |kind: &str| {
        rtt.iter()
            .filter(|line| line.to_string().contains(kind))
            .count()
    };
    assert_eq!(count("\"subscribed\""), 2, "{rtt:#?}");
    assert_eq!(count("\"unsubscribed\""), 2, "{rtt:#?}");
    let summaries = count("\"summary\"");
    // Timed ones while subscribed, then the final one
    let seconds = usize::try_from(ran.as_secs()).unwrap() + 1;
    assert!(
        (1..=seconds + 1).contains(&summaries),
        "{summaries}: {rtt:#?}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

fn base64_of(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

async fn write_rtt(
    state: &RpcState,
    who: &ConnectionCredential,
    session: &str,
    channel: Option<i64>,
    bytes: &[u8],
) -> Value {
    let mut params = json!({"session_id": session, "client_id": "cli", "data": base64_of(bytes)});
    if let Some(channel) = channel {
        params["channel"] = channel.into();
    }
    rtt_request(state, who, "rtt.write", params).await
}

// Base params with each member set over them
fn with_members(mut params: Value, members: &Value) -> Value {
    for (key, member) in members.as_object().unwrap() {
        params[key] = member.clone();
    }
    params
}

// One request dispatched on a negotiated connection
fn dispatched(
    state: &RpcState,
    who: &ConnectionCredential,
    method: &str,
    params: &Value,
) -> Dispatched {
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    dispatch(state, who, &mut Negotiation::Accepted, &request.to_string())
}

// Answered at dispatch, before any worker job
fn answered_at_once(
    state: &RpcState,
    who: &ConnectionCredential,
    method: &str,
    params: &Value,
) -> Value {
    match dispatched(state, who, method, params) {
        Dispatched::Reply(response) => serde_json::to_value(response).unwrap(),
        _ => panic!("{method} {params}: not answered at dispatch"),
    }
}

// Empty data answers -32602 at dispatch
fn assert_empty_data_refused(
    state: &RpcState,
    who: &ConnectionCredential,
    method: &str,
    params: &Value,
) {
    let empty = answered_at_once(state, who, method, params);
    assert_eq!(empty["error"]["code"], -32602, "{empty}");
    assert_eq!(
        empty["error"]["message"], "data must be at least 1 byte",
        "{empty}"
    );
}

// Write bounds answer -32602 at dispatch (no worker job runs)
#[tokio::test(flavor = "multi_thread")]
async fn rtt_write_params_are_refused_at_dispatch_before_any_worker_call() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let session = attached_session_id(&state, &owner).to_string();
    subscribe_rtt(&state, &owner, &session, 0);
    let write = |members: Value| {
        with_members(
            json!({"session_id": session, "client_id": "cli", "data": "AAAA"}),
            &members,
        )
    };
    assert_empty_data_refused(&state, &owner, "rtt.write", &write(json!({"data": ""})));
    for members in [
        json!({"data": base64_of(&vec![0; 16_385])}),
        json!({"data": "not base64!"}),
        json!({"channel": -1}),
        json!({"channel": 4_294_967_296_u64}),
        json!({"lenght": 1}),
    ] {
        refused_at_once(&state, &owner, "rtt.write", &write(members));
    }
    let missing = json!({"session_id": session, "client_id": "cli"});
    refused_at_once(&state, &owner, "rtt.write", &missing);
}

// Empty memory write answers -32602 before address and width checks
#[test]
fn an_empty_memory_write_is_refused_at_dispatch_and_a_one_byte_write_is_not() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let owner = ConnectionCredential::issue();
    let write = |members: Value| {
        with_members(
            json!({"session_id": NO_SUCH_SESSION, "client_id": "cli", "data": ""}),
            &members,
        )
    };
    for members in [
        json!({"address": 0x2000_0000_u32}),
        json!({}),
        json!({"address": 0x2000_0000_u32, "access_width": 7}),
    ] {
        assert_empty_data_refused(&state, &owner, "debug.write_memory", &write(members));
    }
    let one = write(json!({"address": 0x2000_0000_u32, "data": "AA=="}));
    assert!(
        !matches!(
            dispatched(&state, &owner, "debug.write_memory", &one),
            Dispatched::Reply(_)
        ),
        "a one-byte write is not answered at dispatch"
    );
}

// Holder write: one rtt_write, bytes_written as the target took it
// Echo on up channel 1 is exactly the bytes taken, no hub retry
#[tokio::test(flavor = "multi_thread")]
async fn the_holders_write_reaches_down_channel_0_and_a_short_write_is_not_retried() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let id = attached_session_id(&state, &owner);
    let session = id.to_string();
    subscribe_rtt(&state, &owner, &session, 1);
    let mut next = 0_u64;
    for (sent, taken, channel) in [
        (&b"0123456789"[..], 10, Some(0)),
        (&b"abcdefghijklmnopqrst"[..], 16, None),
    ] {
        let written = write_rtt(&state, &owner, &session, channel, sent).await;
        assert_eq!(
            written["result"],
            json!({"channel": 0, "bytes_written": taken}),
            "{written}"
        );
        let _ = crate::sessions::exchange_poll(&mut &state, id);
        let read = read_rtt_at(
            &state,
            &owner,
            json!({"session_id": session, "channel": 1, "from": next, "max_bytes": 64}),
        )
        .await;
        assert_eq!(
            read["text"],
            String::from_utf8_lossy(&sent[..taken]).as_ref(),
            "{read}"
        );
        next = read["next"].as_u64().unwrap();
    }
    let widest = write_rtt(&state, &owner, &session, None, &[b'z'; 16_384]).await;
    assert_eq!(
        widest["result"],
        json!({"channel": 0, "bytes_written": 16}),
        "{widest}"
    );
}

// Observer, stranger, missing channel, no handle each refused by code
// Write after last leave uses worker handle, next subscribe epoch +1
#[tokio::test(flavor = "multi_thread")]
async fn rtt_write_refusals_answer_their_codes_and_an_observer_writes_nothing() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = rtt_state();
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let id = attached_session_id(&state, &owner);
    let session = id.to_string();
    let code_of = |reply: &Value| {
        (
            reply["error"]["code"].clone(),
            reply["error"]["data"]["code"].clone(),
        )
    };
    let not_attached = (json!(-32012), json!("rtt_not_attached"));
    let never = write_rtt(&state, &owner, &session, None, b"ping").await;
    assert_eq!(code_of(&never), not_attached, "{never}");
    let first = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "rtt.subscribe",
        Some(json!({"session_id": session})),
    );
    let epoch = first["result"]["epoch"].as_u64().unwrap();
    subscribe_rtt(&state, &observer, &session, 1);
    for who in [&observer, &ConnectionCredential::issue()] {
        let refused = write_rtt(&state, who, &session, None, b"ping").await;
        assert_eq!(refused["error"]["code"], -32011, "{refused}");
    }
    let missing = write_rtt(&state, &owner, &session, Some(1), b"ping").await;
    assert_eq!(
        code_of(&missing),
        (json!(-32012), json!("rtt_channel_missing")),
        "{missing}"
    );
    let _ = crate::sessions::exchange_poll(&mut &state, id);
    let echo = read_rtt_at(
        &state,
        &observer,
        json!({"session_id": session, "channel": 1, "from": "oldest", "max_bytes": 64}),
    )
    .await;
    assert_eq!(echo["text"], "", "{echo}");
    for (who, channel) in [(&owner, 0), (&observer, 1)] {
        let left = call_as(
            &state,
            who,
            &mut Negotiation::Accepted,
            "rtt.unsubscribe",
            Some(json!({"session_id": session, "channel": channel})),
        );
        assert!(left["result"].is_object(), "{left}");
    }
    let after_leave = write_rtt(&state, &owner, &session, None, b"ping").await;
    assert_eq!(
        after_leave["result"],
        json!({"channel": 0, "bytes_written": 4}),
        "{after_leave}"
    );
    let again = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "rtt.subscribe",
        Some(json!({"session_id": session})),
    );
    assert_eq!(again["result"]["epoch"], epoch + 1, "{again}");
    let left = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "rtt.unsubscribe",
        Some(json!({"session_id": session})),
    );
    assert!(left["result"].is_object(), "{left}");
    let reset = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "debug.reset",
        Some(json!({"session_id": session})),
    );
    assert!(reset["result"].is_object(), "{reset}");
    let after_reset = write_rtt(&state, &owner, &session, None, b"ping").await;
    assert_eq!(code_of(&after_reset), not_attached, "{after_reset}");
}

// Written bytes never reach the session file or an event
// Operation lines there, with --log-values on or off
#[test]
fn rtt_write_bytes_stay_out_of_the_session_file_and_every_event() {
    const MARKER: &[u8] = b"W-MARKER-0427";
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    for values in [false, true] {
        let dir = std::env::temp_dir().join(format!(
            "opi-hub-rtt-write-log-{}-{values}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let log: &'static crate::lifecycle::HubLog =
            Box::leak(Box::new(crate::lifecycle::HubLog::open(&dir).unwrap()));
        let state = rtt_state().with_hub_log(log).with_log_values(values);
        let (_, mut events) = state.lock().hub.subscribe(&ConnectionCredential::issue());
        let owner = ConnectionCredential::issue();
        let id = attached_session_id(&state, &owner);
        let session = id.to_string();
        subscribe_rtt(&state, &owner, &session, 1);
        let written = call_as(
            &state,
            &owner,
            &mut Negotiation::Accepted,
            "rtt.write",
            Some(json!({"session_id": session, "client_id": "cli", "data": base64_of(MARKER)})),
        );
        assert_eq!(
            written["result"]["bytes_written"],
            MARKER.len(),
            "{written}"
        );
        let _ = crate::sessions::exchange_poll(&mut &state, id);
        let feed = rtt_feed_of(&state, &owner, id, 1);
        let echoed = feed.with_ring(|ring| ring.window(0, 64).bytes);
        assert_eq!(echoed, MARKER);
        let seen = state.lock().hub.poll(&mut events).unwrap();
        state.session_logs.as_ref().unwrap().drain();
        let lines = session_file_json(&dir.join("sessions"));
        let raw = String::from_utf8_lossy(MARKER).into_owned();
        let encoded = base64_of(MARKER);
        let file: Vec<String> = lines.iter().map(Value::to_string).collect();
        let events: Vec<String> = seen
            .iter()
            .map(|event| serde_json::to_string(event).unwrap())
            .collect();
        for text in file.iter().chain(&events) {
            assert!(
                !text.contains(&raw) && !text.contains(&encoded),
                "values {values}: {text}"
            );
        }
        let write_lines = file
            .iter()
            .filter(|line| line.contains("rtt.write"))
            .count();
        assert!(write_lines >= 2, "values {values}: {file:#?}");
        assert!(
            events.iter().any(|event| event.contains("rtt.write")),
            "values {values}: {events:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

// Set only in stop child, to parent pid (opi-hub lines on its stderr)
const STOP_CHILD: &str = "OPI_HUB_TEST_STOP_CHILD";
// Read deadline and release bound of the stop rows
// Slow read overruns it by 300 ms, its stop has 900 ms spare
const STOP_DEADLINE: Duration = Duration::from_millis(1200);

// Rerun test as child with timing on, its stderr
fn stop_child(test: &str) -> String {
    let child = opi_spawn::rerun_test(
        test,
        &[
            (STOP_CHILD, std::process::id().to_string().as_ref()),
            (opi_protocol::TIMING_ENV, "1".as_ref()),
        ],
    )
    .unwrap();
    let output = opi_spawn::wait_rerun(child, SCRIPTED_WORKER_START * 2)
        .expect("the stop child did not finish");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "{}{stderr}",
        String::from_utf8_lossy(&output.stdout)
    );
    stderr
}

fn in_child(body: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(body);
}

// Lines from head on, in order (libtest may print first on a line)
fn lines_from<'a>(stderr: &'a str, head: &str) -> Vec<&'a str> {
    stderr
        .lines()
        .filter_map(|line| line.find(head).map(|at| &line[at..]))
        .collect()
}

// Word and class of each supervisor stop line
fn stops(stderr: &str) -> Vec<(String, String)> {
    lines_from(stderr, "stop: worker generation ")
        .iter()
        .map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let class = parts
                .iter()
                .find_map(|part| part.strip_prefix("class="))
                .unwrap_or_else(|| panic!("no class in {line}"));
            (parts[4].to_owned(), class.to_owned())
        })
        .collect()
}

// Value of key in each line
fn values<'a>(lines: &[&'a str], key: &str) -> Vec<&'a str> {
    lines
        .iter()
        .map(|line| {
            line.split_whitespace()
                .find_map(|part| part.strip_prefix(key))
                .unwrap_or_else(|| panic!("no {key} in {line}"))
        })
        .collect()
}

// Temp path per test run (worker command log or probe file)
// Child takes the parent pid, so both read the same paths
fn stop_path(label: &str) -> std::path::PathBuf {
    let tag = std::env::var(STOP_CHILD).unwrap_or_else(|_| std::process::id().to_string());
    std::env::temp_dir().join(format!("opi-hub-stop-{label}-{tag}"))
}

// Probe opens and releases in the command log, pids as 1, 2 in order
fn probe_log(log: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let mut pids: Vec<&str> = Vec::new();
    text.lines()
        .filter_map(|line| {
            let (what, pid) = line
                .strip_prefix("open ")
                .map(|pid| ("open", pid))
                .or_else(|| line.strip_prefix("release ").map(|pid| ("release", pid)))?;
            let n = pids
                .iter()
                .position(|seen| *seen == pid)
                .unwrap_or_else(|| {
                    pids.push(pid);
                    pids.len() - 1
                });
            Some(format!("{what} {}", n + 1))
        })
        .collect()
}

// Scripted state with scenario, command log and one-holder probe file
fn held_probe_state(scenario: &str, log: &Path, hold: &Path) -> RpcState {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            scripted_worker(),
            &[
                scenario,
                "--command-log",
                log.to_str().unwrap(),
                "--probe-hold",
                hold.to_str().unwrap(),
            ],
        ),
        deadlines: CommandDeadlines::uniform(STOP_DEADLINE),
        max_restarts: 4,
        ..scripted_worker_config()
    };
    RpcState::with_supervisor(config, shipped_catalog())
}

fn read_scripted(
    state: &RpcState,
    owner: &ConnectionCredential,
    session: crate::SessionId,
) -> Value {
    call_as(
        state,
        owner,
        &mut Negotiation::Accepted,
        "debug.read_memory",
        Some(json!({"session_id": session.to_string(), "address": 0x2000_0000_u32, "length": 4})),
    )
}

fn listed_session(state: &RpcState, owner: &ConnectionCredential) -> Value {
    let listed = call_as(
        state,
        owner,
        &mut Negotiation::Accepted,
        "session.list",
        None,
    );
    listed["result"]["sessions"][0].clone()
}

// Uncertain loss: old worker releases probe before replacement opens it
// One holder at a time, so the session is rebuilt connected
#[tokio::test]
async fn a_rebuild_stops_the_old_worker_before_the_replacement_opens_the_probe() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let (log, hold) = (stop_path("order.log"), stop_path("order.hold"));
    let _ = std::fs::remove_file(&hold);
    let state = held_probe_state("uncertain-on-read", &log, &hold);
    let owner = ConnectionCredential::issue();
    let session = attached_session_id(&state, &owner);
    let read = read_scripted(&state, &owner, session);
    assert_eq!(read["error"]["code"], -32016, "{read}");
    assert_eq!(
        read["error"]["data"]["target_state_uncertain"], true,
        "{read}"
    );
    // The session worker, then the replacement
    assert_eq!(probe_log(&log), ["open 1", "release 1", "open 2"]);
    let entry = listed_session(&state, &owner);
    assert_ne!(entry["run_state"], "detached", "{entry}");
    drop(state);
    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_file(&hold);
}

// Command past its deadline whose worker ends it in the bound:
// answered uncertain, worker released, session rebuilt connected
#[test]
fn a_command_past_its_deadline_is_answered_uncertain_and_its_worker_released() {
    let (log, hold) = (stop_path("released.log"), stop_path("released.hold"));
    if std::env::var_os(STOP_CHILD).is_some() {
        in_child(async {
            let _ = std::fs::remove_file(&hold);
            let state = held_probe_state("slow-read", &log, &hold);
            let owner = ConnectionCredential::issue();
            let session = attached_session_id(&state, &owner);
            eprintln!("case attached");
            let read = read_scripted(&state, &owner, session);
            assert_eq!(read["error"]["code"], -32023, "{read}");
            assert_eq!(
                read["error"]["data"]["target_state_uncertain"], true,
                "{read}"
            );
            let entry = listed_session(&state, &owner);
            assert_ne!(entry["run_state"], "detached", "{entry}");
            eprintln!("case read done");
        });
        return;
    }
    let stderr = stop_child(
        "rpc::tests::a_command_past_its_deadline_is_answered_uncertain_and_its_worker_released",
    );
    let attached = stderr.find("case attached").expect(&stderr);
    let read_done = stderr.find("case read done").expect(&stderr);
    let before = &stderr[attached..read_done];
    // Overran worker, then the restarted one the rebuild stops
    assert_eq!(
        stops(before),
        [
            ("released".into(), "memory".into()),
            ("released".into(), "none".into())
        ],
        "{stderr}"
    );
    let restarts = lines_from(before, "TIMING hub-worker-restart ");
    assert_eq!(values(&restarts, "stop="), ["released"], "{stderr}");
    let rebuilds = lines_from(before, "TIMING hub-rebuild ");
    assert_eq!(values(&rebuilds, "outcome="), ["rebuilt"], "{stderr}");
    // The session worker, then the replacement
    let opened = probe_log(&log);
    assert!(
        opened.starts_with(&["open 1".into(), "release 1".into(), "open 2".into()]),
        "{opened:?}"
    );
    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_file(&hold);
}

// Chip erase step the scripted worker reports (answered at once)
const SCRIPTED_CHIP_ERASE_STEP_MS: u32 = 1_000;

// Scripted session whose attach lists one full erase region and says
// whether the target has a debug erase sequence
//   return: the state, its workers, the owner and the session id
fn erase_sequence_session(
    on: bool,
) -> (RpcState, ScriptedWorkerFactory, ConnectionCredential, Value) {
    let (state, workers) = scripted_state();
    workers.script().set_erase_sequence(on);
    workers.script().set_chip_erase(
        SCRIPTED_CHIP_ERASE_STEP_MS,
        vec![opi_protocol::EraseRegion {
            start: 0x0800_0000,
            end: 0x0802_0000,
            name: Some("BANK_1".into()),
            erasable: true,
        }],
    );
    workers
        .script()
        .set_program_reply(WorkerReply::FlashResult {
            bytes_written: 3,
            outcome: FlashOutcome::Verified,
            restarted: true,
            rtt_control_block: None,
            lowest_address: None,
            warnings: Vec::new(),
            reset_halted: false,
            verify_effect: None,
        });
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    (state, workers, owner, session)
}

// Full erase token from the status the user saw, sequence flag as given
fn full_erase_token(
    state: &RpcState,
    owner: &ConnectionCredential,
    session: &Value,
    erase_sequence: bool,
) -> Value {
    let status = rpc_as(
        state,
        owner,
        "session.status",
        json!({"session_id": session}),
    );
    let target: opi_protocol::TargetIdentity =
        serde_json::from_value(status["result"]["target"].clone()).unwrap();
    let regions: Vec<opi_protocol::EraseRegion> =
        serde_json::from_value(status["result"]["erase_all_regions"].clone()).unwrap();
    let token = opi_protocol::EraseToken::for_full_erase(&target, regions, erase_sequence);
    serde_json::to_value(token).unwrap()
}

// A full erase (flash.erase) or a chip erase program with this token
//   return: the reply and whether the worker got the command
fn chip_wide_erase(
    state: &RpcState,
    workers: &ScriptedWorkerFactory,
    owner: &ConnectionCredential,
    session: &Value,
    method: &str,
    token: &Value,
) -> (Value, bool) {
    let params = if method == "flash.erase" {
        json!({"session_id": session, "client_id": "owner", "region": "main",
               "erase_all": true, "erase_token": token})
    } else {
        json!({"session_id": session, "client_id": "owner", "image": "AAAA", "format": "raw",
               "base_address": 0x0800_0000, "chip_erase": true, "erase_token": token})
    };
    let sent = workers.script().commands().len();
    let reply = rpc_as(state, owner, method, params);
    let reached = workers.script().commands()[sent..].iter().any(|command| {
        matches!(
            command,
            WorkerCommand::FlashErase { .. } | WorkerCommand::FlashProgram { .. }
        )
    });
    (reply, reached)
}

// The worker says the target has a debug erase sequence: status says so before
// any erase; without it the member is absent
#[test]
fn the_status_says_the_chips_own_erase_sequence_runs_only_when_the_worker_said_so() {
    for on in [true, false] {
        let (state, _, owner, session) = erase_sequence_session(on);
        let status = rpc_as(
            &state,
            &owner,
            "session.status",
            json!({"session_id": session}),
        );
        let result = &status["result"];
        assert!(result["erase_all_regions"].is_array(), "{status}");
        if on {
            assert_eq!(result["erase_sequence"], true, "{status}");
        } else {
            assert!(result.get("erase_sequence").is_none(), "{status}");
        }
    }
}

// With the chip's own sequence, a full or chip erase needs the token
// that repeats it; the token with it passes
#[test]
fn a_full_or_chip_erase_needs_the_token_that_repeats_the_erase_sequence() {
    for method in ["flash.erase", "flash.program"] {
        let (state, workers, owner, session) = erase_sequence_session(true);
        let plain = full_erase_token(&state, &owner, &session, false);
        let (refused, reached) =
            chip_wide_erase(&state, &workers, &owner, &session, method, &plain);
        assert_refused(&refused, -32019, "erase_token_mismatch");
        assert!(!reached, "{method}: {refused}");
        let repeated = full_erase_token(&state, &owner, &session, true);
        let (passed, reached) =
            chip_wide_erase(&state, &workers, &owner, &session, method, &repeated);
        assert!(passed["result"].is_object(), "{method}: {passed}");
        assert!(reached, "{method}: {passed}");
    }
}

// Without the chip's own sequence, a token that says it runs is refused
#[test]
fn a_token_that_claims_an_erase_sequence_the_status_does_not_list_is_refused() {
    for method in ["flash.erase", "flash.program"] {
        let (state, workers, owner, session) = erase_sequence_session(false);
        let claimed = full_erase_token(&state, &owner, &session, true);
        let (refused, reached) =
            chip_wide_erase(&state, &workers, &owner, &session, method, &claimed);
        assert_refused(&refused, -32019, "erase_token_mismatch");
        assert!(!reached, "{method}: {refused}");
        let plain = full_erase_token(&state, &owner, &session, false);
        let (passed, reached) = chip_wide_erase(&state, &workers, &owner, &session, method, &plain);
        assert!(passed["result"].is_object(), "{method}: {passed}");
        assert!(reached, "{method}: {passed}");
    }
}

// A program the worker fails with its flash_unchanged word
//   return: the reply, the session status after it, and whether the
//   worker got the program
fn failed_program(flash_unchanged: bool) -> (Value, Value, bool) {
    let (state, workers) = scripted_state();
    workers.script().set_program_error(Some(WorkerError::Typed {
        code: WorkerErrorCode::FlashFailed,
        message: "scripted program failure".into(),
        target_state_uncertain: opi_protocol::TargetStateKnowledge::Uncertain,
        flash_unchanged,
        verify_effect: None,
    }));
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let sent = workers.script().commands().len();
    let failed = rpc_as(
        &state,
        &owner,
        "flash.program",
        json!({"session_id": session, "client_id": "owner", "image": "AAAA",
               "format": "raw", "base_address": 0x0800_0000}),
    );
    let reached = workers.script().commands()[sent..]
        .iter()
        .any(|command| matches!(command, WorkerCommand::FlashProgram { .. }));
    let status = rpc_as(
        &state,
        &owner,
        "session.status",
        json!({"session_id": session}),
    );
    (failed, status, reached)
}

// The worker says the failed program wrote nothing: flash_failed with
// no flash mark in the status and no next step
#[test]
fn a_failed_program_that_wrote_nothing_sets_no_flash_mark_and_no_next_step() {
    let (failed, status, reached) = failed_program(true);
    assert!(reached, "{failed}");
    assert_eq!(failed["error"]["data"]["code"], "flash_failed", "{failed}");
    assert!(
        failed["error"]["data"].get("next_step").is_none(),
        "{failed}"
    );
    assert!(
        status["result"].get("flash_uncertain_since_ms").is_none(),
        "{status}"
    );
}

// A failed program the worker does not say wrote nothing (an old worker
// sends no member): the flash mark and the next step as before
#[test]
fn a_failed_program_that_may_have_written_marks_the_flash_and_names_its_next_step() {
    let (failed, status, reached) = failed_program(false);
    assert!(reached, "{failed}");
    assert_eq!(failed["error"]["data"]["code"], "flash_failed", "{failed}");
    assert_eq!(
        failed["error"]["data"]["next_step"], "flash.program",
        "{failed}"
    );
    assert!(
        status["result"]["flash_uncertain_since_ms"].is_u64(),
        "{status}"
    );
}

// Flash the worker answers Expired, as the driver at its cutoff
// Refused operation_in_flight: no loss, no mark, same controller
#[test]
fn a_flash_the_driver_refuses_at_its_cutoff_keeps_its_controller() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let id = state.lock().hub.snapshots()[0].session_id;
    let watcher = ConnectionCredential::issue();
    let (_, mut subscription) = state.lock().hub.subscribe(&watcher);
    let mut ready = Negotiation::Accepted;
    let before = call_as(
        &state,
        &owner,
        &mut ready,
        "session.status",
        Some(json!({"session_id": session})),
    );
    workers.script().expire_next();
    let sent = workers.script().commands().len();
    let flash = call_as(
        &state,
        &owner,
        &mut ready,
        "flash.program",
        Some(json!({
            "session_id": session,
            "client_id": "owner",
            "image": "AAAA",
            "format": "raw",
            "base_address": 0x0800_0000,
        })),
    );
    assert_refused(&flash, -32012, "operation_in_flight");
    assert_eq!(
        flash["error"]["data"]["target_state_uncertain"], false,
        "{flash}"
    );
    let status = call_as(
        &state,
        &owner,
        &mut ready,
        "session.status",
        Some(json!({"session_id": session})),
    );
    assert_eq!(
        status["result"]["controller"], before["result"]["controller"],
        "{status}"
    );
    assert!(
        status["result"]["flash_uncertain_since_ms"].is_null(),
        "{status}"
    );
    let events = state.lock().hub.poll(&mut subscription).unwrap();
    assert!(
        !events.iter().any(|event| event.session_id == id
            && matches!(
                event.kind,
                SessionEventKind::ControlChanged { .. } | SessionEventKind::Recovery { .. }
            )),
        "{events:#?}"
    );
    let reset = call_as(
        &state,
        &owner,
        &mut ready,
        "debug.reset",
        Some(json!({"session_id": session})),
    );
    assert!(reset["result"].is_object(), "{reset}");
    assert_eq!(resets_since(&workers, sent), 1);
}

// Flash action line names its record when it has a key
// Unless refused at its start cutoff, as it started nothing
#[test]
fn a_flash_names_its_record_unless_it_expired_at_its_cutoff() {
    let key = crate::sessions::long_op::FlashRecordKey {
        selector: "probe".to_owned(),
        target: Some("STM32F072RB".to_owned()),
    };
    let endings = [
        (Ok(json!({})), true),
        (Err(WorkerError::Cancelled), true),
        (Err(WorkerError::Aborted), true),
        (Err(WorkerError::Expired), false),
    ];
    for (ending, named) in &endings {
        assert_eq!(
            operation::names_record(Some(&key), ending),
            *named,
            "{ending:?}"
        );
        assert!(!operation::names_record(None, ending), "{ending:?}");
    }
}

// Drain row start window: half the scripted 600 ms RTT_SLOW_POLL
// So it passes inside the first poll of the drain
const DRAIN_START_WITHIN_MS: u64 = 300;

// Lines of a scripted worker command log, none before it exists
pub(crate) fn logged(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

// Due drain outlives the read cutoff: the job refuses it, nothing sent
// Exchanges count polls only, a driver refusal adds one
#[test]
fn a_cutoff_passing_during_the_drain_is_refused_by_the_job() {
    let log = stop_path("drain-cutoff.log");
    if std::env::var_os(STOP_CHILD).is_some() {
        in_child(async {
            let _ = std::fs::remove_file(&log);
            let config = SupervisorConfig {
                program: WorkerProgram::scripted(
                    scripted_worker(),
                    &[
                        "rtt-flood-slow-poll",
                        "--command-log",
                        log.to_str().unwrap(),
                    ],
                ),
                ..scripted_worker_config()
            };
            let state = RpcState::with_supervisor(config, shipped_catalog());
            let owner = ConnectionCredential::issue();
            let id = attached_session_id(&state, &owner);
            let session = id.to_string();
            subscribe_rtt(&state, &owner, &session, 0);
            // A tick skipped behind a waiting command marks a drain due
            state.lock().hub.set_command_waiting(id, true).unwrap();
            let _ = crate::sessions::exchange_poll(&mut &state, id);
            let _ = crate::sessions::exchange_poll(&mut &state, id);
            state.lock().hub.set_command_waiting(id, false).unwrap();
            let from = logged(&log).len();
            let text = json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "debug.read_memory",
                "params": {"session_id": session, "address": 0x2000_0000_u32, "length": 4},
                "start_within_ms": DRAIN_START_WITHIN_MS,
            })
            .to_string();
            let read = run_text(&state, &owner, &mut Negotiation::Accepted, &text);
            assert_eq!(read["error"]["code"], -32012, "{read}");
            assert_eq!(
                read["error"]["data"]["code"], "operation_in_flight",
                "{read}"
            );
            let sent = logged(&log)[from..].to_vec();
            assert!(!sent.iter().any(|line| line == "read_memory"), "{sent:?}");
            let polls = sent.iter().filter(|line| *line == "rtt_poll").count();
            assert!(polls > 0, "INVALID: no drain before the read: {sent:?}");
            eprintln!("case polls {polls}");
        });
        return;
    }
    let stderr = stop_child("rpc::tests::a_cutoff_passing_during_the_drain_is_refused_by_the_job");
    let polls = lines_from(&stderr, "case polls ");
    assert_eq!(polls.len(), 1, "{stderr}");
    let polls = polls[0].strip_prefix("case polls ").unwrap();
    let reads: Vec<&str> = lines_from(&stderr, "TIMING hub-rpc ")
        .into_iter()
        .filter(|line| line.contains(" method=debug.read_memory "))
        .collect();
    assert_eq!(values(&reads, "exchanges="), [polls], "{stderr}");
    assert_eq!(values(&reads, "outcome="), ["-32012"], "{stderr}");
    let _ = std::fs::remove_file(&log);
}

// Start window of a command queued behind a held read
// Plus time the read is held past it
pub(crate) const QUEUED_START_WITHIN: Duration = Duration::from_millis(300);
pub(crate) const HELD_PAST_CUTOFF: Duration = Duration::from_millis(600);

// Attached supervised worker, one read held until a release file
//   return: the supervisor, the held read, release file, command log
pub(crate) fn held_read(
    label: &str,
) -> (
    crate::worker::WorkerSupervisor,
    std::thread::JoinHandle<Result<WorkerReply, WorkerError>>,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let (release, log) = (
        stop_path(&format!("{label}.release")),
        stop_path(&format!("{label}.log")),
    );
    let _ = std::fs::remove_file(&release);
    let _ = std::fs::remove_file(&log);
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            scripted_worker(),
            &[
                "slow-read",
                "--hold-read",
                release.to_str().unwrap(),
                "--command-log",
                log.to_str().unwrap(),
            ],
        ),
        deadlines: CommandDeadlines::uniform(Duration::from_secs(5)),
        ..scripted_worker_config()
    };
    let worker = crate::worker::WorkerSupervisor::start(config).unwrap();
    let attached = worker.request(WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: false,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    });
    assert!(
        matches!(attached, Ok(WorkerReply::Attached { .. })),
        "{attached:?}"
    );
    let reader = worker.clone();
    let read = std::thread::spawn(move || {
        reader.request(WorkerCommand::ReadMemory {
            address: 0x2000_0000,
            length: 4,
            access_width: None,
        })
    });
    let started = std::time::Instant::now();
    while !logged(&log).iter().any(|line| line == "read_memory") {
        assert!(
            started.elapsed() < SCRIPTED_WORKER_START,
            "no read reached the worker"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    (worker, read, release, log)
}

// Release the held read, its reply, and the commands the worker got
pub(crate) fn released(
    read: std::thread::JoinHandle<Result<WorkerReply, WorkerError>>,
    release: &Path,
    log: &Path,
) -> Vec<String> {
    std::fs::write(release, b"go").unwrap();
    let read = read.join().unwrap();
    assert!(matches!(read, Ok(WorkerReply::Memory { .. })), "{read:?}");
    let commands: Vec<String> = logged(log)
        .into_iter()
        .filter(|line| line == "read_memory" || line == "reset")
        .collect();
    let _ = std::fs::remove_file(release);
    let _ = std::fs::remove_file(log);
    commands
}

// Watch whose finish is sent to the test
struct FinishedWatch {
    until: std::time::Instant,
    finished: std::sync::mpsc::Sender<Result<WorkerReply, WorkerError>>,
}

impl crate::worker::Watch for FinishedWatch {
    fn start(&mut self, _: std::time::Instant) {}

    fn next(&self) -> std::time::Instant {
        self.until
    }

    fn report(&mut self, _: &WorkerReply, _: std::time::Instant) {}

    fn cancel(&mut self, _: std::time::Instant) -> bool {
        false
    }

    fn acked(&mut self) {}

    fn finish(self: Box<Self>, result: Result<WorkerReply, WorkerError>) {
        let _ = self.finished.send(result);
    }
}

// Command handed before its cutoff, queued behind a read held past it
// Refused by the driver: one handoff, nothing sent
#[test]
fn a_command_queued_behind_a_held_read_past_its_cutoff_is_refused_by_the_driver() {
    use crate::sessions::SessionWorker as _;
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let (worker, read, release, log) = held_read("execute-by");
    let session_worker = workers::HubWorker::Supervisor(worker);
    let cutoff = std::time::Instant::now() + QUEUED_START_WITHIN;
    let queued = std::thread::spawn(move || {
        let _ = crate::worker::take_exchanges();
        let reset = session_worker.execute_by(WorkerCommand::Reset, Some(cutoff));
        (reset, crate::worker::take_exchanges())
    });
    std::thread::sleep(HELD_PAST_CUTOFF);
    assert!(!queued.is_finished(), "answered before the read ended");
    let commands = released(read, &release, &log);
    assert_eq!(queued.join().unwrap(), (Err(WorkerError::Expired), 1));
    assert_eq!(commands, ["read_memory"]);
}

// The same for a watched command: its watch finishes Expired
#[test]
fn a_watched_command_queued_behind_a_held_read_past_its_cutoff_is_refused_by_the_driver() {
    use crate::sessions::SessionWorker as _;
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let (worker, read, release, log) = held_read("execute-watched-by");
    let session_worker = workers::HubWorker::Supervisor(worker);
    let (finished, result) = std::sync::mpsc::channel();
    let watch = FinishedWatch {
        until: std::time::Instant::now() + SCRIPTED_WORKER_START,
        finished,
    };
    let cutoff = std::time::Instant::now() + QUEUED_START_WITHIN;
    let queued = std::thread::spawn(move || {
        let _ = crate::worker::take_exchanges();
        let handed =
            session_worker.execute_watched_by(WorkerCommand::Reset, Box::new(watch), Some(cutoff));
        (handed, crate::worker::take_exchanges())
    });
    std::thread::sleep(HELD_PAST_CUTOFF);
    assert!(result.try_recv().is_err(), "finished before the read ended");
    let commands = released(read, &release, &log);
    assert_eq!(queued.join().unwrap(), (Ok(()), 1));
    assert_eq!(
        result.recv_timeout(SCRIPTED_WORKER_START),
        Ok(Err(WorkerError::Expired))
    );
    assert_eq!(commands, ["read_memory"]);
}

// Command that never ends: worker killed at the bound, probe left held
// Replacement cannot open it, so the session is detached and said so
#[test]
fn a_replacement_that_cannot_open_the_probe_leaves_the_session_detached_and_logged() {
    let (log, hold) = (stop_path("detached.log"), stop_path("detached.hold"));
    if std::env::var_os(STOP_CHILD).is_some() {
        in_child(async {
            let _ = std::fs::remove_file(&hold);
            let state = held_probe_state("timeout-on-read", &log, &hold);
            let owner = ConnectionCredential::issue();
            let session = attached_session_id(&state, &owner);
            eprintln!("case attached");
            let read = read_scripted(&state, &owner, session);
            assert_eq!(read["error"]["code"], -32023, "{read}");
            assert_eq!(
                read["error"]["data"]["target_state_uncertain"], true,
                "{read}"
            );
            let entry = listed_session(&state, &owner);
            assert_eq!(entry["run_state"], "detached", "{entry}");
            assert_eq!(entry["detached_reason"], "probe_needs_replug", "{entry}");
            eprintln!("case read done {session}");
        });
        return;
    }
    let stderr = stop_child(
        "rpc::tests::a_replacement_that_cannot_open_the_probe_leaves_the_session_detached_and_logged",
    );
    let done = lines_from(&stderr, "case read done ");
    assert_eq!(done.len(), 1, "{stderr}");
    let session = done[0].strip_prefix("case read done ").unwrap();
    let attached = stderr.find("case attached").expect(&stderr);
    let before = &stderr[attached..stderr.find("case read done").unwrap()];
    assert_eq!(
        stops(before).first(),
        Some(&("killed".into(), "memory".into())),
        "{stderr}"
    );
    let restarts = lines_from(before, "TIMING hub-worker-restart ");
    assert_eq!(values(&restarts, "stop="), ["killed"], "{stderr}");
    let rebuilds = lines_from(before, "TIMING hub-rebuild ");
    assert_eq!(values(&rebuilds, "outcome="), ["detached"], "{stderr}");
    let detached = lines_from(before, "rebuild: session ");
    assert_eq!(detached.len(), 1, "{stderr}");
    let reason = detached[0]
        .strip_prefix(&format!("rebuild: session {session} detached "))
        .unwrap_or_else(|| panic!("{stderr}"));
    let reason: Value = serde_json::from_str(reason).unwrap();
    assert_eq!(reason["reason"], "probe_needs_replug", "{reason}");
    assert_eq!(reason["probe"], "scripted-probe", "{reason}");
    assert!(
        reason["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty()),
        "{reason}"
    );
    // Killed session worker never released, so no replacement opened
    assert_eq!(probe_log(&log), ["open 1"]);
    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_file(&hold);
}

// Every shutdown caller asks its worker to stop (stop line, not a kill)
// Detach, failed attach, rebuild and opi-hub close
#[test]
fn every_shutdown_caller_asks_its_worker_to_stop() {
    let (log, hold) = (stop_path("callers.log"), stop_path("callers.hold"));
    if std::env::var_os(STOP_CHILD).is_some() {
        in_child(async {
            let _ = std::fs::remove_file(&hold);
            let owner = ConnectionCredential::issue();
            let state = held_probe_state("success", &log, &hold);
            let session = attached_session_id(&state, &owner);
            eprintln!("case detach start");
            let detached = call_as(
                &state,
                &owner,
                &mut Negotiation::Accepted,
                "session.detach",
                Some(json!({"session_id": session.to_string(), "client_id": "cli"})),
            );
            assert!(detached.get("result").is_some(), "{detached}");
            eprintln!("case detach done");
            // Probe held elsewhere: identify fails, its worker is stopped
            std::fs::write(&hold, b"").unwrap();
            eprintln!("case failed attach start");
            let refused = attach_scripted(&state, &owner);
            assert!(refused.get("error").is_some(), "{refused}");
            std::fs::remove_file(&hold).unwrap();
            eprintln!("case failed attach done");
            let state = held_probe_state("uncertain-on-read", &log, &hold);
            let session = attached_session_id(&state, &owner);
            eprintln!("case rebuild start");
            let read = read_scripted(&state, &owner, session);
            assert_eq!(read["error"]["code"], -32016, "{read}");
            eprintln!("case rebuild done");
            let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
            let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state.clone())
                .unwrap()
                .spawn()
                .await
                .unwrap();
            eprintln!("case hub close start");
            task.shutdown().await;
            eprintln!("case hub close done");
        });
        return;
    }
    let stderr = stop_child("rpc::tests::every_shutdown_caller_asks_its_worker_to_stop");
    for (case, count) in [
        ("detach", 1),
        // Held probe fails at identify, so only its worker starts
        ("failed attach", 1),
        ("rebuild", 1),
        ("hub close", 1),
    ] {
        let section = |at: &str| {
            stderr
                .find(&format!("case {case} {at}"))
                .unwrap_or_else(|| panic!("no {case} {at}: {stderr}"))
        };
        assert_eq!(
            stops(&stderr[section("start")..section("done")]),
            vec![("released".to_owned(), "none".to_owned()); count],
            "{case}: {stderr}"
        );
    }
    assert!(lines_from(&stderr, "stop: session ").is_empty(), "{stderr}");
    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_file(&hold);
}

// Back-to-back drain rows: the product poll thread over a test hub
type ScriptedHub = Arc<Mutex<TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>>>;

/// Time each scripted drain takes in the rows that need a run
const DRAIN: Duration = Duration::from_millis(50);
/// Named slack over one drain (thread wake, lock and timer jitter)
const DRAIN_WAIT_SLACK: Duration = Duration::from_millis(150);
/// Target bytes that outlast every row (drains capped at 512 bytes)
const FLOOD_BYTES: usize = 4 << 20;
/// Status count window of the rate rows
const RATE_WINDOW: Duration = Duration::from_secs(2);
/// Slot wait of a rig command (far past every bound a row checks)
const RIG_WAIT: Duration = Duration::from_secs(5);
/// Short slot wait of a rig row that waits out a refusal
const SHORT_SLOT_WAIT: Duration = Duration::from_millis(200);

// Test hub as RPC holds it, its scripted workers and slot waits
struct DrainRig {
    hub: ScriptedHub,
    workers: ScriptedWorkerFactory,
    waits: crate::sessions::WaitDeadlines,
}

// Locked access with the rig slot waits (as RPC waits)
struct RigAccess<'a>(&'a DrainRig);

impl crate::sessions::HubAccess<ScriptedWorker> for RigAccess<'_> {
    type Door = crate::sessions::NoDoor;

    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<ScriptedWorker>) -> R) -> R {
        (&*self.0.hub).with(f)
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        (&*self.0.hub).discover()
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<ScriptedWorker, WorkerError> {
        (&*self.0.hub).start(probe)
    }

    fn wait_deadlines(&self) -> crate::sessions::WaitDeadlines {
        self.0.waits
    }
}

impl DrainRig {
    fn sent(&self) -> Vec<WorkerCommand> {
        self.workers.script().commands()
    }

    fn execute(
        &self,
        session: crate::SessionId,
        who: &ConnectionCredential,
        method: Method,
        command: WorkerCommand,
    ) -> Result<(u64, WorkerReply), crate::SessionError> {
        test_driver::execute_command(RigAccess(self), session, who, method, command)
    }
}

// Running session on a test hub, target bytes waiting on up channel 0
// Subscribed when asked, each rtt_poll taking drain
fn rtt_test_hub(
    waiting: usize,
    drain: Duration,
    subscribed: bool,
) -> (DrainRig, crate::SessionId, ConnectionCredential) {
    let probe = ProbeRecord {
        selector: "p".into(),
        serial: None,
        firmware: None,
        capabilities: Vec::new(),
        connection_state: crate::ConnectionState::Available,
    };
    let workers = ScriptedWorkerFactory::default();
    {
        let mut rtt = workers.script().rtt();
        rtt.attach = Some(Ok(vec![opi_protocol::RttUpChannel {
            number: 0,
            name: None,
            size: 1024,
            mode: opi_protocol::RttChannelMode::Skip.into(),
        }]));
        rtt.pending
            .entry(0)
            .or_default()
            .extend(std::iter::repeat_n(b'x', waiting));
        rtt.poll_delay = Some(drain);
    }
    let rig_workers = workers.clone();
    let hub = Arc::new(Mutex::new(TestHub::new(
        ScriptedDiscoverySource::probes(vec![probe]),
        workers,
    )));
    let owner = ConnectionCredential::issue();
    let attach = WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: false,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    };
    let session = test_driver::attach_target(&*hub, "p", &owner, attach).unwrap();
    if subscribed {
        let mut locked = hub.lock().unwrap();
        test_driver::rtt_subscribe(&mut locked, session, &owner, 0, opi_protocol::RttScan::Ram)
            .unwrap();
    }
    let waits = crate::sessions::WaitDeadlines {
        status: RIG_WAIT,
        read: RIG_WAIT,
    };
    (
        DrainRig {
            hub,
            workers: rig_workers,
            waits,
        },
        session,
        owner,
    )
}

// Product poll thread of the session (poll_session over the test hub)
fn poll_thread(rig: &DrainRig, session: crate::SessionId, interval: Duration) -> StatusPoller {
    let shared = Arc::clone(&rig.hub);
    StatusPoller::spawn_sessions(
        interval,
        move || vec![session],
        move |session, next: &mut std::time::Instant| {
            operation::poll_session(&*shared, session, interval, next)
        },
    )
    .unwrap()
}

fn drains(sent: &[WorkerCommand]) -> usize {
    sent.iter()
        .filter(|command| matches!(command, WorkerCommand::RttPoll { .. }))
        .count()
}

// Drains that are not the tick drain (the one right after its Status)
fn back_to_back(sent: &[WorkerCommand]) -> usize {
    sent.iter()
        .enumerate()
        .filter(|(at, command)| {
            matches!(command, WorkerCommand::RttPoll { .. })
                && (*at == 0 || sent[at - 1] != WorkerCommand::Status)
        })
        .count()
}

// Begin observer read through the RPC wait, leave it in flight
// A drain may hold the slot now
fn begun(
    rig: &DrainRig,
    session: crate::SessionId,
    who: &ConnectionCredential,
    method: Method,
    command: &WorkerCommand,
) -> crate::sessions::PendingCommand<ScriptedWorker> {
    crate::sessions::begin_waiting(
        &mut RigAccess(rig),
        session,
        who,
        method,
        command,
        None,
        None,
        &mut crate::sessions::CommandTiming::default(),
    )
    .unwrap()
}

fn statuses(sent: &[WorkerCommand]) -> usize {
    sent.iter()
        .filter(|command| matches!(command, WorkerCommand::Status))
        .count()
}

// Wait until the log holds more than seen drains
//   return: log length then (a drain is in flight)
fn drain_started(rig: &DrainRig, seen: usize) -> usize {
    let deadline = std::time::Instant::now() + LINK_TEST_BOUND;
    loop {
        let log = rig.sent();
        if drains(&log) > seen {
            return log.len();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no drain after {seen}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

// Run command as who just after a drain starts
//   return: its wait and what was sent between issue and its start
fn issued_mid_drain(
    rig: &DrainRig,
    session: crate::SessionId,
    who: &ConnectionCredential,
    method: Method,
    command: &WorkerCommand,
) -> (Duration, Vec<WorkerCommand>) {
    let from = drain_started(rig, drains(&rig.sent()));
    let started = std::time::Instant::now();
    rig.execute(session, who, method, command.clone())
        .unwrap_or_else(|error| panic!("{command:?}: {error:?}"));
    let waited = started.elapsed();
    let log = rig.sent();
    let at = from
        + log[from..]
            .iter()
            .position(|sent| sent == command)
            .expect("command not sent");
    (waited, log[from..at].to_vec())
}

fn observer_read() -> WorkerCommand {
    WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    }
}

// Drain taking the whole budget runs the next at once
// At least five in one interval, a short drain leaves one per tick
#[tokio::test]
async fn a_full_drain_runs_five_or_more_drains_in_one_interval_and_a_short_one_none() {
    const FAST_DRAIN: Duration = Duration::from_millis(2);
    const LEAST_IN_INTERVAL: usize = 5;
    let (rig, session, _owner) = rtt_test_hub(FLOOD_BYTES, FAST_DRAIN, true);
    let poller = poll_thread(&rig, session, STATUS_POLL_INTERVAL);
    let seen = drains(&rig.sent());
    drain_started(&rig, seen);
    let before = drains(&rig.sent());
    std::thread::sleep(STATUS_POLL_INTERVAL);
    let in_interval = drains(&rig.sent()) - before;
    poller.shutdown().await;
    assert!(in_interval >= LEAST_IN_INTERVAL, "{in_interval} drains");
    let short = crate::RTT_DRAIN_BYTES_PER_TICK - 1;
    let (rig, session, _owner) = rtt_test_hub(short, FAST_DRAIN, true);
    let poller = poll_thread(&rig, session, STATUS_POLL_INTERVAL);
    std::thread::sleep(STATUS_POLL_INTERVAL * 5);
    poller.shutdown().await;
    let log = rig.sent();
    assert!(statuses(&log) >= 3, "{log:?}");
    assert!(drains(&log) <= statuses(&log), "{log:?}");
}

// Halt sent while a tick drain holds the slot (it waits), the backlog
// written after it so only the halt's own run can read it: the product
// poll thread with its real halted interval reads the whole backlog
// within half that interval, the core still halted
#[tokio::test]
async fn a_waited_halt_gets_its_whole_backlog_from_the_poll_thread_long_before_a_halted_tick() {
    const POLL: Duration = Duration::from_millis(20);
    const HELD: usize = 4 * crate::RTT_DRAIN_BYTES_PER_TICK + 100;
    let (rig, session, owner) = rtt_test_hub(0, POLL, true);
    rig.hub
        .lock()
        .unwrap()
        .set_halted_poll(operation::HALTED_STATUS_POLL_INTERVAL);
    let poller = poll_thread(&rig, session, STATUS_POLL_INTERVAL);
    drain_started(&rig, drains(&rig.sent()));
    rig.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: opi_protocol::WorkerRunState::Halted,
        stop_reason: Some(opi_protocol::StopReason::UserHalt),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    rig.execute(
        session,
        &owner,
        Method::DebugHalt,
        WorkerCommand::Halt { timeout_ms: 100 },
    )
    .unwrap();
    rig.workers
        .script()
        .rtt()
        .pending
        .entry(0)
        .or_default()
        .extend(std::iter::repeat_n(b'x', HELD));
    let halted = std::time::Instant::now();
    let bound = operation::HALTED_STATUS_POLL_INTERVAL / 2;
    while !rig.workers.script().rtt().pending[&0].is_empty() {
        assert!(halted.elapsed() < bound, "backlog left after {bound:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
    poller.shutdown().await;
    let mut hub = rig.hub.lock().unwrap();
    assert!(hub.halted(session).unwrap());
    let (window, _, _) = test_driver::rtt_window(&mut *hub, session, &owner, 0, 0).unwrap();
    assert_eq!((window.bytes.len(), window.lost), (HELD, 0));
}

// Controller command and observer read issued mid-drain both start
// before the next drain, each within one drain plus the slack
#[tokio::test]
async fn a_command_and_an_observer_read_issued_mid_drain_start_before_the_next_drain() {
    let (rig, session, owner) = rtt_test_hub(FLOOD_BYTES, DRAIN, true);
    let poller = poll_thread(&rig, session, STATUS_POLL_INTERVAL);
    drain_started(&rig, 1);
    let register = WorkerCommand::ReadRegister { name: "pc".into() };
    let observer = ConnectionCredential::issue();
    for (who, method, command) in [
        (&owner, Method::DebugReadRegister, &register),
        (&observer, Method::DebugReadMemory, &observer_read()),
    ] {
        let (waited, between) = issued_mid_drain(&rig, session, who, method, command);
        assert_eq!(back_to_back(&between), 0, "{method:?}: {between:?}");
        assert!(
            waited <= DRAIN + DRAIN_WAIT_SLACK,
            "{method:?} waited {waited:?}"
        );
    }
    poller.shutdown().await;
}

// Observer read issued every drain over twenty drains gets the slot
// before the next drain each time, none refused
#[tokio::test]
async fn an_observer_read_every_drain_over_twenty_drains_always_goes_first() {
    const DRAINS: usize = 20;
    let (rig, session, _owner) = rtt_test_hub(FLOOD_BYTES, DRAIN, true);
    let poller = poll_thread(&rig, session, STATUS_POLL_INTERVAL);
    drain_started(&rig, 1);
    let observer = ConnectionCredential::issue();
    for drain in 0..DRAINS {
        let (waited, between) = issued_mid_drain(
            &rig,
            session,
            &observer,
            Method::DebugReadMemory,
            &observer_read(),
        );
        assert_eq!(back_to_back(&between), 0, "drain {drain}: {between:?}");
        assert!(
            waited <= DRAIN + DRAIN_WAIT_SLACK,
            "drain {drain}: {waited:?}"
        );
    }
    poller.shutdown().await;
}

// Two observer reads waiting at once: each runs before the next drain
// Or is refused at once as an operation in flight
#[tokio::test]
async fn two_observer_reads_mid_drain_run_before_the_next_drain_or_one_is_refused_at_once() {
    // Far under the 5 s rig wait: a refusal here is not a deadline
    const REFUSED_AT_ONCE: Duration = Duration::from_secs(1);
    let (rig, session, _owner) = rtt_test_hub(FLOOD_BYTES, DRAIN, true);
    let poller = poll_thread(&rig, session, STATUS_POLL_INTERVAL);
    drain_started(&rig, 1);
    let from = drain_started(&rig, drains(&rig.sent()));
    let read_at = |address| WorkerCommand::ReadMemory {
        address,
        length: 4,
        access_width: None,
    };
    let reads = [read_at(0x2000_0000), read_at(0x2000_0100)];
    let outcomes: Vec<_> = std::thread::scope(|scope| {
        let readers: Vec<_> = reads
            .iter()
            .map(|read| {
                let rig = &rig;
                scope.spawn(move || {
                    let started = std::time::Instant::now();
                    let result = rig.execute(
                        session,
                        &ConnectionCredential::issue(),
                        Method::DebugReadMemory,
                        read.clone(),
                    );
                    (result.map(|_| ()), started.elapsed())
                })
            })
            .collect();
        readers
            .into_iter()
            .map(|reader| reader.join().unwrap())
            .collect()
    });
    poller.shutdown().await;
    assert!(
        outcomes.iter().any(|(result, _)| result.is_ok()),
        "{outcomes:?}"
    );
    let log = rig.sent();
    for (read, (result, took)) in reads.iter().zip(&outcomes) {
        match result {
            Ok(()) => {
                let at = from + log[from..].iter().position(|sent| sent == read).unwrap();
                let between = &log[from..at];
                assert_eq!(back_to_back(between), 0, "{read:?}: {between:?}");
            }
            Err(error) => {
                assert_eq!(*error, crate::SessionError::OperationInFlight, "{read:?}");
                assert!(*took < REFUSED_AT_ONCE, "{read:?} refused after {took:?}");
            }
        }
    }
}

// Observer read giving up behind a long drain lowers the count
// Back-to-back drains run again after it
#[tokio::test]
async fn an_observer_read_refused_at_its_deadline_lets_the_drains_run_again() {
    // A drain longer than the read wait (the read gives up behind it)
    const LONG_DRAIN: Duration = Duration::from_millis(600);
    const RUN_WINDOW: Duration = Duration::from_millis(500);
    // Ticks send none, a run of 50 ms drains sends several
    const LEAST_IN_RUN: usize = 3;
    let (mut rig, session, _owner) = rtt_test_hub(FLOOD_BYTES, LONG_DRAIN, true);
    rig.waits = crate::sessions::WaitDeadlines {
        status: SHORT_SLOT_WAIT,
        read: SHORT_SLOT_WAIT,
    };
    let poller = poll_thread(&rig, session, STATUS_POLL_INTERVAL);
    drain_started(&rig, 0);
    rig.workers.script().rtt().poll_delay = Some(DRAIN);
    let started = std::time::Instant::now();
    let refused = rig.execute(
        session,
        &ConnectionCredential::issue(),
        Method::DebugReadMemory,
        observer_read(),
    );
    let waited = started.elapsed();
    assert!(refused.is_err(), "{refused:?}");
    assert!(waited >= SHORT_SLOT_WAIT, "refused after {waited:?}");
    let from = drain_started(&rig, drains(&rig.sent()));
    std::thread::sleep(RUN_WINDOW);
    let ran = back_to_back(&rig.sent()[from..]);
    poller.shutdown().await;
    assert!(
        ran >= LEAST_IN_RUN,
        "{ran} back-to-back drains in {RUN_WINDOW:?}"
    );
}

// Command refused at its slot wait behind a status exchange or an
// observer read starts once that holder ends
#[test]
fn a_command_refused_at_its_slot_wait_starts_once_the_holder_ends() {
    // Short slot waits so each refusal comes quickly
    let (mut rig, session, owner) = rtt_test_hub(0, Duration::ZERO, false);
    rig.waits = crate::sessions::WaitDeadlines {
        status: SHORT_SLOT_WAIT,
        read: SHORT_SLOT_WAIT,
    };
    let halt = |rig: &DrainRig| {
        rig.execute(
            session,
            &owner,
            Method::DebugHalt,
            WorkerCommand::Halt { timeout_ms: 100 },
        )
        .map(|_| ())
    };
    // Status exchange holds the slot
    let status = {
        let mut hub = rig.hub.lock().unwrap();
        hub.begin_status(session, &owner).unwrap().unwrap()
    };
    assert_eq!(halt(&rig), Err(crate::SessionError::StatusInFlight));
    {
        let mut hub = rig.hub.lock().unwrap();
        hub.finish_status(session, &status, Ok(None)).unwrap();
    }
    assert_eq!(halt(&rig), Ok(()));
    // Observer read holds the slot
    let observer = ConnectionCredential::issue();
    let read = {
        let mut hub = rig.hub.lock().unwrap();
        hub.begin_command(
            session,
            &observer,
            Method::DebugReadMemory,
            &observer_read(),
        )
        .unwrap()
    };
    assert_eq!(halt(&rig), Err(crate::SessionError::ObserverReadInFlight));
    {
        let mut hub = rig.hub.lock().unwrap();
        hub.complete_command(
            session,
            read,
            crate::sessions::CommandOutcome::Succeeded(None),
        )
        .unwrap();
    }
    assert_eq!(halt(&rig), Ok(()));
}

// Status count over two seconds of a run of 50 ms drains stays within
// interval + 1 and interval + one drain - 1 (ticks from their start)
#[tokio::test]
async fn status_runs_on_schedule_through_a_drain_run() {
    let (rig, session, _owner) = rtt_test_hub(FLOOD_BYTES, DRAIN, true);
    let poller = poll_thread(&rig, session, STATUS_POLL_INTERVAL);
    drain_started(&rig, 1);
    let before = statuses(&rig.sent());
    std::thread::sleep(RATE_WINDOW);
    let log = rig.sent();
    poller.shutdown().await;
    let counted = u32::try_from(statuses(&log) - before).unwrap();
    let most = RATE_WINDOW.as_millis() / STATUS_POLL_INTERVAL.as_millis() + 1;
    let least = RATE_WINDOW.as_millis() / (STATUS_POLL_INTERVAL + DRAIN).as_millis() - 1;
    assert!(
        (least..=most).contains(&u128::from(counted)),
        "{counted} Status in {RATE_WINDOW:?}, bounds {least}..={most}"
    );
    assert!(back_to_back(&log) > 0, "no drain run: {log:?}");
}

// Ticks count from their start: Status of 30 ms with no subscriber
// still runs at least interval - 1 times in two seconds after the first
#[tokio::test]
async fn ticks_count_from_their_start_whatever_the_status_takes() {
    const STATUS_TIME: Duration = Duration::from_millis(30);
    let (rig, session, _owner) = rtt_test_hub(0, Duration::ZERO, false);
    rig.workers.script().set_status_delay(STATUS_TIME);
    let attached = statuses(&rig.sent());
    let poller = poll_thread(&rig, session, STATUS_POLL_INTERVAL);
    // Window opens at the first tick: the start-up wait is not the rate
    let deadline = std::time::Instant::now() + LINK_TEST_BOUND;
    let before = loop {
        let seen = statuses(&rig.sent());
        if seen > attached {
            break seen;
        }
        assert!(std::time::Instant::now() < deadline, "no first Status");
        std::thread::sleep(Duration::from_millis(1));
    };
    std::thread::sleep(RATE_WINDOW);
    let counted = statuses(&rig.sent()) - before;
    poller.shutdown().await;
    let least = RATE_WINDOW.as_millis() / STATUS_POLL_INTERVAL.as_millis() - 1;
    assert!(
        counted as u128 >= least,
        "{counted} Status in {RATE_WINDOW:?}"
    );
}

// Read in flight keeps the tick due: when it ends the tick runs before
// any drain, within one wait poll and the slack
#[tokio::test]
async fn a_tick_kept_due_by_a_read_runs_before_the_next_drain_when_the_read_ends() {
    // Long interval: a tick left to its schedule comes far past the bound
    const INTERVAL: Duration = Duration::from_millis(500);
    const TICK_SLACK: Duration = Duration::from_millis(50);
    let (rig, session, _owner) = rtt_test_hub(FLOOD_BYTES, DRAIN, true);
    let poller = poll_thread(&rig, session, INTERVAL);
    drain_started(&rig, 1);
    let observer = ConnectionCredential::issue();
    let reading = begun(
        &rig,
        session,
        &observer,
        Method::DebugReadMemory,
        &observer_read(),
    );
    std::thread::sleep(INTERVAL + DRAIN * 2);
    let from = rig.sent().len();
    rig.hub
        .lock()
        .unwrap()
        .complete_command(session, reading, CommandOutcome::Succeeded(None))
        .unwrap();
    let ended = std::time::Instant::now();
    let deadline = ended + LINK_TEST_BOUND;
    let next = loop {
        if let Some(next) = rig.sent().get(from).cloned() {
            break next;
        }
        assert!(std::time::Instant::now() < deadline, "nothing sent");
        std::thread::sleep(Duration::from_millis(1));
    };
    let after = ended.elapsed();
    poller.shutdown().await;
    assert_eq!(next, WorkerCommand::Status);
    assert!(
        after <= crate::sessions::STATUS_WAIT_POLL + TICK_SLACK,
        "tick {after:?} after the read"
    );
}

// Status longer than the interval: an observer read sent mid-tick
// answers within one Status and the slack, not at its deadline
#[tokio::test]
async fn an_observer_read_sent_during_a_long_tick_answers_after_that_tick() {
    const STATUS_TIME: Duration = Duration::from_millis(150);
    const READ_WAIT: Duration = Duration::from_secs(3);
    let (rig, session, _owner) = rtt_test_hub(0, Duration::ZERO, false);
    let mut rig = rig;
    rig.workers.script().set_status_delay(STATUS_TIME);
    rig.waits = crate::sessions::WaitDeadlines {
        status: READ_WAIT,
        read: READ_WAIT,
    };
    let poller = poll_thread(&rig, session, STATUS_POLL_INTERVAL);
    let observer = ConnectionCredential::issue();
    for read in 0..3 {
        let seen = statuses(&rig.sent());
        let deadline = std::time::Instant::now() + LINK_TEST_BOUND;
        while statuses(&rig.sent()) == seen {
            assert!(std::time::Instant::now() < deadline, "no tick");
            std::thread::sleep(Duration::from_millis(1));
        }
        let started = std::time::Instant::now();
        rig.execute(session, &observer, Method::DebugReadMemory, observer_read())
            .unwrap();
        let waited = started.elapsed();
        assert!(
            waited <= STATUS_TIME + DRAIN_WAIT_SLACK,
            "read {read} waited {waited:?}"
        );
    }
    poller.shutdown().await;
}

// Observer reads kept waiting at every tick: Status at least every
// second interval and a self-halt still reported
#[tokio::test]
async fn observer_reads_at_every_tick_keep_status_and_a_self_halt_report() {
    // Gap between reads, as an RPC client has (socket and runtime)
    // Rig lock not fair: a reader with no gap starves the poll thread
    const CLIENT_READ_GAP: Duration = Duration::from_millis(1);
    let (rig, session, _owner) = rtt_test_hub(FLOOD_BYTES, DRAIN, true);
    let poller = poll_thread(&rig, session, STATUS_POLL_INTERVAL);
    drain_started(&rig, 1);
    let reading = std::sync::atomic::AtomicBool::new(true);
    let before = statuses(&rig.sent());
    let reported = crate::CoreExecution::Halted {
        stop_reason: opi_protocol::StopReason::Breakpoint,
    };
    // Readers stop before any assert (a failed row never hangs)
    let (counted, report) = std::thread::scope(|scope| {
        {
            let (rig, reading) = (&rig, &reading);
            scope.spawn(move || {
                let observer = ConnectionCredential::issue();
                while reading.load(std::sync::atomic::Ordering::Relaxed) {
                    rig.execute(session, &observer, Method::DebugReadMemory, observer_read())
                        .unwrap();
                    std::thread::sleep(CLIENT_READ_GAP);
                }
            });
        }
        std::thread::sleep(RATE_WINDOW);
        let counted = statuses(&rig.sent()) - before;
        rig.workers.script().set_status(Ok(WorkerReply::Status {
            run_state: opi_protocol::WorkerRunState::Halted,
            stop_reason: Some(opi_protocol::StopReason::Breakpoint),
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        }));
        let halted = std::time::Instant::now();
        while execution(&rig.hub, session) != reported && halted.elapsed() < LINK_TEST_BOUND {
            std::thread::sleep(Duration::from_millis(1));
        }
        reading.store(false, std::sync::atomic::Ordering::Relaxed);
        (counted, halted.elapsed())
    });
    poller.shutdown().await;
    let least = RATE_WINDOW.as_millis() / (2 * STATUS_POLL_INTERVAL).as_millis() - 1;
    assert!(
        counted as u128 >= least,
        "{counted} Status in {RATE_WINDOW:?}"
    );
    assert_eq!(execution(&rig.hub, session), reported);
    assert!(
        report <= 2 * STATUS_POLL_INTERVAL + POLL_REPORT_SLACK,
        "halt reported after {report:?}"
    );
}

// Access that starts a loss at its Nth hub access, before running it
// A loss landing between two lock holds of a call
struct LossAt<'a> {
    state: &'a RpcState,
    session: crate::SessionId,
    cause: crate::sessions::HubLoss,
    access: usize,
    accesses: usize,
}

impl crate::sessions::HubAccess<HubWorker> for LossAt<'_> {
    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<HubWorker>) -> R) -> R {
        self.accesses += 1;
        let lose = self.accesses == self.access;
        let (session, cause) = (self.session, self.cause);
        let mut state = self.state;
        state.with(|hub| {
            if lose {
                test_driver::begin_loss(hub, session, cause).unwrap();
            }
            f(hub)
        })
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        let mut state = self.state;
        state.discover()
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<HubWorker, WorkerError> {
        let mut state = self.state;
        state.start(probe)
    }

    fn wait_deadlines(&self) -> crate::sessions::WaitDeadlines {
        crate::sessions::HubAccess::wait_deadlines(&self.state)
    }

    type Door = BoundDoor;

    fn bind_door(
        &mut self,
        session: crate::SessionId,
        probe: &ProbeRecord,
        serial: &crate::sessions::ProbeSerial,
    ) -> Option<BoundDoor> {
        let mut state = self.state;
        state.bind_door(session, probe, serial)
    }

    fn serve_door(&mut self, session: crate::SessionId, door: BoundDoor, recorded: Option<u64>) {
        let mut state = self.state;
        state.serve_door(session, door, recorded);
    }
}

// Scripted success state logging worker commands (restart budget given)
fn detach_race_state(log: &Path, max_restarts: u32) -> RpcState {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            scripted_worker(),
            &["success", "--command-log", log.to_str().unwrap()],
        ),
        max_restarts,
        ..scripted_worker_config()
    };
    RpcState::with_supervisor(config, shipped_catalog())
}

// Detach with a loss at the given hub access, none past the last
// Reply and the detach lines the worker logged
fn detach_with_loss_at(
    state: &RpcState,
    owner: &ConnectionCredential,
    log: &Path,
    cause: crate::sessions::HubLoss,
    access: usize,
) -> (Value, usize) {
    let session = attached_session_id(state, owner);
    let mut hub = LossAt {
        state,
        session,
        cause,
        access,
        accesses: 0,
    };
    let reply = session::execute_detach(
        &mut hub,
        owner,
        RpcId::Number(1),
        session,
        &mut crate::sessions::CommandTiming::default(),
        None,
    );
    // begin_loss starts no rebuild try (the product always runs one), so
    // end the try's part of the release hold here (no-op when none)
    state
        .lock()
        .hub
        .end_release(session, crate::ReleasePart::TryEnd);
    let reply = serde_json::to_value(reply).unwrap();
    // Never an error (a refusal of the race must not reach the wire)
    assert!(reply.get("error").is_none(), "{reply}");
    let text = std::fs::read_to_string(log).unwrap_or_default();
    (reply, text.lines().filter(|line| *line == "detach").count())
}

// Session closed: none listed, probe free for a new attach
fn closed_and_free(state: &RpcState, owner: &ConnectionCredential) {
    let listed = call_as(
        state,
        owner,
        &mut Negotiation::Accepted,
        "session.list",
        None,
    );
    assert_eq!(listed["result"]["sessions"], json!([]), "{listed}");
    let attached = attach_scripted(state, owner);
    assert!(attached.get("result").is_some(), "{attached}");
}

// Loss after first detach check (access 1), before command start
// Closes the session as recovering, no worker command
#[test]
fn a_detach_that_races_a_loss_closes_the_session_without_its_worker() {
    use crate::sessions::HubLoss;
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let log = std::env::temp_dir().join(format!("opi-hub-detach-race-{}.log", std::process::id()));
    let owner = ConnectionCredential::issue();
    let recovering = |reply: &Value| {
        let result = &reply["result"];
        assert_eq!(result["outcome"], "released_unknown", "{reply}");
        assert_eq!(result["reason"], "session_recovering", "{reply}");
        assert_eq!(result["initial_state"], "unknown", "{reply}");
        assert_eq!(result["resulting_state"], "unknown", "{reply}");
    };
    for (access, races) in [(2, true), (usize::MAX, false), (1, true)] {
        let _ = std::fs::remove_file(&log);
        let state = detach_race_state(&log, 4);
        let (reply, detaches) =
            detach_with_loss_at(&state, &owner, &log, HubLoss::OperationTimedOut, access);
        if races {
            recovering(&reply);
            assert_eq!(detaches, 0, "access {access}: {reply}");
        } else {
            // Scripted worker release answer
            assert_eq!(reply["result"]["reason"], "release_not_observed", "{reply}");
            assert_eq!(detaches, 1, "{reply}");
        }
        closed_and_free(&state, &owner);
    }
    let _ = std::fs::remove_file(&log);
}

// Crash between first detach check and command start, budget spent
// Closes the session reattach_failed, no worker command
#[test]
fn a_detach_that_races_a_spent_restart_budget_closes_it_reattach_failed() {
    use crate::sessions::HubLoss;
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let log = std::env::temp_dir().join(format!(
        "opi-hub-detach-race-budget-{}.log",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&log);
    let owner = ConnectionCredential::issue();
    let state = detach_race_state(&log, 0);
    let (reply, detaches) = detach_with_loss_at(&state, &owner, &log, HubLoss::WorkerCrashed, 2);
    assert_eq!(reply["result"]["outcome"], "released_unknown", "{reply}");
    assert_eq!(reply["result"]["reason"], "reattach_failed", "{reply}");
    assert_eq!(detaches, 0, "{reply}");
    closed_and_free(&state, &owner);
    let _ = std::fs::remove_file(&log);
}

// Uncertain failure is one worker_failure marks target state unknown
#[test]
fn an_uncertain_failure_is_one_whose_data_says_the_target_state_is_unknown() {
    let typed = |uncertain: bool| WorkerError::Typed {
        code: WorkerErrorCode::FlashFailed,
        message: "failed".into(),
        target_state_uncertain: uncertain.into(),
        flash_unchanged: false,
        verify_effect: None,
    };
    for (error, uncertain) in [
        (WorkerError::Crashed, true),
        (WorkerError::Stopped, true),
        (WorkerError::Timeout, true),
        (WorkerError::Ipc("gone".into()), true),
        (WorkerError::Malformed("bad".into()), true),
        (typed(true), true),
        (typed(false), false),
        (WorkerError::Cancelled, false),
        (WorkerError::Aborted, true),
        (WorkerError::QueueFull, false),
    ] {
        assert_eq!(uncertain_failure(&error), uncertain, "{error:?}");
    }
}

// Recovery event names the code the worker sent, uncertain state wins
#[test]
fn a_rebuild_event_names_the_code_the_worker_failed_with() {
    use opi_protocol::TargetStateKnowledge::{Known, Uncertain};
    for (code, knowledge, reason) in [
        (WorkerErrorCode::ProbeFailed, Known, "probe_failed"),
        (
            WorkerErrorCode::ProbeDisconnected,
            Known,
            "probe_disconnected",
        ),
        (WorkerErrorCode::TargetLost, Known, "target_lost"),
        (WorkerErrorCode::ProbeFailed, Uncertain, "outcome_uncertain"),
    ] {
        let (state, workers) = scripted_state();
        let owner = ConnectionCredential::issue();
        let session = scripted_attach(&state, &owner);
        let watcher = ConnectionCredential::issue();
        let (_, mut subscription) = state.lock().hub.subscribe(&watcher);
        workers.script().set_status(Err(crate::WorkerError::Typed {
            code,
            message: "scripted".into(),
            target_state_uncertain: knowledge,
            flash_unchanged: false,
            verify_effect: None,
        }));
        call_as(
            &state,
            &owner,
            &mut Negotiation::Accepted,
            "session.status",
            Some(json!({"session_id": session})),
        );
        let events = state.lock().hub.poll(&mut subscription).unwrap();
        let sent = events
            .iter()
            .map(|event| serde_json::to_value(notification(event)).unwrap())
            .find(|sent| sent["method"] == "session.target_recovered")
            .unwrap_or_else(|| panic!("{code:?} {knowledge:?}: {events:?}"));
        assert_eq!(sent["params"]["reason"], reason, "{knowledge:?}: {sent}");
    }
}

// Mark clear goes out as state change of same params, mark absent
#[test]
fn a_flash_mark_clear_reaches_the_wire_as_a_state_change() {
    let (hub, _finished) = installed();
    let mut hub = hub.lock().unwrap();
    let (snapshots, mut subscription) = hub.subscribe(&ConnectionCredential::issue());
    let session = snapshots[0].session_id;
    hub.mark_flash_uncertain(session, 1_000).unwrap();
    hub.clear_flash_uncertain(session).unwrap();
    let events = hub.poll(&mut subscription).unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    let sent = serde_json::to_value(notification(&events[0])).unwrap();
    assert_eq!(sent["method"], "session.state_changed", "{sent}");
    let status = &sent["params"]["status"];
    assert!(status["session_id"].is_string(), "{sent}");
    assert!(status.get("flash_uncertain_since_ms").is_none(), "{sent}");
    let mut as_state = events[0].clone();
    let crate::sessions::SessionEventKind::FlashMarkChanged { status } = as_state.kind else {
        panic!("{as_state:?}");
    };
    as_state.kind = crate::sessions::SessionEventKind::StateChanged { status };
    assert_eq!(sent, serde_json::to_value(notification(&as_state)).unwrap());
    // Session log writes same State line
    assert_eq!(
        format!("{:?}", hub::line_kind(&events[0])),
        format!("{:?}", hub::line_kind(&as_state))
    );
}

// Flash members ride on whatever error replaced flash error, code kept
#[test]
fn flash_members_ride_on_the_final_error_and_keep_its_code() {
    let report = crate::sessions::long_op::Report {
        stage: opi_protocol::FlashProgressStage::Program,
        bytes_done: 512,
        total_bytes: 1024,
    };
    // Replacement start failure answered instead of flash error
    let start = session_error(
        &SessionError::Worker(WorkerError::Ipc("scripted start failure".into())),
        Method::FlashProgram,
    );
    let before = error_reply(RpcId::Number(7), "", start.clone())
        .error
        .unwrap();
    let flash = with_flash_members(start, Method::FlashProgram, Some(&report));
    let error = error_reply(RpcId::Number(7), "", flash).error.unwrap();
    assert_eq!(error.code, before.code);
    let mut expected = before.data.unwrap();
    expected["next_step"] = json!("flash.program");
    expected["last_progress"] = json!({"stage": "program", "bytes_done": 512, "total_bytes": 1024});
    assert_eq!(error.data.unwrap(), expected);
    // Erase with no report forwarded, met stale generation after reply
    let stale = session_error(&SessionError::StaleGeneration, Method::FlashErase);
    let stale = with_flash_members(stale, Method::FlashErase, None);
    let error = error_reply(RpcId::Number(8), "", stale).error.unwrap();
    assert_eq!(error.code, -32016);
    assert_eq!(
        error.data.unwrap(),
        json!({"code": "stale_generation", "action": "check_target", "target_state_uncertain": true, "next_step": "flash.erase"})
    );
}

// Error replacing an uncertain flash error keeps its own row
// Adds exactly next_step and last_progress, the cross-row rule
#[test]
fn a_replacing_error_keeps_its_row_and_adds_only_the_flash_members() {
    let report = crate::sessions::long_op::Report {
        stage: opi_protocol::FlashProgressStage::Program,
        bytes_done: 512,
        total_bytes: 1024,
    };
    // Recovery, replacement start and command loss
    let replacing = [
        SessionError::StaleGeneration,
        SessionError::SessionDetached {
            under_reset_hint: false,
        },
        SessionError::ProbeNeedsReplug {
            probe: "scripted-probe".into(),
            error: "probe open failed".into(),
        },
        SessionError::Worker(WorkerError::Ipc("scripted start failure".into())),
        SessionError::Worker(WorkerError::Crashed),
    ];
    let mut landed = Vec::new();
    for error in &replacing {
        let plain = session_error(error, Method::FlashProgram);
        landed.push(assert_contract_row(&plain, &format!("{error:?}")));
        let before = serde_json::to_value(error_data(plain.clone())).unwrap();
        let flash = with_flash_members(plain, Method::FlashProgram, Some(&report));
        let after = serde_json::to_value(error_data(flash)).unwrap();
        let mut expected = before.clone();
        expected["next_step"] = json!("flash.program");
        expected["last_progress"] =
            json!({"stage": "program", "bytes_done": 512, "total_bytes": 1024});
        assert_eq!(after, expected, "{error:?}");
    }
    let rows: Vec<(i64, &str)> = landed
        .iter()
        .map(|(code, word, _)| (*code, word.as_str()))
        .collect();
    assert_eq!(
        rows,
        [
            (-32016, "stale_generation"),
            (-32012, "session_detached"),
            (-32018, "probe_needs_replug"),
            (-32025, "worker_ipc"),
            (-32025, "worker_crashed"),
        ]
    );
}

// Flash to a worker already stopped never reaches it
// Uncertain answer then carries no members, session gets no mark
#[tokio::test]
async fn a_flash_the_worker_never_took_carries_no_members_and_sets_no_mark() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    // Flash scenario for its exact target identity (flash never sent)
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &["crash-on-flash"]),
        ..scripted_worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog());
    let owner = ConnectionCredential::issue();
    let attached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": SCRIPTED_PROBE, "target": "stm32f030c8"})),
    );
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    let id: crate::SessionId = session.as_str().unwrap().parse().unwrap();
    // Supervisor gone, opi-hub not told (next send fails before hand-off)
    let worker = state.inner.lock().unwrap().hub.worker_of(id).unwrap();
    worker.shutdown().unwrap();
    assert_eq!(worker.shutdown(), Err(WorkerError::Stopped));
    let lost = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "flash.program",
        Some(
            json!({"session_id": session, "client_id": "cli", "format": "raw",
                    "image": "AA==", "base_address": 0x0800_0000_u32}),
        ),
    );
    assert_eq!(lost["error"]["code"], -32025, "{lost}");
    assert_eq!(
        lost["error"]["data"],
        json!({"code": "worker_stopped", "action": "check_target", "origin": "worker", "target_state_uncertain": true}),
        "{lost}"
    );
    let status = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.status",
        Some(json!({"session_id": session})),
    );
    assert!(
        status["result"].get("flash_uncertain_since_ms").is_none(),
        "{status}"
    );
}

// Scripted hub in scenario with a session on target
//   return: the state, its owner and the session id
fn program_session(scenario: &str, target: &str) -> (RpcState, ConnectionCredential, Value) {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &[scenario]),
        ..scripted_worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog());
    let owner = ConnectionCredential::issue();
    let attached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": SCRIPTED_PROBE, "target": target})),
    );
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{scenario}: {attached}");
    (state, owner, session)
}

// flash.program of three raw bytes, verified or not
fn program_reply(
    state: &RpcState,
    owner: &ConnectionCredential,
    session: &Value,
    verify: bool,
) -> Value {
    call_as(
        state,
        owner,
        &mut Negotiation::Accepted,
        "flash.program",
        Some(
            json!({"session_id": session, "client_id": "cli", "format": "raw", "image": "AQID",
                    "base_address": 0x0800_0000_u32, "verify": verify}),
        ),
    )
}

// Written program whose run reset did not restart answers -32028
// Data: contract message, outcome and bytes
#[tokio::test]
async fn a_written_program_whose_run_reset_did_not_restart_answers_program_reset_failed() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let contract = contract_file("openrpc.json");
    let row = contract["x-error-codes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["code"] == -32028)
        .unwrap()
        .clone();
    let (state, owner, session) = program_session("reset-fails-after-program", "stm32f030c8");
    for (verify, outcome) in [(true, "verified"), (false, "programmed")] {
        let reply = program_reply(&state, &owner, &session, verify);
        assert!(reply.get("result").is_none(), "{reply}");
        let error = &reply["error"];
        assert_eq!(error["code"], -32028, "{reply}");
        assert_eq!(error["message"], row["message"], "{reply}");
        let data = &error["data"];
        assert_eq!(data["code"], "program_reset_failed", "{reply}");
        assert_eq!(data["action"], "check_target", "{reply}");
        assert_eq!(data["target_state_uncertain"], false, "{reply}");
        assert_eq!(data["outcome"], outcome, "{reply}");
        assert_eq!(data["bytes_written"], 3, "{reply}");
    }
}

// flash.program or flash.verify of an image, at base when there is one
fn flashed_at(
    (state, owner, session): &(RpcState, ConnectionCredential, Value),
    method: &str,
    (format, image): (&str, &str),
    base: Option<u32>,
) -> Value {
    let mut params =
        json!({"session_id": session, "client_id": "cli", "format": format, "image": image});
    if let Some(base) = base {
        params["base_address"] = json!(base);
    }
    call_as(
        state,
        owner,
        &mut Negotiation::Accepted,
        method,
        Some(params),
    )
}

// Images of the scripted worker, which puts every elf and hex at 0x08000000
const ELF_IMAGE: (&str, &str) = ("elf", "f0VMRgEBAQ==");
// :00000001FF
const HEX_IMAGE: (&str, &str) = ("hex", "OjAwMDAwMDAxRkYK");
const RAW_IMAGE: (&str, &str) = ("raw", "AQID");

// Line of a base address of 0x08004000 that the image did not use
fn unused_base_line() -> Value {
    json!([
        "base_address 0x08004000 was not used: an elf or hex image has its own addresses \
         (lowest 0x08000000)"
    ])
}

// The answer names where the image is, not the base address of the request
#[tokio::test]
async fn a_program_and_a_verify_answer_the_address_of_the_image() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let session = program_session("success", "stm32f030c8");
    for method in ["flash.program", "flash.verify"] {
        for (image, base, address, warnings) in [
            (
                ELF_IMAGE,
                Some(0x0800_4000),
                0x0800_0000,
                Some(unused_base_line()),
            ),
            (ELF_IMAGE, None, 0x0800_0000, None),
            (
                HEX_IMAGE,
                Some(0x0800_4000),
                0x0800_0000,
                Some(unused_base_line()),
            ),
            (HEX_IMAGE, None, 0x0800_0000, None),
            (RAW_IMAGE, Some(0x0800_4000), 0x0800_4000, None),
        ] {
            let reply = flashed_at(&session, method, image, base);
            let result = &reply["result"];
            assert_eq!(result["affected_address"], address, "{method}: {reply}");
            assert_eq!(
                result.get("warnings"),
                warnings.as_ref(),
                "{method}: {reply}"
            );
        }
    }
}

// A failed run reset still tells that the base address was not used
#[tokio::test]
async fn a_failed_run_reset_keeps_the_unused_base_line() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let session = program_session("reset-fails-after-program", "stm32f030c8");
    let reply = flashed_at(&session, "flash.program", ELF_IMAGE, Some(0x0800_4000));
    assert_eq!(reply["error"]["code"], -32028, "{reply}");
    assert_eq!(
        reply["error"]["data"]["warnings"],
        unused_base_line(),
        "{reply}"
    );
}

// The worker named no address, so the request's base address is not given for one
#[test]
fn a_flash_reply_without_an_address_answers_none() {
    let format = opi_protocol::ImageFormat::Raw;
    let base_address = Some(0x0800_4000);
    let verify = WorkerCommand::FlashVerify {
        image_path: String::new(),
        format,
        base_address,
        skip_sections: Vec::new(),
    };
    let program = WorkerCommand::FlashProgram {
        image_path: String::new(),
        format,
        base_address,
        verify: false,
        runs: Vec::new(),
        reset: opi_protocol::ResetAfterProgram::Run,
        chip_erase: false,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    };
    for (method, command) in [
        (Method::FlashProgram, program),
        (Method::FlashVerify, verify),
    ] {
        let affected = flash_affected(&command);
        let reply = WorkerReply::FlashResult {
            bytes_written: 0,
            outcome: FlashOutcome::Verified,
            restarted: false,
            rtt_control_block: None,
            lowest_address: None,
            warnings: Vec::new(),
            verify_effect: None,
            reset_halted: false,
        };
        let rendered = render_reply(method, 7, reply, &affected).unwrap();
        assert_eq!(rendered["affected_address"], Value::Null, "{rendered}");
        assert_eq!(rendered["affected_region"], "main", "{rendered}");
    }
}

// A flash that failed is an error without an address and without lines
#[tokio::test]
async fn a_failed_flash_says_nothing_of_the_unused_base() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let session = program_session("uncertain-on-flash", "stm32f030c8");
    let reply = flashed_at(&session, "flash.program", ELF_IMAGE, Some(0x0800_4000));
    let error = &reply["error"];
    assert_eq!(error["data"]["code"], "flash_failed", "{reply}");
    assert!(error["data"].get("warnings").is_none(), "{reply}");
    assert!(!reply.to_string().contains("base_address"), "{reply}");
}

// An erase has no image: it answers the start of the range asked for
#[tokio::test]
async fn a_range_erase_answers_the_start_of_its_range() {
    const START: u32 = 0x0800_4000;
    const END: u32 = 0x0800_8000;
    let _one_start = SCRIPTED_STARTS.lock().await;
    let (state, owner, session) = program_session("success", "stm32f030c8");
    let reply = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "flash.erase",
        Some(
            json!({"session_id": session, "client_id": "cli", "region": "main",
                    "start": START, "end": END,
                    "erase_token": {"target": "STM32F030C8", "region": "main",
                                    "range": {"start": START, "end": END}}}),
        ),
    );
    assert_eq!(reply["result"]["affected_address"], START, "{reply}");
}

// The contract lists a program's failed reset, and the warnings it carries
#[test]
fn the_contract_declares_the_failed_reset_of_a_program_with_its_warnings() {
    let contract = contract_file("openrpc.json");
    let row = |rows: &Value, key: &str, value: Value| {
        let found = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row[key] == value);
        found.cloned().unwrap_or_else(|| panic!("no {key} {value}"))
    };
    let program = row(&contract["methods"], "name", json!("flash.program"));
    let _declared = row(&program["errors"], "code", json!(-32028));
    let failed = row(&contract["x-error-codes"], "code", json!(-32028));
    let warnings = row(&failed["reasons"][0]["members"], "name", json!("warnings"));
    assert_eq!(warnings["required"], false, "{failed}");
    let errors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/ERRORS.md");
    let errors = std::fs::read_to_string(errors).unwrap();
    let listed = errors
        .lines()
        .find(|line| line.starts_with("| `program_reset_failed` |"));
    assert!(listed.unwrap().contains("`warnings`"), "{listed:?}");
}

// Run reset failure after a write outside boot flash keeps warnings
// Warnings in -32028 data only when the write had some
#[test]
fn a_program_reset_failure_carries_the_warnings_of_its_write() {
    let data = |warnings: Vec<String>| {
        let replied = Ok(WorkerReply::FlashResult {
            bytes_written: 4,
            outcome: opi_protocol::FlashOutcome::Verified,
            restarted: false,
            rtt_control_block: None,
            lowest_address: None,
            warnings,
            reset_halted: false,
            verify_effect: None,
        });
        let error = operation::reset_failure(true, &replied).unwrap();
        serde_json::to_value(error_data(error)).unwrap()
    };
    let written = 0x0810_0000..0x0810_0004;
    let lines = opi_protocol::outside_boot_warnings(
        std::slice::from_ref(&written),
        &[(0x0810_0000..0x0811_0000, Some("DATA"))],
    );
    let warned = data(lines.clone());
    assert_eq!(warned["code"], "program_reset_failed", "{warned}");
    assert_eq!(warned["outcome"], "verified", "{warned}");
    assert_eq!(warned["bytes_written"], 4, "{warned}");
    assert_eq!(warned["warnings"], json!(lines), "{warned}");
    let boot_only = data(Vec::new());
    assert!(boot_only.get("warnings").is_none(), "{boot_only}");
}

// Verified program whose run reset failed still ends the flash cleanly:
// an earlier flash-uncertain mark is cleared and its record dropped
#[tokio::test]
async fn a_program_whose_run_reset_failed_clears_the_mark_and_drops_the_record() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let (state, owner, session) = program_session("reset-fails-after-program", "stm32f030c8");
    let id: crate::SessionId = session.as_str().unwrap().parse().unwrap();
    {
        let mut inner = state.inner.lock().unwrap();
        inner.hub.mark_flash_uncertain(id, 1_000).unwrap();
        // Failed record on the session probe and target
        inner
            .hub
            .add_flash_records(vec![crate::sessions::long_op::FlashUncertainRecord {
                selector: SCRIPTED_PROBE.into(),
                serial: None,
                target: Some("STM32F030C8".into()),
                at_ms: 1_000,
                last_progress: None,
                kind: crate::sessions::long_op::FlashRecordKind::Failed,
                reason: None,
            }]);
        assert_eq!(inner.hub.flash_records().len(), 1);
    }
    let marked = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.status",
        Some(json!({"session_id": session})),
    );
    assert!(
        marked["result"].get("flash_uncertain_since_ms").is_some(),
        "{marked}"
    );
    let reply = program_reply(&state, &owner, &session, true);
    assert_eq!(reply["error"]["code"], -32028, "{reply}");
    let status = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.status",
        Some(json!({"session_id": session})),
    );
    assert!(
        status["result"].get("flash_uncertain_since_ms").is_none(),
        "{status}"
    );
    assert!(state.inner.lock().unwrap().hub.flash_records().is_empty());
}

// Session of a scripted worker run with args, attached to the F030
fn verify_session(args: &[&str]) -> (RpcState, ConnectionCredential, Value) {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), args),
        ..scripted_worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog());
    let owner = ConnectionCredential::issue();
    let attached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": SCRIPTED_PROBE, "target": "stm32f030c8"})),
    );
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{args:?}: {attached}");
    (state, owner, session)
}

// flash.verify of three raw bytes
fn verify_reply(state: &RpcState, owner: &ConnectionCredential, session: &Value) -> Value {
    call_as(
        state,
        owner,
        &mut Negotiation::Accepted,
        "flash.verify",
        Some(
            json!({"session_id": session, "client_id": "cli", "format": "raw", "image": "AQID",
                    "base_address": 0x0800_0000_u32}),
        ),
    )
}

// Flash mark of a session, None without one
fn session_mark(state: &RpcState, owner: &ConnectionCredential, session: &Value) -> Option<u64> {
    let status = call_as(
        state,
        owner,
        &mut Negotiation::Accepted,
        "session.status",
        Some(json!({"session_id": session})),
    );
    assert!(status["result"].is_object(), "{status}");
    status["result"]
        .get("flash_uncertain_since_ms")
        .map(|mark| mark.as_u64().unwrap())
}

// Set a session's flash mark as a failed flash would
fn set_mark(state: &RpcState, session: &Value, at_ms: u64) {
    let id: crate::SessionId = session.as_str().unwrap().parse().unwrap();
    state
        .inner
        .lock()
        .unwrap()
        .hub
        .mark_flash_uncertain(id, at_ms)
        .unwrap();
}

// A matching image answers verified, writes nothing, sends only the
// verify, never a program, and is a verify in the action log
#[tokio::test]
async fn a_verify_of_a_matching_image_answers_verified_and_sends_only_the_verify() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let log = std::env::temp_dir().join(format!("opi-hub-verify-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&log);
    let (state, owner, session) =
        verify_session(&["success", "--command-log", log.to_str().unwrap()]);
    let (dir, folder) = crate::action_log::tests::state_folder();
    let state = state.with_action_log_settings(folder, Settings::default());
    let reply = verify_reply(&state, &owner, &session);
    let result = &reply["result"];
    assert_eq!(result["outcome"], "verified", "{reply}");
    assert_eq!(result["bytes_written"], 0, "{reply}");
    let lines = logged(&log);
    let _ = std::fs::remove_file(&log);
    let count = |tag: &str| lines.iter().filter(|line| line.as_str() == tag).count();
    assert_eq!(count("flash_verify"), 1, "{lines:?}");
    assert_eq!(count("flash_program"), 0, "{lines:?}");
    let until = std::time::Instant::now() + crate::lifecycle::SESSION_LOG_EXIT_WAIT;
    assert!(state.actions().flush_until(until).ended);
    let actions = lines_of(&log_file(&dir));
    assert_eq!(actions.len(), 1, "{actions:?}");
    assert_eq!(actions[0]["event"], "flash_verify", "{actions:?}");
}

// A mismatch is a verify_failed result, not an error
#[tokio::test]
async fn a_verify_whose_flash_differs_answers_a_verify_failed_result() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let (state, owner, session) = verify_session(&["verify-failed-on-program"]);
    let reply = verify_reply(&state, &owner, &session);
    assert!(reply.get("error").is_none(), "{reply}");
    assert_eq!(reply["result"]["outcome"], "verify_failed", "{reply}");
    assert_eq!(reply["result"]["bytes_written"], 0, "{reply}");
    assert_eq!(session_mark(&state, &owner, &session), None);
}

// A lost verify answers as a lost program does and leaves no flash mark
#[tokio::test]
async fn a_lost_verify_answers_as_a_lost_program_and_leaves_no_mark() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let (state, owner, session) = verify_session(&["crash-on-flash"]);
    let lost = verify_reply(&state, &owner, &session);
    let (program_state, program_owner, program_session) = verify_session(&["crash-on-flash"]);
    let program = program_reply(&program_state, &program_owner, &program_session, true);
    assert_eq!(program["error"]["code"], -32025, "{program}");
    assert_eq!(lost["error"]["code"], program["error"]["code"], "{lost}");
    assert_eq!(session_mark(&state, &owner, &session), None);
}

// A verify writes no flash record: a lost verify leaves none, where a
// lost program leaves its record
#[tokio::test]
async fn a_lost_verify_leaves_no_flash_record_where_a_lost_program_does() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let records = |state: &RpcState| state.inner.lock().unwrap().hub.flash_records().len();
    let (state, owner, session) = verify_session(&["crash-on-flash"]);
    let lost = verify_reply(&state, &owner, &session);
    assert_eq!(lost["error"]["code"], -32025, "{lost}");
    assert_eq!(records(&state), 0, "{lost}");
    let (state, owner, session) = verify_session(&["crash-on-flash"]);
    let program = program_reply(&state, &owner, &session, true);
    assert_eq!(program["error"]["code"], -32025, "{program}");
    assert_eq!(records(&state), 1, "{program}");
}

// A verify, verified or verify_failed, keeps an earlier flash mark: only
// a program clears it
#[tokio::test]
async fn a_verify_keeps_the_flash_mark_whether_it_matched_or_not() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let (state, owner, session) = verify_session(&["success"]);
    set_mark(&state, &session, 1_000);
    assert_eq!(session_mark(&state, &owner, &session), Some(1_000));
    let reply = verify_reply(&state, &owner, &session);
    assert_eq!(reply["result"]["outcome"], "verified", "{reply}");
    assert_eq!(session_mark(&state, &owner, &session), Some(1_000));
    drop(state);
    let (state, owner, session) = verify_session(&["verify-failed-on-program"]);
    set_mark(&state, &session, 1_000);
    let reply = verify_reply(&state, &owner, &session);
    assert_eq!(reply["result"]["outcome"], "verify_failed", "{reply}");
    assert_eq!(session_mark(&state, &owner, &session), Some(1_000));
}

// After a verify the status is the core as read: a read-back verify
// leaves it as it was, one that ran the algorithm shows it halted at
// its reset
#[tokio::test]
async fn after_a_verify_the_status_is_the_core_as_read() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    for (scenario, ran) in [("success", false), ("verify-runs-algorithm", true)] {
        let (state, owner, session) = verify_session(&[scenario]);
        let id = session.as_str().unwrap();
        let before = status_of(&state, id);
        let reply = verify_reply(&state, &owner, &session);
        assert_eq!(
            reply["result"]["outcome"], "verified",
            "{scenario}: {reply}"
        );
        let after = status_of(&state, id);
        let state_of =
            |status: &Value| (status["run_state"].clone(), status["stop_reason"].clone());
        if ran {
            assert_eq!(
                state_of(&after),
                (json!("halted"), json!("reset")),
                "{after}"
            );
        } else {
            assert_eq!(state_of(&after), state_of(&before), "{scenario}: {after}");
        }
    }
}

// Verify takes only an image's params: program's other members refused,
// exactly one of image and upload
#[test]
fn a_verify_refuses_programs_other_params_and_needs_one_image() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut ready = Negotiation::Accepted;
    let base = json!({
        "session_id": "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e",
        "client_id": "cli",
        "format": "raw",
        "image": "AAAA",
        "base_address": 0x0800_0000,
    });
    for (name, value) in [
        ("erase_token", json!("t")),
        ("chip_erase", json!(true)),
        ("verify", json!(true)),
        ("reset", json!("run")),
    ] {
        let mut params = base.clone();
        params[name] = value;
        let error = call(&state, &mut ready, "flash.verify", Some(params))["error"].clone();
        assert_eq!(error["code"], -32602, "{name}: {error}");
        assert_eq!(
            error["message"],
            format!("unknown parameter {name}"),
            "{name}"
        );
    }
    let mut none = base.clone();
    none.as_object_mut().unwrap().remove("image");
    let mut both = base.clone();
    both["upload"] = json!("upl-1");
    for params in [none, both] {
        let error = call(&state, &mut ready, "flash.verify", Some(params.clone()))["error"].clone();
        assert_eq!(error["code"], -32602, "{params}: {error}");
    }
}

// Flash lost while its replacement cannot start answers start failure
// That answer still names next step, session detached with mark
#[tokio::test]
async fn a_lost_flash_whose_replacement_cannot_start_still_names_its_next_step() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    // Replacement sees earlier attach in command log and exits at hello
    let log = std::env::temp_dir().join(format!(
        "opi-hub-flash-restart-fails-{}.log",
        std::process::id()
    ));
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            scripted_worker(),
            &[
                "crash-on-flash-restart-fails",
                "--command-log",
                log.to_str().unwrap(),
            ],
        ),
        // One rebuild allowed, so replacement start is tried
        max_restarts: 1,
        ..scripted_worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog());
    let owner = ConnectionCredential::issue();
    let attached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": SCRIPTED_PROBE, "target": "stm32f030c8"})),
    );
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    let lost = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "flash.program",
        Some(
            json!({"session_id": session, "client_id": "cli", "format": "raw",
                    "image": "AA==", "base_address": 0x0800_0000_u32}),
        ),
    );
    let data = &lost["error"]["data"];
    assert_eq!(data["next_step"], "flash.program", "{lost}");
    assert!(data.get("last_progress").is_none(), "{lost}");
    let status = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.status",
        Some(json!({"session_id": session})),
    );
    assert_eq!(status["result"]["run_state"], "detached", "{status}");
    // Replacement start failed, not spent restart budget of same wire code
    let id: crate::SessionId = session.as_str().unwrap().parse().unwrap();
    let reason = state.inner.lock().unwrap().hub.detach_reason(id);
    assert!(
        matches!(
            reason,
            Ok(Some(
                crate::sessions::ReattachFailure::WorkerStartFailed { .. }
            ))
        ),
        "{reason:?}"
    );
    assert!(
        status["result"]["flash_uncertain_since_ms"].is_u64(),
        "{status}"
    );
    let _ = std::fs::remove_file(log);
}

// Production-like access keeping each rebuild door bound address
// Closes the session at its Nth hub access, before running (0: none)
struct DoorRig<'a> {
    state: &'a RpcState,
    close_at: usize,
    accesses: usize,
    session: crate::SessionId,
    bound: &'a mut Vec<Option<std::net::SocketAddr>>,
}

impl crate::sessions::HubAccess<HubWorker> for DoorRig<'_> {
    type Door = BoundDoor;

    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<HubWorker>) -> R) -> R {
        self.accesses += 1;
        let (session, close) = (self.session, self.accesses == self.close_at);
        let mut state = self.state;
        state.with(|hub| {
            if close {
                drop(hub.close_session(session).unwrap());
            }
            f(hub)
        })
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        let mut state = self.state;
        state.discover()
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<HubWorker, WorkerError> {
        let mut state = self.state;
        state.start(probe)
    }

    fn wait_deadlines(&self) -> crate::sessions::WaitDeadlines {
        crate::sessions::HubAccess::wait_deadlines(&self.state)
    }

    fn bind_door(
        &mut self,
        session: crate::SessionId,
        probe: &ProbeRecord,
        serial: &crate::sessions::ProbeSerial,
    ) -> Option<BoundDoor> {
        let mut state = self.state;
        let door = state.bind_door(session, probe, serial)?;
        self.bound
            .push(crate::sessions::RebuildDoor::opened(&door).map(|(address, _)| address));
        Some(door)
    }

    fn serve_door(&mut self, session: crate::SessionId, door: BoundDoor, recorded: Option<u64>) {
        let mut state = self.state;
        state.serve_door(session, door, recorded);
    }
}

// Scripted worker state with one crash rebuild (built on this runtime)
// Command log tells a replacement worker it replaces one
fn door_state(scenario: &str) -> RpcState {
    let log = std::env::temp_dir().join(format!(
        "opi-hub-rebuild-door-{}-{}.log",
        std::process::id(),
        DOOR_LOGS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&log);
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            scripted_worker(),
            &[scenario, "--command-log", log.to_str().unwrap()],
        ),
        max_restarts: 1,
        ..scripted_worker_config()
    };
    RpcState::with_supervisor(config, shipped_catalog())
}

// Command logs of door states (one per state)
static DOOR_LOGS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

// Worker crash rebuild of session (close at Nth access, 0: none)
// Addresses the rebuild bound
fn crash_rebuild(
    state: &RpcState,
    session: crate::SessionId,
    close_at: usize,
) -> Vec<Option<std::net::SocketAddr>> {
    let mut bound = Vec::new();
    let rig = DoorRig {
        state,
        close_at,
        accesses: 0,
        session,
        bound: &mut bound,
    };
    let _ = test_driver::handle_loss(rig, session, crate::sessions::HubLoss::WorkerCrashed);
    bound
}

// Recorded GDB door of session (None while none)
fn open_door(state: &RpcState, session: crate::SessionId) -> Option<crate::sessions::GdbEndpoint> {
    state.with_hub(|hub| hub.gdb_endpoint(session))
}

// Nothing listens on address any more
// A child another test just forked holds a copy of the listener until its
// exec, so a closed door may still take a connect for a moment
fn assert_refuses_connects(address: std::net::SocketAddr) {
    let until = std::time::Instant::now() + DOOR_REACTION;
    loop {
        let left = until.saturating_duration_since(std::time::Instant::now());
        assert!(!left.is_zero(), "{address} still takes connects");
        // A timeout is no refusal: an open door nobody serves fills its queue
        let tried = std::net::TcpStream::connect_timeout(&address, left);
        if tried.is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionRefused) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

// Reattached rebuild records a new door before its one state change
// That change reports connected with the new address, old one refuses
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_that_reattaches_records_a_door_before_its_state_change() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = door_state("success");
    let owner = ConnectionCredential::issue();
    let session = attached_session_id(&state, &owner);
    let old = open_door(&state, session).expect("attach opened no door");
    let watcher = ConnectionCredential::issue();
    let (_, mut subscription) = state.lock().hub.subscribe(&watcher);
    let bound = crash_rebuild(&state, session, 0);
    let new = open_door(&state, session).expect("rebuild opened no door");
    assert_eq!(bound, [Some(new.address)]);
    assert_ne!(new.id, old.id);
    let events = state.lock().hub.poll(&mut subscription).unwrap();
    let connected: Vec<_> = events
        .iter()
        .filter_map(|event| match &event.kind {
            crate::sessions::SessionEventKind::StateChanged { status }
                if status.state == crate::SessionState::Connected =>
            {
                Some(status.gdb_address)
            }
            _ => None,
        })
        .collect();
    assert_eq!(connected, [Some(new.address)], "{events:?}");
    assert_refuses_connects(old.address);
    assert!(std::net::TcpStream::connect_timeout(&new.address, DOOR_REACTION).is_ok());
}

// Attach answered but refused by the identity check detaches
// Door bound for it is dropped unrecorded (address refuses connects)
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_reattach_drops_its_bound_door() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = door_state("facts-change-on-restart");
    let owner = ConnectionCredential::issue();
    let session = attached_session_id(&state, &owner);
    let bound = crash_rebuild(&state, session, 0);
    let [Some(address)] = bound[..] else {
        panic!("one bound door expected: {bound:?}");
    };
    assert_eq!(open_door(&state, session), None);
    assert_refuses_connects(address);
}

// Session closed between bind and finish, at third hub access
// Door bound for it is dropped unrecorded
#[tokio::test(flavor = "multi_thread")]
async fn a_session_closed_during_the_rebuild_drops_its_bound_door() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = door_state("success");
    let owner = ConnectionCredential::issue();
    let session = attached_session_id(&state, &owner);
    let bound = crash_rebuild(&state, session, 3);
    let [Some(address)] = bound[..] else {
        panic!("one bound door expected: {bound:?}");
    };
    assert!(state.with_hub(|hub| hub.snapshots()).is_empty());
    assert_refuses_connects(address);
}

// Rebuild on a thread with no runtime, as the status poll
// Gets a door through the runtime handle kept at build
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_door_binds_from_a_thread_with_no_runtime() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = door_state("success");
    let owner = ConnectionCredential::issue();
    let session = attached_session_id(&state, &owner);
    let rebuilt = state.clone();
    let bound = std::thread::spawn(move || {
        assert!(tokio::runtime::Handle::try_current().is_err());
        crash_rebuild(&rebuilt, session, 0)
    })
    .join()
    .unwrap();
    let new = open_door(&state, session).expect("rebuild opened no door");
    assert_eq!(bound, [Some(new.address)]);
    assert!(std::net::TcpStream::connect_timeout(&new.address, DOOR_REACTION).is_ok());
}

// Shared or missing serial verdict rebuilds onto a system port
// Fallback flag set, not the table port of the probe serial
#[tokio::test(flavor = "multi_thread")]
async fn a_shared_or_missing_serial_rebuilds_onto_a_system_port() {
    use crate::sessions::ProbeSerial;
    let _one_start = SCRIPTED_STARTS.lock().await;
    for serial in [ProbeSerial::Shared, ProbeSerial::Missing] {
        let dir = port_table_dir(&format!("rebuild-{serial:?}"));
        let first = free_ports(1);
        let mut state = door_state("success");
        state.gdb_ports = Some(Arc::new(crate::gdb::ports::PortTable::load(
            &dir,
            crate::lifecycle::FolderFound::Private,
            first,
            1,
        )));
        let owner = ConnectionCredential::issue();
        let session = attached_session_id(&state, &owner);
        let attached = open_door(&state, session).expect("attach opened no door");
        assert_eq!(attached.address.port(), first, "{serial:?}");
        state.with_hub(|hub| hub.keep_probe_serial(session, serial.clone()));
        crash_rebuild(&state, session, 0);
        let new = open_door(&state, session).expect("rebuild opened no door");
        assert!(new.port_fallback, "{serial:?}");
        assert_ne!(new.address.port(), first, "{serial:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// Set only in the rebuild log child process
const REBUILD_LOG_CHILD: &str = "OPI_HUB_TEST_REBUILD_DOOR_LOG_CHILD";
const REBUILD_LOG_TEST: &str = "rpc::tests::a_rebuild_logs_the_door_closed_and_reopened";

// Rebuild logs door closed with its cause, then reopened on its address
// Log on stderr, so the rebuild runs in a child test process
#[test]
fn a_rebuild_logs_the_door_closed_and_reopened() {
    if std::env::var_os(REBUILD_LOG_CHILD).is_some() {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let state = door_state("success");
                let owner = ConnectionCredential::issue();
                let session = attached_session_id(&state, &owner);
                crash_rebuild(&state, session, 0);
                let new = open_door(&state, session).expect("rebuild opened no door");
                println!("REBUILT {session} {}", new.address);
            });
        return;
    }
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let child =
        opi_spawn::rerun_test(REBUILD_LOG_TEST, &[(REBUILD_LOG_CHILD, "1".as_ref())]).unwrap();
    let output = opi_spawn::wait_rerun(child, SCRIPTED_WORKER_START * 2)
        .expect("the rebuild log child did not finish");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}{stderr}");
    let (session, address) = stdout
        .lines()
        .find_map(|line| line.split_once("REBUILT "))
        .and_then(|(_, rest)| rest.split_once(' '))
        .unwrap_or_else(|| panic!("{stdout}"));
    let closed = format!("gdb: session {session}: door closed: worker_crashed");
    let reopened = format!("gdb: session {session}: door reopened on {address} after a rebuild");
    let lines: Vec<&str> = stderr.lines().collect();
    let at = |wanted: &str| lines.iter().position(|line| *line == wanted);
    assert!(
        matches!((at(&closed), at(&reopened)), (Some(closed), Some(reopened)) if closed < reopened),
        "{stderr}"
    );
}

// Reported step is in session status and list entry
// Session with no step refuses a GDB load as it refuses flash.program
#[tokio::test]
async fn the_flash_step_is_in_status_and_list_and_no_step_refuses_a_gdb_load() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    for (extra, step) in [
        (&[][..], Some(4000)),
        (&["--flash-step-ms", "none"][..], None),
    ] {
        let mut args = vec!["fill-progress"];
        args.extend_from_slice(extra);
        // No flash idle override, so the step alone times a flash
        let config = SupervisorConfig {
            program: WorkerProgram::scripted(scripted_worker(), &args),
            deadlines: CommandDeadlines {
                flash_idle: None,
                ..scripted_worker_config().deadlines
            },
            ..scripted_worker_config()
        };
        let state = RpcState::with_supervisor(config, shipped_catalog());
        let owner = ConnectionCredential::issue();
        let attached = call_as(
            &state,
            &owner,
            &mut Negotiation::Accepted,
            "session.attach",
            Some(json!({"client_id": "cli", "probe": SCRIPTED_PROBE, "target": "stm32f030c8"})),
        );
        let session = attached["result"]["status"]["session_id"].clone();
        assert!(session.is_string(), "{attached}");
        let id: crate::SessionId = session.as_str().unwrap().parse().unwrap();
        let status = call_as(
            &state,
            &owner,
            &mut Negotiation::Accepted,
            "session.status",
            Some(json!({"session_id": session})),
        );
        let listed = call_as(
            &state,
            &owner,
            &mut Negotiation::Accepted,
            "session.list",
            None,
        );
        let entry = &listed["result"]["sessions"][0];
        for read in [&attached["result"]["status"], &status["result"], entry] {
            assert_eq!(read["session_id"], session, "{read}");
            assert_eq!(
                read.get("flash_step_ms").and_then(Value::as_u64),
                step,
                "{read}"
            );
        }
        let loaded =
            state.flash_load_for(&owner, id, vec![(0x0800_0000, vec![0xAA; 4])], None, false);
        if step.is_some() {
            assert!(loaded.is_ok(), "{loaded:?}");
        } else {
            let refused = loaded.unwrap_err();
            assert_eq!(refused.code, CAPABILITY_UNAVAILABLE.0, "{refused:?}");
            let data = refused.data.unwrap();
            assert_eq!(data["code"], "no_flash_step");
            assert_eq!(data["target_state_uncertain"], false);
        }
    }
}

// State change of a stepped session carries the step on the wire
// As does its subscribe snapshot
#[test]
fn a_state_change_and_the_snapshot_carry_the_flash_step() {
    let mut hub = TestHub::new(
        ScriptedDiscoverySource::probes(vec![probe_record("p", "P")]),
        ScriptedWorkerFactory::default(),
    );
    let owner = ConnectionCredential::issue();
    let attach = WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: false,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    };
    let session = test_driver::attach_target(&mut hub, "p", &owner, attach).unwrap();
    let (snapshots, mut subscription) = hub.subscribe(&owner);
    assert_eq!(snapshots[0].status().flash_step_ms, Some(4000));
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    test_driver::execute_command(&mut hub, session, &owner, Method::DebugHalt, halt).unwrap();
    let changes: Vec<Value> = hub
        .poll(&mut subscription)
        .unwrap()
        .iter()
        .map(|event| serde_json::to_value(notification(event)).unwrap())
        .filter(|sent| sent["method"] == "session.state_changed")
        .collect();
    assert!(!changes.is_empty());
    for sent in changes {
        assert_eq!(sent["params"]["status"]["flash_step_ms"], 4000, "{sent}");
    }
}

// Counts and status not read at attach: null counts, false flags,
// state unknown until a status is read (a read 0 stays 0)
#[test]
fn unread_counts_are_null_and_an_unread_core_state_is_unknown_on_the_wire() {
    use crate::sessions::ScriptedAttach::Counts;
    for (count, wire) in [(None, Value::Null), (Some(0), json!(0))] {
        let (state, workers, _) = scripted_observed(FakeDetector::new());
        workers.script().set_attach(Counts(count, count));
        workers.script().set_status(Err(crate::WorkerError::Typed {
            code: WorkerErrorCode::CoreStateUnknown,
            message: "scripted".into(),
            target_state_uncertain: opi_protocol::TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        }));
        let attached = attach_at_speed(&state, &json!(4000));
        let status = &attached["result"]["status"];
        assert_eq!(status["run_state"], "unknown", "{attached}");
        assert_eq!(status["stop_reason"], Value::Null, "{attached}");
        let session = &status["session_id"];
        let told = call(
            &state,
            &mut Negotiation::Accepted,
            "session.capabilities",
            Some(json!({"session_id": session})),
        );
        let told = &told["result"];
        for unit in ["hardware_breakpoint", "watchpoint"] {
            assert_eq!(told.get(format!("{unit}_count")), Some(&wire), "{told}");
            assert_eq!(told[format!("{unit}s")], false, "{told}");
        }
        assert_eq!(told["debug"], true, "{told}");
        workers.script().set_status(Ok(WorkerReply::Status {
            run_state: opi_protocol::WorkerRunState::Running,
            stop_reason: None,
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        }));
        let session = session.as_str().unwrap();
        let mut next = std::time::Instant::now();
        let id = session.parse().unwrap();
        operation::poll_session(&state, id, Duration::from_millis(1), &mut next).unwrap();
        let later = status_of(&state, session);
        assert_eq!(later["run_state"], "running", "{later}");
    }
}

// Enforced memory limit is the advertised one for every facts shape
#[test]
fn the_enforced_memory_limit_is_the_advertised_one() {
    let snapshot = |facts| crate::SessionSnapshot {
        session_id: "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e".parse().unwrap(),
        attach_operation_id: 1,
        detached_reason: None,
        facts,
        probe_selector: "p".into(),
        probe_kind: opi_protocol::ProbeKind::CmsisDap,
        target: None,
        controller: None,
        observers: vec![],
        state: crate::SessionState::Connected,
        execution: crate::CoreExecution::Running,
        breakpoints: vec![],
        watchpoint_address: None,
        worker_generation: 1,
        event_seq: 0,
        gdb_address: None,
        gdb_port_fallback: false,
        gdb_door_withheld: None,
        flash_uncertain_since_ms: None,
        target_epoch: 1,
    };
    let facts = |limit| crate::SessionFacts {
        chip_erase_step_ms: None,
        erase_all_regions: Vec::new(),
        target: "t".into(),
        transport: opi_protocol::TargetTransport::Swd,
        cortex_m: true,
        under_reset: false,
        probe_serial: None,
        capabilities: None,
        hardware_breakpoint_count: None,
        watchpoint_count: None,
        max_memory_block_bytes: limit,
        flash_step_ms: None,
        ram_regions: Vec::new(),
        speed_khz: None,
        erase_sequence: false,
    };
    let cases = [
        (snapshot(None), MAX_MEMORY_BLOCK_BYTES),
        (snapshot(Some(facts(None))), MAX_MEMORY_BLOCK_BYTES),
        (snapshot(Some(facts(Some(0)))), 0),
        (snapshot(Some(facts(Some(256)))), 256),
        (snapshot(Some(facts(Some(16384)))), 16384),
        (snapshot(Some(facts(Some(65536)))), MAX_MEMORY_BLOCK_BYTES),
    ];
    for (snapshot, limit) in cases {
        let enforced = super::session::memory_block_limit(&snapshot);
        assert_eq!(enforced, limit);
        assert_eq!(capabilities(&snapshot)["max_memory_block_bytes"], limit);
    }
}

// probe.vtref of a probe kind probe-rs reads (jlink, stlink)

fn vtref_mv(state: &RpcState, probe: &str) -> Value {
    let reply = call(
        state,
        &mut Negotiation::Accepted,
        "probe.vtref",
        Some(json!({"probe": probe})),
    );
    assert!(reply.get("result").is_some(), "{reply}");
    reply["result"]["target_voltage_mv"].clone()
}

// One probe with capability words, every voltage read answers voltage
fn voltage_source(
    capabilities: &[&str],
    voltage: Result<Option<u64>, crate::worker::VoltageFailure>,
) -> ScriptedDiscoverySource {
    ScriptedDiscoverySource::probes(vec![kind_record("v", "SER-V", capabilities)])
        .with_voltage(voltage)
}

#[test]
fn vtref_reads_an_unheld_jlink_or_stlink_through_the_source() {
    for word in ["jlink", "stlink"] {
        let source = voltage_source(&["swd", word], Ok(Some(3300)));
        let state = discovering_state(shipped_catalog(), source.clone());
        assert_eq!(vtref_mv(&state, "v"), 3300, "{word}");
        assert_eq!(vtref_mv(&state, "SER-V"), 3300, "{word}");
        assert_eq!(source.voltage_calls(), 2, "{word}");
    }
}

#[test]
fn vtref_of_a_cmsis_dap_or_unknown_protocol_probe_starts_no_read() {
    for words in [
        &["swd", "cmsis-dap"][..],
        &["swd", "blackmagic"],
        &["swd", "xds110"],
        &["swd"],
        &[],
    ] {
        let source = voltage_source(words, Ok(Some(3300)));
        let state = discovering_state(shipped_catalog(), source.clone());
        assert!(vtref_mv(&state, "v").is_null(), "{words:?}");
        assert_eq!(source.voltage_calls(), 0, "{words:?}");
    }
}

#[test]
fn vtref_of_a_failed_or_empty_read_is_null() {
    for voltage in [
        Ok(None),
        Err(crate::worker::VoltageFailure::NoTimeLeft),
        Err(crate::worker::VoltageFailure::Exited { code: Some(1) }),
    ] {
        let source = voltage_source(&["jlink"], voltage);
        let state = discovering_state(shipped_catalog(), source.clone());
        assert!(vtref_mv(&state, "v").is_null());
        assert_eq!(source.voltage_calls(), 1);
    }
}

#[test]
fn vtref_never_opens_a_held_jlink_and_reads_it_once_released() {
    let source = voltage_source(&["swd", "jlink"], Ok(Some(3300)));
    let state = discovering_state(shipped_catalog(), source.clone());
    let held = test_driver::reserve_probe(&state, "v").unwrap();
    assert!(vtref_mv(&state, "v").is_null());
    assert_eq!(source.voltage_calls(), 0);
    assert!(state.lock().hub.release_probe(held));
    assert_eq!(vtref_mv(&state, "v"), 3300);
}

// Voltage read waiting until released (as a slow probe open)
#[derive(Debug)]
struct VoltageGated {
    probes: ScriptedDiscoverySource,
    reads: std::sync::atomic::AtomicUsize,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl DiscoverySource for VoltageGated {
    fn discover(&self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        self.probes.discover()
    }

    fn target_voltage(
        &self,
        _probe: &ProbeRecord,
        _since: std::time::Instant,
    ) -> Result<Option<u64>, crate::worker::VoltageFailure> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.release.lock().unwrap().recv().unwrap();
        Ok(Some(3300))
    }
}

// State whose voltage reads stall until release gets a message
fn voltage_gated_state() -> (RpcState, Arc<VoltageGated>, mpsc::Sender<()>) {
    let (release, gate) = std::sync::mpsc::channel();
    let source = Arc::new(VoltageGated {
        probes: ScriptedDiscoverySource::probes(vec![kind_record("v", "SER-V", &["jlink"])]),
        reads: std::sync::atomic::AtomicUsize::new(0),
        release: std::sync::Mutex::new(gate),
    });
    let state = RpcState::with_discovery(
        worker_config(),
        shipped_catalog(),
        Box::new(Arc::clone(&source)),
    );
    (state, source, release)
}

// probe.vtref of v on its own thread, its millivolts
fn vtref_thread(state: &RpcState) -> std::thread::JoinHandle<Value> {
    let state = state.clone();
    std::thread::spawn(move || vtref_mv(&state, "v"))
}

#[test]
fn a_claim_waits_for_a_vtref_voltage_read_started_before_it() {
    let (state, source, release) = voltage_gated_state();
    let vtref = vtref_thread(&state);
    wait_for("the gated voltage read never started", || {
        source.reads.load(Ordering::SeqCst) == 1
    });
    let claim = claim_thread(&state, "v");
    wait_for("the claim did not wait for the voltage read", || {
        state.voltage_reads.waiters() == 1
    });
    assert!(!claim.is_finished());
    release.send(()).unwrap();
    assert_eq!(claim.join().unwrap().unwrap(), "v");
    assert_eq!(vtref.join().unwrap(), 3300);
}

// Probe taken after vtref listed it and before the read is left alone
#[test]
fn vtref_does_not_open_a_probe_taken_while_it_listed() {
    let voltage = voltage_source(&["swd", "jlink"], Ok(Some(3300)));
    let (state, source, release) = gated_state(voltage.clone());
    let vtref = vtref_thread(&state);
    wait_for("the gated discovery never started", || {
        source.calls.load(Ordering::SeqCst) == 1
    });
    let _held = test_driver::reserve_probe(&state, "v").unwrap();
    release.send(()).unwrap();
    assert!(vtref.join().unwrap().is_null());
    assert_eq!(voltage.voltage_calls(), 0);
}

// Voltage read by the scripted worker as the voltage child
fn scripted_voltage_source(args: &[&str], deadline: Duration) -> WorkerDiscoverySource {
    WorkerDiscoverySource::new(WorkerProgram::scripted(scripted_worker(), args), deadline)
}

fn voltage_log(label: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "opi-hub-rpc-voltage-{label}-{}.log",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

#[test]
fn a_voltage_child_answer_becomes_millivolts_or_none() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let probe = probe_record("scripted-probe", "S");
    let log = voltage_log("answer");
    let log_arg = log.to_str().unwrap();
    let read = |voltage: &str| {
        scripted_voltage_source(
            &["--voltage", voltage, "--command-log", log_arg],
            SCRIPTED_WORKER_START,
        )
        .target_voltage(&probe, std::time::Instant::now())
    };
    assert_eq!(read("3.2996").unwrap(), Some(3300));
    assert_eq!(read("null").unwrap(), None);
    assert_eq!(read("-0.1").unwrap(), None);
    assert_eq!(read("1e20").unwrap(), None);
    let bad = read("not-a-number").unwrap_err();
    assert!(
        matches!(bad, crate::worker::VoltageFailure::BadOutput(_)),
        "{bad:?}"
    );
    assert!(!bad.to_string().contains("not-a-number"), "{bad}");
    let logged = std::fs::read_to_string(&log).unwrap();
    assert_eq!(
        logged
            .lines()
            .filter(|line| *line == "voltage scripted-probe")
            .count(),
        5,
        "{logged}"
    );
    let _ = std::fs::remove_file(&log);
}

#[test]
fn a_voltage_child_that_fails_or_overruns_gives_a_failure_without_its_text() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let probe = probe_record("scripted-probe", "S");
    let failed = scripted_voltage_source(
        &["--voltage-fail", "open failed: /home/user/x"],
        SCRIPTED_WORKER_START,
    )
    .target_voltage(&probe, std::time::Instant::now())
    .unwrap_err();
    assert!(
        matches!(
            failed,
            crate::worker::VoltageFailure::Exited { code: Some(1) }
        ),
        "{failed:?}"
    );
    assert!(
        !format!("{failed} {failed:?}").contains("/home/user"),
        "{failed:?}"
    );
    // Past its deadline the child is killed
    let deadline = Duration::from_secs(2);
    let started = std::time::Instant::now();
    let overran = scripted_voltage_source(&["--voltage-delay-ms", "60000"], deadline)
        .target_voltage(&probe, started)
        .unwrap_err();
    assert!(
        matches!(overran, crate::worker::VoltageFailure::TimedOut { .. }),
        "{overran:?}"
    );
    assert!(
        started.elapsed() < deadline + ABORT_BOUND,
        "{:?}",
        started.elapsed()
    );
    // Missing program cannot start
    let missing = WorkerProgram::scripted(
        std::env::temp_dir().join("opi-hub-no-such-voltage-worker"),
        &[],
    );
    let launch =
        crate::worker::voltage_via_worker(&missing, "scripted-probe", deadline).unwrap_err();
    assert!(
        matches!(launch, crate::worker::VoltageFailure::Launch(_)),
        "{launch:?}"
    );
}

#[test]
fn a_voltage_child_gets_only_what_is_left_of_the_discovery_deadline() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let probe = probe_record("scripted-probe", "S");
    let log = voltage_log("no-time");
    let deadline = SCRIPTED_WORKER_START;
    let source = scripted_voltage_source(
        &["--voltage", "3.3", "--command-log", log.to_str().unwrap()],
        deadline,
    );
    let used_up = std::time::Instant::now().checked_sub(deadline).unwrap();
    let refused = source.target_voltage(&probe, used_up).unwrap_err();
    assert!(
        matches!(refused, crate::worker::VoltageFailure::NoTimeLeft),
        "{refused:?}"
    );
    assert!(!log.exists(), "a voltage child ran with no time left");
}

// Set only in the voltage log child test process
const VOLTAGE_LOG_CHILD: &str = "OPI_HUB_TEST_VOLTAGE_LOG_CHILD";
const VOLTAGE_LOG_TEST: &str =
    "rpc::tests::a_failed_voltage_child_is_one_hub_log_line_without_its_stderr";

// Hub log is this process stderr, so the vtref runs in a child test
#[test]
fn a_failed_voltage_child_is_one_hub_log_line_without_its_stderr() {
    if std::env::var(VOLTAGE_LOG_CHILD).is_ok() {
        let discovery = scripted_voltage_source(
            &[
                "--probe-capability",
                "jlink",
                "--voltage-fail",
                "open failed: /home/user/x",
            ],
            SCRIPTED_WORKER_START,
        );
        let state =
            RpcState::with_discovery(worker_config(), shipped_catalog(), Box::new(discovery));
        assert!(vtref_mv(&state, "scripted-probe").is_null());
        return;
    }
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let child =
        opi_spawn::rerun_test(VOLTAGE_LOG_TEST, &[(VOLTAGE_LOG_CHILD, "1".as_ref())]).unwrap();
    let output = opi_spawn::wait_rerun(child, SCRIPTED_WORKER_START * 3)
        .expect("the voltage log child did not finish");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{}{stderr}",
        String::from_utf8_lossy(&output.stdout)
    );
    let lines: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("no voltage from the probe"))
        .collect();
    assert_eq!(
        lines,
        [
            "opi-hub: scripted-probe: no voltage from the probe: voltage read exited with code Some(1)"
        ],
        "{stderr}"
    );
    assert!(!stderr.contains("/home/user"), "{stderr}");
}

// Test seam: stop stage 1 waits for the hold, then the stop ends
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_hold_keeps_stage_one_until_it_is_released() {
    let hold = Arc::new(tokio::sync::Notify::new());
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let task = HubServer::for_test(
        endpoint.unwrap(),
        OriginPolicy::new([]),
        rpc_state(Arc::new(StaticTargetCatalog::default())),
    )
    .unwrap()
    .stop_hold(Arc::clone(&hold))
    .spawn()
    .await
    .unwrap();
    let stop = tokio::spawn(task.shutdown());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!stop.is_finished(), "the stop ran past the hold");
    hold.notify_one();
    tokio::time::timeout(Duration::from_secs(10), stop)
        .await
        .expect("the stop did not end after the release")
        .unwrap();
}

// Test operator token (64 hex characters, as the hub writes)
const ROW_OPERATOR_TOKEN: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

// Worker pid of the one flash held at the gate, or of the passed one
async fn gate_file_of(gate: &Path, suffix: &str) -> String {
    let deadline = std::time::Instant::now() + ACCEPT_TEST_BOUND;
    loop {
        let found: Vec<String> = std::fs::read_dir(gate)
            .unwrap()
            .filter_map(|entry| {
                let name = entry.unwrap().file_name().into_string().unwrap();
                name.strip_suffix(&format!(".{suffix}")).map(str::to_owned)
            })
            .collect();
        if let [pid] = found.as_slice() {
            return pid.clone();
        }
        assert!(std::time::Instant::now() < deadline, "no {suffix} file");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Flash past safe point ends verified before forced stop stage 1
// Normal reply, no cut line or record, hub stops inside its bound
#[tokio::test(flavor = "multi_thread")]
async fn a_flash_that_ends_before_stage_one_is_not_cut_or_recorded() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let hub_log = installed_hub_log();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("opi-hub-stop-ended-{unique}"));
    let gate = dir.join("gate");
    let records = dir.join("state");
    std::fs::create_dir_all(&gate).unwrap();
    let gate_arg = gate.to_str().unwrap();
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &["success", "--flash-gate", gate_arg]),
        startup_timeout: SCRIPTED_WORKER_START,
        discovery_deadline: SCRIPTED_WORKER_START,
        deadlines: CommandDeadlines::FROZEN,
        ..worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog())
        .with_operator_token(ROW_OPERATOR_TOKEN.into())
        .with_flash_records(&records);
    let hold = Arc::new(tokio::sync::Notify::new());
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state.clone())
        .unwrap()
        .stop_hold(Arc::clone(&hold))
        .spawn()
        .await
        .unwrap();
    let mut owner = negotiated_client(&task).await;
    let attached = reply_to(
        &mut owner,
        2,
        "session.attach",
        Some(
            json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": true,
            "target": "stm32f072rb"}),
        ),
    )
    .await;
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    send_request(
        &mut owner,
        3,
        "flash.program",
        json!({"session_id": session, "client_id": "cli", "format": "raw", "image": "AA==",
            "base_address": 0x0800_0000_u32}),
    )
    .await;
    let pid = gate_file_of(&gate, "held").await;
    std::fs::write(gate.join(format!("{pid}.pass")), b"").unwrap();
    assert_eq!(gate_file_of(&gate, "passed").await, pid);

    let mut asker = negotiated_client(&task).await;
    let stopped = reply_to(
        &mut asker,
        2,
        "hub.stop",
        Some(json!({"force": true, "operator_token": ROW_OPERATOR_TOKEN})),
    )
    .await;
    let cutting = stopped["result"]["cutting"].as_array().unwrap().clone();
    assert_eq!(cutting.len(), 1, "{stopped}");
    assert_eq!(cutting[0]["session_id"], session, "{stopped}");
    let stop = tokio::spawn(task.shutdown());

    // Stage 1 is held: the flash ends verified before it
    std::fs::write(gate.join(format!("{pid}.done")), b"").unwrap();
    let flash = tokio::time::timeout(ACCEPT_TEST_BOUND, reply_with_id(&mut owner, 3))
        .await
        .expect("no flash reply");
    assert_eq!(flash["result"]["outcome"], "verified", "{flash}");
    assert!(flash.get("error").is_none(), "{flash}");
    assert!(!stop.is_finished(), "the stop ran past the hold");

    let released = std::time::Instant::now();
    hold.notify_one();
    let bound = opi_protocol::HubBounds::FROZEN.stop_bound();
    tokio::time::timeout(bound + STOP_TEST_SLACK, stop)
        .await
        .expect("the stop did not end inside its bound")
        .unwrap();
    assert!(released.elapsed() < bound + STOP_TEST_SLACK);
    let cut = format!("stop: session {}: cut", session.as_str().unwrap());
    let logged = std::fs::read_to_string(hub_log).unwrap();
    assert!(!logged.contains(&cut), "a cut line for an ended flash");
    assert!(state.lock().hub.flash_records().is_empty());
    assert!(file_records(&records).is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

// Forced stop cuts a flash past its safe point, its reply held
// Held from slot free until session closes, carries the stop cause
#[tokio::test(flavor = "multi_thread")]
async fn a_forced_cut_flash_reply_carries_the_stop_after_its_session_closed() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let _ = installed_hub_log();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("opi-hub-stop-closed-{unique}"));
    let gate = dir.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    let gate_arg = gate.to_str().unwrap();
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &["success", "--flash-gate", gate_arg]),
        startup_timeout: SCRIPTED_WORKER_START,
        discovery_deadline: SCRIPTED_WORKER_START,
        deadlines: CommandDeadlines::FROZEN,
        ..worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog())
        .with_operator_token(ROW_OPERATOR_TOKEN.into())
        .with_flash_records(&dir.join("state"));
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state.clone())
        .unwrap()
        .spawn()
        .await
        .unwrap();
    let mut owner = negotiated_client(&task).await;
    let attached = reply_to(
        &mut owner,
        2,
        "session.attach",
        Some(
            json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": true,
            "target": "stm32f072rb"}),
        ),
    )
    .await;
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    send_request(
        &mut owner,
        3,
        "flash.program",
        json!({"session_id": session, "client_id": "cli", "format": "raw", "image": "AA==",
            "base_address": 0x0800_0000_u32}),
    )
    .await;
    let pid = gate_file_of(&gate, "held").await;
    std::fs::write(gate.join(format!("{pid}.pass")), b"").unwrap();
    assert_eq!(gate_file_of(&gate, "passed").await, pid);
    let held = state.hold_next_flash_reply();

    let mut asker = negotiated_client(&task).await;
    let stopped = reply_to(
        &mut asker,
        2,
        "hub.stop",
        Some(json!({"force": true, "operator_token": ROW_OPERATOR_TOKEN})),
    )
    .await;
    let cutting = stopped["result"]["cutting"].as_array().unwrap().clone();
    assert_eq!(cutting.len(), 1, "{stopped}");
    let stop = tokio::spawn(task.shutdown());

    // Cut flash slot free, reply waits while the stop closes the session
    // Stop drain ends the cut worker
    let bound = opi_protocol::HubBounds::FROZEN.stop_bound();
    tokio::time::timeout(bound + STOP_TEST_SLACK, held.reached.notified())
        .await
        .expect("the flash reply was not held");
    let closed_by = std::time::Instant::now() + ACCEPT_TEST_BOUND;
    while !state.lock().hub.snapshots().is_empty() {
        assert!(
            std::time::Instant::now() < closed_by,
            "the stop did not close the session"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    held.release.notify_one();
    let flash = tokio::time::timeout(ACCEPT_TEST_BOUND, reply_with_id(&mut owner, 3))
        .await
        .expect("no flash reply");
    assert!(flash["error"].is_object(), "{flash}");
    assert_eq!(flash["error"]["data"]["stop"]["forced"], true, "{flash}");

    tokio::time::timeout(bound + STOP_TEST_SLACK, stop)
        .await
        .expect("the stop did not end inside its bound")
        .unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

// A forced stop while a verify runs past its safe point cuts no flash:
// the stop names nothing to cut and no flash record is left
#[tokio::test(flavor = "multi_thread")]
async fn a_forced_stop_during_a_verify_cuts_no_flash_and_leaves_no_record() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let _ = installed_hub_log();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("opi-hub-stop-verify-{unique}"));
    let gate = dir.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    let gate_arg = gate.to_str().unwrap();
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &["success", "--flash-gate", gate_arg]),
        startup_timeout: SCRIPTED_WORKER_START,
        discovery_deadline: SCRIPTED_WORKER_START,
        deadlines: CommandDeadlines::FROZEN,
        ..worker_config()
    };
    let records = dir.join("state");
    let state = RpcState::with_supervisor(config, shipped_catalog())
        .with_operator_token(ROW_OPERATOR_TOKEN.into())
        .with_flash_records(&records);
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state.clone())
        .unwrap()
        .spawn()
        .await
        .unwrap();
    let mut owner = negotiated_client(&task).await;
    let attached = reply_to(
        &mut owner,
        2,
        "session.attach",
        Some(
            json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": true,
            "target": "stm32f072rb"}),
        ),
    )
    .await;
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    send_request(
        &mut owner,
        3,
        "flash.verify",
        json!({"session_id": session, "client_id": "cli", "format": "raw", "image": "AA==",
            "base_address": 0x0800_0000_u32}),
    )
    .await;
    // Past its safe point, where a forced stop would cut a flash
    let pid = gate_file_of(&gate, "held").await;
    std::fs::write(gate.join(format!("{pid}.pass")), b"").unwrap();
    assert_eq!(gate_file_of(&gate, "passed").await, pid);
    let mut asker = negotiated_client(&task).await;
    let stopped = reply_to(
        &mut asker,
        2,
        "hub.stop",
        Some(json!({"force": true, "operator_token": ROW_OPERATOR_TOKEN})),
    )
    .await;
    assert_eq!(stopped["result"]["cutting"], json!([]), "{stopped}");
    std::fs::write(gate.join(format!("{pid}.done")), b"").unwrap();
    let bound = opi_protocol::HubBounds::FROZEN.stop_bound();
    tokio::time::timeout(bound + STOP_TEST_SLACK, task.shutdown())
        .await
        .expect("the stop did not end inside its bound");
    assert!(state.lock().hub.flash_records().is_empty());
    assert!(file_records(&records).is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

// Hub with two scripted probes, probe 0 runs scenario
// Operator token, stop hold, gated: each flash holds at the gate
struct StopRow {
    state: RpcState,
    task: HubServerTask,
    dir: std::path::PathBuf,
    gate: std::path::PathBuf,
    hold: Arc<tokio::sync::Notify>,
}

// Core class a stop waits for B on scripted CMSIS-DAP probes
fn scripted_core() -> Duration {
    let core = CommandDeadlines::for_driver(Some(opi_protocol::ProbeProtocol::CmsisDap)).core;
    assert!(core >= Duration::from_secs(2), "{core:?}");
    core
}

async fn stop_row(name: &str, scenario: &str, gated: bool) -> StopRow {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("opi-hub-{name}-{unique}"));
    let gate = dir.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    let probes = format!("{scenario},success");
    let mut args = vec!["success", "--scripted-probes", probes.as_str()];
    if gated {
        args.extend(["--flash-gate", gate.to_str().unwrap()]);
    }
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &args),
        startup_timeout: SCRIPTED_WORKER_START,
        discovery_deadline: SCRIPTED_WORKER_START,
        deadlines: CommandDeadlines::FROZEN,
        ..worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog())
        .with_operator_token(ROW_OPERATOR_TOKEN.into());
    let hold = Arc::new(tokio::sync::Notify::new());
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state.clone())
        .unwrap()
        .stop_hold(Arc::clone(&hold))
        .spawn()
        .await
        .unwrap();
    StopRow {
        state,
        task,
        dir,
        gate,
        hold,
    }
}

impl StopRow {
    // New client attaches probe on target, sends its flash as request 3
    async fn flash(&self, probe: &str, target: &str) -> (TestSocket, Value) {
        let mut client = negotiated_client(&self.task).await;
        let attach = json!({"client_id": "cli", "probe": probe, "under_reset": true,
            "target": target});
        let attached = reply_to(&mut client, 2, "session.attach", Some(attach)).await;
        let session = attached["result"]["status"]["session_id"].clone();
        assert!(session.is_string(), "{attached}");
        let flash = json!({"session_id": session, "client_id": "cli", "format": "raw",
            "image": "AA==", "base_address": 0x0800_0000_u32});
        send_request(&mut client, 3, "flash.program", flash).await;
        (client, session)
    }

    // B passes its safe point and holds there: it holds each decision open
    async fn past_safe_point(&self) -> (TestSocket, String) {
        let (client, _) = self.flash("scripted-probe-1", "stm32f072rb").await;
        let pid = gate_file_of(&self.gate, "held").await;
        std::fs::write(self.gate.join(format!("{pid}.pass")), b"").unwrap();
        assert_eq!(gate_file_of(&self.gate, "passed").await, pid);
        std::fs::remove_file(self.gate.join(format!("{pid}.held"))).unwrap();
        (client, pid)
    }

    // A stop call is deciding now
    async fn deciding(&self) {
        let deciding_by = std::time::Instant::now() + ACCEPT_TEST_BOUND;
        while !matches!(
            self.state.lock().hub.stop_mark(),
            crate::sessions::StopMark::Deciding(_)
        ) {
            assert!(
                std::time::Instant::now() < deciding_by,
                "the stop did not begin deciding"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    // B (if any) ends verified, then the hub stops inside its bound
    async fn finish(self, past: Option<(TestSocket, String)>) {
        if let Some((mut second, pid)) = past {
            std::fs::write(self.gate.join(format!("{pid}.done")), b"").unwrap();
            let ended = tokio::time::timeout(ACCEPT_TEST_BOUND, reply_with_id(&mut second, 3))
                .await
                .expect("no reply for the flash past its safe point");
            assert_eq!(ended["result"]["outcome"], "verified", "{ended}");
        }
        let stop = tokio::spawn(self.task.shutdown());
        self.hold.notify_one();
        let bound = opi_protocol::HubBounds::FROZEN.stop_bound();
        tokio::time::timeout(bound + STOP_TEST_SLACK, stop)
            .await
            .expect("the stop did not end inside its bound")
            .unwrap();
        let _ = std::fs::remove_dir_all(self.dir);
    }
}

// Wait for the blocking jobs of a row when its runtime drops
const ROW_RUNTIME_DROP_WAIT: Duration = Duration::from_secs(1);

// Run a stop row on its own runtime, give up on jobs left at the end
// Flash stuck before its slot-freeing section would hang a plain drop
fn bounded_row(row: impl std::future::Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.block_on(row)));
    runtime.shutdown_timeout(ROW_RUNTIME_DROP_WAIT);
    if let Err(panic) = ran {
        std::panic::resume_unwind(panic);
    }
}

// Line a stop decision writes for a flash it cancelled
fn cancelled_line(session: &Value) -> String {
    format!(
        "stop: session {}: cancelled uncertain=false",
        session.as_str().unwrap()
    )
}

// Self-failed flash still in its slot when a forced stop is decided
// The stop cuts it, so its reply carries that stop
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_flash_still_in_its_slot_carries_the_forced_stop_that_cut_it() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    installed_hub_log();
    let row = stop_row("stop-failed", "uncertain-on-flash", false).await;
    let section = row.state.hold_next_flash_section();
    // Chip in this scenario identifies as an STM32F030
    let (mut owner, session) = row.flash("scripted-probe-0", "stm32f030c8").await;
    tokio::time::timeout(ACCEPT_TEST_BOUND, section.reached.notified())
        .await
        .expect("the flash did not reach its section hold");

    let mut operator = negotiated_client(&row.task).await;
    let forced = json!({"force": true, "operator_token": ROW_OPERATOR_TOKEN});
    let stopped = reply_to(&mut operator, 2, "hub.stop", Some(forced)).await;
    assert_eq!(
        stopped["result"]["cutting"][0]["session_id"], session,
        "{stopped}"
    );
    section.release.notify_one();
    let flash = tokio::time::timeout(ACCEPT_TEST_BOUND, reply_with_id(&mut owner, 3))
        .await
        .expect("no flash reply");
    assert!(flash["error"].is_object(), "{flash}");
    assert_eq!(flash["error"]["data"]["stop"]["forced"], true, "{flash}");
    row.finish(None).await;
}

// A run program whose reset failed is still in its slot when a forced
// stop is decided: its -32028 reply carries that stop
#[tokio::test(flavor = "multi_thread")]
async fn a_program_reset_failure_still_in_its_slot_carries_the_forced_stop() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    installed_hub_log();
    let row = stop_row("stop-reset-failed", "reset-fails-after-program", false).await;
    let section = row.state.hold_next_flash_section();
    // Chip in this scenario identifies as an STM32F030
    let (mut owner, session) = row.flash("scripted-probe-0", "stm32f030c8").await;
    tokio::time::timeout(ACCEPT_TEST_BOUND, section.reached.notified())
        .await
        .expect("the flash did not reach its section hold");

    let mut operator = negotiated_client(&row.task).await;
    let forced = json!({"force": true, "operator_token": ROW_OPERATOR_TOKEN});
    let stopped = reply_to(&mut operator, 2, "hub.stop", Some(forced)).await;
    assert_eq!(
        stopped["result"]["cutting"][0]["session_id"], session,
        "{stopped}"
    );
    section.release.notify_one();
    let flash = tokio::time::timeout(ACCEPT_TEST_BOUND, reply_with_id(&mut owner, 3))
        .await
        .expect("no flash reply");
    assert_eq!(flash["error"]["code"], -32028, "{flash}");
    assert_eq!(
        flash["error"]["data"]["code"], "program_reset_failed",
        "{flash}"
    );
    assert_eq!(flash["error"]["data"]["stop"]["forced"], true, "{flash}");
    row.finish(None).await;
}

// Flash answered will stop to refused stop 1, then refused stop 2
// Stop 2 does not name it, its reply carries stop 1
#[test]
fn a_later_refused_stop_leaves_a_flash_that_will_stop_to_the_first() {
    bounded_row(async {
        let _one_start = SCRIPTED_STARTS.lock().await;
        let hub_log = installed_hub_log();
        let row = stop_row("stop-refused-twice", "success", true).await;
        // Stop 2 waits out this core class for B (scripted probes are
        // CMSIS-DAP): the flash reply must come well inside it
        let core = scripted_core();
        let past = row.past_safe_point().await;
        let section = row.state.hold_next_flash_section();
        let (mut owner, session) = row.flash("scripted-probe-0", "stm32f072rb").await;
        gate_file_of(&row.gate, "held").await;

        let mut asker = negotiated_client(&row.task).await;
        let refused = reply_to(&mut asker, 2, "hub.stop", None).await;
        assert!(refused["error"].is_object(), "{refused}");
        tokio::time::timeout(ACCEPT_TEST_BOUND, section.reached.notified())
            .await
            .expect("the flash did not reach its section hold");

        send_request(&mut asker, 3, "hub.stop", json!({})).await;
        row.deciding().await;
        section.release.notify_one();
        let flash = tokio::time::timeout(ACCEPT_TEST_BOUND, reply_with_id(&mut owner, 3))
            .await
            .expect("no flash reply");
        assert!(flash["error"].is_object(), "{flash}");
        assert_eq!(flash["error"]["data"]["stop"]["forced"], false, "{flash}");
        assert!(
            matches!(
                row.state.lock().hub.stop_mark(),
                crate::sessions::StopMark::Deciding(_)
            ),
            "the flash waited for the second stop to end"
        );
        let second = tokio::time::timeout(ACCEPT_TEST_BOUND + core, reply_with_id(&mut asker, 3))
            .await
            .expect("no reply for the second stop");
        assert_eq!(second["error"]["data"]["cancelled"], json!([]), "{second}");
        let logged = std::fs::read_to_string(hub_log).unwrap();
        assert_eq!(
            logged.matches(&cancelled_line(&session)).count(),
            1,
            "{logged}"
        );
        row.finish(Some(past)).await;
    });
}

// Flash answered will stop to a refused stop, still in its slot
// Later forced stop takes it over, names it, reply carries that stop
#[tokio::test(flavor = "multi_thread")]
async fn a_later_stop_that_goes_ahead_takes_over_a_flash_that_will_stop() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let hub_log = installed_hub_log();
    let row = stop_row("stop-takeover", "success", true).await;
    let past = row.past_safe_point().await;
    let section = row.state.hold_next_flash_section();
    let (mut owner, session) = row.flash("scripted-probe-0", "stm32f072rb").await;
    gate_file_of(&row.gate, "held").await;

    let mut asker = negotiated_client(&row.task).await;
    let refused = reply_to(&mut asker, 2, "hub.stop", None).await;
    assert!(refused["error"].is_object(), "{refused}");
    tokio::time::timeout(ACCEPT_TEST_BOUND, section.reached.notified())
        .await
        .expect("the flash did not reach its section hold");

    let mut operator = negotiated_client(&row.task).await;
    let forced = json!({"force": true, "operator_token": ROW_OPERATOR_TOKEN});
    let stopped = reply_to(&mut operator, 2, "hub.stop", Some(forced)).await;
    assert!(stopped["result"].is_object(), "{stopped}");
    section.release.notify_one();
    let flash = tokio::time::timeout(ACCEPT_TEST_BOUND, reply_with_id(&mut owner, 3))
        .await
        .expect("no flash reply");
    assert!(flash["error"].is_object(), "{flash}");
    assert_eq!(flash["error"]["data"]["stop"]["forced"], true, "{flash}");
    let logged = std::fs::read_to_string(hub_log).unwrap();
    assert_eq!(
        logged.matches(&cancelled_line(&session)).count(),
        2,
        "{logged}"
    );
    row.finish(Some(past)).await;
}

// Flash answered will stop to owner disconnect, no stop open
// Stop begun before its slot-freeing section gives the flash its cause
#[tokio::test(flavor = "multi_thread")]
async fn a_flash_its_owner_cancelled_takes_the_cause_of_a_stop_begun_before_its_section() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let hub_log = installed_hub_log();
    let row = stop_row("stop-disconnect", "success", true).await;
    let past = row.past_safe_point().await;
    let section = row.state.hold_next_flash_section();
    let (owner, session) = row.flash("scripted-probe-0", "stm32f072rb").await;
    gate_file_of(&row.gate, "held").await;
    drop(owner);
    tokio::time::timeout(ACCEPT_TEST_BOUND, section.reached.notified())
        .await
        .expect("the flash did not reach its section hold");

    let mut asker = negotiated_client(&row.task).await;
    send_request(&mut asker, 2, "hub.stop", json!({})).await;
    row.deciding().await;
    section.release.notify_one();
    let refused = reply_with_id(&mut asker, 2).await;
    assert!(refused["error"].is_object(), "{refused}");
    let taken_by = std::time::Instant::now() + ACCEPT_TEST_BOUND;
    while row.state.lock().hub.noted_stop_causes() > 0 {
        assert!(
            std::time::Instant::now() < taken_by,
            "the stop's cause was left after the flash freed its slot"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let logged = std::fs::read_to_string(hub_log).unwrap();
    assert_eq!(
        logged.matches(&cancelled_line(&session)).count(),
        1,
        "{logged}"
    );
    row.finish(Some(past)).await;
}

// A flash past its safe point that ends while a non-forced stop waits
// is not counted: the stop goes ahead and the flash ends verified
#[test]
fn a_flash_that_ends_while_a_stop_waits_lets_the_stop_go_ahead() {
    bounded_row(async {
        let _one_start = SCRIPTED_STARTS.lock().await;
        let _ = installed_hub_log();
        let row = stop_row("stop-ended-in-wait", "success", true).await;
        // The stop waits out this core class for B (scripted probes are
        // CMSIS-DAP): B must end well inside it
        let core = scripted_core();
        let (mut second, pid) = row.past_safe_point().await;

        let mut asker = negotiated_client(&row.task).await;
        send_request(&mut asker, 2, "hub.stop", json!({})).await;
        row.deciding().await;
        std::fs::write(row.gate.join(format!("{pid}.done")), b"").unwrap();
        let ended = tokio::time::timeout(ACCEPT_TEST_BOUND, reply_with_id(&mut second, 3))
            .await
            .expect("no reply for the flash past its safe point");
        assert_eq!(ended["result"]["outcome"], "verified", "{ended}");
        let stopped = tokio::time::timeout(ACCEPT_TEST_BOUND + core, reply_with_id(&mut asker, 2))
            .await
            .expect("no reply for the stop");
        assert!(stopped["result"].is_object(), "{stopped}");
        row.finish(None).await;
    });
}

// Flash answered will stop to forced stop, freeing slot as stop decides
// Waits for that stop, reply carries forced stop, takes its noted cause
#[test]
fn a_flash_that_will_stop_to_the_deciding_stop_waits_for_it_and_takes_its_cause() {
    bounded_row(async {
        let _one_start = SCRIPTED_STARTS.lock().await;
        let _ = installed_hub_log();
        let row = stop_row("stop-own-decision", "success", true).await;
        // The stop waits out this core class for B (scripted probes are
        // CMSIS-DAP): the flash is released well inside it
        let core = scripted_core();
        let past = row.past_safe_point().await;
        let section = row.state.hold_next_flash_section();
        let (mut owner, _) = row.flash("scripted-probe-0", "stm32f072rb").await;
        gate_file_of(&row.gate, "held").await;

        let mut operator = negotiated_client(&row.task).await;
        let forced = json!({"force": true, "operator_token": ROW_OPERATOR_TOKEN});
        send_request(&mut operator, 2, "hub.stop", forced).await;
        row.deciding().await;
        tokio::time::timeout(ACCEPT_TEST_BOUND, section.reached.notified())
            .await
            .expect("the flash did not reach its section hold");
        assert!(
            matches!(
                row.state.lock().hub.stop_mark(),
                crate::sessions::StopMark::Deciding(_)
            ),
            "the stop ended before the flash reached its section"
        );
        section.release.notify_one();
        let flash = tokio::time::timeout(ACCEPT_TEST_BOUND + core, reply_with_id(&mut owner, 3))
            .await
            .expect("no flash reply");
        assert_eq!(flash["error"]["data"]["stop"]["forced"], true, "{flash}");
        let stopped = tokio::time::timeout(ACCEPT_TEST_BOUND, reply_with_id(&mut operator, 2))
            .await
            .expect("no reply for the stop");
        assert!(stopped["result"].is_object(), "{stopped}");
        // B, cut by the stop, keeps its noted cause until it ends
        let taken_by = std::time::Instant::now() + ACCEPT_TEST_BOUND;
        while row.state.lock().hub.noted_stop_causes() > 1 {
            assert!(
                std::time::Instant::now() < taken_by,
                "the flash kept the stop's noted cause after it ended"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        row.finish(Some(past)).await;
    });
}

// Stop row with B past its safe point and its cancel answers dropped
struct Unanswered {
    row: StopRow,
    past: (TestSocket, String),
    session: SessionId,
    core: Duration,
}

async fn unanswered_row(name: &str) -> Unanswered {
    let row = stop_row(name, "success", true).await;
    let core = scripted_core();
    let past = row.past_safe_point().await;
    let session = {
        let hub = &mut row.state.lock().hub;
        let sessions = hub.snapshots();
        assert_eq!(sessions.len(), 1, "{sessions:?}");
        hub.drop_cancel_answers();
        assert_eq!(hub.dropped_cancel_answers(), 0);
        sessions[0].session_id
    };
    Unanswered {
        row,
        past,
        session,
        core,
    }
}

// New client asks hub.stop with params and waits for the reply
async fn stop_asked(unanswered: &Unanswered, params: Value) -> Value {
    let mut asker = negotiated_client(&unanswered.row.task).await;
    send_request(&mut asker, 2, "hub.stop", params).await;
    tokio::time::timeout(
        ACCEPT_TEST_BOUND + unanswered.core,
        reply_with_id(&mut asker, 2),
    )
    .await
    .expect("no reply for the stop")
}

// Check dropped answer and unanswered cancel of B
fn left_unanswered(unanswered: &Unanswered, refused: &Value) {
    let hub = &unanswered.row.state.lock().hub;
    let session = unanswered.session;
    let operation_id = hub.slot_command(session).unwrap().operation_id;
    let flash = crate::sessions::long_op::AskedFlash {
        session,
        operation_id,
    };
    assert_eq!(
        hub.cancel_state(flash),
        crate::sessions::long_op::CancelState::Unanswered,
        "{refused}"
    );
    assert_eq!(hub.dropped_cancel_answers(), 1, "{refused}");
}

// Unforced stop refused over flash that never answered its cancel
#[test]
fn an_unforced_stop_is_refused_while_a_flash_has_not_answered_its_cancel() {
    bounded_row(async {
        let _one_start = SCRIPTED_STARTS.lock().await;
        let _ = installed_hub_log();
        let unanswered = unanswered_row("stop-unanswered").await;
        let refused = stop_asked(&unanswered, json!({})).await;
        assert!(refused["error"].is_object(), "{refused}");
        assert_eq!(
            refused["error"]["data"]["sessions"],
            json!([unanswered.session]),
            "{refused}"
        );
        left_unanswered(&unanswered, &refused);
        assert_eq!(
            unanswered.row.state.lock().hub.stop_mark(),
            crate::sessions::StopMark::Open
        );
        unanswered.row.finish(Some(unanswered.past)).await;
    });
}

// Forced stop without token refused for client holding no flash
#[test]
fn a_forced_stop_from_a_client_not_holding_an_unanswered_flash_is_refused() {
    bounded_row(async {
        let _one_start = SCRIPTED_STARTS.lock().await;
        let _ = installed_hub_log();
        let unanswered = unanswered_row("stop-unanswered-unheld").await;
        let refused = stop_asked(&unanswered, json!({"force": true})).await;
        assert!(refused["error"].is_object(), "{refused}");
        assert_eq!(
            refused["error"]["data"]["not_held"],
            json!([unanswered.session]),
            "{refused}"
        );
        left_unanswered(&unanswered, &refused);
        assert_eq!(
            unanswered.row.state.lock().hub.stop_mark(),
            crate::sessions::StopMark::Open
        );
        unanswered.row.finish(Some(unanswered.past)).await;
    });
}

// Operator forced stop cuts flash that never answered its cancel
#[test]
fn an_operator_forced_stop_goes_ahead_over_a_flash_that_has_not_answered_its_cancel() {
    bounded_row(async {
        let _one_start = SCRIPTED_STARTS.lock().await;
        let _ = installed_hub_log();
        let unanswered = unanswered_row("stop-unanswered-operator").await;
        let forced = json!({"force": true, "operator_token": ROW_OPERATOR_TOKEN});
        let stopped = stop_asked(&unanswered, forced).await;
        assert!(stopped["result"].is_object(), "{stopped}");
        let cutting = stopped["result"]["cutting"].as_array().unwrap();
        assert_eq!(cutting.len(), 1, "{stopped}");
        assert_eq!(
            cutting[0]["session_id"],
            json!(unanswered.session),
            "{stopped}"
        );
        assert_eq!(unanswered.row.state.lock().hub.dropped_cancel_answers(), 1);
        unanswered.row.finish(Some(unanswered.past)).await;
    });
}

// One frame a client saw at a hub stop
#[derive(Debug, Clone)]
enum Seen {
    Text(Value),
    Close(Option<(u16, String)>),
}

// Every frame of a client until the hub closes it or the socket ends
// Bound fails a client the stop never closes
async fn frames_until_close(mut client: TestSocket, bound: Duration) -> Vec<Seen> {
    let mut seen = Vec::new();
    let read = async {
        while let Some(message) = client.next().await {
            match message {
                Ok(Message::Text(text)) => {
                    seen.push(Seen::Text(serde_json::from_str(&text).unwrap()));
                }
                Ok(Message::Close(frame)) => {
                    let frame =
                        frame.map(|frame| (u16::from(frame.code), frame.reason.to_string()));
                    seen.push(Seen::Close(frame));
                    return;
                }
                Ok(_) => {}
                Err(_) => return,
            }
        }
    };
    tokio::time::timeout(bound, read)
        .await
        .expect("the stop never closed this client");
    seen
}

fn notices(seen: &[Seen]) -> Vec<(usize, Value)> {
    seen.iter()
        .enumerate()
        .filter_map(|(at, frame)| match frame {
            Seen::Text(frame) if frame["method"] == "hub.stopping" => {
                Some((at, frame["params"].clone()))
            }
            _ => None,
        })
        .collect()
}

fn reply_at(seen: &[Seen], id: u64) -> (usize, Value) {
    seen.iter()
        .enumerate()
        .find_map(|(at, frame)| match frame {
            Seen::Text(frame) if frame["id"] == id => Some((at, frame.clone())),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no reply {id}: {seen:?}"))
}

const STOP_CLOSE: (u16, &str) = (1001, "hub stopping");

// One notice, the stop Close is the last frame
//   return: index and params of the notice
fn noticed_then_closed(who: &str, seen: &[Seen]) -> (usize, Value) {
    let found = notices(seen);
    assert_eq!(found.len(), 1, "{who}: one notice: {seen:?}");
    match seen.last() {
        Some(Seen::Close(Some((code, reason)))) => {
            assert_eq!((*code, reason.as_str()), STOP_CLOSE, "{who}");
        }
        other => panic!("{who}: the last frame is not the stop's Close: {other:?}"),
    }
    found[0].clone()
}

// Raw client that never negotiates
async fn raw_client(task: &HubServerTask) -> TestSocket {
    dial_task(task).await.unwrap()
}

fn logged_command_count(log: &Path, command: &str) -> usize {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains(command))
        .count()
}

// Forced stop tells each negotiated client why and who, then Close 1001
// Notice before later replies and aborted ones, raw client gets Close
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread")]
async fn a_forced_stop_tells_every_client_why_and_who_before_its_replies_then_closes_it() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let hub_log = installed_hub_log();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("opi-hub-stop-notice-{unique}"));
    std::fs::create_dir_all(&dir).unwrap();
    let commands = dir.join("commands.log");
    let never = dir.join("never-released");
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            scripted_worker(),
            &[
                "slow-read",
                "--command-log",
                commands.to_str().unwrap(),
                "--hold-read",
                never.to_str().unwrap(),
            ],
        ),
        startup_timeout: SCRIPTED_WORKER_START,
        discovery_deadline: SCRIPTED_WORKER_START,
        deadlines: CommandDeadlines::FROZEN,
        ..worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog())
        .with_operator_token(ROW_OPERATOR_TOKEN.into());
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state.clone())
        .unwrap()
        .spawn()
        .await
        .unwrap();
    let raw = raw_client(&task).await;
    let mut owner = negotiated_client(&task).await;
    let attached = reply_to(
        &mut owner,
        2,
        "session.attach",
        Some(
            json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": true,
            "target": "stm32f072rb"}),
        ),
    )
    .await;
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    let mut watcher = negotiated_client(&task).await;
    let subscribed = reply_to(&mut watcher, 2, "session.subscribe", None).await;
    assert!(subscribed.get("result").is_some(), "{subscribed}");
    let mut idle = negotiated_client(&task).await;

    send_request(
        &mut owner,
        10,
        "debug.read_memory",
        json!({"session_id": session, "address": 0x2000_0000_u32, "length": 4}),
    )
    .await;
    let started = std::time::Instant::now();
    while logged_command_count(&commands, "read_memory") == 0 {
        assert!(
            started.elapsed() < ACCEPT_TEST_BOUND,
            "no read reached the worker"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // The stopper: its notice comes before its own hub.stop reply
    let mut stopper = negotiated_client(&task).await;
    send_request(
        &mut stopper,
        2,
        "hub.stop",
        json!({"force": true, "operator_token": ROW_OPERATOR_TOKEN}),
    )
    .await;
    let mut before_reply = Vec::new();
    loop {
        let Some(Ok(Message::Text(text))) = stopper.next().await else {
            panic!("the stopper's socket ended before its reply: {before_reply:?}");
        };
        let frame: Value = serde_json::from_str(&text).unwrap();
        let is_reply = frame["id"] == 2;
        before_reply.push(Seen::Text(frame));
        if is_reply {
            break;
        }
    }
    let (stopper_notice, _) = notices(&before_reply)
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("no notice before the stopper's reply: {before_reply:?}"));
    let (stopper_reply, reply) = reply_at(&before_reply, 2);
    assert!(stopper_notice < stopper_reply);
    assert!(reply.get("result").is_some(), "{reply}");

    // The idle client is woken by the commit: its notice comes before
    // the stages of the stop run (no reply or event of its own to carry it)
    let woken = tokio::time::timeout(ACCEPT_TEST_BOUND, idle.next())
        .await
        .expect("the idle client got no notice after the commit");
    let Some(Ok(Message::Text(woken))) = woken else {
        panic!("the idle client got {woken:?}");
    };
    let woken: Value = serde_json::from_str(&woken).unwrap();
    assert_eq!(woken["method"], "hub.stopping", "{woken}");

    // A client that negotiates after the commit: its reply, then the
    // notice before the reply to its next call (a refused status)
    let mut late = raw_client(&task).await;
    send_request(
        &mut late,
        1,
        "hub.negotiate",
        json!({"client_api_version": RPC_API_VERSION}),
    )
    .await;
    let Some(Ok(Message::Text(first))) = late.next().await else {
        panic!("no negotiate reply");
    };
    let first: Value = serde_json::from_str(&first).unwrap();
    assert_eq!(first["id"], 1, "the negotiate reply is not first: {first}");
    send_request(
        &mut late,
        2,
        "session.status",
        json!({"session_id": session}),
    )
    .await;

    let bound = opi_protocol::HubBounds::FROZEN.stop_bound() + STOP_TEST_SLACK;
    let collect = |client| tokio::spawn(frames_until_close(client, bound + STOP_TEST_SLACK));
    let (owner, watcher, idle, stopper, late, raw) = (
        collect(owner),
        collect(watcher),
        collect(idle),
        collect(stopper),
        collect(late),
        collect(raw),
    );
    tokio::time::timeout(bound, task.shutdown())
        .await
        .expect("the stop did not end inside its bound");
    let owner = owner.await.unwrap();
    let watcher = watcher.await.unwrap();
    let mut idle = idle.await.unwrap();
    idle.insert(0, Seen::Text(woken));
    let mut stopper_seen = before_reply;
    stopper_seen.extend(stopper.await.unwrap());
    let late = late.await.unwrap();
    let raw = raw.await.unwrap();

    // Every notice names the committed cause and the open session
    let all = [
        ("owner", &owner),
        ("watcher", &watcher),
        ("idle", &idle),
        ("stopper", &stopper_seen),
        ("late", &late),
    ];
    let mut causes = Vec::new();
    for (who, seen) in all {
        let (_, params) = noticed_then_closed(who, seen);
        assert_eq!(params["sessions"], json!([session]), "{who}");
        causes.push(params["stop"].clone());
    }
    let cause = causes[0].clone();
    assert!(causes.iter().all(|other| *other == cause), "{causes:?}");
    assert_eq!(cause["forced"], true, "{cause}");
    assert_eq!(cause["authority"], "operator", "{cause}");
    assert_eq!(cause["caller"]["kind"], "connection", "{cause}");
    let typed: opi_protocol::HubStopCause = serde_json::from_value(cause.clone()).unwrap();
    let committed = format!("stop: committed {typed}");
    let logged = std::fs::read_to_string(hub_log).unwrap();
    assert!(
        logged.lines().any(|line| line.ends_with(&committed)),
        "no `{committed}` line"
    );

    // The command in flight: notice first, then its aborted reply
    let (notice, _) = notices(&owner)[0].clone();
    let (read_at, read) = reply_at(&owner, 10);
    assert!(notice < read_at, "{owner:?}");
    assert_eq!(read["error"]["data"]["code"], "aborted", "{read}");

    // The refusal to the late client comes after its notice
    let (notice, _) = notices(&late)[0].clone();
    let (refused_at, refused) = reply_at(&late, 2);
    assert!(notice < refused_at, "{late:?}");
    assert_eq!(refused["error"]["data"]["code"], "aborted", "{refused}");
    assert_eq!(
        refused["error"]["data"]["target_state_uncertain"], false,
        "{refused}"
    );

    // The watcher sees the last state change of the session, reason null
    let detached = watcher.iter().any(|frame| match frame {
        Seen::Text(frame) => {
            frame["method"] == "session.state_changed"
                && frame["params"]["status"]["run_state"] == "detached"
                && frame["params"]["status"]["detached_reason"].is_null()
        }
        Seen::Close(_) => false,
    });
    assert!(detached, "{watcher:?}");

    // Never negotiated: the Close and no notification
    assert!(
        raw.iter().all(|frame| matches!(frame, Seen::Close(_))),
        "{raw:?}"
    );
    assert!(
        matches!(raw.last(), Some(Seen::Close(Some((1001, reason)))) if reason == STOP_CLOSE.1),
        "{raw:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

// RTT hub with a reader on channel 1 waiting in rtt.read id 3
//   return: hub task, reader, state and hold
async fn rtt_reader_waiting(
    wait_ms: u64,
    stop_line: &Arc<OnceLock<String>>,
    hold: bool,
) -> (HubServerTask, TestSocket, RpcState, Option<Arc<JobHold>>) {
    let state = rtt_state();
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state.clone())
        .unwrap()
        .stop_line(Arc::clone(stop_line))
        .spawn()
        .await
        .unwrap();
    let mut owner = negotiated_client(&task).await;
    let attached = reply_to(
        &mut owner,
        2,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": SCRIPTED_PROBE})),
    )
    .await;
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    let mut reader = negotiated_client(&task).await;
    let subscribed = reply_to(
        &mut reader,
        2,
        "rtt.subscribe",
        Some(json!({"session_id": session, "channel": 1})),
    )
    .await;
    assert_eq!(subscribed["result"]["channel"], 1, "{subscribed}");
    let hold = hold.then(|| state.hold_next_job());
    send_request(
        &mut reader,
        3,
        "rtt.read",
        json!({"session_id": session, "channel": 1, "from": "latest", "max_bytes": 8,
            "wait_ms": wait_ms}),
    )
    .await;
    (task, reader, state, hold)
}

// Poll the owed-reply count until it is this value
async fn owed_becomes(state: &RpcState, want: usize, bound: Duration) -> bool {
    let until = std::time::Instant::now() + bound;
    loop {
        if state
            .replies_owed
            .load(std::sync::atomic::Ordering::Acquire)
            == want
        {
            return true;
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

// A waiting RTT read is an owed reply until its answer is written
#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_rtt_read_is_owed_until_its_reply_is_written() {
    const READ_WAIT: Duration = Duration::from_millis(1_500);
    let _one_start = SCRIPTED_STARTS.lock().await;
    let stop_line = Arc::new(OnceLock::new());
    let wait_ms = u64::try_from(READ_WAIT.as_millis()).unwrap();
    let (task, mut reader, state, _) = rtt_reader_waiting(wait_ms, &stop_line, false).await;
    let sent = std::time::Instant::now();
    assert!(
        owed_becomes(&state, 1, READ_WAIT).await,
        "the waiting read was never owed"
    );
    assert!(
        sent.elapsed() < READ_WAIT,
        "the read ended before it was seen owed"
    );
    let reply = tokio::time::timeout(READ_WAIT + ACCEPT_TEST_BOUND, reader.next())
        .await
        .expect("the read did not end by its own wait");
    let Some(Ok(Message::Text(reply))) = reply else {
        panic!("the reader got {reply:?}");
    };
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(reply["id"], 3, "{reply}");
    assert!(reply["result"].is_object(), "{reply}");
    assert!(
        owed_becomes(&state, 0, ACCEPT_TEST_BOUND).await,
        "the read stayed owed after its reply"
    );
    task.shutdown().await;
}

// Stop waits for a woken RTT read: notice, unknown_session reply
// Then Close 1001, stop line names every stage
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_delivers_a_waiting_rtt_reads_reply_between_its_notice_and_close() {
    const STAGES: [&str; 11] = [
        "decision",
        "flash wait",
        "abort",
        "workers",
        "commands",
        "sessions",
        "poller",
        "replies",
        "notice",
        "server",
        "drain",
    ];
    let _one_start = SCRIPTED_STARTS.lock().await;
    let hub_log = installed_hub_log();
    let stop_line = Arc::new(OnceLock::new());
    let (task, reader, state, _) = rtt_reader_waiting(10_000, &stop_line, false).await;
    assert!(
        owed_becomes(&state, 1, ACCEPT_TEST_BOUND).await,
        "the read never waited"
    );
    let bound = opi_protocol::HubBounds::FROZEN.stop_bound() + STOP_TEST_SLACK;
    let seen = tokio::spawn(frames_until_close(reader, bound + STOP_TEST_SLACK));
    let logged_before = std::fs::read_to_string(hub_log).unwrap().len();
    tokio::time::timeout(bound, task.shutdown())
        .await
        .expect("the stop did not end inside its bound");
    let seen = seen.await.unwrap();
    let (notice, _) = noticed_then_closed("reader", &seen);
    let (replied, reply) = reply_at(&seen, 3);
    assert!(notice < replied, "{seen:?}");
    assert_eq!(
        replied + 2,
        seen.len(),
        "only the Close after the reply: {seen:?}"
    );
    assert_eq!(reply["error"]["data"]["code"], "unknown_session", "{reply}");
    let logged = std::fs::read_to_string(hub_log).unwrap();
    let line = own_stop_line(&stop_line, &logged[logged_before..]);
    for stage in STAGES {
        assert!(line.contains(&format!("{stage} ")), "no {stage}: {line}");
    }
    let stage_ms = line
        .split("replies ")
        .nth(1)
        .and_then(|rest| rest.split(" ms").next())
        .unwrap_or("?");
    eprintln!("replies stage {stage_ms} ms");
}

// Read held past the reply wait: notice and Close 1001, no reply
// Stop ends inside its bound, logs the one reply not delivered
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_past_its_reply_wait_closes_a_held_rtt_read_with_no_reply_and_logs_it() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let hub_log = installed_hub_log();
    let stop_line = Arc::new(OnceLock::new());
    let (task, reader, state, hold) = rtt_reader_waiting(10_000, &stop_line, true).await;
    let hold = hold.unwrap();
    let release = ReleaseOnDrop(hold.clone());
    tokio::time::timeout(ACCEPT_TEST_BOUND, hold.reached.notified())
        .await
        .expect("the read was never held");
    assert!(
        owed_becomes(&state, 1, ACCEPT_TEST_BOUND).await,
        "the held read is not owed"
    );
    let bound = opi_protocol::HubBounds::FROZEN.stop_bound() + STOP_TEST_SLACK;
    let seen = tokio::spawn(frames_until_close(reader, bound + STOP_TEST_SLACK));
    let logged_before = std::fs::read_to_string(hub_log).unwrap().len();
    tokio::time::timeout(bound, task.shutdown())
        .await
        .expect("the stop did not end inside its bound");
    let seen = seen.await.unwrap();
    drop(release);
    noticed_then_closed("reader", &seen);
    assert!(
        seen.iter()
            .all(|frame| !matches!(frame, Seen::Text(frame) if frame["id"] == 3)),
        "a reply after the reply wait: {seen:?}"
    );
    let logged = std::fs::read_to_string(hub_log).unwrap();
    let lost = "stop: 1 replies not delivered within the reply wait; their connections close";
    assert!(
        logged[logged_before..]
            .lines()
            .any(|line| line.ends_with(lost)),
        "no `{lost}` after this stop"
    );
}

// A direct stop decides as a signal: the notice says so
#[tokio::test(flavor = "multi_thread")]
async fn a_direct_stop_tells_a_client_it_came_from_a_signal() {
    let task = static_catalog_hub().await;
    let client = negotiated_client(&task).await;
    let bound = opi_protocol::HubBounds::FROZEN.stop_bound() + STOP_TEST_SLACK;
    let seen = tokio::spawn(frames_until_close(client, bound + STOP_TEST_SLACK));
    tokio::time::timeout(bound, task.shutdown())
        .await
        .expect("the stop did not end inside its bound");
    let seen = seen.await.unwrap();
    let (_, params) = noticed_then_closed("client", &seen);
    assert_eq!(
        params,
        json!({"stop": {"forced": false, "caller": {"kind": "signal"}, "authority": "none"},
               "sessions": []})
    );
}

// Socket buffers of the full-socket client, hub and client side
// Linux doubles a given size, a few dozen events fill both
const STALL_WINDOW: u32 = 4096;
// Event bytes a reading client sees before the stalled one is full
// Over both windows doubled plus 64 queued events of up to 768 bytes
const STALL_BYTES: usize = 4 * STALL_WINDOW as usize + 65 * 768;
// Controller toggles before the test gives up stuffing the socket
const MAX_TOGGLES: usize = 2_000;

// Client that stopped reading cannot hold the stop past its bound
// Reading client still gets notice and Close, stop line counts it
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread")]
async fn a_client_whose_socket_is_full_does_not_hold_the_stop() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let hub_log = installed_hub_log();
    let state = RpcState::with_supervisor(scripted_worker_config(), shipped_catalog())
        .with_operator_token(ROW_OPERATOR_TOKEN.into());
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let stop_line = Arc::new(OnceLock::new());
    let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state)
        .unwrap()
        .stop_line(Arc::clone(&stop_line))
        .send_buffer(STALL_WINDOW)
        .spawn()
        .await
        .unwrap();
    let address = task.local_addr();
    let mut owner = negotiated_client(&task).await;
    let attached = reply_to(
        &mut owner,
        2,
        "session.attach",
        Some(
            json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": true,
            "target": "stm32f072rb"}),
        ),
    )
    .await;
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");

    // Stalled: small receive window, subscribed, then never read again
    // Keeps pinging so the hub never cuts it as silent
    let tcp = tokio::net::TcpSocket::new_v4().unwrap();
    tcp.set_recv_buffer_size(STALL_WINDOW).unwrap();
    let stream = tcp.connect(address).await.unwrap();
    let run_dir = task.test_run_dir().unwrap();
    let mut stalled = dial_test_hub_over(stream, &format!("wss://{address}"), run_dir)
        .await
        .unwrap();
    let negotiated = reply_to(
        &mut stalled,
        1,
        "hub.negotiate",
        Some(json!({"client_api_version": RPC_API_VERSION})),
    )
    .await;
    assert_eq!(negotiated["result"]["accepted"], true, "{negotiated}");
    let subscribed = reply_to(&mut stalled, 2, "session.subscribe", None).await;
    assert!(subscribed.get("result").is_some(), "{subscribed}");
    let (mut stalled_write, stalled_read) = stalled.split();
    let pinger = tokio::spawn(async move {
        while stalled_write
            .send(Message::Ping(Vec::new().into()))
            .await
            .is_ok()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    // Reading: subscribed, counts event bytes while the controller toggles
    let mut reader = negotiated_client(&task).await;
    let subscribed = reply_to(&mut reader, 2, "session.subscribe", None).await;
    assert!(subscribed.get("result").is_some(), "{subscribed}");
    let mut seen_bytes = 0;
    let mut toggles = 0;
    while seen_bytes < STALL_BYTES {
        assert!(toggles < MAX_TOGGLES, "only {seen_bytes} event bytes");
        let method = if toggles % 2 == 0 {
            "debug.halt"
        } else {
            "debug.run"
        };
        toggles += 1;
        let id = 100 + toggles as u64;
        let done = reply_to(&mut owner, id, method, Some(json!({"session_id": session}))).await;
        assert!(done.get("result").is_some(), "{method}: {done}");
        while let Ok(Some(Ok(message))) =
            tokio::time::timeout(Duration::from_millis(20), reader.next()).await
        {
            if let Message::Text(text) = message {
                seen_bytes += text.len();
            }
        }
    }

    let bound = opi_protocol::HubBounds::FROZEN.stop_bound();
    let stopped = reply_to(
        &mut owner,
        3,
        "hub.stop",
        Some(json!({"force": true, "operator_token": ROW_OPERATOR_TOKEN})),
    )
    .await;
    assert!(stopped.get("result").is_some(), "{stopped}");
    let reading = tokio::spawn(frames_until_close(reader, bound + 2 * STOP_TEST_SLACK));
    let logged_before = std::fs::read_to_string(hub_log).unwrap().len();
    let started = std::time::Instant::now();
    // Twice the bound: a notice stage with no bound fails here, not hangs
    tokio::time::timeout(2 * bound, task.shutdown())
        .await
        .expect("the stop waited on the stalled client");
    let took = started.elapsed();
    assert!(took <= bound + STOP_TEST_SLACK, "{took:?} over {bound:?}");
    let reading = reading.await.unwrap();
    noticed_then_closed("reader", &reading);
    let logged = std::fs::read_to_string(hub_log).unwrap();
    let line = own_stop_line(&stop_line, &logged[logged_before..]);
    assert!(
        line.starts_with("stop: decision ") && line.contains("(aborted 1 ws, 0 gdb)"),
        "own stop line does not count the stalled client: {line}"
    );
    pinger.abort();
    drop(stalled_read);
}

// Records in the state file of dir, none without a file
fn file_records(dir: &Path) -> Vec<Value> {
    match std::fs::read(dir.join(opi_protocol::FLASH_UNCERTAIN_FILE)) {
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes).unwrap()["records"]
            .as_array()
            .unwrap()
            .clone(),
        Err(error) => {
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
            Vec::new()
        }
    }
}

fn records_dir(label: &str) -> std::path::PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("opi-hub-rpc-{label}-{unique}"))
}

// Flash refused after its in-flight record was written leaves none
// Worker was gone before it took the command
#[tokio::test]
async fn a_flash_the_worker_never_took_leaves_no_record_in_the_file() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let dir = records_dir("never-took");
    // Flash scenario for its exact target identity (flash never sent)
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &["crash-on-flash"]),
        ..scripted_worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog()).with_flash_records(&dir);
    let owner = ConnectionCredential::issue();
    let attached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": SCRIPTED_PROBE, "target": "stm32f030c8"})),
    );
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    let id: crate::SessionId = session.as_str().unwrap().parse().unwrap();
    let worker = state.inner.lock().unwrap().hub.worker_of(id).unwrap();
    worker.shutdown().unwrap();
    assert_eq!(worker.shutdown(), Err(WorkerError::Stopped));
    let _ = opi_crash::test_support::take_write_steps();
    let lost = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "flash.program",
        Some(
            json!({"session_id": session, "client_id": "cli", "format": "raw",
                    "image": "AA==", "base_address": 0x0800_0000_u32}),
        ),
    );
    assert_eq!(lost["error"]["data"]["code"], "worker_stopped", "{lost}");
    // Written in flight, then rewritten without it
    let writes = opi_crash::test_support::take_write_steps();
    assert_eq!(
        writes.iter().filter(|step| **step == "rename").count(),
        2,
        "{writes:?}"
    );
    assert!(file_records(&dir).is_empty(), "{:?}", file_records(&dir));
    assert!(state.lock().hub.flash_records().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

// The record file is written synced (file before the rename)
#[test]
fn flash_records_are_saved_with_a_synced_write() {
    let dir = records_dir("synced-save");
    let state = rpc_state(Arc::new(StaticTargetCatalog::default())).with_flash_records(&dir);
    let record: crate::sessions::long_op::FlashUncertainRecord = serde_json::from_value(
        json!({"selector": "stlink:0", "target": "STM32F072RB", "at_ms": 7, "kind": "failed"}),
    )
    .unwrap();
    state.lock().hub.add_flash_records(vec![record]);
    let _ = opi_crash::test_support::take_write_steps();
    hub::save_records(&state).unwrap();
    assert_eq!(
        opi_crash::test_support::take_write_steps(),
        ["write", "sync", "rename", "sync folder"]
    );
    assert_eq!(
        file_records(&dir),
        [json!({"selector": "stlink:0", "target": "STM32F072RB", "at_ms": 7, "kind": "failed"})]
    );
    let _ = std::fs::remove_dir_all(dir);
}

// State file without record kinds loads all as stop records
// Unknown kind leaves the whole file unread and on disk
#[test]
fn a_record_file_without_kinds_loads_as_stop_records_and_an_unknown_kind_is_not_read() {
    use crate::sessions::long_op::FlashRecordKind;
    let dir = records_dir("old-format");
    let file = dir.join(opi_protocol::FLASH_UNCERTAIN_FILE);
    std::fs::create_dir_all(&dir).unwrap();
    // Pre-kind save_records form: pretty, struct field order, no kind
    let old = r#"{
  "records": [
    {
      "selector": "stlink:0",
      "serial": "S1",
      "target": "STM32F072RB",
      "at_ms": 7,
      "reason": {
        "forced": true,
        "caller": {
          "kind": "connection",
          "connection_id": 3
        },
        "authority": "operator"
      }
    },
    {
      "selector": "jlink:0",
      "target": "STM32H743ZITx",
      "at_ms": 9,
      "last_progress": {
        "stage": "erase",
        "bytes_done": 0,
        "total_bytes": 8
      },
      "reason": {
        "forced": false,
        "caller": {
          "kind": "signal"
        },
        "authority": "none"
      }
    }
  ]
}
"#;
    std::fs::write(&file, old).unwrap();
    let records = |dir: &Path| {
        rpc_state(Arc::new(StaticTargetCatalog::default()))
            .with_flash_records(dir)
            .lock()
            .hub
            .flash_records()
    };
    let loaded = records(&dir);
    assert_eq!(loaded.len(), 2, "{loaded:?}");
    for record in &loaded {
        assert_eq!(record.kind, FlashRecordKind::Stop, "{record:?}");
    }
    assert_eq!(
        serde_json::to_value(loaded[0].reason.as_ref().unwrap()).unwrap(),
        json!({"forced": true, "caller": {"kind": "connection", "connection_id": 3},
               "authority": "operator"})
    );
    assert_eq!(
        serde_json::to_value(loaded[1].reason.as_ref().unwrap()).unwrap(),
        json!({"forced": false, "caller": {"kind": "signal"}, "authority": "none"})
    );
    assert_eq!(loaded[1].target.as_deref(), Some("STM32H743ZITx"));

    let unknown = json!({"records": [
        {"selector": "stlink:0", "target": "STM32F072RB", "at_ms": 7, "kind": "stop",
         "reason": {"forced": false, "caller": {"kind": "signal"}, "authority": "none"}},
        {"selector": "jlink:0", "target": "STM32H743ZITx", "at_ms": 9, "kind": "lost"}
    ]})
    .to_string();
    std::fs::write(&file, &unknown).unwrap();
    assert!(records(&dir).is_empty());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), unknown);
    let _ = std::fs::remove_dir_all(dir);
}

// Bytes read from a GDB socket at a time
const GDB_READ_CHUNK_BYTES: usize = 1024;

// Stop notice: console text O..., not OK
fn is_stop_notice(body: &str) -> bool {
    body.starts_with('O') && body != "OK"
}

fn stop_notices(bodies: &[String]) -> usize {
    bodies.iter().filter(|body| is_stop_notice(body)).count()
}

// Fresh temp dir named prefix plus the clock in ns
fn unique_test_dir(prefix: &str) -> std::path::PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{unique}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// opi-hub whose stop waits on hold after commit, owner holds one session
struct HeldGdbHub {
    state: RpcState,
    task: HubServerTask,
    hold: Arc<tokio::sync::Notify>,
    owner: TestSocket,
    session: Value,
    door: SocketAddr,
}

async fn held_gdb_hub(args: &[&str]) -> HeldGdbHub {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), args),
        startup_timeout: SCRIPTED_WORKER_START,
        discovery_deadline: SCRIPTED_WORKER_START,
        deadlines: CommandDeadlines::FROZEN,
        ..worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog());
    let hold = Arc::new(tokio::sync::Notify::new());
    let endpoint = crate::EndpointConfig::exact(SocketAddr::from(([127, 0, 0, 1], 0)));
    let task = HubServer::for_test(endpoint.unwrap(), OriginPolicy::new([]), state.clone())
        .unwrap()
        .stop_hold(Arc::clone(&hold))
        .spawn()
        .await
        .unwrap();
    let mut owner = negotiated_client(&task).await;
    let attached = reply_to(
        &mut owner,
        2,
        "session.attach",
        Some(
            json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": true,
            "target": "stm32f072rb"}),
        ),
    )
    .await;
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    let door = attached["result"]["status"]["gdb_address"]
        .as_str()
        .unwrap_or_else(|| panic!("the attach opened no door: {attached}"))
        .parse()
        .unwrap();
    HeldGdbHub {
        state,
        task,
        hold,
        owner,
        session,
        door,
    }
}

// GDB client that took control of the held opi-hub session
async fn entered_gdb(hub: &mut HeldGdbHub) -> TcpStream {
    let (_, mut subscription) = hub
        .state
        .lock()
        .hub
        .subscribe(&ConnectionCredential::issue());
    hub.state.lock().hub.poll(&mut subscription).unwrap();
    let session: SessionId = hub.session.as_str().unwrap().parse().unwrap();
    let released = reply_to(
        &mut hub.owner,
        3,
        "session.release_control",
        Some(json!({"session_id": hub.session})),
    )
    .await;
    assert!(released.get("result").is_some(), "{released}");
    let mut gdb = TcpStream::connect(hub.door).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut gdb, b"$qSupported:multiprocess+;swbreak+#1b")
        .await
        .unwrap();
    let (bytes, closed) = gdb_bytes_until(&mut gdb, DOOR_REACTION, |bodies| {
        bodies.iter().any(|body| body.starts_with("PacketSize="))
    })
    .await;
    assert!(!closed, "opi-hub closed the entering client: {bytes:?}");
    let started = std::time::Instant::now();
    loop {
        let events = hub.state.lock().hub.poll(&mut subscription).unwrap();
        if events.iter().any(|event| {
            event.session_id == session
                && matches!(
                    event.kind,
                    SessionEventKind::ControlChanged {
                        how: opi_protocol::ControlHow::Acquire,
                        ..
                    }
                )
        }) {
            return gdb;
        }
        assert!(
            started.elapsed() < DOOR_REACTION,
            "no control_changed take for the GDB client"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Hub bytes until done or close (true), panics past bound
async fn gdb_bytes_until(
    gdb: &mut TcpStream,
    bound: Duration,
    done: impl Fn(&[String]) -> bool,
) -> (Vec<u8>, bool) {
    let deadline = tokio::time::Instant::now() + bound;
    let mut bytes = Vec::new();
    let mut chunk = [0u8; GDB_READ_CHUNK_BYTES];
    loop {
        let read =
            tokio::time::timeout_at(deadline, tokio::io::AsyncReadExt::read(gdb, &mut chunk))
                .await
                .unwrap_or_else(|_| panic!("no end within {bound:?}: {bytes:?}"));
        match read {
            Ok(0) => return (bytes, true),
            Ok(count) => bytes.extend_from_slice(&chunk[..count]),
            // Reset counts as close
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset, "{error}");
                return (bytes, true);
            }
        }
        if done(&crate::gdb::frames::frame_bodies(&bytes)) {
            return (bytes, false);
        }
    }
}

// Time until the hub stop committed (its notice is set)
async fn committed(state: &RpcState) -> Duration {
    let started = std::time::Instant::now();
    while state.stop_notice().is_none() {
        assert!(
            started.elapsed() < ACCEPT_TEST_BOUND,
            "the stop did not commit"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    started.elapsed()
}

// Wait until worker log names command more than before times
async fn command_seen(log: &Path, command: &str, before: usize) {
    let started = std::time::Instant::now();
    while logged_command_count(log, command) <= before {
        assert!(
            started.elapsed() < ACCEPT_TEST_BOUND,
            "no {command} reached the worker"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Step finishing during the held stop adds no second stop notice
#[tokio::test(flavor = "multi_thread")]
async fn a_gdb_client_whose_step_finishes_while_the_stop_is_held_gets_exactly_one_stop_notice() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let dir = unique_test_dir("opi-hub-gdb-step-notice");
    let log = dir.join("commands.log");
    let mut hub = held_gdb_hub(&["slow-core", "--command-log", log.to_str().unwrap()]).await;
    let mut gdb = entered_gdb(&mut hub).await;
    let steps = logged_command_count(&log, "step");
    tokio::io::AsyncWriteExt::write_all(&mut gdb, b"$s#73")
        .await
        .unwrap();
    command_seen(&log, "step", steps).await;

    let stop = tokio::spawn(hub.task.shutdown());
    let took = committed(&hub.state).await;
    let (first, _) = gdb_bytes_until(&mut gdb, DOOR_REACTION, |bodies| !bodies.is_empty()).await;
    let bodies = crate::gdb::frames::frame_bodies(&first);
    assert!(
        bodies.first().is_some_and(|body| is_stop_notice(body)),
        "a stop reply came before the notice: the stop committed {took:?} after the step was \
         seen, past the step's 1 s; timing, not the mutant: {bodies:?}"
    );

    hub.hold.notify_one();
    let bound = opi_protocol::HubBounds::FROZEN.stop_bound() + STOP_TEST_SLACK;
    let (rest, _) = gdb_bytes_until(&mut gdb, bound, |_| false).await;
    tokio::time::timeout(bound, stop)
        .await
        .expect("the stop did not end inside its bound")
        .unwrap();
    let bodies = crate::gdb::frames::frame_bodies(&[first, rest].concat());
    assert_eq!(stop_notices(&bodies), 1, "stop notices in {bodies:?}");
    let _ = std::fs::remove_dir_all(dir);
}

// Client at end of stream while its read is held gets no stop notice
#[tokio::test(flavor = "multi_thread")]
async fn a_gdb_client_that_stopped_sending_while_its_read_is_held_sees_no_stop_notice() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let dir = unique_test_dir("opi-hub-gdb-gone-notice");
    let log = dir.join("commands.log");
    let release = dir.join("release-read");
    let mut hub = held_gdb_hub(&[
        "slow-read",
        "--command-log",
        log.to_str().unwrap(),
        "--hold-read",
        release.to_str().unwrap(),
    ])
    .await;
    let mut gdb = entered_gdb(&mut hub).await;
    let reads = logged_command_count(&log, "read_memory");
    tokio::io::AsyncWriteExt::write_all(&mut gdb, b"$m20000000,4#4f")
        .await
        .unwrap();
    command_seen(&log, "read_memory", reads).await;
    // Half-close: the hub reads end of stream, the client can still read
    tokio::io::AsyncWriteExt::shutdown(&mut gdb).await.unwrap();

    let stop = tokio::spawn(hub.task.shutdown());
    let took = committed(&hub.state).await;
    std::fs::write(&release, b"").unwrap();
    let (bytes, _) = gdb_bytes_until(&mut gdb, DOOR_REACTION, |_| false).await;
    let bodies = crate::gdb::frames::frame_bodies(&bytes);
    assert_eq!(stop_notices(&bodies), 0, "stop notices in {bodies:?}");
    assert!(
        bodies.is_empty() && !bytes.contains(&b'$'),
        "a reply frame: opi-hub had not read end of stream before the read answered (stop \
         committed after {took:?}); timing, not the mutant: {bodies:?} {bytes:?}"
    );

    hub.hold.notify_one();
    let bound = opi_protocol::HubBounds::FROZEN.stop_bound() + STOP_TEST_SLACK;
    tokio::time::timeout(bound, stop)
        .await
        .expect("the stop did not end inside its bound")
        .unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

// In-process subscription that has read every event so far
fn caught_up(state: &RpcState) -> Subscription {
    let (_, mut subscription) = state.lock().hub.subscribe(&ConnectionCredential::issue());
    state.lock().hub.poll(&mut subscription).unwrap();
    subscription
}

// Events up to the session control_changed of a disconnect (polled)
async fn disconnect_seen(
    state: &RpcState,
    subscription: &mut Subscription,
    session: SessionId,
) -> Vec<SessionEvent> {
    let started = std::time::Instant::now();
    let mut seen = Vec::new();
    loop {
        let events = state.lock().hub.poll(subscription).unwrap();
        let done = events.iter().any(|event| {
            event.session_id == session
                && matches!(
                    event.kind,
                    SessionEventKind::ControlChanged {
                        how: opi_protocol::ControlHow::Disconnect,
                        ..
                    }
                )
        });
        seen.extend(events);
        if done {
            return seen;
        }
        assert!(
            started.elapsed() < DOOR_REACTION,
            "no control_changed disconnect"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Every closed mark of the hub ends (polled)
async fn closed_marks_end(state: &RpcState) {
    let started = std::time::Instant::now();
    while state.lock().hub.closed_connections() > 0 {
        assert!(
            started.elapsed() < ACCEPT_TEST_BOUND,
            "a closed mark never ended"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Release the stop hold, then stop the held opi-hub inside its bound
async fn stop_held(task: HubServerTask, stop_hold: &tokio::sync::Notify) {
    stop_hold.notify_one();
    let bound = opi_protocol::HubBounds::FROZEN.stop_bound() + STOP_TEST_SLACK;
    tokio::time::timeout(bound, task.shutdown())
        .await
        .expect("the stop did not end inside its bound");
}

// Release the held job on drop, so a failed assert fails, not hangs
struct ReleaseOnDrop(Arc<JobHold>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release.notify_one();
    }
}

// Held opi-hub whose owner write job is held after the owner left
struct LeftWrite {
    state: RpcState,
    task: HubServerTask,
    stop_hold: Arc<tokio::sync::Notify>,
    session: Value,
    session_id: SessionId,
    door: SocketAddr,
    hold: Arc<JobHold>,
    _release: ReleaseOnDrop,
    gone: ConnectionId,
    subscription: Subscription,
    seen: Vec<SessionEvent>,
}

// Owner sends a write, its job is held, the owner socket is dropped
async fn write_held_while_owner_leaves(hub: HeldGdbHub) -> LeftWrite {
    let HeldGdbHub {
        state,
        task,
        hold: stop_hold,
        mut owner,
        session,
        door,
    } = hub;
    let session_id: SessionId = session.as_str().unwrap().parse().unwrap();
    let mut subscription = caught_up(&state);
    let controller = state
        .lock()
        .hub
        .snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session_id)
        .and_then(|snapshot| snapshot.controller)
        .expect("the owner holds control");
    let hold = state.hold_next_job();
    let release = ReleaseOnDrop(hold.clone());
    let write = json!({"jsonrpc": "2.0", "id": 4, "method": "debug.write_memory",
        "params": {"session_id": session, "address": 0x2000_0000_u32, "data": "AAAAAA=="}});
    owner
        .send(Message::Text(write.to_string().into()))
        .await
        .unwrap();
    tokio::time::timeout(ACCEPT_TEST_BOUND, hold.reached.notified())
        .await
        .expect("the write job was never held");
    let gone = hold
        .held
        .lock()
        .unwrap()
        .expect("the held job names its connection");
    assert_eq!(gone.value(), controller.connection_id, "held another job");
    drop(owner);
    let seen = disconnect_seen(&state, &mut subscription, session_id).await;
    LeftWrite {
        state,
        task,
        stop_hold,
        session,
        session_id,
        door,
        hold,
        _release: release,
        gone,
        subscription,
        seen,
    }
}

// Write job held until its client left reaches no worker
// Issues nothing, leaves the session free for the next client
#[tokio::test(flavor = "multi_thread")]
async fn a_write_that_reaches_the_hub_after_its_client_left_is_refused_and_writes_nothing() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let dir = unique_test_dir("opi-hub-left-write");
    let log = dir.join("commands.log");
    let hub = held_gdb_hub(&["slow-core", "--command-log", log.to_str().unwrap()]).await;
    let writes = logged_command_count(&log, "write_memory");
    let mut left = write_held_while_owner_leaves(hub).await;
    left.hold.release.notify_one();
    tokio::time::timeout(ACCEPT_TEST_BOUND, left.hold.ended.notified())
        .await
        .expect("the held job never ended");

    assert_eq!(
        logged_command_count(&log, "write_memory"),
        writes,
        "the write of the gone client reached the worker"
    );
    let mut events = left.seen;
    events.extend(left.state.lock().hub.poll(&mut left.subscription).unwrap());
    assert!(
        !events
            .iter()
            .any(|event| matches!(event.kind, SessionEventKind::OperationIssued { .. })),
        "{events:?}"
    );
    let mut next = negotiated_client(&left.task).await;
    let acquired = reply_to(
        &mut next,
        2,
        "session.acquire_control",
        Some(json!({"session_id": left.session})),
    )
    .await;
    assert!(acquired.get("result").is_some(), "{acquired}");
    drop(next);
    stop_held(left.task, &left.stop_hold).await;
    let _ = std::fs::remove_dir_all(dir);
}

// Closed mark stays while a job of the gone client runs and ends with it
// It ends at once with no job left (WebSocket and GDB clients)
#[tokio::test(flavor = "multi_thread")]
async fn a_gone_clients_closed_mark_ends_with_its_last_job() {
    let hub_log = installed_hub_log();
    let _one_start = SCRIPTED_STARTS.lock().await;
    let dir = unique_test_dir("opi-hub-closed-mark");
    let log = dir.join("commands.log");
    let hub = held_gdb_hub(&["slow-core", "--command-log", log.to_str().unwrap()]).await;
    let mut left = write_held_while_owner_leaves(hub).await;
    assert_eq!(left.state.lock().hub.closed_connections(), 1);
    left.hold.release.notify_one();
    closed_marks_end(&left.state).await;
    let line = closed_line(left.gone, Method::DebugWriteMemory);
    assert_eq!(
        line,
        format!(
            "opi-hub: connection {}: debug.write_memory refused, its connection had closed",
            left.gone.value()
        )
    );
    let logged = std::fs::read_to_string(hub_log).unwrap_or_default();
    assert!(logged.contains(&line), "no {line:?} in the opi-hub log");

    let mut client = negotiated_client(&left.task).await;
    let acquired = reply_to(
        &mut client,
        2,
        "session.acquire_control",
        Some(json!({"session_id": left.session})),
    )
    .await;
    assert!(acquired.get("result").is_some(), "{acquired}");
    drop(client);
    disconnect_seen(&left.state, &mut left.subscription, left.session_id).await;
    closed_marks_end(&left.state).await;

    let mut gdb = TcpStream::connect(left.door).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut gdb, b"$qSupported:multiprocess+;swbreak+#1b")
        .await
        .unwrap();
    let (bytes, closed) = gdb_bytes_until(&mut gdb, DOOR_REACTION, |bodies| {
        bodies.iter().any(|body| body.starts_with("PacketSize="))
    })
    .await;
    assert!(!closed, "opi-hub closed the GDB client: {bytes:?}");
    drop(gdb);
    disconnect_seen(&left.state, &mut left.subscription, left.session_id).await;
    closed_marks_end(&left.state).await;
    stop_held(left.task, &left.stop_hold).await;
    let _ = std::fs::remove_dir_all(dir);
}

// Subscribe and RTT subscribe refusals of a closed connection are logged
#[tokio::test(flavor = "multi_thread")]
async fn subscribe_refusals_for_a_closed_connection_are_logged() {
    let hub_log = installed_hub_log();
    let _one_start = SCRIPTED_STARTS.lock().await;
    let hub = held_gdb_hub(&["slow-core"]).await;
    let session: SessionId = hub.session.as_str().unwrap().parse().unwrap();
    let gone = ConnectionCredential::issue();
    hub.state
        .lock()
        .hub
        .disconnect(gone.connection_id())
        .unwrap();

    let Blocked::Reply(reply) = session::subscribe(&hub.state, &gone, RpcId::Number(7)) else {
        panic!("a closed connection subscribed");
    };
    let failure = reply.error.expect("a refusal");
    assert_eq!(
        failure.code,
        opi_protocol::ErrorCode::OperationCancelled.code()
    );
    assert_eq!(failure.data.unwrap()["code"], "aborted");
    let line = closed_line(gone.connection_id(), Method::SessionSubscribe);
    let logged = std::fs::read_to_string(hub_log).unwrap_or_default();
    assert!(logged.contains(&line), "no {line:?} in the opi-hub log");

    let refused =
        crate::sessions::subscribe_rtt(&hub.state, session, &gone, 0, opi_protocol::RttScan::Ram);
    assert!(
        matches!(refused, Err(SessionError::ConnectionClosed)),
        "{refused:?}"
    );
    let line = closed_line(gone.connection_id(), Method::RttSubscribe);
    let logged = std::fs::read_to_string(hub_log).unwrap_or_default();
    assert!(logged.contains(&line), "no {line:?} in the opi-hub log");
    stop_held(hub.task, &hub.hold).await;
}

// Session reply as a read call, so a worker crash answers reattach
fn hub_failure(id: RpcId, error: &SessionError) -> RpcResponse {
    session_reply(id, error, Method::DebugReadMemory)
}

fn worker_failure(error: &WorkerError) -> (i32, Option<Value>) {
    let failure = worker_error(error, Phase::Command, Method::DebugReadMemory);
    let reply = error_reply(RpcId::Null, "", failure)
        .error
        .expect("an error");
    (reply.code, reply.data)
}

fn uncertain_failure(error: &WorkerError) -> bool {
    uncertain(&worker_error(
        error,
        Phase::Command,
        Method::DebugReadMemory,
    ))
}

fn attach_failure(id: RpcId, error: &WorkerError) -> RpcResponse {
    let failure = worker_error(error, Phase::Attach, Method::SessionAttach);
    error_reply(id, error.to_string(), failure)
}

// Data of every -32602 the hub sends
fn invalid_params_data() -> Value {
    json!({"code": "invalid_params", "action": "fix_request", "origin": "request", "target_state_uncertain": false})
}

// Contract word of a worker code class
fn class_word(class: crate::sessions::CodeClass) -> &'static str {
    match class {
        crate::sessions::CodeClass::Loss(_) => "loss",
        crate::sessions::CodeClass::RttGone => "rtt_gone",
        crate::sessions::CodeClass::Unavailable => "unavailable",
        crate::sessions::CodeClass::Refusal => "refusal",
    }
}

// Rows of the contract error table by (code, reason)
fn contract_rows() -> Vec<(i64, String, Value)> {
    let contract = contract_file("openrpc.json");
    let mut rows = Vec::new();
    for entry in contract["x-error-codes"].as_array().unwrap() {
        for row in entry["reasons"].as_array().unwrap() {
            let reason = row["reason"].as_str().unwrap().to_owned();
            rows.push((entry["code"].as_i64().unwrap(), reason, row.clone()));
        }
    }
    rows
}

// Hub worker rows are exactly the contract worker-word rows
// Contract class map equals hub code_class
#[test]
fn worker_rows_match_the_contract_and_the_class_map() {
    let ipc = contract_file("schemas/worker-ipc.schema.json");
    let classes = ipc["x-worker-code-class"].as_object().unwrap();
    assert_eq!(classes.len(), WorkerErrorCode::ALL.len());
    for code in WorkerErrorCode::ALL {
        let class = class_word(crate::sessions::code_class(code));
        assert_eq!(classes[code.as_str()], class, "{code:?}");
    }
    let mut sent = BTreeSet::new();
    for code in WorkerErrorCode::ALL {
        for knowledge in [TargetStateKnowledge::Known, TargetStateKnowledge::Uncertain] {
            let error = WorkerError::Typed {
                code,
                message: String::new(),
                target_state_uncertain: knowledge,
                flash_unchanged: false,
                verify_effect: None,
            };
            for phase in [Phase::Command, Phase::Attach] {
                let reason = worker_error(&error, phase, Method::DebugReadMemory).reason;
                sent.insert((i64::from(reason.code().code()), reason.word().to_owned()));
            }
        }
        let reason = detection_error(DetectionReason::Worker(code));
        sent.insert((i64::from(reason.code().code()), reason.word().to_owned()));
    }
    let words: BTreeSet<&str> = WorkerErrorCode::ALL.iter().map(|c| c.as_str()).collect();
    // probe-rs detection failure goes out as hub not_detected
    assert!(
        sent.remove(&(-32015, "not_detected".to_owned())),
        "{sent:?}"
    );
    // A held probe goes out as busy_device
    assert!(sent.remove(&(-32010, "busy_device".to_owned())), "{sent:?}");
    // A probe that does not open goes out as driver
    assert!(sent.remove(&(-32010, "driver".to_owned())), "{sent:?}");
    // A refused watchpoint goes out as invalid_params (its words the message)
    assert!(
        sent.remove(&(-32602, "invalid_params".to_owned())),
        "{sent:?}"
    );
    assert!(
        sent.iter().all(|(_, word)| words.contains(word.as_str())),
        "{sent:?}"
    );
    let listed: BTreeSet<(i64, String)> = contract_rows()
        .into_iter()
        .filter(|(_, reason, _)| words.contains(reason.as_str()))
        .map(|(code, reason, _)| (code, reason))
        .collect();
    assert_eq!(sent, listed);
}

// Every error a hub path builds matches its contract row: action, flag
// rule, origin, required members present and no member the row lacks
fn assert_contract_row(error: &HubError, label: &str) -> (i64, String, Option<String>) {
    let data = serde_json::to_value(error_data(error.clone())).unwrap();
    let code = i64::from(error.reason.code().code());
    let word = data["code"].as_str().unwrap().to_owned();
    let condition = error.reason.condition().map(|c| c.as_str().to_owned());
    let rows = contract_rows();
    let (_, _, row) = rows
        .iter()
        .find(|(c, r, row)| {
            *c == code
                && *r == word
                && row.get("condition").and_then(Value::as_str) == condition.as_deref()
        })
        .unwrap_or_else(|| panic!("{label}: no row {code} {word} {condition:?}"));
    assert_eq!(data["action"], row["action"], "{label}");
    match row["uncertainty"].as_str().unwrap() {
        "false" => assert_eq!(data["target_state_uncertain"], false, "{label}"),
        "true" => assert_eq!(data["target_state_uncertain"], true, "{label}"),
        _ => assert!(data["target_state_uncertain"].is_boolean(), "{label}"),
    }
    assert_eq!(data.get("origin"), row.get("origin"), "{label}");
    let members = row["members"].as_array().unwrap();
    for member in members {
        let name = member["name"].as_str().unwrap();
        if member["required"] == true {
            assert!(data.get(name).is_some(), "{label}: {name} required");
        }
    }
    for key in data.as_object().unwrap().keys() {
        let fixed = ["code", "action", "target_state_uncertain", "origin"];
        let listed = members.iter().any(|member| member["name"] == key.as_str());
        assert!(
            fixed.contains(&key.as_str()) || listed,
            "{label}: {key} not a row member"
        );
    }
    (code, word, condition)
}

// Each worker fault per phase, session refusal and detection reason
// Each lands on its row, every row reached but two no hub sends
#[allow(clippy::too_many_lines)]
#[test]
fn every_hub_error_lands_on_its_contract_row() {
    let mut reached = BTreeSet::new();
    let mut check = |error: HubError, label: String| {
        reached.insert(assert_contract_row(&error, &label));
    };
    let mut workers = every_worker_error();
    for code in WorkerErrorCode::ALL {
        for knowledge in [TargetStateKnowledge::Known, TargetStateKnowledge::Uncertain] {
            workers.push(WorkerError::Typed {
                code,
                message: "m".into(),
                target_state_uncertain: knowledge,
                flash_unchanged: false,
                verify_effect: None,
            });
        }
    }
    for error in &workers {
        for phase in [Phase::Command, Phase::Attach] {
            for method in [Method::DebugReadMemory, Method::FlashProgram] {
                check(
                    worker_error(error, phase, method),
                    format!("{error:?} {phase:?} {method:?}"),
                );
            }
        }
    }
    for error in every_hub_error() {
        check(
            session_error(&error, Method::DebugHalt),
            format!("{error:?}"),
        );
    }
    for &word in DetectionWord::ALL {
        let error = HubError::knowing(detection_error(DetectionReason::Hub(word)), false);
        // Every target_mismatch site names the observed candidates
        let error = error.with(|members| {
            if word == DetectionWord::TargetMismatch {
                members.candidates = Some(json!(["STM32F072RB"]));
            }
        });
        check(error, format!("{word:?}"));
    }
    for code in WorkerErrorCode::ALL {
        let reason = DetectionReason::Worker(code);
        check(
            HubError::knowing(detection_error(reason), false),
            format!("resolve {code:?}"),
        );
    }
    let failures = [
        DiscoveryFailure::NoDevice,
        DiscoveryFailure::Permission("x".into()),
        DiscoveryFailure::Busy("x".into()),
        DiscoveryFailure::Backend("x".into()),
        DiscoveryFailure::AmbiguousSelection {
            name: "p".into(),
            candidates: vec!["p".into(), "q".into()],
        },
    ];
    for failure in &failures {
        for under in [SetupCode::TransportLoss, SetupCode::DetectionFailed] {
            check(
                discovery_error(failure, under),
                format!("{failure:?} {under:?}"),
            );
        }
    }
    for &word in opi_protocol::ProbeHeldWord::ALL {
        check(
            HubError::new(ErrorReason::ProbeHeld(word)),
            format!("{word:?}"),
        );
    }
    for reason in [
        ErrorReason::ParseError,
        ErrorReason::InvalidRequest,
        ErrorReason::MethodNotFound,
        ErrorReason::InvalidParams,
        ErrorReason::NegotiationRequired,
        ErrorReason::VersionIncompatible,
        ErrorReason::UnknownTarget,
    ] {
        check(HubError::new(reason), format!("{reason:?}"));
    }
    check(
        HubError::knowing(ErrorReason::InternalError, true),
        "internal".into(),
    );
    // hub.stop refused while flashes run (built in rpc/hub.rs)
    check(
        state_error(StateRefusal::FlashInProgress)
            .member("sessions", json!([]))
            .member("cancelled", json!([])),
        "flash in progress".into(),
    );
    // A run program whose reset failed (built in rpc/operation.rs)
    check(
        reset_failed(FlashOutcome::Verified, 4096),
        "program reset failed".into(),
    );
    let mut missing: Vec<(i64, String, Option<String>)> = contract_rows()
        .into_iter()
        .filter(|(_, _, row)| row.get("older_hubs").is_none())
        .map(|(code, reason, row)| {
            let condition = row
                .get("condition")
                .and_then(Value::as_str)
                .map(str::to_owned);
            (code, reason, condition)
        })
        .filter(|row| !reached.contains(row))
        .collect();
    missing.sort();
    // Reserved and never sent in 1.0 (-32032)
    // Built by opi-client (-32027)
    assert_eq!(
        missing,
        [
            (-32032, "policy_refused".to_owned(), None),
            (-32027, "origin_rejected".to_owned(), None),
        ]
    );
}

// Every hub reply error is built in rpc/errors.rs, nowhere else
// gdb/target.rs describe is only logged by the GDB client, not sent
#[test]
fn every_hub_error_is_built_by_the_one_constructor() {
    fn sources(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path.file_name().is_none_or(|name| name != "tests") {
                    sources(&path, found);
                }
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && path.file_name().is_none_or(|name| name != "tests.rs")
            {
                found.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    let banned = [
        "RpcResponse::failure(",
        "error.data =",
        ".data.get_or_insert",
        "RpcError {",
    ];
    let mut hits = Vec::new();
    for file in files {
        let name = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if name == "rpc/errors.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        for (number, line) in text.lines().enumerate() {
            if banned.iter().any(|word| line.contains(word)) {
                hits.push(format!("{name}:{}", number + 1));
            }
        }
    }
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].starts_with("gdb/target.rs:"), "{hits:?}");
}

// One connection: refused gate before negotiate, a refused version, an
// unparsed negotiate, then an accepted one, then a call that runs
#[test]
fn a_connection_tells_a_missing_negotiate_from_a_refused_version() {
    let state = rpc_state(Arc::new(StaticTargetCatalog::default()));
    let mut negotiation = Negotiation::None;
    let reason = |reply: &Value| reply["error"]["data"]["code"].clone();
    let before = call(&state, &mut negotiation, "probe.list", None);
    assert_eq!(before["error"]["code"], -32014, "{before}");
    assert_eq!(reason(&before), "negotiation_required");
    assert_eq!(before["error"]["data"]["action"], "fix_request");
    let old = Some(json!({"client_api_version": "9.0.0"}));
    let refused = call(&state, &mut negotiation, "hub.negotiate", old);
    assert_eq!(refused["result"]["accepted"], false, "{refused}");
    let after_refusal = call(&state, &mut negotiation, "probe.list", None);
    assert_eq!(
        reason(&after_refusal),
        "version_incompatible",
        "{after_refusal}"
    );
    assert_eq!(after_refusal["error"]["data"]["action"], "fix_setup");
    let unparsed = call(&state, &mut negotiation, "hub.negotiate", Some(json!({})));
    assert_eq!(unparsed["result"]["accepted"], false, "{unparsed}");
    let after_unparsed = call(&state, &mut negotiation, "probe.list", None);
    assert_eq!(reason(&after_unparsed), "negotiation_required");
    let accept = Some(json!({"client_api_version": RPC_API_VERSION}));
    let accepted = call(&state, &mut negotiation, "hub.negotiate", accept);
    assert_eq!(accepted["result"]["accepted"], true, "{accepted}");
    let runs = call(&state, &mut negotiation, "hub.status", None);
    assert!(runs["result"].is_object(), "{runs}");
}

// Attach answer of each worker fault (command code or DetectionFailed)
#[test]
fn an_attach_worker_fault_takes_its_command_code_not_detection_failed() {
    let locked = WorkerError::Typed {
        code: WorkerErrorCode::TargetLocked,
        message: "locked".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    };
    let refused = WorkerError::Typed {
        code: WorkerErrorCode::InvalidWorkerState,
        message: "no".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    };
    for (error, code, word) in [
        (WorkerError::Crashed, -32025, "worker_crashed"),
        (WorkerError::Timeout, -32023, "deadline_exceeded"),
        (locked, -32029, "target_locked"),
        (refused, -32015, "invalid_worker_state"),
        (WorkerError::Aborted, -32015, "cancelled"),
        (WorkerError::Cancelled, -32015, "cancelled"),
        (
            WorkerError::CancelledAfterWrite { completed_bytes: 0 },
            -32015,
            "cancelled",
        ),
        (
            WorkerError::CancelledAfterWrite {
                completed_bytes: 1024,
            },
            -32015,
            "cancelled",
        ),
        (
            WorkerError::LineTooLong { bytes: 0 },
            -32015,
            "catalog_error",
        ),
        (WorkerError::QueueFull, -32015, "worker_busy"),
    ] {
        let reply = attach_failure(RpcId::Number(1), &error).error.unwrap();
        assert_eq!(reply.code, code, "{error:?}");
        assert_eq!(reply.data.unwrap()["code"], word, "{error:?}");
    }
    // An attach makes no session, so a crash there means reattach
    let crash = worker_error(&WorkerError::Crashed, Phase::Attach, Method::SessionAttach);
    assert_eq!(crash.reason.action(), opi_protocol::ErrorAction::Reattach);
}

// Attach that finds no target answers DetectionFailed and stop,
// a probe fault there keeps the loss and replug_probe
#[test]
fn an_attach_that_finds_no_target_answers_detection_failed_and_stop() {
    for (code, rpc_code, word, action) in [
        (
            WorkerErrorCode::TargetAttachFailed,
            -32015,
            "target_attach_failed",
            "stop",
        ),
        (
            WorkerErrorCode::ProbeFailed,
            -32010,
            "probe_failed",
            "replug_probe",
        ),
    ] {
        let error = WorkerError::Typed {
            code,
            message: "attach".into(),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        };
        let reply = attach_failure(RpcId::Number(1), &error).error.unwrap();
        assert_eq!(reply.code, rpc_code, "{error:?}");
        let data = reply.data.unwrap();
        assert_eq!(data["code"], word, "{error:?}");
        assert_eq!(data["action"], action, "{error:?}");
    }
}

// Refusal text the door sent after E., read to the close
async fn door_refusal(gdb: &mut TcpStream) -> String {
    let (reply, _) = read_until_closed(gdb, std::time::Instant::now()).await;
    let body = reply
        .strip_prefix("+$")
        .and_then(|rest| rest.rsplit_once('#'))
        .map_or_else(
            || panic!("not `+` and one packet: {reply}"),
            |(body, _)| body,
        );
    body.strip_prefix("E.")
        .unwrap_or_else(|| panic!("no error text: {body}"))
        .to_owned()
}

// Door connection answered peer gets text and moves nothing
async fn refused_with(peer: crate::gdb::peer::Peer, text: &str) {
    let accounts = crate::gdb::peer::scripted::scripted(peer, crate::gdb::peer::Holder::Same);
    refused_by(accounts, text).await;
}

// Door connection checked by accounts gets text and moves nothing
async fn refused_by(accounts: Arc<dyn crate::gdb::peer::PeerAccounts>, text: &str) {
    let owner = ConnectionCredential::issue();
    let (state, address, mut subscription) = attach_with_accounts(accounts, &owner);
    let controller = state.lock().hub.snapshots()[0].controller.clone();
    let mut gdb = TcpStream::connect(address).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut gdb, b"$qSupported#37")
        .await
        .unwrap();
    assert_eq!(door_refusal(&mut gdb).await, text);
    nothing_moved(&state, &mut subscription, controller.as_ref());
}

// Unreadable account text naming hub as the hub account
fn unreadable_text(hub: &str) -> String {
    format!(
        "opi-hub: a process connected, but its OS account could not be read, so the door \
         refuses it. Run the debugger without elevation, or as {hub}."
    )
}

// Door connection of another account refused before its first packet
// The module was asked with the door end first, the client end second
#[tokio::test]
async fn a_door_connection_of_another_account_is_refused_before_its_first_packet_is_read() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let hub_log = installed_hub_log();
    let hold = Arc::new(JobHold::default());
    let other = crate::gdb::peer::Peer::Other {
        account: "other-user".into(),
        pid: None,
    };
    let accounts = crate::gdb::peer::scripted::held(other, Arc::clone(&hold));
    let owner = ConnectionCredential::issue();
    let (state, address, mut subscription) = attach_with_accounts(
        Arc::clone(&accounts) as Arc<dyn crate::gdb::peer::PeerAccounts>,
        &owner,
    );
    let controller = state.lock().hub.snapshots()[0].controller.clone();
    let mut gdb = TcpStream::connect(address).await.unwrap();
    tokio::time::timeout(DOOR_REACTION, hold.reached.notified())
        .await
        .expect("the door asked no account");
    tokio::io::AsyncWriteExt::write_all(&mut gdb, b"$qSupported#37")
        .await
        .unwrap();
    hold.release.notify_one();
    let text = door_refusal(&mut gdb).await;
    assert_eq!(
        text,
        "opi-hub: this GDB door belongs to OS account hub-account; your debugger runs as \
         other-user. Start OPI as other-user, or run the debugger as hub-account."
    );
    assert!(!text.contains("PacketSize="), "{text}");
    nothing_moved(&state, &mut subscription, controller.as_ref());
    let asked = accounts
        .asked
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(asked, [(address, gdb.local_addr().unwrap())]);
    let line = format!(
        "gdb: door {}: refused a connection of OS account other-user (opi-hub account hub-account), \
         pid unknown",
        address.port()
    );
    let logged = std::fs::read_to_string(hub_log).unwrap();
    assert!(
        logged
            .lines()
            .any(|row| row.split_once(' ').map(|(_, text)| text) == Some(line.as_str())),
        "{logged}"
    );
}

// Door connection whose socket is gone gets the not-found text
#[tokio::test]
async fn a_door_connection_whose_socket_is_not_found_gets_the_not_found_text() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    refused_with(
        crate::gdb::peer::Peer::Unknown {
            reason: crate::gdb::peer::UnknownReason::NoRow,
        },
        "opi-hub: this connection's socket was not found on this PC, so the door refuses it. \
         Connect the debugger again from this PC.",
    )
    .await;
}

// Door connection whose account is unreadable gets the unreadable text
#[tokio::test]
async fn a_door_connection_whose_account_cannot_be_read_gets_the_unreadable_text() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    refused_with(
        crate::gdb::peer::Peer::Unknown {
            reason: crate::gdb::peer::UnknownReason::Unparsed(crate::gdb::peer::Unreadable::Errno(
                13,
            )),
        },
        &unreadable_text("hub-account"),
    )
    .await;
}

// Account query that panics refuses with the unreadable text
#[tokio::test]
async fn a_door_connection_whose_account_query_panics_gets_the_unreadable_text() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    refused_by(
        crate::gdb::peer::scripted::panicking(),
        &unreadable_text("hub-account"),
    )
    .await;
}

// opi-hub of an OS with no account check refuses every door connection
#[tokio::test]
async fn an_unsupported_os_door_refuses_every_connection_with_the_unreadable_text() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    refused_by(
        crate::gdb::peer::select(opi_protocol::HostOs::Unsupported),
        &unreadable_text("opi-hub's OS account"),
    )
    .await;
}

// HTTP POST holding a GDB packet
const HTTP_POST: &[u8] =
    b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 14\r\n\r\n$qSupported#37";

// HTTP POST to a free session door is closed and takes no control
#[tokio::test]
async fn an_http_post_holding_a_gdb_packet_is_closed_and_takes_no_control() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let accounts = crate::gdb::peer::scripted::scripted(
        crate::gdb::peer::Peer::Same,
        crate::gdb::peer::Holder::Same,
    );
    let owner = ConnectionCredential::issue();
    let (state, address, mut subscription) = attach_with_accounts(accounts, &owner);
    let session = state.lock().hub.snapshots()[0].session_id;
    state.lock().hub.release_control(session, &owner).unwrap();
    state.lock().hub.poll(&mut subscription).unwrap();
    let mut gdb = TcpStream::connect(address).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut gdb, HTTP_POST)
        .await
        .unwrap();
    let (reply, _) = read_until_closed(&mut gdb, std::time::Instant::now()).await;
    assert_eq!(reply, "");
    nothing_moved(&state, &mut subscription, None);
}

// HTTP POST after a valid first packet closes the connection
// Served hub, where the first packet enters the session
#[tokio::test(flavor = "multi_thread")]
async fn an_http_post_after_a_valid_first_packet_is_closed() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let mut hub = held_gdb_hub(&["success"]).await;
    let mut gdb = entered_gdb(&mut hub).await;
    tokio::io::AsyncWriteExt::write_all(&mut gdb, HTTP_POST)
        .await
        .unwrap();
    read_until_closed(&mut gdb, std::time::Instant::now()).await;
    let stop = tokio::spawn(hub.task.shutdown());
    hub.hold.notify_one();
    stop.await.unwrap();
}

// State with a port table whose fixed-port holder reads as holder
fn withheld_state(
    dir: &Path,
    first: u16,
    holder: crate::gdb::peer::Holder,
) -> (RpcState, Arc<crate::gdb::peer::scripted::ScriptedAccounts>) {
    let accounts = crate::gdb::peer::scripted::scripted(crate::gdb::peer::Peer::Same, holder);
    // Two rebuilds in the rebuild test
    let config = SupervisorConfig {
        max_restarts: 2,
        ..scripted_worker_config()
    };
    let mut state = ported_state_with(
        config,
        vec![scripted_probe(Some("SCRIPTED"))],
        dir,
        first,
        1,
    );
    state.gdb.accounts = Arc::clone(&accounts) as Arc<dyn crate::gdb::peer::PeerAccounts>;
    (state, accounts)
}

fn other_holder() -> crate::gdb::peer::Holder {
    crate::gdb::peer::Holder::Other {
        account: "other-user".into(),
    }
}

// Session status by session.status
fn status_of(state: &RpcState, session: &str) -> Value {
    let response = call(
        state,
        &mut Negotiation::Accepted,
        "session.status",
        Some(json!({"session_id": session})),
    );
    response["result"].clone()
}

// Attach whose fixed port another account holds keeps the door withheld
#[tokio::test]
async fn an_attach_whose_fixed_port_another_account_holds_succeeds_with_the_door_withheld() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let dir = port_table_dir(&format!("withheld-{}", std::process::id()));
    let first = free_ports(1);
    let _holder = std::net::TcpListener::bind(("127.0.0.1", first)).unwrap();
    let (state, _) = withheld_state(&dir, first, other_holder());
    let attached = attach_scripted(&state, &ConnectionCredential::issue());
    let status = &attached["result"]["status"];
    assert_eq!(status["gdb_address"], Value::Null, "{attached}");
    assert_eq!(
        status["gdb_door_withheld"],
        json!({"port": first, "holder": "other-user"}),
        "{attached}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

// gdb.info without any_port leaves a withheld door shut and withheld
#[tokio::test]
async fn gdb_info_without_any_port_leaves_a_withheld_door_withheld() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let first = free_ports(1);
    let _holder = std::net::TcpListener::bind(("127.0.0.1", first)).unwrap();
    let (state, _) = withheld_state(dir.path(), first, other_holder());
    let attached = attach_scripted(&state, &ConnectionCredential::issue());
    let session = attached["result"]["status"]["session_id"].as_str().unwrap();
    let info = call(
        &state,
        &mut Negotiation::Accepted,
        "gdb.info",
        Some(json!({"session_id": session})),
    );
    assert_eq!(info["result"]["enabled"], false, "{info}");
    assert_eq!(info["result"]["connection_string"], Value::Null, "{info}");
    let status = status_of(&state, session);
    assert_eq!(
        status["gdb_door_withheld"],
        json!({"port": first, "holder": "other-user"}),
        "{status}"
    );
}

// gdb.info with any_port opens a withheld door on a system port
#[tokio::test]
async fn gdb_info_with_any_port_opens_a_withheld_door_on_a_system_port() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let dir = port_table_dir(&format!("any-port-{}", std::process::id()));
    let first = free_ports(1);
    let _holder = std::net::TcpListener::bind(("127.0.0.1", first)).unwrap();
    let (state, _) = withheld_state(&dir, first, other_holder());
    let attached = attach_scripted(&state, &ConnectionCredential::issue());
    let session = attached["result"]["status"]["session_id"].as_str().unwrap();
    let info = call(
        &state,
        &mut Negotiation::Accepted,
        "gdb.info",
        Some(json!({"session_id": session, "any_port": true})),
    );
    assert_eq!(info["result"]["enabled"], true, "{info}");
    let address: std::net::SocketAddr = info["result"]["connection_string"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_ne!(address.port(), first);
    TcpStream::connect(address).await.unwrap();
    let status = status_of(&state, session);
    assert!(status.get("gdb_door_withheld").is_none(), "{status}");
    assert_eq!(status["gdb_port_fallback"], true, "{status}");
    std::fs::remove_dir_all(dir).unwrap();
}

// any_port door skips the port table (no fixed port, no fallback)
#[tokio::test]
async fn an_any_port_door_skips_the_port_table_and_names_no_fallback() {
    let dir = port_table_dir(&format!("any-port-table-{}", std::process::id()));
    let first = free_ports(1);
    let (state, _) = withheld_state(&dir, first, other_holder());
    let door = BoundDoor::any_port(&state);
    let (address, fallback) = crate::sessions::RebuildDoor::opened(&door).unwrap();
    assert_ne!(address.port(), first);
    assert!(!fallback, "{address}");
    std::fs::remove_dir_all(dir).unwrap();
}

// gdb.info with any_port on an open door answers that door
#[tokio::test]
async fn gdb_info_with_any_port_on_an_open_door_returns_that_door() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let state = scripted_success_state();
    let attached = attach_scripted(&state, &ConnectionCredential::issue());
    let session = attached["result"]["status"]["session_id"].as_str().unwrap();
    let door = attached["result"]["status"]["gdb_address"].clone();
    let info = call(
        &state,
        &mut Negotiation::Accepted,
        "gdb.info",
        Some(json!({"session_id": session, "any_port": true})),
    );
    assert_eq!(info["result"]["connection_string"], door, "{info}");
}

// any_port that is not a boolean is invalid params
#[test]
fn gdb_info_with_an_any_port_that_is_not_a_boolean_is_invalid_params() {
    let state = scripted_success_state();
    for any_port in [json!(1), json!("true"), Value::Null] {
        let response = call(
            &state,
            &mut Negotiation::Accepted,
            "gdb.info",
            Some(json!({"session_id": NO_SUCH_SESSION, "any_port": any_port})),
        );
        assert_eq!(response["error"]["code"], -32602, "{any_port}: {response}");
        assert_eq!(
            response["error"]["message"], "any_port must be a boolean",
            "{any_port}"
        );
    }
}

// Last status of a detach carries no withheld door
#[tokio::test]
async fn a_detach_leaves_no_withheld_door_on_the_last_status() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let dir = port_table_dir(&format!("withheld-detach-{}", std::process::id()));
    let first = free_ports(1);
    let _holder = std::net::TcpListener::bind(("127.0.0.1", first)).unwrap();
    let (state, _) = withheld_state(&dir, first, other_holder());
    let owner = ConnectionCredential::issue();
    let attached = attach_scripted(&state, &owner);
    let session = attached["result"]["status"]["session_id"].as_str().unwrap();
    assert!(attached["result"]["status"]["gdb_door_withheld"].is_object());
    let (_, mut subscription) = state.lock().hub.subscribe(&ConnectionCredential::issue());
    state.lock().hub.poll(&mut subscription).unwrap();
    let detached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.detach",
        Some(json!({"session_id": session})),
    );
    assert!(detached.get("result").is_some(), "{detached}");
    let events = state.lock().hub.poll(&mut subscription).unwrap();
    let last = events
        .iter()
        .rev()
        .find_map(|event| match &event.kind {
            crate::sessions::SessionEventKind::StateChanged { status } => Some(status.clone()),
            _ => None,
        })
        .expect("no state change");
    assert_eq!(last.gdb_door_withheld, None, "{last:?}");
    std::fs::remove_dir_all(dir).unwrap();
}

// Rebuild while the fixed port is still held keeps the door withheld
// Also when an any_port door was open before the loss
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_while_the_fixed_port_is_still_held_keeps_the_door_withheld() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let dir = port_table_dir(&format!("withheld-rebuild-{}", std::process::id()));
    let first = free_ports(1);
    let _holder = std::net::TcpListener::bind(("127.0.0.1", first)).unwrap();
    let (state, _) = withheld_state(&dir, first, other_holder());
    let owner = ConnectionCredential::issue();
    let attached = attach_scripted(&state, &owner);
    let session: crate::SessionId = attached["result"]["status"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{attached}"))
        .parse()
        .unwrap();
    let withheld = || state.with_hub(|hub| hub.gdb_door_withheld(session));
    assert!(withheld().is_some(), "{attached}");
    crash_rebuild(&state, session, 0);
    assert_eq!(
        withheld(),
        Some(opi_protocol::GdbDoorWithheld {
            port: first,
            holder: Some("other-user".into()),
        })
    );
    assert!(open_door(&state, session).is_none());
    let info = call(
        &state,
        &mut Negotiation::Accepted,
        "gdb.info",
        Some(json!({"session_id": session.to_string(), "any_port": true})),
    );
    assert_eq!(info["result"]["enabled"], true, "{info}");
    assert!(withheld().is_none());
    crash_rebuild(&state, session, 0);
    assert!(withheld().is_some());
    assert!(open_door(&state, session).is_none());
    std::fs::remove_dir_all(dir).unwrap();
}

// Attach with no probe serial falls back and never asks the holder
#[tokio::test]
async fn a_no_serial_attach_falls_back_without_asking_the_holder() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let dir = port_table_dir(&format!("no-serial-asks-{}", std::process::id()));
    let first = free_ports(1);
    let accounts =
        crate::gdb::peer::scripted::scripted(crate::gdb::peer::Peer::Same, other_holder());
    let mut state = ported_state(vec![scripted_probe(None)], &dir, first, 1);
    state.gdb.accounts = Arc::clone(&accounts) as Arc<dyn crate::gdb::peer::PeerAccounts>;
    let attached = attach_scripted(&state, &ConnectionCredential::issue());
    let (_, fallback) = door_of(&attached);
    assert!(fallback, "{attached}");
    assert_eq!(
        accounts
            .listener_calls
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    std::fs::remove_dir_all(dir).unwrap();
}

// Probe the closing-worker cases mark their kills on
const CLOSING_PROBE: &str = "closing-probe";
// Hub stop lands this long into a closing worker's stop (answer is in)
const CLOSING_STOP_AFTER: Duration = Duration::from_millis(100);
// Reported clock that scales the 1 s release bound to 3.62 s
const CLOSING_CLOCK_KHZ: u32 = 525;

// Scripted supervisor at 525 kHz outside any slot (as after a close)
// Release bound 3.62 s, base 1 s; slow-exit answers Shutdown, exits 1.5 s later
fn closing_hub_worker(scenario: &str, marks: &crate::worker::ProbeMarks) -> workers::HubWorker {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            scripted_worker(),
            &[
                scenario,
                "--report-speed-khz",
                &CLOSING_CLOCK_KHZ.to_string(),
            ],
        ),
        ..scripted_worker_config()
    };
    let base = config.deadlines.release_bound();
    let worker =
        crate::worker::WorkerSupervisor::start_marked(config, marks.clone(), CLOSING_PROBE, None)
            .unwrap();
    let attached = worker.request(WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: false,
        speed_khz: Some(CLOSING_CLOCK_KHZ),
        semihosting: false,
        client_running: false,
    });
    assert!(
        matches!(attached, Ok(WorkerReply::Attached { .. })),
        "{attached:?}"
    );
    assert!(worker.deadlines().release_bound() > base);
    workers::HubWorker::Supervisor(worker)
}

// A hub stop reaches a worker stopping outside the slots (a detach's)
// Killed at the unscaled 1 s bound, before its 1.5 s exit
#[test]
fn a_hub_stop_reaches_a_detached_workers_shutdown() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let (state, _) = scripted_state();
    let marks = crate::worker::ProbeMarks::default();
    let worker = closing_hub_worker("slow-exit", &marks);
    std::thread::scope(|scope| {
        let closing = scope.spawn(|| crate::sessions::shut_down_closing(&mut &state, &worker));
        std::thread::sleep(CLOSING_STOP_AFTER);
        assert_eq!(state.lock().hub.closing_workers().len(), 1);
        state.abort_for_stop();
        let _ = closing.join().unwrap();
    });
    assert_eq!(
        marks.mark(CLOSING_PROBE),
        Some(crate::worker::ProbeMark::KilledInUse(
            crate::worker::KillPath::Stop
        ))
    );
    assert!(state.lock().hub.closing_workers().is_empty());
}

// A hub stop aborts a closing worker's unanswered Shutdown
// Ends by twice the unscaled 1 s bound, not at the scaled 3.62 s one
#[test]
fn a_hub_stop_aborts_a_closing_workers_unanswered_shutdown() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let (state, _) = scripted_state();
    let marks = crate::worker::ProbeMarks::default();
    let worker = closing_hub_worker("ignore-shutdown", &marks);
    let base = scripted_worker_config().deadlines.release_bound();
    let started = std::time::Instant::now();
    std::thread::scope(|scope| {
        let closing = scope.spawn(|| crate::sessions::shut_down_closing(&mut &state, &worker));
        std::thread::sleep(CLOSING_STOP_AFTER);
        state.abort_for_stop();
        assert!(closing.join().unwrap().is_err());
    });
    assert!(started.elapsed() < 2 * base, "{:?}", started.elapsed());
    assert_eq!(
        marks.mark(CLOSING_PROBE),
        Some(crate::worker::ProbeMark::KilledInUse(
            crate::worker::KillPath::Stop
        ))
    );
}

// A closing worker leaves the list whether its stop answers or fails
#[test]
fn a_closing_worker_leaves_the_list_whatever_its_shutdown_returns() {
    use crate::sessions::SessionWorker as _;
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let (state, _) = scripted_state();
    let worker = workers::HubWorker::Supervisor(
        crate::worker::WorkerSupervisor::start(scripted_worker_config()).unwrap(),
    );
    assert_eq!(
        crate::sessions::shut_down_closing(&mut &state, &worker),
        Ok(())
    );
    assert!(state.lock().hub.closing_workers().is_empty());
    // Its driver has ended, so a second stop fails
    assert!(worker.shutdown().is_err());
    assert!(crate::sessions::shut_down_closing(&mut &state, &worker).is_err());
    assert!(state.lock().hub.closing_workers().is_empty());
}

// A worker closing after the stop decision is hub-stopped as it enters
// Its stop takes the unscaled 1 s bound, so its 1.5 s exit is killed
#[test]
fn a_worker_closing_after_the_stop_decision_is_hub_stopped_at_entry() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let (state, _) = scripted_state();
    let marks = crate::worker::ProbeMarks::default();
    let worker = closing_hub_worker("slow-exit", &marks);
    state.lock().hub.set_committed_cause(
        opi_protocol::HubStopCause {
            forced: false,
            caller: opi_protocol::StopCaller::Signal,
            authority: opi_protocol::StopAuthority::None,
        },
        None,
    );
    let _ = crate::sessions::shut_down_closing(&mut &state, &worker);
    assert_eq!(
        marks.mark(CLOSING_PROBE),
        Some(crate::worker::ProbeMark::KilledInUse(
            crate::worker::KillPath::Stop
        ))
    );
}

// max_frames is an integer 1 to 256, 64 when absent
#[test]
fn stack_trace_max_frames_is_bounded_and_defaults_to_64() {
    let id: RpcId = serde_json::from_value(json!(1)).unwrap();
    for (params, max_frames) in [
        (json!({}), 64),
        (json!({"max_frames": 1}), 1),
        (json!({"max_frames": 256}), 256),
    ] {
        let command = debug::stack_trace(&id, Some(&params)).unwrap();
        assert_eq!(
            command,
            WorkerCommand::StackTrace { max_frames },
            "{params}"
        );
    }
    let too_wide = u64::from(u32::MAX) + 2;
    for bad in [
        json!(0),
        json!(257),
        json!(too_wide),
        json!(-1),
        json!(1.5),
        json!("3"),
    ] {
        let params = json!({"max_frames": bad});
        let refused = debug::stack_trace(&id, Some(&params)).unwrap_err();
        let refused = serde_json::to_value(refused).unwrap();
        assert_eq!(refused["error"]["code"], -32602, "{refused}");
        assert!(
            refused["error"]["message"]
                .as_str()
                .unwrap()
                .contains("max_frames must be an integer from 1 to 256"),
            "{refused}"
        );
    }
}

// A piece whose write fails part way is cut back: the file is as it was,
// and a shorter next piece leaves no bytes of the failed one behind
#[cfg(unix)]
#[test]
fn a_piece_that_fails_part_way_is_cut_back_and_leaves_no_bytes() {
    // Set in the re-run of this test only
    const LIMITED_CHILD: &str = "UPLOAD_FILE_SIZE_LIMITED_CHILD";
    // `ulimit -f` counts 512-byte blocks: files stop at 4096 bytes
    const LIMIT_BLOCKS: u64 = 8;
    const LIMIT_BYTES: usize = 4096;
    const FIRST_BYTES: usize = 1000;
    const SHORT_BYTES: usize = 500;
    const TEST: &str = "rpc::tests::a_piece_that_fails_part_way_is_cut_back_and_leaves_no_bytes";

    if std::env::var_os(LIMITED_CHILD).is_none() {
        use std::ffi::OsStr;

        // The limit and the ignored SIGXFSZ carry across exec, so only the
        // child's writes past the limit fail (EFBIG)
        let script = format!(
            "ulimit -f {LIMIT_BLOCKS}; trap '' XFSZ; exec \"$0\" --exact \"$1\" --test-threads=1"
        );
        let exe = std::env::current_exe().unwrap();
        let output = opi_spawn::run_hub_with(
            "sh".into(),
            &[
                OsStr::new("-c"),
                OsStr::new(&script),
                exe.as_os_str(),
                OsStr::new(TEST),
            ],
            &[(LIMITED_CHILD, OsStr::new("1"))],
        )
        .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.success,
            "{text}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            text.contains("1 passed"),
            "the child did not run the test: {text}"
        );
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let uploads = upload::Uploads::default();
    let connection = ConnectionCredential::issue().connection_id();
    let Ok(id) = uploads.create(dir.path(), connection) else {
        panic!("no upload made");
    };
    let first = vec![0x11_u8; FIRST_BYTES];
    assert!(
        matches!(uploads.append(connection, id, 0, &first), Ok(length) if length == FIRST_BYTES as u64)
    );

    // Crosses the limit: written in part, then refused as a staging failure
    let crossing = vec![0x22_u8; LIMIT_BYTES];
    assert!(matches!(
        uploads.append(connection, id, FIRST_BYTES as u64, &crossing),
        Err(upload::UploadRefusal::Staging(_))
    ));
    let Ok(upload) = uploads.get(connection, id) else {
        panic!("the upload is gone");
    };
    let (path, length) = upload.snapshot();
    assert_eq!(length, FIRST_BYTES as u64);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        first,
        "the failed piece was not cut back"
    );

    let short = vec![0x33_u8; SHORT_BYTES];
    assert!(
        matches!(uploads.append(connection, id, FIRST_BYTES as u64, &short), Ok(length) if length == (FIRST_BYTES + SHORT_BYTES) as u64)
    );
    assert_eq!(std::fs::read(&path).unwrap(), [first, short].concat());
}

// Overflow notice counts semihosting exits under their own member
#[test]
fn an_overflow_notice_counts_semihosting_exits() {
    let notice = OverflowNotice {
        first_lost: 1,
        last_lost: 9,
        sessions: Vec::new(),
        other_sessions: Missed {
            halts: vec![
                (opi_protocol::StopReason::SemihostingExit, 3),
                (opi_protocol::StopReason::Unknown, 1),
            ],
            recoveries: 0,
        },
    };
    let params = overflow_notification(&notice).params.unwrap();
    assert_eq!(
        params["other_sessions"]["halts"],
        json!({"semihosting_exit": 3, "unknown": 1})
    );
}

// Semihosting session of the scripted worker (nothing polls it)
fn semihosting_state(owner: &ConnectionCredential) -> (RpcState, crate::SessionId) {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &["semihosting-console"]),
        ..scripted_worker_config()
    };
    let state = RpcState::with_supervisor(config, shipped_catalog());
    let attached = call_as(
        &state,
        owner,
        &mut Negotiation::Accepted,
        "session.attach",
        Some(json!({"client_id": "cli", "probe": "scripted-probe",
            "under_reset": true, "semihosting": true})),
    );
    let session = attached["result"]["status"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{attached}"))
        .parse()
        .unwrap();
    (state, session)
}

fn push_console(
    state: &RpcState,
    session: crate::SessionId,
    stream: opi_protocol::SemihostingStream,
    bytes: &[u8],
) {
    let report = opi_protocol::SemihostingReport {
        pieces: vec![opi_protocol::SemihostingPiece {
            stream,
            bytes: bytes.to_vec(),
        }],
        calls: 1,
        unsupported: 0,
        exit: None,
    };
    state.lock().hub.push_semihosting(session, &report);
}

async fn read_console(state: &RpcState, who: &ConnectionCredential, params: Value) -> Value {
    let reply = rtt_request(state, who, "semihosting.read", params.clone()).await;
    assert!(reply["result"].is_object(), "{params}: {reply}");
    reply["result"].clone()
}

// One read holds one stream, order across streams kept, observer reads
#[tokio::test]
async fn semihosting_read_gives_one_stream_a_window_in_written_order() {
    use opi_protocol::SemihostingStream::{Stderr, Stdout};
    let _one_start = SCRIPTED_STARTS.lock().await;
    let owner = ConnectionCredential::issue();
    let (state, id) = semihosting_state(&owner);
    let observer = ConnectionCredential::issue();
    let session = id.to_string();
    let read = |from: Value| json!({"session_id": session, "from": from, "max_bytes": 100});
    let empty = read_console(&state, &observer, read("oldest".into())).await;
    assert_eq!(
        empty,
        json!({"text": "", "stream": "stdout", "next": 0, "lost": 0,
            "unsupported": 0, "stopped": "timeout"})
    );
    for (stream, bytes) in [
        (Stdout, &b"ab"[..]),
        (Stdout, b"cd"),
        (Stderr, b"E\xff"),
        (Stdout, b"f"),
    ] {
        push_console(&state, id, stream, bytes);
    }
    for (from, text, stream, next, stopped) in [
        (0, "abcd", "stdout", 4, "epoch"),
        (4, "E\u{fffd}", "stderr", 6, "epoch"),
        (6, "f", "stdout", 7, "timeout"),
        (7, "", "stdout", 7, "timeout"),
    ] {
        let got = read_console(&state, &observer, read(from.into())).await;
        assert_eq!(
            got,
            json!({"text": text, "stream": stream, "next": next, "lost": 0,
                "unsupported": 0, "stopped": stopped})
        );
    }
}

// Ring keeps the newest bytes, a read from before counts the rest
#[tokio::test]
async fn semihosting_text_past_the_ring_is_the_newest_with_a_lost_count() {
    const RING: usize = 128 * 1024;
    const OVER: usize = 1000;
    let _one_start = SCRIPTED_STARTS.lock().await;
    let owner = ConnectionCredential::issue();
    let (state, id) = semihosting_state(&owner);
    let written: Vec<u8> = (b'a'..=b'z').cycle().take(RING + OVER).collect();
    for part in written.chunks(4096) {
        push_console(&state, id, opi_protocol::SemihostingStream::Stdout, part);
    }
    let mut from = 0_u64;
    let mut lost = Vec::new();
    let mut text = String::new();
    while from < written.len() as u64 {
        let read = read_console(
            &state,
            &owner,
            json!({"session_id": id.to_string(), "from": from, "max_bytes": 65_536}),
        )
        .await;
        lost.push(read["lost"].as_u64().unwrap());
        text.push_str(read["text"].as_str().unwrap());
        from = read["next"].as_u64().unwrap();
    }
    assert_eq!(lost, [OVER as u64, 0]);
    assert!(text.as_bytes() == &written[OVER..], "not the newest text");
}

// Waiting read answers when text comes, not at its wait end
#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_semihosting_read_wakes_on_text() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let owner = ConnectionCredential::issue();
    let (state, id) = semihosting_state(&owner);
    let pushing = state.clone();
    let late = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        push_console(
            &pushing,
            id,
            opi_protocol::SemihostingStream::Stderr,
            b"now",
        );
    });
    let started = std::time::Instant::now();
    let read = read_console(
        &state,
        &owner,
        json!({"session_id": id.to_string(), "from": 0, "max_bytes": 3, "wait_ms": 10_000}),
    )
    .await;
    assert_eq!(
        (&read["text"], &read["stream"], &read["stopped"]),
        (&json!("now"), &json!("stderr"), &json!("bytes"))
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    late.await.unwrap();
}

// Bounds, unknown members and an offset past the end are -32602
// Unknown session answers as rtt.read does
#[tokio::test]
async fn semihosting_read_refusals_answer_as_rtt_read() {
    let _one_start = SCRIPTED_STARTS.lock().await;
    let owner = ConnectionCredential::issue();
    let (state, id) = semihosting_state(&owner);
    let base = json!({"session_id": id.to_string(), "from": 0, "max_bytes": 8});
    for members in [
        json!({"max_bytes": 0}),
        json!({"max_bytes": 65_537}),
        json!({"wait_ms": 10_001}),
        json!({"idle_ms": 0}),
        json!({"wait_ms": 10, "idle_ms": 11}),
        json!({"idle_ms": 1}),
        json!({"from": 1}),
        json!({"from": "newest"}),
        json!({"channel": 0}),
    ] {
        let params = with_members(base.clone(), &members);
        refused_at_once(&state, &owner, "semihosting.read", &params);
    }
    let detached = call_as(
        &state,
        &owner,
        &mut Negotiation::Accepted,
        "session.detach",
        Some(json!({"session_id": id.to_string(), "client_id": "cli"})),
    );
    assert!(detached.get("result").is_some(), "{detached}");
    let ours = rtt_request(&state, &owner, "semihosting.read", base.clone()).await;
    let rtt = with_members(base, &json!({"channel": 0}));
    let theirs = rtt_request(&state, &owner, "rtt.read", rtt).await;
    assert!(ours["error"].is_object(), "{ours}");
    assert_eq!(ours["error"], theirs["error"]);
}

// Poll that served a call makes the next poll due at once
// One that served none keeps the interval
#[test]
fn a_poll_that_served_a_semihosting_call_is_followed_at_once() {
    const INTERVAL: Duration = Duration::from_mins(1);
    for (calls, at_once) in [(1, true), (0, false)] {
        let workers = ScriptedWorkerFactory::default();
        let mut hub = TestHub::new(
            ScriptedDiscoverySource::probes(vec![probe_record("a", "A")]),
            workers.clone(),
        );
        let owner = ConnectionCredential::issue();
        let attach = opi_protocol::WorkerCommand::Attach {
            target: Some("STM32F072RB".into()),
            transport: Some(opi_protocol::TargetTransport::Swd),
            under_reset: false,
            speed_khz: None,
            semihosting: true,
            client_running: false,
        };
        let session = test_driver::attach_target(&mut hub, "a", &owner, attach).unwrap();
        workers
            .script()
            .set_status(Ok(opi_protocol::WorkerReply::Status {
                run_state: opi_protocol::WorkerRunState::Running,
                stop_reason: None,
                reset_seen: false,
                semihosting: Some(opi_protocol::SemihostingReport {
                    pieces: Vec::new(),
                    calls,
                    unsupported: 0,
                    exit: None,
                }),
                watchpoints: Vec::new(),
            }));
        let mut next = std::time::Instant::now();
        operation::poll_session(&mut hub, session, INTERVAL, &mut next).unwrap();
        let due = next <= std::time::Instant::now();
        assert_eq!(due, at_once, "{calls} calls");
    }
}

// Release hold: a closed session's probe stays held until its worker stopped

// Detach as the owner on its own thread (the reply waits for the stop)
fn detach_on_thread(
    state: &RpcState,
    owner: &ConnectionCredential,
    session: &Value,
) -> std::thread::JoinHandle<Value> {
    let (state, owner) = (state.clone(), owner.clone());
    let params = json!({"session_id": session});
    std::thread::spawn(move || rpc_as(&state, &owner, "session.detach", params))
}

// Another connection's attach and resolve while the probe is held
fn refused_as_releasing(state: &RpcState, probe: &str, closing: &Value) {
    let other = ConnectionCredential::issue();
    let attach = json!({"client_id": "other", "probe": probe});
    let refused = rpc_as(state, &other, "session.attach", attach);
    assert_refused(&refused, -32012, "probe_releasing");
    assert_refused(
        &resolve(state, json!({"probe": probe})),
        -32015,
        "probe_releasing",
    );
    let listed = listed_holds(state);
    assert!(
        listed
            .as_array()
            .unwrap()
            .contains(&json!([probe, closing, false])),
        "{listed}"
    );
}

// Row a: a detach, then an attach at once, gets the probe
#[test]
fn an_attach_right_after_a_detach_gets_the_probe() {
    let (state, _) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let detached = rpc_as(
        &state,
        &owner,
        "session.detach",
        json!({"session_id": session}),
    );
    assert!(detached.get("result").is_some(), "{detached}");
    let again = rpc_as(
        &state,
        &owner,
        "session.attach",
        json!({"client_id": "owner", "probe": "p"}),
    );
    assert!(again.get("result").is_some(), "{again}");
}

// Rows b and g: a second connection while the detached worker stops
// Its attach and resolve are refused, the list names the session
// The detach answers after the stop, then the probe attaches again
#[test]
fn a_probe_whose_detached_worker_still_stops_is_refused_as_releasing() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let script = Arc::clone(workers.script());
    script.set_detach_error(Some(WorkerError::Timeout));
    let before = script.shutdowns();
    script.hold_shutdown(Some(before + 1));
    let detach = detach_on_thread(&state, &owner, &session);
    wait_for("the detached worker's stop", || script.shutdowns() > before);
    refused_as_releasing(&state, "p", &session);
    assert!(!detach.is_finished());
    script.hold_shutdown(None);
    let detached = detach.join().unwrap();
    assert!(detached.get("result").is_some(), "{detached}");
    let listed = listed_holds(&state);
    assert!(
        listed
            .as_array()
            .unwrap()
            .contains(&json!(["p", null, false])),
        "{listed}"
    );
    let other = ConnectionCredential::issue();
    let attached = rpc_as(
        &state,
        &other,
        "session.attach",
        json!({"client_id": "other", "probe": "p"}),
    );
    assert!(attached.get("result").is_some(), "{attached}");
}

// Row a4: a rebuild runs under a held detach, so the detach's command
// cannot complete; the probe stays held until the closing worker stopped
#[test]
fn a_detach_under_a_rebuild_holds_its_probe_until_its_worker_stopped() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let id: SessionId = session.as_str().unwrap().parse().unwrap();
    let script = Arc::clone(workers.script());
    script.hold_detach(true);
    let detach = detach_on_thread(&state, &owner, &session);
    wait_for("the held detach", || {
        script
            .commands()
            .contains(&opi_protocol::WorkerCommand::Detach)
    });
    let rebuild = {
        let state = state.clone();
        std::thread::spawn(move || {
            test_driver::handle_loss(&state, id, crate::HubLoss::WorkerCrashed)
        })
    };
    let loss = rebuild.join().unwrap();
    let before = script.shutdowns();
    script.hold_shutdown(Some(before + 1));
    script.hold_detach(false);
    wait_for("the closing worker's stop", || script.shutdowns() > before);
    refused_as_releasing(&state, "p", &session);
    assert!(!detach.is_finished());
    script.hold_shutdown(None);
    let detached = detach.join().unwrap();
    assert!(loss.is_ok(), "{loss:?}");
    assert_eq!(
        detached["result"]["reason"], "command_outcome_unknown",
        "{detached}"
    );
    let other = ConnectionCredential::issue();
    let attached = rpc_as(
        &state,
        &other,
        "session.attach",
        json!({"client_id": "other", "probe": "p"}),
    );
    assert!(attached.get("result").is_some(), "{attached}");
}

// Row b2: an attach whose reply cannot be sent closes its session; the
// probe stays held as releasing until that worker stopped
#[tokio::test(flavor = "multi_thread")]
async fn an_unsent_attach_holds_its_probe_until_its_worker_stopped() {
    let (state, workers) = scripted_state();
    let owner = ConnectionCredential::issue();
    let params = json!({"client_id": "owner", "probe": "p"});
    let (finished, session) = {
        let (state, owner) = (state.clone(), owner.clone());
        tokio::task::spawn_blocking(move || {
            let finished = unsent_attach(&state, &owner, &params);
            let sessions = call(&state, &mut Negotiation::Accepted, "session.list", None);
            let session = sessions["result"]["sessions"][0]["session_id"].clone();
            assert!(session.is_string(), "{sessions}");
            (finished, session)
        })
        .await
        .unwrap()
    };
    let script = Arc::clone(workers.script());
    let before = script.shutdowns();
    script.hold_shutdown(Some(before + 1));
    let delivered = tokio::spawn(async move { deliver(&mut gone_client(), finished).await });
    let checked = {
        let (state, script) = (state.clone(), Arc::clone(&script));
        tokio::task::spawn_blocking(move || {
            wait_for("the rolled back worker's stop", || {
                script.shutdowns() > before
            });
            refused_as_releasing(&state, "p", &session);
        })
        .await
    };
    script.hold_shutdown(None);
    assert!(!delivered.await.unwrap());
    checked.unwrap();
    let state2 = state.clone();
    let attached = tokio::task::spawn_blocking(move || {
        rpc_as(
            &state2,
            &ConnectionCredential::issue(),
            "session.attach",
            json!({"client_id": "other", "probe": "p"}),
        )
    })
    .await
    .unwrap();
    assert!(attached.get("result").is_some(), "{attached}");
}

// Row f: a probe in a live session of this hub is refused as today
#[test]
fn a_probe_in_a_live_session_is_still_refused_as_in_session() {
    let (state, _) = scripted_state();
    let owner = ConnectionCredential::issue();
    scripted_attach(&state, &owner);
    let other = ConnectionCredential::issue();
    let refused = rpc_as(
        &state,
        &other,
        "session.attach",
        json!({"client_id": "other", "probe": "p"}),
    );
    assert_refused(&refused, -32012, "probe_in_session");
}

// Real scripted worker in this scenario behind one fake-discovered probe
fn scenario_state(scenario: &str) -> RpcState {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &[scenario]),
        ..scripted_worker_config()
    };
    RpcState::with_discovery(
        config,
        shipped_catalog(),
        Box::new(ScriptedDiscoverySource::probes(vec![probe_record(
            SCRIPTED_PROBE,
            "SCRIPTED",
        )])),
    )
}

// Row c: a worker that never answers its stop is killed; the hold ends
// with that stop, inside one stop bound, and the probe attaches again
#[test]
fn a_worker_that_ignores_its_stop_frees_the_probe_within_one_stop_bound() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let state = scenario_state("ignore-shutdown");
    let owner = ConnectionCredential::issue();
    let attached = attach_scripted(&state, &owner);
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    let started = std::time::Instant::now();
    let detached = rpc_as(
        &state,
        &owner,
        "session.detach",
        json!({"session_id": session}),
    );
    let took = started.elapsed();
    assert!(detached.get("result").is_some(), "{detached}");
    assert!(took < state.bounds.worker_stop(), "{took:?}");
    assert!(
        !state
            .lock()
            .hub
            .release_held(session.as_str().unwrap().parse().unwrap())
    );
    let listed = listed_holds(&state);
    assert!(
        listed
            .as_array()
            .unwrap()
            .contains(&json!([SCRIPTED_PROBE, null, false])),
        "{listed}"
    );
    let other = ConnectionCredential::issue();
    let again = attach_scripted(&state, &other);
    assert!(again.get("result").is_some(), "{again}");
    let session = again["result"]["status"]["session_id"].clone();
    let detached = rpc_as(
        &state,
        &other,
        "session.detach",
        json!({"session_id": session}),
    );
    assert!(detached.get("result").is_some(), "{detached}");
}

// Row h: a hub stop during a detach whose worker ignores its stop stops
// that worker as today, inside one stop bound
#[test]
fn a_hub_stop_during_a_detach_stops_its_worker_within_one_stop_bound() {
    let _one_start = SCRIPTED_STARTS.blocking_lock();
    let state = scenario_state("ignore-shutdown");
    let owner = ConnectionCredential::issue();
    let attached = attach_scripted(&state, &owner);
    let session = attached["result"]["status"]["session_id"].clone();
    assert!(session.is_string(), "{attached}");
    let started = std::time::Instant::now();
    let detach = detach_on_thread(&state, &owner, &session);
    wait_for("the detached worker's stop", || {
        state.lock().hub.closing_workers().len() == 1
    });
    let stopped = call(
        &state,
        &mut Negotiation::Accepted,
        "hub.stop",
        Some(json!({"force": true})),
    );
    assert!(stopped.get("result").is_some(), "{stopped}");
    let detached = detach.join().unwrap();
    let took = started.elapsed();
    assert!(detached.get("result").is_some(), "{detached}");
    assert!(took < state.bounds.worker_stop(), "{took:?}");
    assert!(state.lock().hub.closing_workers().is_empty());
}

// Row d (scripted): a session recovers and its rebuild try is in flight,
// held in the replacement's status read for `delay`
fn recovering_with_slow_try(
    state: &RpcState,
    workers: &ScriptedWorkerFactory,
    owner: &ConnectionCredential,
    delay: Duration,
) -> (Value, std::thread::JoinHandle<Result<(), SessionError>>) {
    let session = scripted_attach(state, owner);
    let id: SessionId = session.as_str().unwrap().parse().unwrap();
    let script = Arc::clone(workers.script());
    script.set_status_delay(delay);
    let before = script.starts();
    let rebuild = {
        let state = state.clone();
        std::thread::spawn(move || {
            test_driver::handle_loss(&state, id, crate::HubLoss::WorkerCrashed)
        })
    };
    wait_for("the replacement's start", || script.starts() > before);
    (session, rebuild)
}

// Row d: the recovering detach answers after the rebuild try ended
#[test]
fn a_recovering_detach_answers_after_the_rebuild_try_ends() {
    let (state, workers) = scripted_state();
    let delay = 3 * SCRIPTED_EXCHANGE;
    assert!(delay < state.bounds.worker_stop());
    let owner = ConnectionCredential::issue();
    let (session, rebuild) = recovering_with_slow_try(&state, &workers, &owner, delay);
    let detach = detach_on_thread(&state, &owner, &session);
    wait_for("the recovering session closed", || {
        state.lock().hub.snapshots().is_empty()
    });
    refused_as_releasing(&state, "p", &session);
    std::thread::sleep(SCRIPTED_EXCHANGE);
    assert!(!detach.is_finished());
    let detached = detach.join().unwrap();
    assert_eq!(
        detached["result"]["reason"], "session_recovering",
        "{detached}"
    );
    let id = session.as_str().unwrap().parse().unwrap();
    assert!(!state.lock().hub.release_held(id));
    let _ = rebuild.join().unwrap();
    workers.script().set_status_delay(Duration::ZERO);
    let other = ConnectionCredential::issue();
    let attached = rpc_as(
        &state,
        &other,
        "session.attach",
        json!({"client_id": "other", "probe": "p"}),
    );
    assert!(attached.get("result").is_some(), "{attached}");
}

// Row d past the bound: a try that outlasts one stop bound gets the
// detach answered at that bound; the probe stays releasing until it ends
#[test]
fn a_recovering_detach_answers_at_one_stop_bound_and_the_probe_stays_releasing() {
    let (mut state, workers) = scripted_state();
    let short = Duration::from_millis(100);
    state.bounds = opi_protocol::HubBounds {
        deadlines: opi_protocol::CommandDeadlines::uniform(short),
        worker_kill: short,
        ..opi_protocol::HubBounds::FROZEN
    };
    let bound = state.bounds.worker_stop();
    let owner = ConnectionCredential::issue();
    let delay = bound + 2 * SCRIPTED_EXCHANGE;
    let (session, rebuild) = recovering_with_slow_try(&state, &workers, &owner, delay);
    let started = std::time::Instant::now();
    let detached = rpc_as(
        &state,
        &owner,
        "session.detach",
        json!({"session_id": session}),
    );
    let took = started.elapsed();
    assert_eq!(
        detached["result"]["reason"], "session_recovering",
        "{detached}"
    );
    assert!(took >= bound, "{took:?} < {bound:?}");
    assert!(took < bound + SCRIPTED_EXCHANGE, "{took:?}");
    refused_as_releasing(&state, "p", &session);
    let _ = rebuild.join().unwrap();
    workers.script().set_status_delay(Duration::ZERO);
    wait_for("the probe released", || {
        listed_holds(&state)
            .as_array()
            .unwrap()
            .contains(&json!(["p", null, false]))
    });
    let other = ConnectionCredential::issue();
    let attached = rpc_as(
        &state,
        &other,
        "session.attach",
        json!({"client_id": "other", "probe": "p"}),
    );
    assert!(attached.get("result").is_some(), "{attached}");
}

// busy_device says what holds the probe, what to do, and names it
#[test]
fn a_busy_probe_attach_gives_the_advice_and_names_the_probe() {
    let (state, workers) = scripted_state();
    workers
        .script()
        .fail_next_attaches(1, WorkerErrorCode::ProbeBusy);
    let response = attach_reply(&state, "p");
    assert_refused(&response, -32010, "busy_device");
    assert_eq!(response["error"]["data"]["detail"], "p", "{response}");
    assert_eq!(
        response["error"]["message"],
        "probe is busy: p: it is open in another program, or this user has no access to it; \
         close that program or check the device's access rights, then retry",
        "{response}"
    );
}

// A worker mismatch text gives a named session core_mismatch (attach
// still succeeds); a user file target keeps identity_unverified
#[test]
fn a_worker_core_mismatch_warns_core_mismatch_unless_the_target_is_a_user_file() {
    let (config, directory) = user_targets();
    let catalog: Arc<dyn TargetCatalogService> = Arc::new(HubTargetCatalog::load(&config).unwrap());
    std::fs::remove_dir_all(directory).unwrap();
    for (target, attach, warning) in [
        (
            "STM32F072RB",
            crate::sessions::ScriptedAttach::CoreMismatch,
            json!("identity_unverified"),
        ),
        (
            "STM32F030C8",
            crate::sessions::ScriptedAttach::CoreMismatch,
            json!("core_mismatch"),
        ),
        (
            "STM32F030C8",
            crate::sessions::ScriptedAttach::Echo,
            Value::Null,
        ),
    ] {
        let (state, workers, _) = scripted_on(Arc::clone(&catalog), FakeDetector::new());
        workers.script().set_attach(attach.clone());
        let attached = rpc_as(
            &state,
            &ConnectionCredential::issue(),
            "session.attach",
            json!({"client_id": "c", "probe": "p", "target": target}),
        );
        let identity = &attached["result"]["status"]["target"];
        assert_eq!(identity["probe_rs_target"], target, "{attached}");
        assert_eq!(identity["identity_confidence"], "explicit", "{attached}");
        assert_eq!(
            identity.get("identity_warning").unwrap_or(&Value::Null),
            &warning,
            "{target} {attach:?}: {attached}"
        );
        let session = attached["result"]["status"]["session_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{attached}"))
            .to_owned();
        let status = status_of(&state, &session);
        assert_eq!(
            status["target"]
                .get("identity_warning")
                .unwrap_or(&Value::Null),
            &warning,
            "{status}"
        );
    }
}

// A rebuild whose repeated attach reads no mismatch (failed CPUID read)
// still rebuilds, and the session keeps its core_mismatch warning
#[test]
fn a_rebuild_without_the_mismatch_text_succeeds_and_keeps_core_mismatch() {
    let (state, workers) = scripted_state();
    workers
        .script()
        .set_attach(crate::sessions::ScriptedAttach::CoreMismatch);
    let attached = rpc_as(
        &state,
        &ConnectionCredential::issue(),
        "session.attach",
        json!({"client_id": "c", "probe": "p", "target": "STM32F030C8"}),
    );
    let session = attached["result"]["status"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{attached}"))
        .to_owned();
    let id: SessionId = session.parse().unwrap();
    workers
        .script()
        .set_attach(crate::sessions::ScriptedAttach::Echo);
    test_driver::handle_loss(&state, id, crate::HubLoss::WorkerCrashed).unwrap();
    assert!(!state.lock().hub.is_detached(id).unwrap());
    let status = status_of(&state, &session);
    assert!(status["detached_reason"].is_null(), "{status}");
    assert_eq!(
        status["target"]["identity_warning"], "core_mismatch",
        "{status}"
    );
}

// target.resolve opens no session: it never carries core_mismatch
#[test]
fn a_resolve_never_carries_core_mismatch() {
    let (state, workers, _) = scripted_on(shipped_catalog(), FakeDetector::new());
    workers
        .script()
        .set_attach(crate::sessions::ScriptedAttach::CoreMismatch);
    for params in [
        json!({"probe": "p"}),
        json!({"probe": "p", "target": "STM32F030C8"}),
    ] {
        let response = resolve(&state, params);
        assert!(
            !response.to_string().contains("core_mismatch"),
            "{response}"
        );
    }
}

// opi-hub access through a lock the test already holds
struct HeldHub<'a>(&'a mut SessionHub<HubWorker>);

impl crate::sessions::HubAccess<HubWorker> for HeldHub<'_> {
    type Door = crate::sessions::NoDoor;

    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<HubWorker>) -> R) -> R {
        f(self.0)
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        unreachable!("a drain discovers nothing")
    }

    fn start(&mut self, _: &ProbeRecord) -> Result<HubWorker, WorkerError> {
        unreachable!("a drain starts no worker")
    }

    fn wait_deadlines(&self) -> crate::sessions::WaitDeadlines {
        crate::sessions::WaitDeadlines::default()
    }
}

// Read names the halt once its text was all read, and then holds that
// text, also when the last drain ends while the read runs
#[test]
fn a_read_that_names_a_halt_holds_all_text_before_it() {
    const FULL: usize = crate::RTT_DRAIN_BYTES_PER_TICK;
    const READ_AT_THE_LOCK: Duration = Duration::from_millis(100);
    let (state, workers, _) = scripted_observed(FakeDetector::new());
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let session = session.as_str().unwrap();
    let id: SessionId = session.parse().unwrap();
    let writes = |bytes: &[u8]| {
        let mut rtt = workers.script().rtt();
        rtt.pending.entry(0).or_default().extend(bytes);
    };
    workers.script().rtt().attach = Some(Ok(vec![opi_protocol::RttUpChannel {
        number: 0,
        name: None,
        size: 1024,
        mode: opi_protocol::RttChannelMode::Skip.into(),
    }]));
    subscribe_rtt(&state, &owner, session, 0);
    writes(&[b'x'; FULL]);
    workers.script().set_status(Ok(WorkerReply::Status {
        run_state: opi_protocol::WorkerRunState::Halted,
        stop_reason: Some(opi_protocol::StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    crate::sessions::exchange_poll(&mut &state, id).unwrap();
    let halt = state.lock().hub.last_event_seq();
    let params =
        json!({"session_id": session, "channel": 0, "from": "oldest", "max_bytes": 2 * FULL});
    let ask = || {
        let asked = session::run_inline(dispatched(&state, &owner, "rtt.read", &params));
        let Err(wait) = asked else {
            panic!("answered with no wait: {params}")
        };
        wait
    };
    let answer = |wait: Box<rtt::RttWait>| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        serde_json::to_value(runtime.block_on(wait.run())).unwrap()["result"].clone()
    };
    let full = answer(ask());
    assert_eq!(full["text"].as_str().unwrap().len(), FULL, "{full}");
    assert_eq!(full.get("read_halt_seq"), None, "{full}");
    writes(b"last words");
    let wait = ask();
    let mut locked = state.lock();
    let reply = std::thread::scope(|scope| {
        let (asking, asked) = mpsc::channel();
        let runs = scope.spawn(move || {
            asking.send(()).unwrap();
            answer(wait)
        });
        asked.recv().unwrap();
        std::thread::sleep(READ_AT_THE_LOCK);
        let drain = crate::sessions::exchange_next_drain(&mut HeldHub(&mut locked.hub), id);
        assert_eq!(drain.unwrap(), crate::sessions::NextDrain::Ran);
        drop(locked);
        runs.join().unwrap()
    });
    assert_eq!(reply["read_halt_seq"], halt, "{reply}");
    let text = reply["text"].as_str().unwrap();
    assert!(text.ends_with("last words"), "{reply}");
    // Raw read tells the same halt
    let raw = with_members(params.clone(), &json!({"raw": true}));
    let Err(wait) = session::run_inline(dispatched(&state, &owner, "rtt.read", &raw)) else {
        panic!("answered with no wait: {raw}")
    };
    let raw = answer(wait);
    assert_eq!(raw["read_halt_seq"], halt, "{raw}");
}

// Drains a halt waits for at most (no text is held)
const FLASH_HALT_DRAINS: usize = 3;
// RTT block the flashed image names
const FLASHED_BLOCK: u64 = 0x2000_0400;

// A flash on a core halted at a breakpoint that ends halted at that same
// breakpoint is told as a halt: one session.state_changed, and once the
// text is drained rtt.read names that event, raw read too
#[test]
fn a_flash_that_ends_at_the_same_breakpoint_is_told_and_read_as_a_halt() {
    flashed_at_the_same_breakpoint(false);
}

// As above when the verified program also clears the flash mark: both
// events, and the read names the halt's
#[test]
fn a_flash_that_also_clears_the_flash_mark_reads_as_the_halt() {
    flashed_at_the_same_breakpoint(true);
}

fn flashed_at_the_same_breakpoint(marked: bool) {
    let (state, workers, _) = scripted_observed(FakeDetector::new());
    let owner = ConnectionCredential::issue();
    let session = scripted_attach(&state, &owner);
    let session = session.as_str().unwrap();
    let id: SessionId = session.parse().unwrap();
    workers.script().rtt().attach = Some(Ok(vec![opi_protocol::RttUpChannel {
        number: 0,
        name: None,
        size: 1024,
        mode: opi_protocol::RttChannelMode::Skip.into(),
    }]));
    subscribe_rtt(&state, &owner, session, 0);
    workers.script().set_status(Ok(WorkerReply::Status {
        run_state: opi_protocol::WorkerRunState::Halted,
        stop_reason: Some(opi_protocol::StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    crate::sessions::exchange_poll(&mut &state, id).unwrap();
    // The flash runs the core, which stops at the same breakpoint
    workers
        .script()
        .set_program_reply(WorkerReply::FlashResult {
            bytes_written: 3,
            outcome: FlashOutcome::Verified,
            restarted: true,
            rtt_control_block: Some(FLASHED_BLOCK),
            lowest_address: None,
            warnings: Vec::new(),
            reset_halted: false,
            verify_effect: None,
        });
    if marked {
        state.lock().hub.mark_flash_uncertain(id, 1_000).unwrap();
    }
    let mut events = state.lock().hub.subscribe(&ConnectionCredential::issue()).1;
    let flashed = rpc_as(
        &state,
        &owner,
        "flash.program",
        json!({"session_id": session, "client_id": "owner", "image": "AAAA",
               "format": "raw", "base_address": 0x0800_0000}),
    );
    assert!(flashed["result"].is_object(), "{flashed}");
    let polled = state.lock().hub.poll(&mut events).unwrap();
    let marks = polled
        .iter()
        .filter(|event| {
            matches!(
                event.kind,
                crate::sessions::SessionEventKind::FlashMarkChanged { .. }
            )
        })
        .count();
    assert_eq!(marks, usize::from(marked), "{polled:?}");
    let told: Vec<(u64, Value)> = polled
        .into_iter()
        .filter_map(|event| match event.kind {
            crate::sessions::SessionEventKind::StateChanged { status } => {
                Some((event.event_seq, serde_json::to_value(status).unwrap()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(told.len(), 1, "{told:?}");
    let (halt, status) = &told[0];
    assert_eq!(status["execution"]["core"], "halted", "{status}");
    assert_eq!(status["execution"]["stop_reason"], "breakpoint", "{status}");
    // The flash ended the handle: the halted poll tries the image's block
    state.lock().hub.set_halted_poll(Duration::ZERO);
    crate::sessions::exchange_poll(&mut &state, id).unwrap();
    for _ in 0..FLASH_HALT_DRAINS {
        if crate::sessions::exchange_next_drain(&mut &state, id).unwrap()
            != crate::sessions::NextDrain::Ran
        {
            break;
        }
    }
    let params = json!({"session_id": session, "channel": 0, "from": "oldest", "max_bytes": 1024});
    // Text waiting is answered at once, none after a wait
    let answer = |params: &Value| {
        let response = match session::run_inline(dispatched(&state, &owner, "rtt.read", params)) {
            Ok(response) => response,
            Err(wait) => tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(wait.run()),
        };
        serde_json::to_value(response).unwrap()
    };
    let reply = answer(&params);
    assert_eq!(reply["result"]["read_halt_seq"], *halt, "{reply}");
    let raw = answer(&with_members(params.clone(), &json!({"raw": true})));
    assert_eq!(raw["result"]["read_halt_seq"], *halt, "{raw}");
}
