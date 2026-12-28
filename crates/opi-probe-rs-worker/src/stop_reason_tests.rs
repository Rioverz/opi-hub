use super::{ProbeRsAdapter, status_reply, stop_reason};
use opi_protocol::{
    StopReason, TargetStateKnowledge, WorkerCommand, WorkerErrorCode, WorkerReply, WorkerRunState,
};
use opi_worker_runtime::WorkerAdapter;
use probe_rs::{BreakpointCause, CoreStatus, HaltReason};

#[test]
fn every_probe_rs_halt_reason_maps_onto_the_frozen_vocabulary() {
    for (status, expected) in [
        (
            CoreStatus::Halted(HaltReason::Request),
            StopReason::UserHalt,
        ),
        (
            CoreStatus::Halted(HaltReason::External),
            StopReason::UserHalt,
        ),
        (
            CoreStatus::Halted(HaltReason::Breakpoint(BreakpointCause::Hardware)),
            StopReason::Breakpoint,
        ),
        (
            CoreStatus::Halted(HaltReason::Breakpoint(BreakpointCause::Unknown)),
            StopReason::Breakpoint,
        ),
        (
            CoreStatus::Halted(HaltReason::Watchpoint),
            StopReason::Watchpoint,
        ),
        (CoreStatus::Halted(HaltReason::Exception), StopReason::Fault),
        (CoreStatus::Halted(HaltReason::Step), StopReason::Step),
        (
            CoreStatus::Halted(HaltReason::Multiple),
            StopReason::Unknown,
        ),
        (CoreStatus::Halted(HaltReason::Unknown), StopReason::Unknown),
        (CoreStatus::Running, StopReason::Unknown),
        (CoreStatus::LockedUp, StopReason::Unknown),
        (CoreStatus::Sleeping, StopReason::Unknown),
        (CoreStatus::Unknown, StopReason::Unknown),
    ] {
        assert_eq!(stop_reason(status), expected, "{status:?}");
    }
}

// Halt carries its frozen reason, running and sleeping run with none
// Lockup locked up with none, unknown state a known core_state_unknown
#[test]
fn status_reply_follows_the_frozen_status_vocabulary() {
    for (reason, expected) in [
        (HaltReason::Request, StopReason::UserHalt),
        (HaltReason::External, StopReason::UserHalt),
        (
            HaltReason::Breakpoint(BreakpointCause::Hardware),
            StopReason::Breakpoint,
        ),
        (
            HaltReason::Breakpoint(BreakpointCause::Software),
            StopReason::Breakpoint,
        ),
        (
            HaltReason::Breakpoint(BreakpointCause::Unknown),
            StopReason::Breakpoint,
        ),
        (HaltReason::Watchpoint, StopReason::Watchpoint),
        (HaltReason::Exception, StopReason::Fault),
        (HaltReason::Step, StopReason::Step),
        (HaltReason::Multiple, StopReason::Unknown),
        (HaltReason::Unknown, StopReason::Unknown),
    ] {
        let status = CoreStatus::Halted(reason);
        assert_eq!(stop_reason(status), expected, "{status:?}");
        assert_eq!(
            status_reply(status, Vec::new()),
            WorkerReply::Status {
                run_state: WorkerRunState::Halted,
                stop_reason: Some(expected),
                reset_seen: false,
                semihosting: None,
                watchpoints: Vec::new(),
            },
            "{status:?}"
        );
    }
    for status in [CoreStatus::Running, CoreStatus::Sleeping] {
        assert_eq!(
            status_reply(status, Vec::new()),
            WorkerReply::Status {
                run_state: WorkerRunState::Running,
                stop_reason: None,
                reset_seen: false,
                semihosting: None,
                watchpoints: Vec::new(),
            },
            "{status:?}"
        );
    }
    assert_eq!(
        status_reply(CoreStatus::LockedUp, Vec::new()),
        WorkerReply::Status {
            run_state: WorkerRunState::LockedUp,
            stop_reason: None,
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        }
    );
    match status_reply(CoreStatus::Unknown, Vec::new()) {
        WorkerReply::Error {
            code,
            message,
            target_state_uncertain,
            ..
        } => {
            assert_eq!(code, WorkerErrorCode::CoreStateUnknown);
            assert_eq!(target_state_uncertain, TargetStateKnowledge::Known);
            assert!(!message.is_empty());
        }
        other => panic!("Unknown gave {other:?}"),
    }
}

// No session: status and run answer known not_attached on each call
#[test]
fn status_is_not_attached_on_every_call_without_a_session() {
    let mut adapter = ProbeRsAdapter::default();
    for command in [
        WorkerCommand::Status,
        WorkerCommand::Status,
        WorkerCommand::Run,
        WorkerCommand::Status,
    ] {
        let label = format!("{command:?}");
        match adapter.execute(command) {
            WorkerReply::Error {
                code,
                target_state_uncertain,
                ..
            } => {
                assert_eq!(code, WorkerErrorCode::NotAttached, "{label}");
                assert_eq!(
                    target_state_uncertain,
                    TargetStateKnowledge::Known,
                    "{label}"
                );
            }
            other => panic!("{label} gave {other:?}"),
        }
    }
}

#[test]
fn status_reports_halts_with_their_reason_and_refuses_an_unknown_core() {
    for reason in [
        HaltReason::Request,
        HaltReason::External,
        HaltReason::Breakpoint(BreakpointCause::Hardware),
        HaltReason::Breakpoint(BreakpointCause::Unknown),
        HaltReason::Watchpoint,
        HaltReason::Exception,
        HaltReason::Step,
        HaltReason::Multiple,
        HaltReason::Unknown,
    ] {
        let status = CoreStatus::Halted(reason);
        assert_eq!(
            status_reply(status, Vec::new()),
            WorkerReply::Status {
                run_state: WorkerRunState::Halted,
                stop_reason: Some(stop_reason(status)),
                reset_seen: false,
                semihosting: None,
                watchpoints: Vec::new(),
            },
            "{status:?}"
        );
    }
    for status in [CoreStatus::Running, CoreStatus::Sleeping] {
        assert_eq!(
            status_reply(status, Vec::new()),
            WorkerReply::Status {
                run_state: WorkerRunState::Running,
                stop_reason: None,
                reset_seen: false,
                semihosting: None,
                watchpoints: Vec::new(),
            },
            "{status:?}"
        );
    }
    assert_eq!(
        status_reply(CoreStatus::LockedUp, Vec::new()),
        WorkerReply::Status {
            run_state: WorkerRunState::LockedUp,
            stop_reason: None,
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        }
    );
    assert!(matches!(
        status_reply(CoreStatus::Unknown, Vec::new()),
        WorkerReply::Error {
            code: WorkerErrorCode::CoreStateUnknown,
            target_state_uncertain: TargetStateKnowledge::Known,
            ..
        }
    ));
}

#[test]
fn status_without_a_session_is_not_attached() {
    let reply = ProbeRsAdapter::default().execute(WorkerCommand::Status);
    assert!(
        matches!(
            reply,
            WorkerReply::Error {
                code: WorkerErrorCode::NotAttached,
                ..
            }
        ),
        "{reply:?}"
    );
}
