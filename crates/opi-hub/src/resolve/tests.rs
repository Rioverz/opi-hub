use opi_protocol::{TargetStateKnowledge, WorkerErrorCode};

use super::*;
use crate::worker::{CUT_MARKER, MAX_REFUSAL_MESSAGE_BYTES};

// Worker error with text keeps code and text as detail
#[test]
fn a_worker_error_with_text_keeps_the_text_as_detail() {
    let state = TargetStateKnowledge::Known;
    let code = WorkerErrorCode::ReadFailed;
    for error in [
        WorkerError::Typed {
            code,
            message: "x".into(),
            target_state_uncertain: state,
            flash_unchanged: false,
            verify_effect: None,
        },
        WorkerError::ReadFault {
            code,
            message: "x".into(),
            target_state_uncertain: state,
            address: 0x2000_0000,
        },
        WorkerError::WriteFault {
            code,
            message: "x".into(),
            target_state_uncertain: state,
            address: 0x2000_0000,
            completed_bytes: 4,
        },
    ] {
        assert_eq!(
            worker_observation(&error),
            ObservationError {
                code: DetectionReason::Worker(WorkerErrorCode::ReadFailed),
                detail: Some("x".into()),
            },
            "{error:?}"
        );
    }
}

// Long IPC text cut and marked (short text kept whole)
#[test]
fn an_ipc_text_over_the_bound_is_cut_and_a_short_one_kept() {
    let long = "e".repeat(MAX_REFUSAL_MESSAGE_BYTES + 100);
    let observation = worker_observation(&WorkerError::Ipc(long.into()));
    assert_eq!(observation.code.as_str(), "worker_lost");
    let detail = observation.detail.expect("detail");
    assert!(
        detail.len() <= MAX_REFUSAL_MESSAGE_BYTES,
        "{}",
        detail.len()
    );
    assert!(detail.ends_with(CUT_MARKER), "{detail}");

    let observation = worker_observation(&WorkerError::Malformed("bad json".into()));
    assert_eq!(observation.detail.as_deref(), Some("bad json"));
    assert_eq!(observation.code.as_str(), "malformed_reply");
}

// Each worker error with no detail and the word it answers
#[test]
fn loss_timeout_and_abort_carry_no_detail() {
    for (error, word) in [
        (WorkerError::Crashed, "worker_lost"),
        (WorkerError::Stopped, "worker_lost"),
        (WorkerError::Timeout, "worker_timeout"),
        (
            WorkerError::DeadlineStopped { completed_bytes: 0 },
            "worker_timeout",
        ),
        (WorkerError::Aborted, "cancelled"),
        (WorkerError::Cancelled, "cancelled"),
        (
            WorkerError::CancelledAfterWrite { completed_bytes: 0 },
            "cancelled",
        ),
        (
            WorkerError::ProbeMismatch {
                message: "x".into(),
            },
            "probe_mismatch",
        ),
        (WorkerError::LineTooLong { bytes: 0 }, "catalog_error"),
        (
            WorkerError::Catalog {
                message: "x".into(),
            },
            "catalog_error",
        ),
        (WorkerError::QueueFull, "worker_busy"),
    ] {
        let observation = worker_observation(&error);
        assert_eq!(observation.detail, None, "{error:?}");
        assert_eq!(observation.code.as_str(), word, "{error:?}");
    }
}
