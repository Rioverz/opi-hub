//! Session notifications (opi-hub session events as JSON-RPC params)

use super::*;
use crate::sessions::CodedError;
use opi_protocol::{
    ControlHow, FlashProgressParams, FlashProgressStage, HaltCounts, HubStoppingParams, LostEvents,
    MissedEvents, MissedInSession, Notification, OperationEventRef, OperationOrigin,
    OperationPhase, SessionControlChangedParams, SessionOperationParams, SessionStateChangedParams,
    SessionSubscriptionOverflowedParams, SessionTargetRecoveredParams, StopReason,
};

// Overflow notice for subscriber too far behind (replaces its events)
// Subscription ends, connection stays open
pub(super) fn overflow_notification(notice: &OverflowNotice) -> RpcNotification {
    let halts = |missed: &Missed| {
        let mut counts = HaltCounts::default();
        for &(reason, halts) in &missed.halts {
            let count = match reason {
                StopReason::UserHalt => &mut counts.user_halt,
                StopReason::Breakpoint => &mut counts.breakpoint,
                StopReason::Watchpoint => &mut counts.watchpoint,
                StopReason::SemihostingExit => &mut counts.semihosting_exit,
                StopReason::Fault => &mut counts.fault,
                StopReason::Reset => &mut counts.reset,
                StopReason::Step => &mut counts.step,
                StopReason::Unknown => &mut counts.unknown,
            };
            *count = Some(halts);
        }
        counts
    };
    let params = SessionSubscriptionOverflowedParams {
        lost: LostEvents {
            first_event_seq: notice.first_lost,
            last_event_seq: notice.last_lost,
        },
        sessions: notice
            .sessions
            .iter()
            .map(|listed| MissedInSession {
                session_id: listed.session_id,
                halts: halts(&listed.missed),
                recoveries: listed.missed.recoveries,
            })
            .collect(),
        other_sessions: MissedEvents {
            halts: halts(&notice.other_sessions),
            recoveries: notice.other_sessions.recoveries,
        },
    };
    RpcNotification {
        jsonrpc: "2.0".into(),
        method: Notification::SessionSubscriptionOverflowed.name().into(),
        params: Some(encoded(&params)),
    }
}

// Stop notice (why and who), once per negotiated connection
pub(super) fn stopping_notification(params: &HubStoppingParams) -> RpcNotification {
    RpcNotification {
        jsonrpc: "2.0".into(),
        method: Notification::HubStopping.name().into(),
        params: Some(encoded(params)),
    }
}

// Operation phase params (error data as in the reply)
//   operation_id: None when refused for lack of control
fn operation_params(
    event: &SessionEvent,
    phase: OperationPhase,
    operation_id: Option<u64>,
    kind: Method,
    origin: Option<&ClientRef>,
    error: Option<CodedError>,
) -> Value {
    let (summary, duration_ms) = match &event.kind {
        SessionEventKind::OperationIssued { summary, .. } => (summary.clone(), None),
        SessionEventKind::OperationResult {
            summary,
            duration_ms,
            ..
        } => (summary.clone(), *duration_ms),
        SessionEventKind::OperationCancelled { duration_ms, .. } => (None, *duration_ms),
        SessionEventKind::OperationRefused { .. }
        | SessionEventKind::ControlChanged { .. }
        | SessionEventKind::StateChanged { .. }
        | SessionEventKind::FlashMarkChanged { .. }
        | SessionEventKind::Recovery { .. }
        | SessionEventKind::FlashProgress { .. } => (None, None),
    };
    encoded(&SessionOperationParams {
        event_seq: event.event_seq,
        time_ms: Some(event.time_ms),
        session_id: event.session_id,
        operation: OperationEventRef {
            operation_id,
            kind: kind.into(),
        },
        phase,
        origin: origin.map(wire_origin),
        error: error.as_ref().map(|error| error.data.clone()),
        summary,
        duration_ms,
        error_code: error.map(|error| error.code),
    })
}

// Operation issuer in wire form
pub(super) fn wire_origin(origin: &ClientRef) -> OperationOrigin {
    OperationOrigin {
        connection_id: origin.connection_id,
        client_id: origin.client_id.clone(),
        kind: Some(origin.kind.into()),
    }
}

// Code and data of a worker fault (row of its reply)
//   kind: method the queue recorded
fn refusal_data(refusal: Option<&WorkerError>, kind: Method) -> Option<CodedError> {
    refusal.map(|error| coded_error(worker_error(error, Phase::Command, kind)))
}

fn state_changed_params(event: &SessionEvent, status: &crate::SessionStatus) -> Value {
    encoded(&SessionStateChangedParams {
        event_seq: event.event_seq,
        time_ms: Some(event.time_ms),
        session_id: event.session_id,
        status: wire_status(status),
    })
}

fn control_changed_params(
    event: &SessionEvent,
    from: Option<&ClientRef>,
    to: Option<&ClientRef>,
    reason: Option<String>,
    how: ControlHow,
) -> Value {
    encoded(&SessionControlChangedParams {
        event_seq: event.event_seq,
        time_ms: Some(event.time_ms),
        session_id: event.session_id,
        from: from.map(wire_owner),
        to: to.map(wire_owner),
        reason,
        how: Some(how.into()),
    })
}

fn recovery_params(event: &SessionEvent, cause: crate::HubLoss) -> Value {
    encoded(&SessionTargetRecoveredParams {
        event_seq: event.event_seq,
        time_ms: Some(event.time_ms),
        session_id: event.session_id,
        target_epoch: event.target_epoch,
        reason: match encoded(&cause) {
            Value::String(word) => word,
            other => other.to_string(),
        },
    })
}

fn flash_progress_params(
    event: &SessionEvent,
    operation_id: u64,
    stage: &FlashProgressStage,
    bytes_done: u64,
    total_bytes: u64,
) -> Value {
    encoded(&FlashProgressParams {
        event_seq: event.event_seq,
        time_ms: Some(event.time_ms),
        session_id: event.session_id,
        operation_id,
        stage: stage.clone(),
        bytes_done,
        total_bytes,
    })
}

// One notification per opi-hub event (subscriber sees each seq)
pub(super) fn notification(event: &SessionEvent) -> RpcNotification {
    let operation = |phase, operation_id, kind: Method, origin: &Option<ClientRef>, error| {
        operation_params(event, phase, operation_id, kind, origin.as_ref(), error)
    };
    let (notification, params) = match &event.kind {
        SessionEventKind::StateChanged { status }
        | SessionEventKind::FlashMarkChanged { status } => (
            Notification::SessionStateChanged,
            state_changed_params(event, status),
        ),
        SessionEventKind::ControlChanged {
            from,
            to,
            reason,
            how,
        } => (
            Notification::SessionControlChanged,
            control_changed_params(event, from.as_ref(), to.as_ref(), reason.clone(), *how),
        ),
        SessionEventKind::OperationIssued {
            operation_id,
            kind,
            origin,
            ..
        } => (
            Notification::SessionOperation,
            operation(
                OperationPhase::Issued,
                Some(*operation_id),
                *kind,
                origin,
                None,
            ),
        ),
        SessionEventKind::OperationResult {
            operation_id,
            kind,
            origin,
            refusal,
            error,
            ..
        } => (
            Notification::SessionOperation,
            operation(
                OperationPhase::Result,
                Some(*operation_id),
                *kind,
                origin,
                refusal_data(refusal.as_ref(), *kind).or_else(|| error.as_deref().cloned()),
            ),
        ),
        SessionEventKind::OperationCancelled {
            operation_id,
            kind,
            origin,
            stop,
            ..
        } => (
            Notification::SessionOperation,
            operation(
                OperationPhase::Cancelled,
                Some(*operation_id),
                *kind,
                origin,
                refusal_data(stop.as_ref(), *kind),
            ),
        ),
        SessionEventKind::OperationRefused {
            kind,
            origin,
            holder,
        } => (
            Notification::SessionOperation,
            operation(
                OperationPhase::Refused,
                None,
                *kind,
                origin,
                Some(coded_error(no_controller(holder.as_ref()))),
            ),
        ),
        SessionEventKind::Recovery { cause } => (
            Notification::SessionTargetRecovered,
            recovery_params(event, *cause),
        ),
        SessionEventKind::FlashProgress {
            operation_id,
            stage,
            bytes_done,
            total_bytes,
        } => (
            Notification::FlashProgress,
            flash_progress_params(event, *operation_id, stage, *bytes_done, *total_bytes),
        ),
    };
    RpcNotification {
        jsonrpc: "2.0".into(),
        method: notification.name().into(),
        params: Some(params),
    }
}
