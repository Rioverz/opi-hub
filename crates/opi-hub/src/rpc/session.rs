//! Session methods (list, subscribe, status, attach, control, detach)

use opi_protocol::{
    ControlOwner, ControlRole, DetachOutcome, ForceApproval, InFlightOperation, RpcError, RunState,
    SessionAttachResult, SessionDetachResult, SessionEntry, SessionForceControlResult,
    SessionListResult, SessionProbe, SessionReleaseControlResult, SessionSnapshot, SessionStatus,
    UserFileAcceptance,
};
use serde::Serialize;

use crate::QueuedOperation;
use crate::action_log::{ActionLine, Event, Outcome, Reason};
use crate::sessions::{
    HubAccess, MAX_FORCE_REASON_BYTES, RebuildDoor, log_if_closed, stop_closing,
};

use super::*;

const UNATTENDED_REFUSAL: &str =
    "unattended force_control needs a host opt-in: start opi-hub with --allow-unattended-takeover";

// session.detach worker command (no params besides session)
#[allow(
    clippy::unnecessary_wraps,
    reason = "worker_command takes every method's parser in one shape"
)]
pub(super) fn detach(_: &RpcId, _: Option<&Value>) -> Parsed {
    Ok(WorkerCommand::Detach)
}

// Run session.detach (detached, lost or recovering closes, no command)
// Started: releases, never rebuilds, fault is released_unknown
pub(super) fn execute_detach(
    hub: &mut impl HubAccess<HubWorker>,
    credential: &ConnectionCredential,
    id: RpcId,
    session: SessionId,
    timing: &mut CommandTiming,
    cutoff: Option<std::time::Instant>,
) -> RpcResponse {
    let method = Method::SessionDetach;
    let command = WorkerCommand::Detach;
    let pending = loop {
        match hub.with(|h| h.close_without_worker(session, credential)) {
            Err(error) => return session_reply(id, &error, Method::SessionDetach),
            Ok(Some((operation_id, closing, reason))) => {
                // A record has its worker stopped when its rebuild failed
                if let Some(closing) = closing {
                    let _ = stop_closing(hub, closing);
                }
                let result = detach_result(
                    operation_id,
                    DetachState::Unknown,
                    DetachState::Unknown,
                    Some(reason),
                    TargetStateKnowledge::Uncertain,
                );
                return RpcResponse::success(id, result);
            }
            Ok(None) => {}
        }
        // Failure before start releases nothing
        match begin_waiting_until(
            hub, session, credential, method, &command, None, None, timing, cutoff,
        ) {
            Ok(pending) => break pending,
            // Loss landed after the first check (close it as that would)
            Err(SessionError::TargetRecovering | SessionError::SessionDetached { .. }) => {}
            Err(error) => return session_reply(id, &error, Method::SessionDetach),
        }
    };
    let operation_id = pending.operation_id;
    let waiting = std::time::Instant::now();
    // Past start cutoff refuse, session stays attached
    let (rendered, _) = if crate::worker::start_expired(cutoff, waiting) {
        (Err(WorkerError::Expired), None)
    } else {
        run_and_render(
            &pending.worker,
            method,
            operation_id,
            command,
            &(None, None),
            cutoff,
        )
    };
    timing.wait = waiting.elapsed();
    if rendered == Err(WorkerError::Expired) {
        let error = WorkerError::Expired;
        let _ = hub.with(|h| h.complete_command(session, pending, CommandOutcome::Refused(error)));
        return session_reply(id, &SessionError::OperationInFlight, method);
    }
    let unknown = |reason| {
        detach_result(
            operation_id,
            DetachState::Unknown,
            DetachState::Unknown,
            Some(reason),
            TargetStateKnowledge::Uncertain,
        )
    };
    // Only a Detached reply renders, so Ok means the worker let go
    let confirmed = rendered.is_ok();
    let rendered = rendered.unwrap_or_else(|error| unknown(detach_reason(&error)));
    let (result, closed) = hub.with(|h| {
        let mut result = rendered;
        // Rebuild under detach or session closed elsewhere (outcome unknown)
        let completed = h
            .complete_command(session, pending, CommandOutcome::Succeeded(None))
            .is_ok();
        if !completed {
            result = unknown(DetachResultReason::CommandOutcomeUnknown);
        }
        // Release confirmed: probe freed with the session, no hold
        let closed = h.close_releasing(session, confirmed && completed);
        if closed.is_err() {
            result = unknown(DetachResultReason::CommandOutcomeUnknown);
        }
        (result, closed.ok())
    });
    // Worker stopped outside the lock
    // Also stops a worker restarted after crash or timeout
    if let Some(closing) = closed {
        let _ = stop_closing(hub, closing);
    }
    RpcResponse::success(id, result)
}

// Poll step of a detach waiting for its probe's release hold
const RELEASE_POLL: std::time::Duration = std::time::Duration::from_millis(20);

/// Wait until a closed session's release hold ended, one stop at most
///
/// A recovering detach waits here for the rebuild try in flight
/// Past the bound the hold stays and an attach gets `probe_releasing`
pub(super) fn wait_released(state: &RpcState, session: SessionId, since: std::time::Instant) {
    let until = since + state.bounds.worker_stop();
    while state.lock().hub.release_held(session) && std::time::Instant::now() < until {
        std::thread::sleep(RELEASE_POLL);
    }
}

// session.status (ask named session worker for status first)
pub(super) fn status_job(
    state: &RpcState,
    credential: &ConnectionCredential,
    request: RpcRequest,
) -> Dispatched {
    let (state, credential) = (state.clone(), credential.clone());
    let id = request.id.clone();
    Dispatched::Blocking {
        id: request.id,
        job: Box::new(move || {
            // A stopping opi-hub refuses status (never a stale snapshot)
            let stopping = state.lock().hub.check_not_stopping();
            if let Err(error) = stopping {
                return Blocked::Reply(session_reply(id, &error, Method::SessionStatus));
            }
            if let Some(session) = session_id(request.params.as_ref()) {
                refresh_status(&state, &credential, session);
            }
            Blocked::Reply(session_lookup(
                &state,
                id,
                request.params.as_ref(),
                |snapshot| session_status(&snapshot.status()),
            ))
        }),
    }
}

// session.list (ask caller workers for status first)
pub(super) fn list_job(
    state: &RpcState,
    credential: &ConnectionCredential,
    request: RpcRequest,
) -> Dispatched {
    let (state, credential) = (state.clone(), credential.clone());
    let id = request.id.clone();
    Dispatched::Blocking {
        id: request.id,
        job: Box::new(move || {
            refresh_controlled(&state, &credential);
            Blocked::Reply(list_sessions(&state, id))
        }),
    }
}

// session.subscribe (ask caller workers for status first)
pub(super) fn subscribe_job(
    state: &RpcState,
    credential: &ConnectionCredential,
    request: RpcRequest,
) -> Dispatched {
    let (state, credential) = (state.clone(), credential.clone());
    let id = request.id.clone();
    Dispatched::Blocking {
        id: request.id,
        job: Box::new(move || {
            refresh_controlled(&state, &credential);
            subscribe(&state, &credential, id)
        }),
    }
}

// Session-scoped read (body renders named open session)
pub(super) fn session_lookup(
    state: &RpcState,
    id: RpcId,
    params: Option<&Value>,
    body: impl FnOnce(&crate::SessionSnapshot) -> Value,
) -> RpcResponse {
    let Some(session) = session_id(params) else {
        return invalid_params(id, "session_id required");
    };
    let snapshot = state
        .lock()
        .hub
        .snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session);
    match snapshot {
        Some(snapshot) => RpcResponse::success(id, body(&snapshot)),
        None => error_reply(
            id,
            SessionError::UnknownSession.to_string(),
            state_error(StateRefusal::UnknownSession),
        ),
    }
}

pub(super) fn list_sessions(state: &RpcState, id: RpcId) -> RpcResponse {
    let sessions = state
        .lock()
        .hub
        .snapshots()
        .iter()
        .map(|snapshot| wire_status(&snapshot.status()))
        .collect();
    RpcResponse::success(id, encoded(&SessionListResult { sessions }))
}

pub(super) fn subscribe(state: &RpcState, credential: &ConnectionCredential, id: RpcId) -> Blocked {
    // Reply event_seq is subscription start (also with no live session)
    let opened = {
        let mut state = state.lock();
        state
            .hub
            .subscribe_open(credential)
            .map(|(snapshots, subscription)| (snapshots, subscription, state.hub.last_event_seq()))
    };
    log_if_closed(
        &opened,
        credential.connection_id(),
        Method::SessionSubscribe,
    );
    let (snapshots, subscription, event_seq) = match opened {
        Ok(opened) => opened,
        Err(error) => return Blocked::Reply(session_reply(id, &error, Method::SessionSubscribe)),
    };
    let sessions = snapshots
        .iter()
        .map(|snapshot| SessionEntry {
            status: wire_status(&snapshot.status()),
            capabilities: wire_capabilities(snapshot),
        })
        .collect();
    let snapshot = SessionSnapshot {
        generated_at_ms: crate::unix_time_ms(),
        sessions,
        event_seq,
    };
    Blocked::Subscribed(RpcResponse::success(id, encoded(&snapshot)), subscription)
}

// Wire type JSON (derived Serialize cannot fail, no non-string keys)
pub(super) fn encoded<T: Serialize>(value: &T) -> Value {
    serde_json::to_value(value).expect("a wire type always encodes")
}

pub(super) fn session_status(status: &crate::SessionStatus) -> Value {
    encoded(&wire_status(status))
}

pub(super) fn wire_status(status: &crate::SessionStatus) -> SessionStatus {
    SessionStatus {
        session_id: status.session_id,
        run_state: match (status.state, status.execution) {
            (crate::SessionState::Connected, crate::CoreExecution::Running) => RunState::Running,
            (crate::SessionState::Connected, crate::CoreExecution::Halted { .. }) => {
                RunState::Halted
            }
            (crate::SessionState::Connected, crate::CoreExecution::LockedUp) => RunState::LockedUp,
            (crate::SessionState::Connected, crate::CoreExecution::Unknown) => RunState::NotRead,
            (crate::SessionState::Recovering, _) => RunState::Recovering,
            (crate::SessionState::Detached, _) => RunState::Detached,
        },
        controller: status.controller.as_ref().map(wire_owner),
        observers: Some(status.observer_count as u64),
        target: status.target.clone(),
        probe: Some(SessionProbe {
            selector: status.probe_selector.clone(),
            serial: status.probe_serial.clone(),
            kind: status.probe_kind.clone(),
        }),
        target_epoch: status.target_epoch,
        stop_reason: match (status.state, status.execution) {
            (crate::SessionState::Connected, crate::CoreExecution::Halted { stop_reason }) => {
                Some(stop_reason.into())
            }
            _ => None,
        },
        watchpoint_address: match (status.state, status.execution) {
            (
                crate::SessionState::Connected,
                crate::CoreExecution::Halted {
                    stop_reason: opi_protocol::StopReason::Watchpoint,
                },
            ) => status.watchpoint_address,
            _ => None,
        },
        detached_reason: status.detached_reason.map(Into::into),
        gdb_address: status.gdb_address.map(|address| address.to_string()),
        gdb_port_fallback: status.gdb_port_fallback,
        gdb_door_withheld: status.gdb_door_withheld.clone(),
        flash_uncertain_since_ms: status.flash_uncertain_since_ms,
        flash_step_ms: status.flash_step_ms,
        chip_erase_step_ms: status.chip_erase_step_ms,
        erase_all_regions: status.erase_all_regions.clone(),
        erase_sequence: status.erase_sequence,
        speed_khz: status.speed_khz,
        call_budgets: status.call_budgets.clone(),
    }
}

// Controller in wire form
pub(super) fn wire_owner(owner: &ClientRef) -> ControlOwner {
    ControlOwner {
        role: ControlRole::Controller,
        connection_id: owner.connection_id,
        client_id: owner.client_id.clone(),
        kind: Some(owner.kind.into()),
    }
}

// Command the worker runs at a seize, in wire form
fn wire_in_flight(operation: &QueuedOperation) -> InFlightOperation {
    InFlightOperation {
        operation_id: operation.operation_id,
        kind: operation.kind.into(),
        origin: operation.origin.as_ref().map(wire_origin),
    }
}

// Session capabilities (worker facts within what the hub can drive)
// No facts (no target attached) means nothing executable
pub(super) fn capabilities(snapshot: &crate::SessionSnapshot) -> Value {
    encoded(&wire_capabilities(snapshot))
}

fn wire_capabilities(snapshot: &crate::SessionSnapshot) -> opi_protocol::Capabilities {
    let facts = snapshot.facts.as_ref();
    let reported = facts.and_then(|facts| facts.capabilities);
    let allows = |pick: fn(&opi_protocol::WorkerCapabilities) -> bool| {
        facts.is_some() && reported.is_none_or(|capabilities| pick(&capabilities))
    };
    let count = |pick: fn(&crate::SessionFacts) -> Option<u32>| facts.map_or(Some(0), pick);
    let breakpoints = count(|facts| facts.hardware_breakpoint_count);
    let watchpoints = count(|facts| facts.watchpoint_count);
    opi_protocol::Capabilities {
        debug: allows(|capabilities| capabilities.debug),
        flash: allows(|capabilities| capabilities.flash),
        hardware_breakpoints: breakpoints.is_some_and(|count| count > 0),
        software_breakpoints: false,
        watchpoints: watchpoints.is_some_and(|count| count > 0),
        // No trace path in opi-hub
        trace: false,
        swd: facts.is_some_and(|facts| facts.transport == TargetTransport::Swd),
        jtag: facts.is_some_and(|facts| facts.transport == TargetTransport::Jtag),
        attach_under_reset: facts.is_some(),
        hardware_breakpoint_count: breakpoints.map(u64::from),
        watchpoint_count: watchpoints.map(u64::from),
        max_memory_block_bytes: memory_block_limit(snapshot) as u64,
    }
}

// Memory block limit session advertises (and opi-hub enforces)
// Smaller of worker and opi-hub (opi-hub maximum without facts)
pub(super) fn memory_block_limit(snapshot: &crate::SessionSnapshot) -> usize {
    snapshot
        .facts
        .as_ref()
        .and_then(|facts| facts.max_memory_block_bytes)
        .and_then(|limit| usize::try_from(limit).ok())
        .map_or(MAX_MEMORY_BLOCK_BYTES, |limit| {
            limit.min(MAX_MEMORY_BLOCK_BYTES)
        })
}

// session.detach result (outcome released_ plus core state left)
// Unknown state is never certain
pub(super) fn detach_result(
    operation_id: u64,
    initial_state: DetachState,
    resulting_state: DetachState,
    reason: Option<DetachResultReason>,
    target_state_uncertain: TargetStateKnowledge,
) -> Value {
    let outcome = match resulting_state {
        DetachState::Running => DetachOutcome::ReleasedRunning,
        DetachState::Halted => DetachOutcome::ReleasedHalted,
        DetachState::LockedUp => DetachOutcome::ReleasedLockedUp,
        DetachState::Unknown => DetachOutcome::ReleasedUnknown,
    };
    encoded(&SessionDetachResult {
        ok: true,
        operation_id,
        initial_state: initial_state.into(),
        resulting_state: resulting_state.into(),
        outcome,
        reason: reason.map(Into::into),
        target_state_uncertain: target_state_uncertain.is_uncertain()
            || resulting_state == DetachState::Unknown,
    })
}

// Check params and named target
// Job then reserves, observes probe and attaches only if allowed
pub(super) fn attach(
    state: &RpcState,
    credential: &ConnectionCredential,
    id: RpcId,
    params: Option<&Value>,
) -> Dispatched {
    // Reject positional array (serde would accept it for params struct)
    let params = params
        .filter(|params| params.is_object())
        .and_then(|params| SessionAttachParams::deserialize(params).ok());
    let Some(params) = params else {
        return invalid_params(id, INVALID_PARAMS.1).into();
    };
    let target = match params.target {
        Some(name) => match state.catalog.find_target(&name) {
            Ok(found) => {
                let Some((entry, stored)) = found else {
                    let error = HubError::new(ErrorReason::UnknownTarget);
                    return error_reply(id, UNKNOWN_TARGET.1, error).into();
                };
                // probe-rs picked by prefix or x, not the name given
                if !stored.eq_ignore_ascii_case(&name) {
                    // Escaped, as an x match takes any byte of the name
                    let shown = name.escape_debug();
                    crate::lifecycle::hub_log(&format!(
                        "target {shown}: probe-rs matched {stored}, target.list entry {}",
                        entry.target
                    ));
                }
                Some(entry)
            }
            Err(error) => {
                return internal_error(id, error.to_string()).into();
            }
        },
        None => None,
    };
    Dispatched::Resolve(Box::new(ResolveJob {
        id,
        state: state.clone(),
        probe: params.probe,
        transport: params.transport.map(resolve::catalog_transport),
        cancel: Cancellation::default(),
        attach: Some(AttachChoice {
            credential: credential.clone(),
            target,
            under_reset: params.under_reset,
            speed_khz: params.speed_khz,
            hold: params.hold,
            semihosting: params.semihosting,
        }),
    }))
}

// Attach log line of a flash-uncertain record, by its kind
fn record_line(
    session: SessionId,
    record: &crate::sessions::long_op::FlashUncertainRecord,
) -> String {
    use crate::sessions::long_op::FlashRecordKind;
    match record.kind {
        // Stage 1 gives every stop record its cause
        FlashRecordKind::Stop => match &record.reason {
            Some(reason) => format!(
                "session {session}: flash-uncertain, an opi-hub stop cut a flash on this probe and target ({})",
                decision_line("committed", reason)
            ),
            None => format!(
                "session {session}: flash-uncertain, an opi-hub stop cut a flash on this probe and target"
            ),
        },
        FlashRecordKind::Failed => format!(
            "session {session}: flash-uncertain, a flash on this probe and target failed with the target state unknown"
        ),
        FlashRecordKind::Unsettled => format!(
            "session {session}: flash-uncertain, a flash was running when the last opi-hub ended"
        ),
    }
}

// Attach reply (a flash-uncertain record marks the session first)
pub(super) fn attached(
    hub: &mut SessionHub<HubWorker>,
    id: RpcId,
    session: SessionId,
) -> RpcResponse {
    if let Some(record) = hub.mark_from_record(session) {
        crate::lifecycle::hub_log(&record_line(session, &record));
    }
    let snapshot = hub
        .snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .expect("new session has a status");
    let result = SessionAttachResult {
        operation_id: snapshot.attach_operation_id,
        status: wire_status(&snapshot.status()),
    };
    RpcResponse::success(id, encoded(&result))
}

pub(super) fn acquire(
    state: &RpcState,
    credential: &ConnectionCredential,
    id: RpcId,
    params: Option<&Value>,
) -> RpcResponse {
    let Some(session) = session_id(params) else {
        return invalid_params(id, "session_id required");
    };
    let mut inner = state.lock();
    let method = Method::SessionAcquireControl;
    let reply = match inner.hub.acquire_control(session, credential) {
        Ok(()) => RpcResponse::success(
            id,
            encoded(&wire_owner(
                &inner.hub.client_ref(credential.connection_id()),
            )),
        ),
        Err(error) => session_reply(id, &error, method),
    };
    drop(inner);
    send_control_line(state, Event::ControlAcquire, method, session, &reply);
    reply
}

pub(super) fn release(
    state: &RpcState,
    credential: &ConnectionCredential,
    id: RpcId,
    params: Option<&Value>,
) -> RpcResponse {
    let Some(session) = session_id(params) else {
        return invalid_params(id, "session_id required");
    };
    let method = Method::SessionReleaseControl;
    let reply = match state.lock().hub.release_control(session, credential) {
        Ok(()) => {
            RpcResponse::success(id, encoded(&SessionReleaseControlResult { released: true }))
        }
        Err(error) => session_reply(id, &error, method),
    };
    send_control_line(state, Event::ControlRelease, method, session, &reply);
    reply
}

pub(super) fn force(
    state: &RpcState,
    credential: &ConnectionCredential,
    id: RpcId,
    params: Option<&Value>,
) -> RpcResponse {
    let Some(session) = session_id(params) else {
        return invalid_params(id, "session_id required");
    };
    let approval = match required_enum::<ForceApproval>(
        &id,
        params,
        "approval",
        "\"interactive\" or \"unattended\"",
    ) {
        Ok(approval) => approval,
        Err(refused) => return *refused,
    };
    // Unattended needs the operator start flag
    match approval {
        ForceApproval::Interactive => {}
        ForceApproval::Unattended if state.unattended_takeover => {}
        ForceApproval::Unattended => {
            let method = Method::SessionForceControl;
            let line = ActionLine::call(Event::ControlForce, Outcome::Refused, method);
            state
                .actions()
                .send(line.session(session).reason(Reason::Unattended));
            return invalid_params(id, UNATTENDED_REFUSAL);
        }
    }
    let reason = match force_reason(&id, params) {
        Ok(reason) => reason,
        Err(refused) => return *refused,
    };
    let mut inner = state.lock();
    let method = Method::SessionForceControl;
    let reply = match inner.hub.force_control(session, credential, Some(reason)) {
        Ok(()) => RpcResponse::success(
            id,
            encoded(&SessionForceControlResult {
                owner: wire_owner(&inner.hub.client_ref(credential.connection_id())),
                in_flight: inner.hub.slot_command(session).map(wire_in_flight),
            }),
        ),
        Err(error) => session_reply(id, &error, method),
    };
    drop(inner);
    send_control_line(state, Event::ControlForce, method, session, &reply);
    reply
}

// Action line of a control call once its reply is built
fn send_control_line(
    state: &RpcState,
    event: Event,
    method: Method,
    session: SessionId,
    reply: &RpcResponse,
) {
    let line = ActionLine::replied(event, method, reply, Outcome::Refused);
    state.actions().send(line.session(session));
}

// Detach action line, unknown when the target state is not known
pub(super) fn detach_line(session: SessionId, reply: &RpcResponse) -> ActionLine {
    let method = Method::SessionDetach;
    let mut line =
        ActionLine::replied(Event::Detach, method, reply, Outcome::Refused).session(session);
    let unknown = encoded(&DetachState::Unknown);
    if reply
        .result
        .as_ref()
        .is_some_and(|result| result["resulting_state"] == unknown)
    {
        line.outcome = Outcome::Unknown;
    }
    line
}

// Trimmed force reason (1 to MAX_FORCE_REASON_BYTES UTF-8 bytes)
//   return: reason, or -32602 reply naming it
fn force_reason(id: &RpcId, params: Option<&Value>) -> Result<String, Box<RpcResponse>> {
    let reason = required_str(id, params, "reason")?;
    let trimmed = reason.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_FORCE_REASON_BYTES {
        return Err(Box::new(invalid_params(
            id.clone(),
            format!("reason must be 1 to {MAX_FORCE_REASON_BYTES} UTF-8 bytes after trimming"),
        )));
    }
    Ok(trimmed.to_owned())
}

// gdb.info for any connection (caller credential not read)
//   return: GDB listener of attach or reattach, none while lost
//   gdb_client_id: label of next GDB client, display only
//   any_port: opens a withheld door on a system port
pub(super) fn gdb_info(
    state: &RpcState,
    _credential: &ConnectionCredential,
    id: RpcId,
    params: Option<&Value>,
) -> RpcResponse {
    let Some(session) = session_id(params) else {
        return invalid_params(id, "session_id required");
    };
    let label = match params.and_then(|params| params.get("gdb_client_id")) {
        None | Some(Value::Null) => None,
        Some(Value::String(label)) => Some(label.as_str()),
        Some(_) => {
            return invalid_params(id, "gdb_client_id must be a string");
        }
    };
    let any_port = match params.and_then(|params| params.get("any_port")) {
        None => false,
        Some(Value::Bool(any_port)) => *any_port,
        Some(_) => return invalid_params(id, "any_port must be a boolean"),
    };
    // Door on a system port in place of a withheld one (bound unlocked)
    if any_port
        && state
            .with_hub(|hub| hub.gdb_door_withheld(session))
            .is_some()
    {
        let door = super::target::BoundDoor::any_port(state);
        let recorded = door.opened().and_then(|(address, _)| {
            state.with_hub(|hub| hub.open_withheld_gdb_door(session, address))
        });
        door.finish(state, session, recorded, false);
    }
    match state.with_hub(|hub| hub.gdb_door(session, label)) {
        Ok(Some(address)) => RpcResponse::success(
            id,
            json!({"enabled": true, "connection_string": address.to_string()}),
        ),
        Ok(None) => RpcResponse::success(id, json!({"enabled": false, "connection_string": null})),
        Err(error) => session_reply(id, &error, Method::GdbInfo),
    }
}

// RPC state for GDB server (locked hub, event signal, halt and run)
// Halt and run as debug.halt and debug.run (queue, lease, events)
impl RpcState {
    pub(crate) fn with_hub<R>(&self, f: impl FnOnce(&mut SessionHub<HubWorker>) -> R) -> R {
        f(&mut self.lock().hub)
    }

    pub(crate) fn event_signal(&self) -> watch::Receiver<u64> {
        self.events.subscribe()
    }

    /// Halt `session` core for `credential` as `debug.halt` does
    ///
    ///   return: reply error on failure
    pub(crate) fn halt_for(
        &self,
        credential: &ConnectionCredential,
        session: SessionId,
    ) -> Result<(), RpcError> {
        let halt = WorkerCommand::Halt {
            timeout_ms: DEFAULT_HALT_TIMEOUT_MS,
        };
        self.command_for(credential, session, Method::DebugHalt, halt)
    }

    /// Resume `session` core for `credential` as `debug.run` does
    pub(crate) fn run_for(
        &self,
        credential: &ConnectionCredential,
        session: SessionId,
    ) -> Result<(), RpcError> {
        self.command_for(credential, session, Method::DebugRun, WorkerCommand::Run)
    }

    /// Send `method` with `params` through `dispatch` on `credential`
    ///
    /// Same checks, lease, queue and events as an RPC
    ///   return: result or error
    pub(crate) fn request_for(
        &self,
        credential: &ConnectionCredential,
        method: Method,
        params: &Value,
    ) -> Result<Value, RpcError> {
        let text = json!({"jsonrpc": "2.0", "id": 0, "method": method.name(), "params": params})
            .to_string();
        // Skip negotiation gate (opi-hub builds request, never from client text)
        let mut negotiation = Negotiation::Accepted;
        // Resolve and RTT read waits (GDB server sends none)
        let refused = || internal_error(RpcId::Null, "not a session request");
        let response = match dispatch(self, credential, &mut negotiation, &text) {
            Dispatched::Resolve(_) => refused(),
            dispatched @ (Dispatched::Reply(_)
            | Dispatched::Shutdown { .. }
            | Dispatched::Blocking { .. }
            | Dispatched::RttWait(_)) => run_inline(dispatched).unwrap_or_else(|_| refused()),
        };
        result_of(method, response)
    }

    /// Worker description of `session` core for GDB server
    ///
    /// Runs as list registers operation for `credential`
    pub(crate) fn describe_for(
        &self,
        credential: &ConnectionCredential,
        session: SessionId,
    ) -> Result<Value, RpcError> {
        let response = execute_worker(
            self,
            credential,
            Method::DebugListRegisters,
            RpcId::Null,
            session,
            WorkerCommand::DescribeTarget,
            None,
            std::time::Instant::now(),
            None,
            None,
            None,
        );
        result_of(Method::DebugListRegisters, response)
    }

    /// GDB load as one flash program of `runs` (verify, reset and halt)
    ///
    /// Same checks, lease, queue and events as `flash.program`
    /// (`acceptance` from the GDB arm, as `accept_failed_checks`)
    ///   return: flash result or reply error
    pub(crate) fn flash_load_for(
        &self,
        credential: &ConnectionCredential,
        session: SessionId,
        runs: Vec<(u64, Vec<u8>)>,
        acceptance: Option<UserFileAcceptance>,
        skip_erase: bool,
    ) -> Result<Value, RpcError> {
        let job = super::flash::FlashJob {
            source: super::flash::ImageSource::Runs(runs),
            format: ImageFormat::Raw,
            base_address: None,
            verify: true,
            reset: opi_protocol::ResetAfterProgram::Halt,
            skip_erase,
            restore_unwritten: false,
            preverify: false,
            disable_double_buffering: false,
            skip_sections: Vec::new(),
            chip_erase: false,
        };
        let method = Method::FlashProgram;
        let received = std::time::Instant::now();
        let response = match acceptance {
            None => job.run(self, credential, method, RpcId::Null, session, received),
            Some(acceptance) => {
                let grant = crate::sessions::MutationGrant {
                    erase_token: None,
                    acceptance: Some(acceptance),
                };
                job.run_with(
                    self,
                    credential,
                    method,
                    RpcId::Null,
                    session,
                    received,
                    Some(&grant),
                    None,
                )
            }
        };
        result_of(method, response)
    }

    /// GDB vFlashErase as one range erase with the gate of a load
    ///
    /// Outer error is the gate refusal with nothing sent
    /// Inner result is the worker answer or its error
    pub(crate) fn flash_erase_range_for(
        &self,
        credential: &ConnectionCredential,
        session: SessionId,
        address: u64,
        length: u64,
        acceptance: Option<UserFileAcceptance>,
    ) -> Result<Result<Value, RpcError>, RpcError> {
        let method = Method::FlashErase;
        let command = WorkerCommand::FlashEraseRange { address, length };
        let grant = acceptance.map(|acceptance| crate::sessions::MutationGrant {
            erase_token: None,
            acceptance: Some(acceptance),
        });
        let received = std::time::Instant::now();
        // Gate first, as a flash job checks before it stages
        if let Err(error) = self.with_hub(|hub| {
            hub.check_session_write(session, credential, method, &command, grant.as_ref())
        }) {
            // The same refused line the RPC flash.erase writes
            let reply = session_reply(RpcId::Null, &error, method);
            let refused = Outcome::Refused;
            super::operation::send_flash_line(self, method, session, &reply, refused, false, false);
            return Err(rpc_error(error.to_string(), session_error(&error, method)));
        }
        let response = super::operation::execute_worker(
            self,
            credential,
            method,
            RpcId::Null,
            session,
            command,
            grant.as_ref(),
            received,
            None,
            None,
            None,
        );
        Ok(result_of(method, response))
    }

    fn command_for(
        &self,
        credential: &ConnectionCredential,
        session: SessionId,
        method: Method,
        command: WorkerCommand,
    ) -> Result<(), RpcError> {
        let started = std::time::Instant::now();
        let response = execute_worker(
            self,
            credential,
            method,
            RpcId::Null,
            session,
            command,
            None,
            started,
            None,
            None,
            None,
        );
        response.error.map_or(Ok(()), Err)
    }
}

// Result or error of a hub-built request
fn result_of(method: Method, response: RpcResponse) -> Result<Value, RpcError> {
    match (response.result, response.error) {
        (_, Some(error)) => Err(error),
        (Some(result), None) => Ok(result),
        // Neither is an opi-hub bug (never a null success)
        (None, None) => Err(rpc_error(
            format!("{} answered neither a result nor an error", method.name()),
            internal(),
        )),
    }
}

// Run dispatched work on calling thread (resolve drops rollback unrun)
//   return: reply, or RTT read wait (async caller or fuzz zero wait)
pub(super) fn run_inline(dispatched: Dispatched) -> Result<RpcResponse, Box<rtt::RttWait>> {
    match dispatched {
        Dispatched::Reply(response) => Ok(response),
        Dispatched::Shutdown { job, .. } => Ok(job()),
        Dispatched::Blocking { job, .. } => match job() {
            Blocked::Reply(response) | Blocked::Subscribed(response, _) => Ok(response),
        },
        Dispatched::Resolve(job) => Ok(job.run().response),
        Dispatched::RttWait(wait) => Err(wait),
    }
}
