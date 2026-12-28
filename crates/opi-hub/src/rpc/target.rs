//! Target resolve and attach claims, target list and search methods

use super::*;
use std::time::Duration;

use crate::action_log::{ActionLine, Event, Outcome};

use opi_protocol::{DetectionReason, IdentityWarning, WorkerErrorCode};

use crate::gdb::Bound;
use crate::sessions::{
    AttachFailure, Claim, ProbeSerial, RebuildDoor, attach_claimed, claim_or_join, claim_probe,
};

/// GDB door bound outside the opi-hub lock (attach or rebuild)
///
/// Unrecorded door closes its listener on drop
pub(crate) struct BoundDoor {
    bound: std::io::Result<Bound>,
    // Taken before the door is recorded (no later close missed)
    closed: watch::Receiver<u64>,
    // Probe selector for the fallback line
    probe: String,
}

impl BoundDoor {
    /// Bind door for probe by its serial verdict (see `gdb::bind`)
    pub(crate) fn bind(
        state: &RpcState,
        probe: &ProbeRecord,
        serial: &ProbeSerial,
        release_wait: Duration,
    ) -> Self {
        let bound = crate::gdb::bind(
            &state.gdb,
            state.gdb_ports.as_deref(),
            serial,
            state.runtime.as_ref(),
            release_wait,
        );
        Self {
            bound,
            closed: state.event_signal(),
            probe: probe.selector.clone(),
        }
    }

    /// Door on a system port for a withheld one (no table, no fallback line)
    pub(crate) fn any_port(state: &RpcState) -> Self {
        let bound = crate::gdb::bind(
            &state.gdb,
            None,
            &ProbeSerial::Missing,
            state.runtime.as_ref(),
            Duration::ZERO,
        );
        Self {
            bound,
            closed: state.event_signal(),
            probe: String::new(),
        }
    }

    /// Log and serve door recorded as `recorded` of session
    ///
    /// Failed bind logs no-door line, any other unrecorded door is dropped
    pub(crate) fn finish(
        self,
        state: &RpcState,
        session: SessionId,
        recorded: Option<u64>,
        rebuild: bool,
    ) {
        match (self.bound, recorded) {
            (Ok(Bound::Open(door, fallback)), Some(id)) => {
                if let Some(fallback) = fallback {
                    crate::lifecycle::hub_log(&format!(
                        "gdb: session {session}: probe {}: port fallback: {fallback}",
                        self.probe
                    ));
                }
                if rebuild {
                    crate::lifecycle::hub_log(&format!(
                        "gdb: session {session}: door reopened on {} after a rebuild",
                        door.address()
                    ));
                }
                door.serve(state, session, id, self.closed);
            }
            (Err(error), _) => {
                crate::lifecycle::hub_log(&format!("gdb: session {session}: no GDB door: {error}"));
            }
            (Ok(Bound::Withheld(withheld)), _) => {
                let holder = withheld
                    .holder
                    .as_deref()
                    .unwrap_or("an account opi-hub could not name");
                crate::lifecycle::hub_log(&format!(
                    "gdb: session {session}: probe {}: no door, port {} is held by {holder}",
                    self.probe, withheld.port
                ));
            }
            (Ok(Bound::Open(..)), None) => {}
        }
    }
}

impl RebuildDoor for BoundDoor {
    fn opened(&self) -> Option<(SocketAddr, bool)> {
        match &self.bound {
            Ok(Bound::Open(door, fallback)) => Some((door.address(), fallback.is_some())),
            Ok(Bound::Withheld(_)) | Err(_) => None,
        }
    }

    fn withheld(&self) -> Option<opi_protocol::GdbDoorWithheld> {
        match &self.bound {
            Ok(Bound::Withheld(withheld)) => Some(withheld.clone()),
            Ok(Bound::Open(..)) | Err(_) => None,
        }
    }
}

// Probe reservation, freed on drop (even panic) unless given to session
#[derive(Debug)]
pub(super) struct ProbeClaim {
    state: RpcState,
    // Probe as discovery reported it at selection
    probe: ProbeRecord,
    // Taken only by session install (consumes the claim)
    reservation: Option<ProbeReservation>,
    // Serial unique in that discovery (picks GDB listener port)
    serial: ProbeSerial,
}

impl ProbeClaim {
    // Select probe from one unlocked discovery, reserve under lock
    // No open before earlier voltage reads end (see HubAccess::reserve)
    // Reserve names `method` as holder (labelled copy not kept)
    pub(super) fn take(state: &RpcState, name: &str, method: Method) -> Result<Self, SessionError> {
        let (probe, reservation, serial) = claim_probe(&mut &state.claiming(method), name)?;
        Ok(Self {
            state: state.clone(),
            probe,
            reservation: Some(reservation),
            serial,
        })
    }

    // Canonical selector of claimed probe
    pub(super) fn selector(&self) -> &str {
        &self.probe.selector
    }

    // Attach worker on reserved probe, hand reservation over in one lock
    // Cancel stops and reaps the worker and releases the reservation
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "each argument is one part of the attach request the RPC hands in; \
                  the attach and its handover stay one locked step"
    )]
    pub(super) fn attach(
        mut self,
        id: RpcId,
        credential: &ConnectionCredential,
        selection: &Selection,
        sent: Option<TargetTransport>,
        under_reset: bool,
        speed_khz: Option<u32>,
        cancel: &Cancellation,
        hold: bool,
        semihosting: bool,
    ) -> Finished {
        let state = self.state.clone();
        let attach = |target: Option<&str>| WorkerCommand::Attach {
            target: target.map(str::to_owned),
            transport: sent,
            under_reset,
            speed_khz,
            semihosting,
            client_running: false,
        };
        let command = attach(selection.target());
        // User target file entry name, logged once session exists
        let mut user_target = None;
        // Worker's text on a named core that is not the chip's, logged as above
        let mut core_mismatch = None;
        // Worker open proves probe still there (opi-hub lock cannot hold USB)
        let exchange = |worker: &HubWorker| {
            let aborter = worker.clone();
            let armed = cancel.arm(Box::new(move || aborter.abort()));
            // Core state after attach from worker status (still cancellable)
            // Lost exchange or unlisted detection fails attach
            // Refusal leaves the core state unknown
            let reply = if armed {
                worker.request(command.clone()).and_then(|reply| {
                    let frozen = crate::SessionFacts::from_attached(&command, &reply);
                    let (name, used, mismatch) =
                        check_attached(selection.target(), sent, &self.probe, reply)?;
                    core_mismatch = mismatch;
                    let (entry, confidence) = match selection {
                        Selection::Named(entry) => (entry.clone(), IdentityConfidence::Explicit),
                        Selection::Auto => (
                            unnamed_entry(state.catalog.as_ref(), &name)?,
                            IdentityConfidence::Resolved,
                        ),
                    };
                    let reported = status_of(worker.request(WorkerCommand::Status))?;
                    Ok((frozen, name, used, entry, confidence, reported))
                })
            } else {
                Err(WorkerError::Aborted)
            };
            cancel.disarm();
            reply.map(|(frozen, name, used, entry, confidence, reported)| {
                user_target = resolve::user_file(&entry).then(|| entry.target.clone());
                let used = resolve::catalog_transport(used);
                let mut target = resolve::session_identity(&entry, used, confidence);
                // identity_unverified stays (the erase token must name it)
                if core_mismatch.is_some() {
                    target
                        .identity_warning
                        .get_or_insert(IdentityWarning::CoreMismatch);
                }
                crate::Attachment {
                    target: Some(target),
                    // Recovery repeats the attach with the attached name
                    // A detected session repeats the detected one
                    command: Some(attach(Some(&name))),
                    facts: frozen,
                    reported,
                }
            })
        };
        // Bind GDB listener unlocked, record it in install (reply carries it)
        // Unrecorded listener closes on drop
        let door = BoundDoor::bind(&state, &self.probe, &self.serial, Duration::ZERO);
        let opened = door.opened();
        let withheld = door.withheld();
        let serial = self.serial.clone();
        let result = attach_claimed(
            &mut &state,
            &mut self.reservation,
            self.probe.clone(),
            credential,
            exchange,
            || cancel.is_cancelled(),
            |hub, session| {
                hub.keep_probe_serial(session, serial);
                if let Some(withheld) = withheld {
                    hub.withhold_gdb_door(session, withheld);
                }
                let recorded =
                    opened.map(|(address, fallback)| hub.open_gdb_door(session, address, fallback));
                (recorded, attached(hub, id.clone(), session))
            },
            hold,
        );
        match result {
            Ok((session, (recorded, response))) => {
                door.finish(&state, session, recorded, false);
                if let Some(target) = user_target {
                    log_user_target(session, &target, selection);
                }
                if let Some(mismatch) = core_mismatch {
                    crate::lifecycle::hub_log(&format!(
                        "session {session}: core mismatch, attached anyway: {mismatch}"
                    ));
                }
                Finished {
                    response,
                    rollback: Some(Rollback::session(state.clone(), session)),
                    action: None,
                }
            }
            // probe-rs named no single target, or one target.list lacks
            Err(AttachFailure::Worker(WorkerError::Typed {
                code: WorkerErrorCode::TargetNotDetected,
                message,
                ..
            })) => error_reply(id, DETECTION_FAILED.1, not_detected(&message)).into(),
            // Catalog failure answers as target.resolve
            Err(AttachFailure::Worker(error @ WorkerError::Catalog { .. })) => {
                let failure = worker_error(&error, Phase::Attach, Method::SessionAttach);
                error_reply(id, DETECTION_FAILED.1, failure).into()
            }
            Err(AttachFailure::Worker(error)) => {
                replug_refusal(&state, &id, &self.probe.selector, Method::SessionAttach)
                    .unwrap_or_else(|| {
                        if let WorkerError::Typed { code, message, .. } = &error
                            && let Some(refused) =
                                open_refusal(*code, message, &self.probe.selector)
                        {
                            return session_reply(id, &refused.into(), Method::SessionAttach);
                        }
                        let failure = worker_error(&error, Phase::Attach, Method::SessionAttach);
                        error_reply(id, error.to_string(), failure)
                    })
                    .into()
            }
            Err(AttachFailure::Cancelled) => {
                error_reply(id, DETECTION_FAILED.1, detection(DetectionWord::Cancelled)).into()
            }
            Err(AttachFailure::Install(error)) => {
                session_reply(id, &error, Method::SessionAttach).into()
            }
        }
    }
}

// Attach target: a named catalog entry, or the one probe-rs detects
#[derive(Debug)]
pub(super) enum Selection {
    Named(TargetCatalogEntry),
    // probe-rs auto selection in the worker attach
    Auto,
}

impl Selection {
    // Target of attach command (None: probe-rs picks it)
    fn target(&self) -> Option<&str> {
        match self {
            Self::Named(entry) => Some(&entry.target),
            Self::Auto => None,
        }
    }
}

// Log attach to a user target file entry (named or detected)
fn log_user_target(session: SessionId, target: &str, selection: &Selection) {
    let how = match selection {
        Selection::Named(_) => "named",
        Selection::Auto => "detected",
    };
    crate::lifecycle::hub_log(&format!(
        "session {session}: target {target} (user target file): attached as {how}; identity not verified"
    ));
}

// target.list entry of the name probe-rs attached
// Unlisted name refused as target_not_detected
fn unnamed_entry(
    catalog: &dyn TargetCatalogService,
    attached: &str,
) -> Result<TargetCatalogEntry, WorkerError> {
    let refused = |message| WorkerError::Typed {
        code: WorkerErrorCode::TargetNotDetected,
        message,
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    };
    match catalog.find_target(attached) {
        Ok(Some((entry, _))) => Ok(entry),
        Ok(None) => Err(refused(resolve::unlisted(attached))),
        Err(error) => Err(WorkerError::Catalog {
            message: error.to_string(),
        }),
    }
}

// Fail on attach reply for other target, probe or transport than sent
// Gives name, transport and core mismatch text of the reply
//   requested: named target, None takes any name probe-rs picked
fn check_attached(
    requested: Option<&str>,
    sent: Option<TargetTransport>,
    probe: &ProbeRecord,
    reply: WorkerReply,
) -> Result<(String, TargetTransport, Option<String>), WorkerError> {
    let WorkerReply::Attached {
        target,
        transport,
        probe_serial,
        core_mismatch,
        ..
    } = reply
    else {
        return Err(WorkerError::Malformed(
            "attach did not reply attached".into(),
        ));
    };
    if let Some(requested) = requested
        && target != requested
    {
        return Err(WorkerError::Malformed(format!(
            "attached {target}, not {requested}"
        )));
    }
    if let Some(selected) = &probe.serial {
        match &probe_serial {
            Some(opened) if opened == selected => {}
            Some(opened) => {
                return Err(WorkerError::ProbeMismatch {
                    message: format!("opened probe {opened}, not {selected}"),
                });
            }
            None => {
                return Err(WorkerError::ProbeMismatch {
                    message: format!("opened probe did not report selected serial {selected}"),
                });
            }
        }
    }
    if let Some(sent) = sent
        && !sent.accepts_used(transport)
    {
        return Err(WorkerError::Malformed(format!(
            "attached over {}, not {}",
            transport.as_str(),
            sent.as_str()
        )));
    }
    Ok((target, transport, core_mismatch))
}

pub(super) struct Rollback(pub(super) Box<dyn FnOnce() + Send>);

impl Debug for Rollback {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Rollback")
    }
}

impl Rollback {
    // Undo join (connection stops observing session)
    pub(super) fn observer(
        state: RpcState,
        session: SessionId,
        connection: crate::ConnectionId,
    ) -> Self {
        Self(Box::new(move || {
            state.lock().hub.unobserve(session, connection);
        }))
    }

    // Close session and stop worker
    pub(super) fn session(state: RpcState, session: SessionId) -> Self {
        Self(Box::new(move || {
            let closed = state.lock().hub.close_releasing(session, false);
            if let Ok(closing) = closed {
                let _ = crate::sessions::stop_closing(&mut &state, closing);
            }
        }))
    }

    // Run off async threads (waits on opi-hub lock and worker exit)
    pub(super) async fn run(self) {
        let _ = tokio::task::spawn_blocking(self.0).await;
    }
}

impl Drop for ProbeClaim {
    fn drop(&mut self) {
        let Some(reservation) = self.reservation.take() else {
            return;
        };
        // Never panic (may run while unwinding)
        let Ok(mut inner) = self.state.inner.lock() else {
            self.state
                .failure
                .report("a probe claim found the opi-hub lock poisoned");
            return;
        };
        inner.hub.release_probe(reservation);
    }
}

// Accepted session.attach choices (used once probe is observed)
#[derive(Debug)]
pub(super) struct AttachChoice {
    pub(super) credential: ConnectionCredential,
    // Named catalog target (None takes the single observed target)
    pub(super) target: Option<TargetCatalogEntry>,
    pub(super) under_reset: bool,
    // Probe clock in kHz (None keeps the driver default)
    pub(super) speed_khz: Option<u32>,
    // False attaches Free session or joins probe session as observer
    pub(super) hold: bool,
    // Serve semihosting console calls (a join may not turn it on)
    pub(super) semihosting: bool,
}

// Claim outcome (probe to go on with, or reply made by refusal or join)
#[allow(
    clippy::large_enum_variant,
    reason = "one value per claim, moved once into the attach"
)]
enum Claimed {
    Probe(ProbeClaim),
    Answered(Finished),
}

// Take named probe for resolve or attach as ProbeClaim::take does
// Attach without hold joins existing probe session, not refused
fn claim(
    state: &RpcState,
    id: &RpcId,
    probe: &str,
    transport: Option<Transport>,
    attach: Option<&AttachChoice>,
) -> Claimed {
    if attach.is_some()
        && let Err(error) = state.lock().hub.check_not_stopping()
    {
        return Claimed::Answered(session_reply(id.clone(), &error, Method::SessionAttach).into());
    }
    let Some(choice) = attach.filter(|choice| !choice.hold) else {
        let method = if attach.is_none() {
            Method::TargetResolve
        } else {
            Method::SessionAttach
        };
        return match ProbeClaim::take(state, probe, method) {
            Ok(claim) => Claimed::Probe(claim),
            Err(error) if attach.is_none() => {
                Claimed::Answered(probe_refusal(id.clone(), &error).into())
            }
            Err(error) => {
                Claimed::Answered(session_reply(id.clone(), &error, Method::SessionAttach).into())
            }
        };
    };
    let joined = claim_or_join(
        &mut &state.claiming(Method::SessionAttach),
        probe,
        |hub, session| join(hub, session, id.clone(), choice, transport, state),
    );
    match joined {
        Ok(Claim::Reserved(probe, reservation, serial)) => Claimed::Probe(ProbeClaim {
            state: state.clone(),
            probe,
            reservation: Some(reservation),
            serial,
        }),
        Ok(Claim::Joined(finished)) => Claimed::Answered(finished),
        Err(error) => {
            Claimed::Answered(session_reply(id.clone(), &error, Method::SessionAttach).into())
        }
    }
}

// Join probe session as observer in one lock hold, reply attach result
// Refuse mismatch, reset or speed ask, unsent reply undoes this join
fn join(
    hub: &mut SessionHub<HubWorker>,
    session: SessionId,
    id: RpcId,
    choice: &AttachChoice,
    transport: Option<Transport>,
    state: &RpcState,
) -> Finished {
    if let Err(error) = hub.refuse_detached(session) {
        return session_reply(id, &error, Method::SessionAttach).into();
    }
    if choice.under_reset || choice.speed_khz.is_some() {
        return session_reply(
            id,
            &CoordinationError::AlreadyAttached.into(),
            Method::SessionAttach,
        )
        .into();
    }
    // Text of a session attached without the option never comes
    if choice.semihosting && !hub.semihosting_on(session) {
        return invalid_params(id, rtt::SEMIHOSTING_OFF).into();
    }
    let identity = hub
        .snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .and_then(|snapshot| snapshot.status().target);
    if let Some(entry) = &choice.target
        && identity
            .as_ref()
            .is_none_or(|target| !target.probe_rs_target.eq_ignore_ascii_case(&entry.target))
    {
        let candidates: Vec<&str> = identity
            .iter()
            .map(|target| target.probe_rs_target.as_str())
            .collect();
        let error = detection(DetectionWord::TargetMismatch)
            .with(|members| members.candidates = Some(json!(candidates)));
        return error_reply(id, DETECTION_FAILED.1, error).into();
    }
    if let Some(transport) = transport
        && identity.as_ref().is_none_or(|target| {
            target
                .transport
                .known()
                .is_none_or(|used| !resolve::wire_transport(transport).accepts_used(*used))
        })
    {
        let error = detection(DetectionWord::TransportMismatch);
        return error_reply(id, DETECTION_FAILED.1, error).into();
    }
    let connection = choice.credential.connection_id();
    let added = match hub.observe(session, connection) {
        Ok(added) => added,
        Err(error) => return session_reply(id, &error, Method::SessionAttach).into(),
    };
    Finished {
        response: attached(hub, id, session),
        rollback: added.then(|| Rollback::observer(state.clone(), session, connection)),
        action: None,
    }
}

// Attach action line, session and probe of a success
fn attach_line(reply: &RpcResponse) -> ActionLine {
    let method = Method::SessionAttach;
    let mut line = ActionLine::replied(Event::Attach, method, reply, Outcome::Failed);
    let status = reply.result.as_ref().map(|result| &result["status"]);
    line.session = status
        .and_then(|status| status["session_id"].as_str())
        .map(str::to_owned);
    line.probe = status
        .and_then(|status| status.pointer("/probe/selector"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    line
}

// Accepted target.resolve or session.attach job
// Resolve releases reservation, attach hands it to session or releases
#[derive(Debug)]
pub(super) struct ResolveJob {
    pub(super) id: RpcId,
    pub(super) state: RpcState,
    pub(super) probe: String,
    pub(super) transport: Option<Transport>,
    pub(super) cancel: Cancellation,
    pub(super) attach: Option<AttachChoice>,
}

impl ResolveJob {
    // Block until detect worker gone (attach: until attached or stopped)
    // An attach reply carries its action line
    pub(super) fn run(self) -> Finished {
        let (actions, attaching) = (self.state.actions().clone(), self.attach.is_some());
        let mut finished = self.answer();
        if attaching {
            let line = attach_line(&finished.response);
            finished.action = Some((actions, line));
        }
        finished
    }

    fn answer(self) -> Finished {
        let Self {
            id,
            state,
            probe,
            transport,
            cancel,
            attach,
        } = self;
        let claim = match claim(&state, &id, &probe, transport, attach.as_ref()) {
            Claimed::Probe(claim) => claim,
            Claimed::Answered(finished) => return finished,
        };
        let Some(choice) = attach else {
            let resolved = resolve::detect_target(
                claim.state.catalog.as_ref(),
                claim.state.detector.as_ref(),
                claim.selector(),
                transport,
                &cancel,
            );
            let selector = claim.selector().to_owned();
            drop(claim);
            if resolved.is_err()
                && let Some(refusal) = replug_refusal(&state, &id, &selector, Method::TargetResolve)
            {
                return refusal.into();
            }
            return resolve_response(id, &selector, resolved).into();
        };
        if cancel.is_cancelled() {
            return error_reply(id, DETECTION_FAILED.1, detection(DetectionWord::Cancelled)).into();
        }
        // No read before attach, a name attaches by it, none detects
        let selection = choice.target.map_or(Selection::Auto, Selection::Named);
        claim.attach(
            id,
            &choice.credential,
            &selection,
            transport.map(resolve::wire_transport),
            choice.under_reset,
            choice.speed_khz,
            &cancel,
            choice.hold,
            choice.semihosting,
        )
    }
}

pub(super) fn resolve_request(state: &RpcState, id: RpcId, params: Option<&Value>) -> Dispatched {
    // Reject positional array (serde would accept it for params struct)
    let params = params
        .filter(|value| value.is_object())
        .and_then(|value| TargetResolveParams::deserialize(value).ok())
        .filter(|params| !params.probe.trim().is_empty());
    let Some(params) = params else {
        return invalid_params(id, INVALID_PARAMS.1).into();
    };
    Dispatched::Resolve(Box::new(ResolveJob {
        id,
        state: state.clone(),
        probe: params.probe,
        transport: params.transport.map(resolve::catalog_transport),
        cancel: Cancellation::default(),
        attach: None,
    }))
}

// Typed refusal when an open just failed the probe recovery
fn replug_refusal(
    state: &RpcState,
    id: &RpcId,
    probe: &str,
    method: Method,
) -> Option<RpcResponse> {
    let refusal = state.lock().hub.needs_replug(probe)?;
    Some(session_reply(id.clone(), &refusal, method))
}

// Discovery failure of a failed probe open (None for another fault)
fn open_refusal(code: WorkerErrorCode, detail: &str, selector: &str) -> Option<DiscoveryFailure> {
    if code == WorkerErrorCode::ProbeBusy {
        Some(DiscoveryFailure::Busy(selector.to_owned()))
    } else if code == WorkerErrorCode::ProbeOpenFailed {
        Some(DiscoveryFailure::Backend(detail.to_owned()))
    } else {
        None
    }
}

// Why target.resolve could not take probe (stable reason, no backend)
fn probe_refusal(id: RpcId, error: &SessionError) -> RpcResponse {
    let refusal = match error {
        SessionError::Discovery(failure) => discovery_error(failure, SetupCode::DetectionFailed),
        SessionError::Coordination(CoordinationError::Reserved) => {
            HubError::new(ErrorReason::ProbeHeld(ProbeHeldWord::ProbeReserved))
        }
        SessionError::Coordination(CoordinationError::Releasing) => {
            HubError::new(ErrorReason::ProbeHeld(ProbeHeldWord::ProbeReleasing))
        }
        SessionError::Coordination(CoordinationError::AlreadyAttached) => {
            HubError::new(ErrorReason::ProbeHeld(ProbeHeldWord::ProbeInSession))
        }
        // Recovery open after a kill failed (typed, names the probe)
        SessionError::ProbeNeedsReplug { .. } => {
            return session_reply(id, error, Method::TargetResolve);
        }
        other => return internal_error(id, other.to_string()),
    };
    error_reply(id, DETECTION_FAILED.1, refusal)
}

fn resolve_response(
    id: RpcId,
    probe: &str,
    resolved: Result<(TargetCatalogEntry, Transport), ResolveError>,
) -> RpcResponse {
    let error = match resolved {
        Ok((entry, transport)) => {
            let identity =
                resolve::session_identity(&entry, transport, IdentityConfidence::Resolved);
            return RpcResponse::success(id, encoded(&identity));
        }
        Err(ResolveError::NotDetected(text)) => not_detected(&text),
        Err(ResolveError::Observation(observation)) => {
            crate::lifecycle::hub_log(&detection_failure_line(probe, &observation));
            // The message says why the open failed, as in an attach
            if let DetectionReason::Worker(code) = observation.code
                && let Some(refused) = open_refusal(
                    code,
                    observation.detail.as_deref().unwrap_or_default(),
                    probe,
                )
            {
                let error = discovery_error(&refused, SetupCode::DetectionFailed);
                return error_reply(id, refused.to_string(), error);
            }
            let error = HubError::knowing(detection_error(observation.code), false);
            match observation.detail {
                Some(detail) => error.detail(detail),
                None => error,
            }
        }
        Err(ResolveError::Catalog(
            TargetError::Record { .. }
            | TargetError::NoBuiltinTargets
            | TargetError::UserDirectory(_)
            | TargetError::Family { .. }
            | TargetError::FamilyRegistry { .. }
            | TargetError::FamilyRegistryInternal { .. }
            | TargetError::FamiliesEncode(_)
            | TargetError::FamilyConflict(_)
            | TargetError::TargetConflict { .. }
            | TargetError::TargetUnavailable(_)
            | TargetError::Io { .. }
            | TargetError::FamilyYaml { .. }
            | TargetError::Json { .. },
        )) => detection(DetectionWord::CatalogError),
    };
    error_reply(id, DETECTION_FAILED.1, error)
}

// opi-hub log line for a failed detection
fn detection_failure_line(probe: &str, observation: &resolve::ObservationError) -> String {
    match &observation.detail {
        Some(detail) => format!(
            "detect: probe {probe}: {}: {detail}",
            observation.code.as_str()
        ),
        None => format!("detect: probe {probe}: {}", observation.code.as_str()),
    }
}

pub(super) fn list_targets(state: &RpcState, id: RpcId, params: Option<&Value>) -> RpcResponse {
    // Contract has no params (even empty object or array refused)
    if params.is_some() {
        return invalid_params(id, "target.list takes no params");
    }
    match state.catalog.list_targets() {
        Ok(targets) => RpcResponse::success(id, encoded(&TargetListResult { targets })),
        Err(error) => internal_error(id, error.to_string()),
    }
}

pub(super) fn search_targets(state: &RpcState, id: RpcId, params: Option<&Value>) -> RpcResponse {
    // Reject positional array (serde would accept it for params struct)
    let params = params
        .filter(|params| params.is_object())
        .and_then(|value| TargetSearchParams::deserialize(value).ok());
    let Some(params) = params else {
        return invalid_params(id, INVALID_PARAMS.1);
    };
    match state.catalog.search_targets(&params.query) {
        Ok(targets) => RpcResponse::success(id, encoded(&TargetListResult { targets })),
        Err(error) => internal_error(id, error.to_string()),
    }
}
