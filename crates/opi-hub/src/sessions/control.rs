//! Session leases, client connections and GDB endpoints

use super::*;
use std::time::Instant;

use opi_protocol::{ControlHow, HubBounds, RttScan, RttSubscribed, TransferClock};

/// Semihosting feed, refused call count and last exit of a session
pub(crate) type ConsoleView = (Arc<RttFeed>, u64, Option<SemihostingExit>);

/// Session GDB endpoint (loopback address, label for next GDB to enter)
///
/// Opens at attach and again when a rebuild reattaches
/// Closed by a loss that rebuilds or by its listener ending
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GdbEndpoint {
    /// Endpoint id (tells it from a later one of same session)
    pub(crate) id: u64,
    pub(crate) address: SocketAddr,
    pub(crate) label: Option<String>,
    /// Port chosen by system, not the fixed probe port
    pub(crate) port_fallback: bool,
}

/// GDB first packet outcome
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GdbEntry {
    /// Session was free (connection now holds control as GDB)
    Entered,
    /// Control held by lease or one-shot (nothing changed)
    Held(ControlHolder),
}

/// Session control holder and since when (Unix ms)
///
/// Read under the refusing lock (names the holder that refused)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlHolder {
    pub owner: ClientRef,
    pub since_ms: u64,
    /// One-shot write method on a free session (None for a lease)
    pub one_shot: Option<Method>,
}

impl<W: SessionWorker> SessionHub<W> {
    pub fn acquire_control(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
    ) -> Result<(), SessionError> {
        self.runtime(session)?;
        if self.leases.owner(session) == Some(credential.connection_id()) {
            return Ok(());
        }
        if let Err(error) = self
            .leases
            .acquire(session, credential, crate::unix_time_ms())
        {
            return Err(self.lease_refusal(session, error));
        }
        self.emit(
            session,
            SessionEventKind::ControlChanged {
                from: None,
                to: Some(self.client_ref(credential.connection_id())),
                reason: None,
                how: ControlHow::Acquire,
            },
        )
    }

    pub fn release_control(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
    ) -> Result<(), SessionError> {
        if let Err(error) = self.leases.release(session, credential) {
            return Err(self.lease_refusal(session, error));
        }
        self.emit(
            session,
            SessionEventKind::ControlChanged {
                from: Some(self.client_ref(credential.connection_id())),
                to: None,
                reason: None,
                how: ControlHow::Release,
            },
        )
    }

    /// Force session control to a client
    ///
    ///   reason: trimmed client text sent to every subscriber, or None
    pub fn force_control(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
        reason: Option<String>,
    ) -> Result<(), SessionError> {
        self.runtime(session)?;
        let new_owner = credential.connection_id();
        let old_owner = self.leases.owner(session);
        if old_owner == Some(new_owner) {
            return Ok(());
        }
        self.leases
            .force(session, credential, crate::unix_time_ms());
        // Let in-flight command of old owner finish, flash too
        if let Some(old_owner) = old_owner {
            self.cancel_queued(session, old_owner)?;
            self.runtime_mut(session)?.observers.insert(old_owner);
        }
        self.emit(
            session,
            SessionEventKind::ControlChanged {
                from: old_owner.map(|owner| self.client_ref(owner)),
                to: Some(self.client_ref(new_owner)),
                reason,
                how: ControlHow::Force,
            },
        )
    }

    /// Add session observer
    ///
    ///   return: true only when added (false for controller or existing)
    pub(crate) fn observe(
        &mut self,
        session: SessionId,
        connection: ConnectionId,
    ) -> Result<bool, SessionError> {
        let controls = self.leases.owner(session) == Some(connection);
        let runtime = self.runtime_mut(session)?;
        Ok(!controls && runtime.observers.insert(connection))
    }

    /// Remove session observer (no-op if either is gone)
    pub(crate) fn unobserve(&mut self, session: SessionId, connection: ConnectionId) {
        if let Some(runtime) = self.sessions.get_mut(&session) {
            runtime.observers.remove(&connection);
        }
    }

    /// Drop a connection (closed mark stays until the caller ends it)
    pub fn disconnect(&mut self, connection: ConnectionId) -> Result<Vec<SessionId>, SessionError> {
        // Mark first so a job still running gains nothing after this
        self.closed.insert(connection);
        // Take client ref first (events below still name connection)
        let gone = self.client_ref(connection);
        self.labels.remove(&connection);
        self.gdb_clients.remove(&connection);
        self.read_positions.remove(&connection);
        self.trim();
        let mut rtt_lines = Vec::new();
        for (session, runtime) in &mut self.sessions {
            runtime.observers.remove(&connection);
            for channel in runtime.rtt.channels_of(connection) {
                let lines = rtt_unsubscribed(&mut runtime.rtt, connection, channel);
                let subscriptions = runtime.rtt.subscriptions();
                rtt_lines.extend(
                    lines
                        .into_iter()
                        .map(|line| (*session, line, subscriptions)),
                );
            }
        }
        for (session, line, subscriptions) in rtt_lines {
            self.rtt_log_counted(session, &line, subscriptions);
        }
        let mut released = self.leases.release_connection(connection);
        released.sort();
        // Emit events for every session (first failure returned after loop)
        let mut failed = None;
        for session in &released {
            if let Err(error) = self.release_on_disconnect(*session, connection, &gone) {
                failed.get_or_insert(error);
            }
        }
        // Stop one-shot flash, other commands finish (no control event)
        // Session forced to an owner: finishes like a holder command
        for session in self.leases.one_shots_of(connection) {
            if self.leases.owner(session).is_some() {
                continue;
            }
            if let Err(error) = self.cancel_in_flight_of(session, connection) {
                failed.get_or_insert(error);
            }
        }
        match failed {
            Some(error) => Err(error),
            None => Ok(released),
        }
    }

    /// End the closed mark (the connection has no job left)
    pub fn connection_done(&mut self, connection: ConnectionId) {
        self.closed.remove(&connection);
    }

    // Cancel and announce queued operations of owner
    fn cancel_queued(
        &mut self,
        session: SessionId,
        owner: ConnectionId,
    ) -> Result<(), SessionError> {
        // A record has no claim and its queue went at the loss
        if self.is_record(session) {
            return Ok(());
        }
        for operation in self.coordinator.cancel_queued_by(session, owner)? {
            self.emit(
                session,
                SessionEventKind::OperationCancelled {
                    operation_id: operation.operation_id,
                    kind: operation.kind,
                    origin: operation.origin,
                    duration_ms: None,
                    stop: None,
                },
            )?;
        }
        Ok(())
    }

    // Release session of departed connection
    // Cancel queue, stop flash at safe point, emit control and recovery
    fn release_on_disconnect(
        &mut self,
        session: SessionId,
        connection: ConnectionId,
        gone: &ClientRef,
    ) -> Result<(), SessionError> {
        self.cancel_queued(session, connection)?;
        self.cancel_in_flight_of(session, connection)?;
        self.emit(
            session,
            SessionEventKind::ControlChanged {
                from: Some(gone.clone()),
                to: None,
                reason: None,
                how: ControlHow::Disconnect,
            },
        )?;
        self.emit(
            session,
            SessionEventKind::Recovery {
                cause: HubLoss::ClientDisconnected,
            },
        )
    }

    /// Set connection label (cut to max client label bytes)
    ///
    /// Kept until replaced or disconnected
    pub fn set_label(&mut self, connection: ConnectionId, client_id: &str) {
        let label = &client_id[..client_id.floor_char_boundary(MAX_CLIENT_LABEL_BYTES)];
        self.labels.insert(connection, label.to_owned());
    }

    /// Connection as events name it now
    pub fn client_ref(&self, connection: ConnectionId) -> ClientRef {
        let kind = if self.gdb_clients.contains(&connection) {
            OwnerKind::Gdb
        } else {
            OwnerKind::Rpc
        };
        ClientRef {
            connection_id: connection.value(),
            client_id: self.labels.get(&connection).cloned(),
            kind,
        }
    }

    /// `connection` holds control of `session` (lease or one-shot)
    pub(crate) fn holds_control(&self, session: SessionId, connection: ConnectionId) -> bool {
        self.leases
            .hold(session)
            .is_some_and(|hold| hold.connection == connection)
    }

    fn control_holder(&self, session: SessionId) -> Option<ControlHolder> {
        self.leases.hold(session).map(|hold| self.holder_ref(hold))
    }

    fn holder_ref(&self, hold: Hold) -> ControlHolder {
        ControlHolder {
            owner: self.client_ref(hold.connection),
            since_ms: hold.since_ms,
            one_shot: hold.one_shot,
        }
    }

    /// Lease error as -32011 answer naming current holder
    pub(super) fn lease_refusal(&self, session: SessionId, error: LeaseError) -> SessionError {
        SessionError::Lease {
            error,
            holder: self.control_holder(session),
        }
    }

    /// Refuse command held by another client (-32011 naming holder)
    ///
    /// Records refused event only for a live session
    /// Refusal returned either way
    pub(super) fn refuse_observer(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
        kind: Method,
        hold: Hold,
    ) -> SessionError {
        let holder = self.holder_ref(hold);
        if let Ok(runtime) = self.runtime(session) {
            let generation = runtime.generation;
            let origin = Some(self.client_ref(credential.connection_id()));
            self.record(
                session,
                generation,
                SessionEventKind::OperationRefused {
                    kind,
                    origin,
                    holder: Some(holder.clone()),
                },
            );
        }
        SessionError::ObserverMutation(holder)
    }

    /// Open session GDB endpoint and return its id
    ///
    /// Called in the attach hold and when a rebuild reattaches
    ///   `port_fallback`: not on the fixed probe port
    pub(crate) fn open_gdb_door(
        &mut self,
        session: SessionId,
        address: SocketAddr,
        port_fallback: bool,
    ) -> u64 {
        let id = self.next_gdb_endpoint;
        self.next_gdb_endpoint += 1;
        // A door that opens clears the withheld one
        self.gdb_withheld.remove(&session);
        self.gdb_endpoints.insert(
            session,
            GdbEndpoint {
                id,
                address,
                label: None,
                port_fallback,
            },
        );
        id
    }

    /// Record session door as withheld (no endpoint open)
    pub(crate) fn withhold_gdb_door(&mut self, session: SessionId, withheld: GdbDoorWithheld) {
        self.gdb_withheld.insert(session, withheld);
    }

    /// Session withheld door (None when none or the session is unknown)
    pub(crate) fn gdb_door_withheld(&self, session: SessionId) -> Option<GdbDoorWithheld> {
        self.gdb_withheld.get(&session).cloned()
    }

    /// Keep serial verdict of the claim (a rebuild binds by it)
    ///
    /// Unknown session keeps nothing
    pub(crate) fn keep_probe_serial(&mut self, session: SessionId, serial: ProbeSerial) {
        if let Ok(runtime) = self.runtime_mut(session) {
            runtime.probe_serial = serial;
        }
    }

    /// Session GDB endpoint address (None while none)
    ///
    ///   label: replaces endpoint label as sent (cut when GDB enters)
    pub(crate) fn gdb_door(
        &mut self,
        session: SessionId,
        label: Option<&str>,
    ) -> Result<Option<SocketAddr>, SessionError> {
        self.runtime(session)?;
        let Some(door) = self.gdb_endpoints.get_mut(&session) else {
            return Ok(None);
        };
        if let Some(label) = label {
            door.label = Some(label.to_owned());
        }
        Ok(Some(door.address))
    }

    /// Session GDB endpoint, if any
    pub(crate) fn gdb_endpoint(&self, session: SessionId) -> Option<GdbEndpoint> {
        self.gdb_endpoints.get(&session).cloned()
    }

    /// Acquire session control for a GDB connection
    ///
    /// Free session: connection marked GDB, takes endpoint label
    /// Held session: names holder, nothing changes
    /// Closed endpoint: refused as lease error
    pub(crate) fn enter_for_gdb(
        &mut self,
        session: SessionId,
        door: u64,
        credential: &ConnectionCredential,
    ) -> Result<GdbEntry, SessionError> {
        if self
            .gdb_endpoints
            .get(&session)
            .is_none_or(|open| open.id != door)
        {
            return Err(SessionError::Lease {
                error: LeaseError::Unowned,
                holder: None,
            });
        }
        if let Some(holder) = self.control_holder(session) {
            return Ok(GdbEntry::Held(holder));
        }
        let client = credential.connection_id();
        let label = self
            .gdb_endpoints
            .get_mut(&session)
            .and_then(|open| open.label.take());
        if let Some(label) = &label {
            self.set_label(client, label);
        }
        self.gdb_clients.insert(client);
        let acquired = self.acquire_control(session, credential);
        // Undo failed entry (label waits for next GDB)
        if acquired.is_err() {
            self.gdb_clients.remove(&client);
            self.labels.remove(&client);
            if let Some(open) = self.gdb_endpoints.get_mut(&session) {
                open.label = label;
            }
        }
        acquired.map(|()| GdbEntry::Entered)
    }

    /// Connection holds session control now
    pub(crate) fn controls(&self, session: SessionId, connection: ConnectionId) -> bool {
        self.leases.owner(session) == Some(connection)
    }

    /// Close GDB endpoint if still open (listener ended)
    ///
    /// So gdb.info no longer answers it
    pub(crate) fn close_gdb_endpoint(&mut self, session: SessionId, endpoint: u64) {
        if self
            .gdb_endpoints
            .get(&session)
            .is_some_and(|open| open.id == endpoint)
        {
            self.gdb_endpoints.remove(&session);
        }
    }
}

impl<W: SessionWorker> SessionHub<W> {
    /// Open door asked on a system port for a withheld one
    ///
    ///   return: endpoint id, None when no longer withheld
    pub(crate) fn open_withheld_gdb_door(
        &mut self,
        session: SessionId,
        address: SocketAddr,
    ) -> Option<u64> {
        if !self.gdb_withheld.contains_key(&session) {
            return None;
        }
        let id = self.open_gdb_door(session, address, true);
        if self.emit_state_change(session).is_err() {
            // Close endpoint nobody serves
            self.close_gdb_endpoint(session, id);
            return None;
        }
        Some(id)
    }

    /// Subscribe connection to RTT up channel (recorded before any attach)
    ///
    /// Attach answer then goes to [`Self::rtt_attached`]
    pub(crate) fn rtt_subscribe(
        &mut self,
        session: SessionId,
        connection: ConnectionId,
        channel: u32,
        scan: RttScan,
    ) -> Result<RttSubscribe, SessionError> {
        self.refuse_closed(connection)?;
        let runtime = self.runtime_mut(session)?;
        runtime.refuse_detached()?;
        let known = runtime.rtt.is_subscriber(channel, connection);
        let generation = runtime.generation;
        let subscribed = runtime
            .rtt
            .subscribe(generation, connection, channel, scan)?;
        // A subscribe on a halted core starts a run, its channel may
        // hold a backlog no run read (else one empty drain)
        if matches!(subscribed, RttSubscribe::Ready(_))
            && matches!(runtime.execution, CoreExecution::Halted { .. })
        {
            runtime.rtt.start_run();
        }
        let subscriptions = runtime.rtt.subscriptions();
        if !known && matches!(subscribed, RttSubscribe::Ready(_)) {
            self.rtt_log_counted(
                session,
                &subscribed_line(connection, channel),
                subscriptions,
            );
        }
        Ok(subscribed)
    }

    /// Apply first attach of a subscription
    ///
    /// Refusal, missing channel or rebuild under it removes subscription
    pub(crate) fn rtt_attached(
        &mut self,
        session: SessionId,
        connection: ConnectionId,
        channel: u32,
        generation: u64,
        result: RttRunAnswer,
    ) -> Result<RttSubscribed, SessionError> {
        let runtime = self.runtime_mut(session)?;
        // Lost attach keeps its worker error (rebuild ran under it)
        if runtime.generation != generation {
            runtime.rtt.abandon(connection, channel);
            return Err(result
                .err()
                .map_or(SessionError::StaleGeneration, Into::into));
        }
        let subscribed = runtime
            .rtt
            .attached_for(generation, connection, channel, result)?;
        // A halted core keeps its backlog until a drain run reads it
        if matches!(runtime.execution, CoreExecution::Halted { .. }) {
            runtime.rtt.start_run();
        }
        let subscriptions = runtime.rtt.subscriptions();
        if runtime.rtt.is_subscriber(channel, connection) {
            self.rtt_log_counted(
                session,
                &subscribed_line(connection, channel),
                subscriptions,
            );
        }
        Ok(subscribed)
    }

    /// Next attach a subscribe run leader sends, waits for or answers
    ///
    /// Refused on a session ended, a rebuild since the first try
    /// Also refused once the leader left (no attaching entry)
    /// Scan steps stop at the scan budget from the first ask of the run
    pub(crate) fn rtt_next_attach(
        &mut self,
        session: SessionId,
        first: Option<u64>,
        connection: ConnectionId,
        channel: u32,
        now: Instant,
    ) -> Result<RttTry, SessionError> {
        let runtime = self.runtime_mut(session)?;
        runtime.refuse_detached()?;
        if first.is_some_and(|first| first != runtime.generation) {
            return Err(SessionError::StaleGeneration);
        }
        if !runtime.rtt.is_attaching(channel, connection) {
            return Err(SessionError::RttNotSubscribed);
        }
        let generation = runtime.generation;
        let regions = ram_regions(runtime.facts.as_ref());
        let clock = runtime
            .facts
            .as_ref()
            .map_or(TransferClock::NONE, SessionFacts::transfer_clock);
        let budget = HubBounds::rtt_scan_budget_at(clock.speed_khz, clock.scan_bytes);
        let edge = runtime.rtt.scan_edge(generation, now, budget);
        // Before budget edge, yield to a command holding or awaiting slot
        let before_edge = now < edge;
        let yields = first.is_some()
            && before_edge
            && (runtime.slot.holds_command() || runtime.commands_waiting > 0);
        let pass = runtime.rtt.pass_for(generation);
        let cut = runtime.rtt.scan_cut(now, regions, edge);
        // A new run sends its first try at once (inside the call bound)
        let mut next = if first.is_none() {
            runtime.rtt.first_attach(now, regions, Some(edge))
        } else {
            runtime.rtt.next_attach(now, regions, Some(edge))
        };
        if yields && matches!(next, RttNextAttach::Send(_)) {
            next = RttNextAttach::Wait(now + STATUS_WAIT_POLL);
        }
        // Past the edge the final attach waits out the slot command
        // and goes before any later one
        let by = now + runtime.worker.deadlines().longest_exchange();
        runtime
            .rtt
            .set_final_turn(!before_edge && matches!(next, RttNextAttach::Send(_)), by);
        if let RttNextAttach::Send(scan) = &next {
            runtime.rtt.attach_sent(*scan, now, regions);
        }
        if let Some(line) = cut {
            self.rtt_log(session, &line);
        }
        Ok(RttTry {
            next,
            pass,
            generation,
            before_edge,
        })
    }

    /// Take back a step whose command never started (slot taken first)
    pub(crate) fn rtt_step_unsent(&mut self, session: SessionId, scan: RttScan, pass: u64) {
        if let Some(runtime) = self.sessions.get_mut(&session) {
            runtime.rtt.step_unsent(scan, pass);
        }
    }

    /// Slot holds or is held for a subscribe attach (a command waits)
    pub(crate) fn rtt_step_in_flight(&self, session: SessionId, now: Instant) -> bool {
        self.sessions.get(&session).is_some_and(|runtime| {
            runtime.rtt.final_turn(now)
                || runtime
                    .slot
                    .command()
                    .is_some_and(|operation| operation.kind == Method::RttSubscribe)
        })
    }

    /// Observer read wait of the session worker (None before one)
    pub(crate) fn session_read_deadline(&self, session: SessionId) -> Option<Duration> {
        self.sessions
            .get(&session)
            .map(|runtime| SupervisorWorkerFactory::read_deadline_of(&runtime.worker.deadlines()))
    }

    /// Final subscribe attach waits for the slot, lease or not
    ///
    /// Up to one longest exchange from the turn start, then refused
    pub(crate) fn rtt_final_turn(&self, session: SessionId, kind: Method, now: Instant) -> bool {
        kind == Method::RttSubscribe
            && self
                .sessions
                .get(&session)
                .is_some_and(|runtime| runtime.rtt.final_turn(now))
    }

    /// Apply an attach answer of a subscribe run (again or its answer)
    ///
    /// An exact miss inside the exact wait tries again after the interval
    pub(crate) fn rtt_attach_answered(
        &mut self,
        session: SessionId,
        scan: RttScan,
        pass: u64,
        attached: RttAttachResult,
        now: Instant,
    ) -> RttAnswered {
        let Some(runtime) = self.sessions.get_mut(&session) else {
            return RttAnswered::Answer(attached.map(|(channels, _)| channels));
        };
        let regions = ram_regions(runtime.facts.as_ref());
        runtime
            .rtt
            .attach_answered(scan, pass, attached, regions, now)
    }

    /// Hold the ELF RTT block a flash command left (none clears)
    pub(crate) fn rtt_flashed(
        &mut self,
        session: SessionId,
        flashed: FlashedBlock,
    ) -> Result<(), SessionError> {
        let rtt = &mut self.runtime_mut(session)?.rtt;
        rtt.flashed(flashed.0);
        rtt.flash_header(flashed.1);
        Ok(())
    }

    /// A verify ran the flash algorithm (or failed, so it may have)
    ///
    /// Target RAM may be overwritten, so the RTT handle ends and the run
    /// state clears, as at the start of a reset
    pub(crate) fn verify_ran(&mut self, session: SessionId) -> Result<(), SessionError> {
        let runtime = self.runtime_mut(session)?;
        runtime.rtt.verify_ran();
        runtime.rtt.core_ran();
        runtime.not_run_since_reset = false;
        if let Some(console) = runtime.semihosting.as_mut() {
            console.exit = None;
        }
        Ok(())
    }

    /// Drop a subscription whose attach never ran (no-op if gone)
    pub(crate) fn rtt_abandon(
        &mut self,
        session: SessionId,
        connection: ConnectionId,
        channel: u32,
    ) {
        if let Some(runtime) = self.sessions.get_mut(&session) {
            runtime.rtt.abandon(connection, channel);
        }
    }

    /// End subscription (not subscribed is a no-op)
    pub(crate) fn rtt_unsubscribe(
        &mut self,
        session: SessionId,
        connection: ConnectionId,
        channel: u32,
    ) -> Result<(), SessionError> {
        let runtime = self.runtime_mut(session)?;
        let lines = rtt_unsubscribed(&mut runtime.rtt, connection, channel);
        let subscriptions = runtime.rtt.subscriptions();
        for line in lines {
            self.rtt_log_counted(session, &line, subscriptions);
        }
        Ok(())
    }

    /// Ring a subscriber reads, session epoch and whether a handle exists
    pub(crate) fn rtt_feed(
        &self,
        session: SessionId,
        connection: ConnectionId,
        channel: u32,
    ) -> Result<(Arc<RttFeed>, u64, bool), SessionError> {
        let runtime = self.runtime(session)?;
        runtime.refuse_detached()?;
        if !runtime.rtt.is_subscriber(channel, connection) {
            return Err(SessionError::RttNotSubscribed);
        }
        let feed = runtime
            .rtt
            .feed(channel)
            .ok_or(SessionError::RttNotSubscribed)?;
        Ok((
            feed,
            runtime.rtt.epoch(),
            runtime.rtt.attached(runtime.generation),
        ))
    }

    /// Event of the halt whose RTT text was all read (None until then)
    pub(crate) fn rtt_read_halt(&self, session: SessionId) -> Option<u64> {
        self.runtime(session).ok()?.rtt.read_halt()
    }

    /// Any client subscribes to an RTT channel of session
    #[cfg(test)]
    pub(crate) fn rtt_subscribed(&self, session: SessionId) -> bool {
        self.runtime(session)
            .is_ok_and(|runtime| runtime.rtt.subscribed())
    }

    /// End RTT feeds of a detached session (wakes waiting reads)
    pub(crate) fn rtt_end_if_detached(&mut self, session: SessionId) {
        if let Ok(runtime) = self.runtime(session)
            && runtime.phase.state() == SessionState::Detached
        {
            runtime.end_feeds();
        }
    }

    /// Whether session was attached with semihosting
    pub(crate) fn semihosting_on(&self, session: SessionId) -> bool {
        self.runtime(session)
            .is_ok_and(|runtime| runtime.semihosting.is_some())
    }

    /// Semihosting feed, refused call count and last exit
    ///
    ///   return: None when the session was attached without the option
    pub(crate) fn semihosting_feed(
        &self,
        session: SessionId,
    ) -> Result<Option<ConsoleView>, SessionError> {
        let runtime = self.runtime(session)?;
        runtime.refuse_detached()?;
        Ok(runtime
            .semihosting
            .as_ref()
            .map(|console| (console.feed.clone(), console.unsupported, console.exit)))
    }

    /// Add a status reply's console report (no console: dropped)
    pub(crate) fn push_semihosting(&mut self, session: SessionId, report: &SemihostingReport) {
        let Some(console) = self
            .runtime_mut(session)
            .ok()
            .and_then(|runtime| runtime.semihosting.as_mut())
        else {
            return;
        };
        for piece in &report.pieces {
            console.feed.push(stream_key(piece.stream), 0, &piece.bytes);
        }
        console.unsupported += u64::from(report.unsupported);
        if report.exit.is_some() {
            console.exit = report.exit;
        }
        console.repoll |= report.calls > 0;
    }

    /// Whether served calls ask for a poll at once (clears the mark)
    pub(crate) fn take_repoll(&mut self, session: SessionId) -> bool {
        self.runtime_mut(session)
            .ok()
            .and_then(|runtime| runtime.semihosting.as_mut())
            .is_some_and(|console| std::mem::take(&mut console.repoll))
    }

    // Session log line through sink (after last recorded event)
    pub(super) fn rtt_log(&mut self, session: SessionId, line: &RttLogLine) {
        let event_seq = self.last_event_seq();
        if let Some(sink) = &mut self.event_sink {
            sink.rtt_logged(session, event_seq, line);
        }
    }

    // Session log line, then its hub-rtt line (timing on)
    fn rtt_log_counted(&mut self, session: SessionId, line: &RttLogLine, subscribers: usize) {
        self.rtt_log(session, line);
        if opi_protocol::timing_enabled()
            && let Some(text) =
                subscriber_line(opi_protocol::timing_clock_ms(), session, line, subscribers)
        {
            crate::lifecycle::hub_log(&text);
        }
    }
}

fn subscribed_line(connection: ConnectionId, channel: u32) -> RttLogLine {
    RttLogLine::Subscribed {
        connection: connection.value(),
        channel,
    }
}

/// Timing line per RTT subscriber change (`OPI_HUB_TIMING=1`)
///
/// None for a line that is no subscriber change
pub(crate) fn subscriber_line(
    at_unix_ms: u128,
    session: SessionId,
    line: &RttLogLine,
    subscribers: usize,
) -> Option<String> {
    let (event, connection, channel) = match line {
        RttLogLine::Subscribed {
            connection,
            channel,
        } => ("subscribed", connection, channel),
        RttLogLine::Unsubscribed {
            connection,
            channel,
        } => ("unsubscribed", connection, channel),
        RttLogLine::Summary { .. }
        | RttLogLine::ScanCut { .. }
        | RttLogLine::HaltedNoBlock { .. } => return None,
    };
    Some(format!(
        "TIMING hub-rtt at_unix_ms={at_unix_ms} session={session} connection={connection} channel={channel} event={event} subscribers={subscribers}"
    ))
}

// Remove one subscription (its line, then summary if last)
fn rtt_unsubscribed(
    rtt: &mut RttSession,
    connection: ConnectionId,
    channel: u32,
) -> Vec<RttLogLine> {
    let (removed, summary) = rtt.unsubscribe(connection, channel);
    let unsubscribed = removed.then_some(RttLogLine::Unsubscribed {
        connection: connection.value(),
        channel,
    });
    unsubscribed.into_iter().chain(summary).collect()
}
