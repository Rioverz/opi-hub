//! Session events, read positions and delivery to subscribers

use opi_protocol::{ControlHow, OperationSummary};

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SessionEventKind {
    ControlChanged {
        from: Option<ClientRef>,
        to: Option<ClientRef>,
        /// Force reason (None on every other change)
        reason: Option<String>,
        how: ControlHow,
    },
    OperationIssued {
        operation_id: u64,
        kind: Method,
        origin: Option<ClientRef>,
        summary: Option<OperationSummary>,
    },
    OperationResult {
        operation_id: u64,
        kind: Method,
        origin: Option<ClientRef>,
        /// Worker refusal (None on success)
        ///
        /// Rendered to the event error by the rpc layer (caller mapping)
        /// Not serialized (in-memory log, worker error has no wire form)
        #[serde(skip)]
        refusal: Option<WorkerError>,
        /// hub-raised error after a finished command (rpc built it)
        #[serde(skip)]
        error: Option<Box<CodedError>>,
        /// Worker answer (None on refusal)
        summary: Option<OperationSummary>,
        /// Whole ms from issue
        duration_ms: Option<u64>,
    },
    OperationCancelled {
        operation_id: u64,
        kind: Method,
        origin: Option<ClientRef>,
        /// Whole ms from issue for safe-point cancel (None if no worker answer)
        duration_ms: Option<u64>,
        /// Why a command stopped at a stop point (None for a flash cancel)
        ///
        /// Not serialized (rendered to the event error as its reply data)
        #[serde(skip)]
        stop: Option<WorkerError>,
    },
    /// Command refused (caller lacks key, no operation id drawn)
    OperationRefused {
        kind: Method,
        origin: Option<ClientRef>,
        /// Key holder at refusal (rendered to event error as -32011)
        #[serde(skip)]
        holder: Option<ControlHolder>,
    },
    StateChanged {
        /// Session right after change (readable even after session closes)
        status: Box<SessionStatus>,
    },
    /// Mark-only status change, not counted as a halt
    ///
    /// Wire and session log same as [`Self::StateChanged`]
    FlashMarkChanged {
        status: Box<SessionStatus>,
    },
    Recovery {
        cause: HubLoss,
    },
    /// Flash forward report (client-visible stage, see long op module)
    FlashProgress {
        operation_id: u64,
        stage: opi_protocol::FlashProgressStage,
        bytes_done: u64,
        total_bytes: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEvent {
    pub session_id: SessionId,
    pub event_seq: u64,
    pub worker_generation: u64,
    /// Rebuilds plus resets opi-hub did not command, at store
    pub target_epoch: u64,
    pub kind: SessionEventKind,
    /// opi-hub wall clock at store in Unix ms (display only, seq orders)
    pub time_ms: u64,
}

/// Sink for recorded events and session ends (set once by rpc)
pub(crate) trait EventSink: Debug + Send {
    fn recorded(&mut self, event: &SessionEvent);
    fn closed(&mut self, session: SessionId);
    /// RTT line after the last recorded event seq
    fn rtt_logged(&mut self, session: SessionId, event_seq: u64, line: &RttLogLine);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    connection: ConnectionId,
    /// Subscribe id (newer one on same connection replaces it)
    id: u64,
    snapshot_delivered: bool,
}

/// Max events per poll (subscriber further behind polls again)
pub const MAX_EVENTS_PER_POLL: usize = 64;

pub use opi_protocol::{MAX_OVERFLOW_SESSIONS, OVERFLOW_LAG};

/// Read position of connection newest subscription
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ReadPosition {
    subscription: u64,
    read: u64,
    /// Set past overflow lag (then holds no events, counts losses only)
    overflow: Option<OverflowNotice>,
}

/// Subscription losses past overflow lag
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverflowNotice {
    /// Lost hub-wide event seq range (inclusive, first unread to last)
    pub first_lost: u64,
    pub last_lost: u64,
    /// Sessions in first-loss order (at most max overflow sessions)
    pub sessions: Vec<MissedInSession>,
    /// Losses in sessions beyond the listed ones
    pub other_sessions: Missed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissedInSession {
    pub session_id: SessionId,
    pub missed: Missed,
}

/// Missed halts (by stop reason) and recoveries
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Missed {
    pub halts: Vec<(StopReason, u64)>,
    pub recoveries: u64,
}

impl Missed {
    // Count halted state changes and recovery events
    fn count(&mut self, event: &SessionEvent) {
        match &event.kind {
            SessionEventKind::Recovery { .. } => self.recoveries += 1,
            SessionEventKind::StateChanged { status } => {
                if let SessionStatus {
                    state: SessionState::Connected,
                    execution: CoreExecution::Halted { stop_reason },
                    ..
                } = status.as_ref()
                {
                    match self
                        .halts
                        .iter_mut()
                        .find(|(reason, _)| reason == stop_reason)
                    {
                        Some((_, halts)) => *halts += 1,
                        None => self.halts.push((*stop_reason, 1)),
                    }
                }
            }
            SessionEventKind::ControlChanged { .. }
            | SessionEventKind::FlashMarkChanged { .. }
            | SessionEventKind::OperationIssued { .. }
            | SessionEventKind::OperationResult { .. }
            | SessionEventKind::OperationCancelled { .. }
            | SessionEventKind::OperationRefused { .. }
            | SessionEventKind::FlashProgress { .. } => {}
        }
    }
}

impl OverflowNotice {
    fn starting_after(read: u64) -> Self {
        Self {
            first_lost: read + 1,
            last_lost: read,
            sessions: Vec::new(),
            other_sessions: Missed::default(),
        }
    }

    fn count(&mut self, event: &SessionEvent) {
        self.last_lost = event.event_seq;
        let listed = self
            .sessions
            .iter()
            .position(|listed| listed.session_id == event.session_id);
        let missed = match listed {
            Some(index) => &mut self.sessions[index].missed,
            None if self.sessions.len() < MAX_OVERFLOW_SESSIONS => {
                self.sessions.push(MissedInSession {
                    session_id: event.session_id,
                    missed: Missed::default(),
                });
                &mut self.sessions.last_mut().expect("just pushed").missed
            }
            None => &mut self.other_sessions,
        };
        missed.count(event);
    }
}

/// Subscription read result
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    Events(Vec<SessionEvent>),
    /// Fell too far behind (notice ends subscription)
    Overflowed(OverflowNotice),
}

impl<W: SessionWorker> SessionHub<W> {
    /// Last recorded event seq (0 before any)
    pub fn last_event_seq(&self) -> u64 {
        self.next_event_seq.saturating_sub(1)
    }

    /// Skip one event seq and return it (next event leaves a gap)
    #[cfg(test)]
    pub(crate) fn skip_event_seq(&mut self) -> u64 {
        let skipped = self.next_event_seq;
        self.next_event_seq = skipped.saturating_add(1);
        skipped
    }

    #[cfg(test)]
    pub fn subscribe(
        &mut self,
        credential: &ConnectionCredential,
    ) -> (Vec<SessionSnapshot>, Subscription) {
        self.open_subscription(credential)
    }

    /// Subscribe unless the connection had closed
    pub(crate) fn subscribe_open(
        &mut self,
        credential: &ConnectionCredential,
    ) -> Result<(Vec<SessionSnapshot>, Subscription), SessionError> {
        self.refuse_closed(credential.connection_id())?;
        Ok(self.open_subscription(credential))
    }

    fn open_subscription(
        &mut self,
        credential: &ConnectionCredential,
    ) -> (Vec<SessionSnapshot>, Subscription) {
        let snapshots = self.snapshots();
        for snapshot in &snapshots {
            let session = snapshot.session_id;
            if let Some(runtime) = self.sessions.get_mut(&session) {
                runtime.observers.insert(credential.connection_id());
            }
        }
        let id = self.next_subscription;
        self.next_subscription += 1;
        self.read_positions.insert(
            credential.connection_id(),
            ReadPosition {
                subscription: id,
                read: self.last_event_seq(),
                overflow: None,
            },
        );
        self.trim();
        (
            snapshots,
            Subscription {
                connection: credential.connection_id(),
                id,
                snapshot_delivered: true,
            },
        )
    }

    /// Next unread events (at most [`MAX_EVENTS_PER_POLL`])
    ///
    /// Replaced subscription or gone connection reads nothing
    pub fn poll(
        &mut self,
        subscription: &mut Subscription,
    ) -> Result<Vec<SessionEvent>, SessionError> {
        if !subscription.snapshot_delivered {
            return Err(SessionError::SnapshotRequired);
        }
        let Some(position) = self
            .read_positions
            .get(&subscription.connection)
            .filter(|position| position.subscription == subscription.id)
        else {
            return Ok(Vec::new());
        };
        // Overflowed (events gone, notice taken by read)
        if position.overflow.is_some() {
            return Ok(Vec::new());
        }
        let mut expected = position.read + 1;
        let mut events = Vec::new();
        for event in &self.events {
            if events.len() == MAX_EVENTS_PER_POLL {
                break;
            }
            if event.event_seq < expected {
                continue;
            }
            // Stream stays gap-free (closed session events still delivered)
            if event.event_seq != expected {
                return Err(SessionError::EventSequence);
            }
            events.push(event.clone());
            expected += 1;
        }
        if let Some(position) = self.read_positions.get_mut(&subscription.connection) {
            position.read = expected - 1;
        }
        self.trim();
        Ok(events)
    }

    /// Next events, or overflow notice past overflow lag (ends subscription)
    pub fn read(&mut self, subscription: &mut Subscription) -> Result<Delivery, SessionError> {
        let overflowed = self
            .read_positions
            .get(&subscription.connection)
            .is_some_and(|position| {
                position.subscription == subscription.id && position.overflow.is_some()
            });
        if overflowed
            && let Some(position) = self.read_positions.remove(&subscription.connection)
            && let Some(notice) = position.overflow
        {
            return Ok(Delivery::Overflowed(notice));
        }
        self.poll(subscription).map(Delivery::Events)
    }

    pub(super) fn emit(
        &mut self,
        session: SessionId,
        kind: SessionEventKind,
    ) -> Result<(), SessionError> {
        let generation = self.runtime(session)?.generation;
        self.record(session, generation, kind);
        Ok(())
    }

    /// Record state change with current session status
    pub(super) fn emit_state_change(&mut self, session: SessionId) -> Result<(), SessionError> {
        let runtime = self.runtime(session)?;
        let generation = runtime.generation;
        let status = Box::new(self.snapshot_of(session, runtime).status());
        self.record(
            session,
            generation,
            SessionEventKind::StateChanged { status },
        );
        Ok(())
    }

    /// Record mark-only state change (no halt for overflow count)
    pub(super) fn emit_flash_mark_change(
        &mut self,
        session: SessionId,
    ) -> Result<(), SessionError> {
        let runtime = self.runtime(session)?;
        let generation = runtime.generation;
        let status = Box::new(self.snapshot_of(session, runtime).status());
        self.record(
            session,
            generation,
            SessionEventKind::FlashMarkChanged { status },
        );
        Ok(())
    }

    /// Store next event (caller passes live session, current generation)
    pub(super) fn record(&mut self, session: SessionId, generation: u64, kind: SessionEventKind) {
        // Target epoch is generation plus external session resets
        let resets = self
            .sessions
            .get(&session)
            .map_or(0, |runtime| runtime.external_resets);
        let target_epoch = generation.saturating_add(resets);
        let event = SessionEvent {
            session_id: session,
            event_seq: self.next_event_seq,
            worker_generation: generation,
            target_epoch,
            kind,
            time_ms: crate::unix_time_ms(),
        };
        if let Some(sink) = &mut self.event_sink {
            sink.recorded(&event);
        }
        self.next_event_seq += 1;
        self.events.push(event);
        self.mark_overflows();
        self.trim();
    }

    /// Count newest event into overflows, mark positions past overflow lag
    fn mark_overflows(&mut self) {
        let last = self.last_event_seq();
        let Some(newest) = self.events.last() else {
            return;
        };
        for position in self.read_positions.values_mut() {
            match &mut position.overflow {
                Some(notice) => notice.count(newest),
                None if last - position.read > OVERFLOW_LAG => {
                    let mut notice = OverflowNotice::starting_after(position.read);
                    for event in self
                        .events
                        .iter()
                        .filter(|event| event.event_seq > position.read)
                    {
                        notice.count(event);
                    }
                    position.overflow = Some(notice);
                }
                None => {}
            }
        }
    }

    /// Drop events all subscribers have read (all when none subscribed)
    ///
    /// New subscription starts after last event, overflowed one holds none
    pub(super) fn trim(&mut self) {
        let read = self
            .read_positions
            .values()
            .filter(|position| position.overflow.is_none())
            .map(|position| position.read)
            .min()
            .unwrap_or(u64::MAX);
        let done = self.events.partition_point(|event| event.event_seq <= read);
        self.events.drain(..done);
    }
}
