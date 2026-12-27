use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;

use opi_protocol::Method;
pub use opi_protocol::SessionId;
use thiserror::Error;

use crate::{ClientRef, ConnectionId};

/// Session id source (OS random in production, counter in tests)
pub trait SessionIdSource: fmt::Debug + Send + Sync {
    fn next_id(&mut self) -> Result<SessionId, CoordinationError>;
}

#[derive(Debug, Default)]
pub struct RandomSessionIds;

impl SessionIdSource for RandomSessionIds {
    fn next_id(&mut self) -> Result<SessionId, CoordinationError> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| CoordinationError::SessionIdUnavailable)?;
        Ok(SessionId::from_be_bytes(bytes))
    }
}

/// Test ids (1, 2, 3 in creation order)
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
pub(crate) struct SequentialSessionIds {
    issued: u128,
}

#[cfg(any(test, feature = "test-support"))]
impl SessionIdSource for SequentialSessionIds {
    fn next_id(&mut self) -> Result<SessionId, CoordinationError> {
        self.issued += 1;
        Ok(SessionId::from_be_bytes(self.issued.to_be_bytes()))
    }
}

#[derive(Debug)]
struct ProbeSession {
    id: SessionId,
    queue: VecDeque<QueuedOperation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedOperation {
    pub operation_id: u64,
    pub owner: Option<ConnectionId>,
    /// Sender as events name it (None only when queued by probe)
    pub origin: Option<ClientRef>,
    pub kind: Method,
    pub destructive: bool,
    /// Read allowed without lease (command policy at queue time)
    pub lease_free_read: bool,
    /// Command summary for the issued event
    pub summary: Option<opi_protocol::OperationSummary>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoordinationError {
    #[error("probe already has an authoritative session")]
    AlreadyAttached,
    #[error("probe is held by a standalone operation")]
    Reserved,
    #[error("unknown probe")]
    UnknownProbe,
    #[error("reservation no longer holds its probe")]
    StaleReservation,
    #[error("probe reservation identifiers are exhausted")]
    ReservationsExhausted,
    #[error("the operating system random source gave no session id")]
    SessionIdUnavailable,
    #[error("the last session's worker on this probe is still stopping")]
    Releasing,
}

/// Stop a release hold still waits for
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleasePart {
    /// The closer's stop of the session's worker
    Stop,
    /// The rebuild try that was in flight at the close
    TryEnd,
}

// Probe of a closed session whose worker may still have it open
// Ends when every stop it waits for has returned
#[derive(Debug)]
struct ReleaseHold {
    session: SessionId,
    stop: bool,
    try_end: bool,
}

// Issued once per coordinator, never reused
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReservationId(u64);

/// Probe hold without a session
///
/// Issued only by the coordinator, consumed by release or install
/// Holder cannot end a later reservation of the same probe
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a reservation that is not released keeps its probe held"]
pub struct ProbeReservation {
    selector: String,
    id: ReservationId,
}

impl ProbeReservation {
    /// Reserved probe selector (canonical probe.list form)
    pub fn selector(&self) -> &str {
        &self.selector
    }

    #[cfg(test)]
    pub(crate) fn forged(selector: &str, id: u64) -> Self {
        Self {
            selector: selector.into(),
            id: ReservationId(id),
        }
    }
}

#[derive(Debug)]
pub struct ProbeCoordinator {
    ids: Box<dyn SessionIdSource>,
    probes: HashMap<String, ProbeSession>,
    // Probes held without session (e.g. identification), by reservation
    reserved: HashMap<String, ReservationId>,
    // Probes of closed sessions until their workers stopped
    releasing: HashMap<String, ReleaseHold>,
    last_reservation: u64,
}

impl Default for ProbeCoordinator {
    fn default() -> Self {
        Self::with_ids(Box::new(RandomSessionIds))
    }
}

impl ProbeCoordinator {
    pub fn with_ids(ids: Box<dyn SessionIdSource>) -> Self {
        Self {
            ids,
            probes: HashMap::new(),
            reserved: HashMap::new(),
            releasing: HashMap::new(),
            last_reservation: 0,
        }
    }

    /// Fail if probe has a session or reservation
    pub fn check_free(&self, probe_key: &str) -> Result<(), CoordinationError> {
        if self.probes.contains_key(probe_key) {
            Err(CoordinationError::AlreadyAttached)
        } else if self.reserved.contains_key(probe_key) {
            Err(CoordinationError::Reserved)
        } else if self.releasing.contains_key(probe_key) {
            Err(CoordinationError::Releasing)
        } else {
            Ok(())
        }
    }

    /// Hold free probe for one standalone operation
    ///
    /// No attach or reserve until reservation is released or installed
    pub fn reserve(&mut self, probe_key: &str) -> Result<ProbeReservation, CoordinationError> {
        self.check_free(probe_key)?;
        let id = self
            .last_reservation
            .checked_add(1)
            .ok_or(CoordinationError::ReservationsExhausted)?;
        self.last_reservation = id;
        self.reserved
            .insert(probe_key.to_owned(), ReservationId(id));
        Ok(ProbeReservation {
            selector: probe_key.to_owned(),
            id: ReservationId(id),
        })
    }

    /// Held probes, each with its session (None for a reservation)
    ///
    /// A release hold gives the session that is closing
    pub fn probe_holds(&self) -> BTreeMap<String, Option<SessionId>> {
        let sessions = self.probes.iter().map(|(key, held)| (key, Some(held.id)));
        let closing = self
            .releasing
            .iter()
            .map(|(key, hold)| (key, Some(hold.session)));
        let reserved = self.reserved.keys().map(|key| (key, None));
        sessions
            .chain(closing)
            .chain(reserved)
            .map(|(key, session)| (key.clone(), session))
            .collect()
    }

    /// Reservation still holds its probe
    pub fn holds(&self, reservation: &ProbeReservation) -> bool {
        self.reserved.get(&reservation.selector) == Some(&reservation.id)
    }

    /// End reservation (no change if it no longer holds its probe)
    pub fn release(&mut self, reservation: ProbeReservation) -> bool {
        let ProbeReservation { selector, id } = reservation;
        if self.reserved.get(&selector) != Some(&id) {
            return false;
        }
        self.reserved.remove(&selector);
        true
    }

    #[cfg(test)]
    pub(crate) fn reservations(&self) -> usize {
        self.reserved.len()
    }

    #[cfg(test)]
    pub(crate) fn attach(
        &mut self,
        probe_key: impl Into<String>,
    ) -> Result<SessionId, CoordinationError> {
        let probe_key = probe_key.into();
        self.check_free(&probe_key)?;
        let id = self.ids.next_id()?;
        self.insert_session(probe_key, id);
        Ok(id)
    }

    /// Turn reservation into session (probe never free in between)
    pub fn attach_reserved(
        &mut self,
        reservation: ProbeReservation,
    ) -> Result<SessionId, CoordinationError> {
        if !self.holds(&reservation) {
            return Err(CoordinationError::StaleReservation);
        }
        // Draw id before any change (failed draw frees probe)
        let id = match self.ids.next_id() {
            Ok(id) => id,
            Err(error) => {
                self.release(reservation);
                return Err(error);
            }
        };
        self.reserved.remove(&reservation.selector);
        self.insert_session(reservation.selector, id);
        Ok(id)
    }

    fn insert_session(&mut self, probe_key: String, id: SessionId) {
        self.probes.insert(
            probe_key,
            ProbeSession {
                id,
                queue: VecDeque::new(),
            },
        );
    }

    /// End probe session and drop its queue
    pub fn remove_session(&mut self, probe_key: &str) -> Option<SessionId> {
        self.probes.remove(probe_key).map(|session| session.id)
    }

    /// Turn a session's claim into a release hold (probe never free)
    ///
    /// No change when the claim no longer names this session
    pub(crate) fn begin_release(&mut self, probe_key: &str, session: SessionId, try_end: bool) {
        if self.session_for_probe(probe_key) != Some(session) {
            return;
        }
        self.probes.remove(probe_key);
        let hold = ReleaseHold {
            session,
            stop: true,
            try_end,
        };
        self.releasing.insert(probe_key.to_owned(), hold);
    }

    /// One stop of a session's release hold returned
    ///
    ///   return: true when this ended the hold (probe free)
    pub(crate) fn end_release(&mut self, session: SessionId, part: ReleasePart) -> bool {
        let Some(probe_key) = self.release_of(session) else {
            return false;
        };
        let Some(hold) = self.releasing.get_mut(&probe_key) else {
            return false;
        };
        match part {
            ReleasePart::Stop => hold.stop = false,
            ReleasePart::TryEnd => hold.try_end = false,
        }
        if hold.stop || hold.try_end {
            return false;
        }
        self.releasing.remove(&probe_key);
        true
    }

    /// Probe a session's release hold keeps (None once it ended)
    pub(crate) fn release_of(&self, session: SessionId) -> Option<String> {
        self.releasing
            .iter()
            .find(|(_, hold)| hold.session == session)
            .map(|(probe_key, _)| probe_key.clone())
    }

    pub(crate) fn session_for_probe(&self, probe_key: &str) -> Option<SessionId> {
        self.probes.get(probe_key).map(|session| session.id)
    }

    #[cfg(test)]
    pub(crate) fn enqueue(
        &mut self,
        probe_key: &str,
        operation: Method,
    ) -> Result<(), CoordinationError> {
        let session = self
            .probes
            .get_mut(probe_key)
            .ok_or(CoordinationError::UnknownProbe)?;
        session.queue.push_back(QueuedOperation {
            operation_id: 0,
            owner: None,
            origin: None,
            kind: operation,
            destructive: false,
            lease_free_read: false,
            summary: None,
        });
        Ok(())
    }

    pub fn enqueue_owned(
        &mut self,
        session_id: SessionId,
        operation: QueuedOperation,
    ) -> Result<(), CoordinationError> {
        let session = self
            .probes
            .values_mut()
            .find(|session| session.id == session_id)
            .ok_or(CoordinationError::UnknownProbe)?;
        session.queue.push_back(operation);
        Ok(())
    }

    pub fn pop_owned(
        &mut self,
        session_id: SessionId,
    ) -> Result<Option<QueuedOperation>, CoordinationError> {
        Ok(self
            .probes
            .values_mut()
            .find(|session| session.id == session_id)
            .ok_or(CoordinationError::UnknownProbe)?
            .queue
            .pop_front())
    }

    /// Remove one unstarted queued operation
    ///
    ///   return: None when not queued (already popped or cancelled)
    pub fn withdraw_queued(
        &mut self,
        session_id: SessionId,
        operation_id: u64,
    ) -> Result<Option<QueuedOperation>, CoordinationError> {
        let session = self
            .probes
            .values_mut()
            .find(|session| session.id == session_id)
            .ok_or(CoordinationError::UnknownProbe)?;
        let position = session
            .queue
            .iter()
            .position(|operation| operation.operation_id == operation_id);
        Ok(position.and_then(|index| session.queue.remove(index)))
    }

    pub fn cancel_queued_by(
        &mut self,
        session_id: SessionId,
        owner: ConnectionId,
    ) -> Result<Vec<QueuedOperation>, CoordinationError> {
        let session = self
            .probes
            .values_mut()
            .find(|session| session.id == session_id)
            .ok_or(CoordinationError::UnknownProbe)?;
        let mut cancelled = Vec::new();
        session.queue.retain(|operation| {
            if operation.owner == Some(owner) {
                cancelled.push(operation.clone());
                false
            } else {
                true
            }
        });
        Ok(cancelled)
    }

    pub fn clear_queue(
        &mut self,
        session_id: SessionId,
    ) -> Result<Vec<QueuedOperation>, CoordinationError> {
        let session = self
            .probes
            .values_mut()
            .find(|session| session.id == session_id)
            .ok_or(CoordinationError::UnknownProbe)?;
        Ok(session.queue.drain(..).collect())
    }

    #[cfg(test)]
    pub(crate) fn sessions(&self) -> Vec<(String, SessionId)> {
        let mut sessions: Vec<_> = self
            .probes
            .iter()
            .map(|(probe, session)| (probe.clone(), session.id))
            .collect();
        sessions.sort_by_key(|(_, session)| *session);
        sessions
    }
}

#[cfg(test)]
mod tests;
