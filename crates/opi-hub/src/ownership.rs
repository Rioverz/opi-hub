use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use opi_protocol::Method;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::SessionId;

static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionId(u64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionCredential {
    connection_id: ConnectionId,
    secret: [u8; 32],
}

impl ConnectionCredential {
    pub fn issue() -> Self {
        let connection_id = ConnectionId(NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed));
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut hasher = Sha256::new();
        hasher.update(connection_id.0.to_le_bytes());
        hasher.update(nanos.to_le_bytes());
        hasher.update(std::process::id().to_le_bytes());
        Self {
            connection_id,
            secret: hasher.finalize().into(),
        }
    }

    /// Credential with a fixed id and zero secret (fuzz entry)
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn fixed(id: u64) -> Self {
        Self {
            connection_id: ConnectionId(id),
            secret: [0; 32],
        }
    }

    pub fn connection_id(&self) -> ConnectionId {
        self.connection_id
    }
}

impl ConnectionId {
    pub fn value(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LeaseError {
    #[error("session already has a controller")]
    AlreadyOwned,
    #[error("connection does not own this session")]
    NotOwner,
    #[error("session has no controller")]
    Unowned,
}

/// Session holder and hold start (Unix ms)
///
/// Lease holder, or writer holding a Free session for one command
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hold {
    pub connection: ConnectionId,
    pub since_ms: u64,
    /// One-shot command method (None for a lease)
    pub one_shot: Option<Method>,
}

/// Connection write access to a session
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAccess {
    /// Holds the lease
    Holder,
    /// Session unheld (write runs on a one-shot key)
    Free,
    /// Held by lease or one-shot (one-shot's own connection refused too)
    Refused(Hold),
}

impl WriteAccess {
    /// May write (as holder or on a one-shot key)
    pub fn may_write(self) -> bool {
        match self {
            Self::Holder | Self::Free => true,
            Self::Refused(_) => false,
        }
    }
}

#[derive(Debug, Default)]
pub struct LeaseTable {
    owners: HashMap<SessionId, Lease>,
    one_shots: HashMap<SessionId, OneShot>,
}

/// Session owner and lease start (Unix ms)
#[derive(Debug)]
struct Lease {
    credential: ConnectionCredential,
    since_ms: u64,
}

// Free session write (holds session for one command)
#[derive(Debug)]
struct OneShot {
    connection: ConnectionId,
    operation_id: u64,
    kind: Method,
    since_ms: u64,
}

impl LeaseTable {
    pub fn owner(&self, session: SessionId) -> Option<ConnectionId> {
        self.owners
            .get(&session)
            .map(|lease| lease.credential.connection_id())
    }

    /// Current holder (lease holder, else one-shot)
    pub fn hold(&self, session: SessionId) -> Option<Hold> {
        if let Some(lease) = self.owners.get(&session) {
            return Some(Hold {
                connection: lease.credential.connection_id(),
                since_ms: lease.since_ms,
                one_shot: None,
            });
        }
        self.one_shots.get(&session).map(|one_shot| Hold {
            connection: one_shot.connection,
            since_ms: one_shot.since_ms,
            one_shot: Some(one_shot.kind),
        })
    }

    pub fn write_access(
        &self,
        session: SessionId,
        credential: &ConnectionCredential,
    ) -> WriteAccess {
        if self.require(session, credential).is_ok() {
            return WriteAccess::Holder;
        }
        match self.hold(session) {
            Some(hold) => WriteAccess::Refused(hold),
            None => WriteAccess::Free,
        }
    }

    /// Hold Free session for one operation
    ///
    /// Held until end of one-shot names the same operation id
    pub fn begin_one_shot(
        &mut self,
        session: SessionId,
        connection: ConnectionId,
        operation_id: u64,
        kind: Method,
        since_ms: u64,
    ) {
        self.one_shots.insert(
            session,
            OneShot {
                connection,
                operation_id,
                kind,
                since_ms,
            },
        );
    }

    /// End one-shot of given operation id
    ///
    /// Other ids ignored (so a late end never clears a newer hold)
    pub fn end_one_shot(&mut self, session: SessionId, operation_id: u64) {
        if self
            .one_shots
            .get(&session)
            .is_some_and(|one_shot| one_shot.operation_id == operation_id)
        {
            self.one_shots.remove(&session);
        }
    }

    /// Sessions a connection holds by one-shot
    pub fn one_shots_of(&self, connection: ConnectionId) -> Vec<SessionId> {
        self.one_shots
            .iter()
            .filter_map(|(session, one_shot)| {
                (one_shot.connection == connection).then_some(*session)
            })
            .collect()
    }

    /// Take session lease
    ///
    /// Owner re-acquire keeps first take time
    /// One-shot held session refused as already owned
    pub fn acquire(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
        since_ms: u64,
    ) -> Result<(), LeaseError> {
        match self.owners.get(&session).map(|lease| &lease.credential) {
            None if self.one_shots.contains_key(&session) => Err(LeaseError::AlreadyOwned),
            None => {
                self.owners.insert(
                    session,
                    Lease {
                        credential: credential.clone(),
                        since_ms,
                    },
                );
                Ok(())
            }
            Some(owner) if owner == credential => Ok(()),
            Some(_) => Err(LeaseError::AlreadyOwned),
        }
    }

    pub fn require(
        &self,
        session: SessionId,
        credential: &ConnectionCredential,
    ) -> Result<(), LeaseError> {
        match self.owners.get(&session).map(|lease| &lease.credential) {
            Some(owner) if owner == credential => Ok(()),
            Some(_) => Err(LeaseError::NotOwner),
            None => Err(LeaseError::Unowned),
        }
    }

    pub fn force(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
        since_ms: u64,
    ) -> Option<ConnectionId> {
        let lease = Lease {
            credential: credential.clone(),
            since_ms,
        };
        self.owners
            .insert(session, lease)
            .map(|old| old.credential.connection_id())
    }

    pub fn release(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
    ) -> Result<(), LeaseError> {
        self.require(session, credential)?;
        self.owners.remove(&session);
        Ok(())
    }

    /// Drop lease and one-shot of a closed or lost session
    pub fn remove(&mut self, session: SessionId) {
        self.owners.remove(&session);
        self.one_shots.remove(&session);
    }

    pub fn release_connection(&mut self, connection: ConnectionId) -> Vec<SessionId> {
        let released: Vec<_> = self
            .owners
            .iter()
            .filter_map(|(session, lease)| {
                (lease.credential.connection_id() == connection).then_some(*session)
            })
            .collect();
        self.owners
            .retain(|_, lease| lease.credential.connection_id() != connection);
        released
    }
}

#[cfg(test)]
mod tests;
