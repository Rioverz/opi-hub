//! OS with no account check (every door connection refused)

use std::net::SocketAddr;

use super::{Holder, Peer, PeerAccounts, UnknownReason};

/// Module of an OS with no account check
#[derive(Debug)]
pub(crate) struct Unsupported;

impl PeerAccounts for Unsupported {
    fn peer(&self, _local: SocketAddr, _remote: SocketAddr) -> Peer {
        Peer::Unknown {
            reason: UnknownReason::Unsupported,
        }
    }

    // No listener account read on this OS
    fn listener(&self, _port: u16) -> Holder {
        Holder::Unknown(None)
    }

    fn own_account(&self) -> &'static str {
        super::UNNAMED_HUB_ACCOUNT
    }
}
