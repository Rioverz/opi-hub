//! Shared records (probes, discovery failures, client references)

use opi_protocol::{OwnerKind, ProbeKind, ProbeProtocol};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Available,
    PermissionDenied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRecord {
    pub selector: String,
    pub serial: Option<String>,
    pub firmware: Option<String>,
    pub capabilities: Vec<String>,
    pub connection_state: ConnectionState,
}

impl opi_protocol::NamedProbe for ProbeRecord {
    fn selector(&self) -> &str {
        &self.selector
    }

    fn serial(&self) -> Option<&str> {
        self.serial.as_deref()
    }
}

impl ProbeRecord {
    /// Kind this probe is listed and attached as (from its protocol)
    pub(crate) fn kind(&self) -> ProbeKind {
        match self.protocol() {
            Some(ProbeProtocol::CmsisDap) => ProbeKind::CmsisDap,
            Some(ProbeProtocol::Stlink) => ProbeKind::Stlink,
            Some(ProbeProtocol::Jlink) => ProbeKind::Jlink,
            Some(ProbeProtocol::Blackmagic) => ProbeKind::Blackmagic,
            Some(ProbeProtocol::Xds110) => ProbeKind::Xds110,
            Some(ProbeProtocol::Ftdi) => ProbeKind::Ftdi,
            Some(ProbeProtocol::Wlink) => ProbeKind::Wlink,
            Some(ProbeProtocol::Ch347) => ProbeKind::Ch347,
            Some(ProbeProtocol::TiIcdi) => ProbeKind::TiIcdi,
            None => ProbeKind::Other,
        }
    }

    /// Debug protocol of this probe (first capability word naming one)
    pub(crate) fn protocol(&self) -> Option<ProbeProtocol> {
        self.capabilities
            .iter()
            .find_map(|word| ProbeProtocol::from_capability(word))
    }
}

// What a busy probe means and what to do (attach, target.resolve)
const BUSY_ADVICE: &str = "it is open in another program, or this user has no access to it; \
                           close that program or check the device's access rights, then retry";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DiscoveryFailure {
    #[error("no matching probe")]
    NoDevice,
    #[error("probe permission or udev failure: {0}")]
    Permission(String),
    #[error("probe is busy: {0}: {advice}", advice = BUSY_ADVICE)]
    Busy(String),
    #[error("probe backend or driver failure: {0}")]
    Backend(String),
    #[error("selector matches multiple probes: {name}")]
    AmbiguousSelection {
        name: String,
        // Selectors of every matched probe
        candidates: Vec<String>,
    },
}

/// Client as an event names it
///
/// Connection holds lease authority, client label decides nothing
/// Kind says how the client reaches opi-hub
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRef {
    pub connection_id: u64,
    pub client_id: Option<String>,
    pub kind: OwnerKind,
}
