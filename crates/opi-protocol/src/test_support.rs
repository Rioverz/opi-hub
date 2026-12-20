//! Probe listing builder for this crate and client tests

use crate::{ProbeConnectionState, ProbeIdentity, ProbeKind};

/// Listed probe varying only selector and serial
pub fn listed_probe(selector: &str, serial: Option<&str>) -> ProbeIdentity {
    ProbeIdentity {
        selector: selector.into(),
        serial: serial.map(Into::into),
        firmware_version: None,
        board_revision: None,
        capabilities: Vec::new(),
        kind: ProbeKind::CmsisDap,
        connection_state: ProbeConnectionState::Available.into(),
        target_voltage_mv: None,
    }
}
