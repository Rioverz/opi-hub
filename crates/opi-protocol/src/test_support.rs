//! Probe listing builder for this crate and client tests

use crate::{ProbeAccess, ProbeIdentity, ProbeKind};

/// Listed probe varying only selector and serial
pub fn listed_probe(selector: &str, serial: Option<&str>) -> ProbeIdentity {
    ProbeIdentity {
        selector: selector.into(),
        serial: serial.map(Into::into),
        firmware_version: None,
        capabilities: Vec::new(),
        kind: ProbeKind::CmsisDap,
        session_id: None,
        attaching: false,
        access: ProbeAccess::Allowed.into(),
    }
}
