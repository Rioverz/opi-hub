//! Client probe facts (`probe.list` listing, `probe.vtref` reading)

use serde::{Deserialize, Serialize};

use crate::{Lenient, SessionId};

/// `probe.list` result
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeListResult {
    pub probes: Vec<ProbeIdentity>,
}

/// One listed probe (contract `ProbeIdentity`)
///
/// opi-hub writes every member (null where it has nothing)
/// Reader also takes frames without the optional ones (None or empty)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeIdentity {
    pub selector: String,
    pub serial: Option<String>,
    pub firmware_version: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub kind: ProbeKind,
    /// Session of this hub that holds the probe
    pub session_id: Option<SessionId>,
    /// Held for an attach or a target resolve with no session yet
    pub attaching: bool,
    pub access: Lenient<ProbeAccess>,
}

impl ProbeIdentity {
    /// Not held by this hub and not known to refuse this user
    ///
    /// Only the attach tells whether another program holds it
    pub fn is_free(&self) -> bool {
        let openable = match self.access {
            Lenient::Known(ProbeAccess::Allowed | ProbeAccess::NotChecked) => true,
            Lenient::Known(ProbeAccess::Denied) | Lenient::Unknown(_) => false,
        };
        self.session_id.is_none() && !self.attaching && openable
    }
}

/// Whether this user may open the probe, read without opening it
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeAccess {
    /// Device node rights passed (the attach still decides)
    Allowed,
    Denied,
    /// Host where probe-rs checks no rights (Windows, macOS)
    NotChecked,
}

impl ProbeAccess {
    pub const ALL: [ProbeAccess; 3] = [Self::Allowed, Self::Denied, Self::NotChecked];
}

/// A listed probe as a name match reads it
pub trait NamedProbe {
    fn selector(&self) -> &str;
    fn serial(&self) -> Option<&str>;
}

impl NamedProbe for ProbeIdentity {
    fn selector(&self) -> &str {
        &self.selector
    }

    fn serial(&self) -> Option<&str> {
        self.serial.as_deref()
    }
}

// So a borrowed listing picks without a clone
impl<T: NamedProbe + ?Sized> NamedProbe for &T {
    fn selector(&self) -> &str {
        (**self).selector()
    }

    fn serial(&self) -> Option<&str> {
        (**self).serial()
    }
}

/// Probes whose selector is the name, else whose serial is
pub fn probes_named<P: NamedProbe>(name: &str, probes: impl IntoIterator<Item = P>) -> Vec<P> {
    let (by_selector, others): (Vec<_>, Vec<_>) = probes
        .into_iter()
        .partition(|probe| probe.selector() == name);
    if by_selector.is_empty() {
        others
            .into_iter()
            .filter(|probe| probe.serial() == Some(name))
            .collect()
    } else {
        by_selector
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    CmsisDap,
    Stlink,
    Jlink,
    Blackmagic,
    Xds110,
    Ftdi,
    Wlink,
    Ch347,
    TiIcdi,
    /// Kind this contract version does not name
    ///
    /// A later version may name it, so a probe may move to a named kind
    /// Not a fixed identity
    Other,
    /// Unknown value (newer hub may send it, this hub never writes it)
    #[serde(untagged)]
    Unknown(String),
}

/// Debug protocol a worker names in a probe's capabilities
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeProtocol {
    CmsisDap,
    Stlink,
    Jlink,
    Blackmagic,
    Xds110,
    Ftdi,
    Wlink,
    Ch347,
    TiIcdi,
}

impl ProbeProtocol {
    /// Every protocol, read by `from_capability`
    pub const ALL: [ProbeProtocol; 9] = [
        ProbeProtocol::CmsisDap,
        ProbeProtocol::Stlink,
        ProbeProtocol::Jlink,
        ProbeProtocol::Blackmagic,
        ProbeProtocol::Xds110,
        ProbeProtocol::Ftdi,
        ProbeProtocol::Wlink,
        ProbeProtocol::Ch347,
        ProbeProtocol::TiIcdi,
    ];

    /// Capability word of this protocol
    pub fn capability(self) -> &'static str {
        match self {
            ProbeProtocol::CmsisDap => "cmsis-dap",
            ProbeProtocol::Stlink => "stlink",
            ProbeProtocol::Jlink => "jlink",
            ProbeProtocol::Blackmagic => "blackmagic",
            ProbeProtocol::Xds110 => "xds110",
            ProbeProtocol::Ftdi => "ftdi",
            ProbeProtocol::Wlink => "wlink",
            ProbeProtocol::Ch347 => "ch347",
            ProbeProtocol::TiIcdi => "ti-icdi",
        }
    }

    /// Protocol a capability word names (None for any other word)
    pub fn from_capability(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|protocol| protocol.capability() == word)
    }
}

/// `probe.vtref` and `probe.temperature` params (selector or serial)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeVtrefParams {
    pub probe: String,
}

/// `probe.vtref` result (target voltage, None when probe cannot measure)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeVtrefResult {
    pub target_voltage_mv: Option<u64>,
}

/// `probe.temperature` result (chip die, thousandths of a degree C)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeTemperatureResult {
    pub millicelsius: Option<i64>,
    pub peak_millicelsius: Option<i64>,
}
