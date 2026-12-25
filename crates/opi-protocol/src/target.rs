//! Target catalog, provenance, attach params and identity

use serde::{Deserialize, Deserializer, Serialize};

use crate::Lenient;

/// `target.list` and `target.search` result
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetListResult {
    pub targets: Vec<TargetCatalogEntry>,
}

/// One offline catalog target
///
/// Candidate known before probe attach (never observed or resolved)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetCatalogEntry {
    pub target: String,
    pub family: String,
    pub provenance: TargetProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetProvenance {
    Builtin,
    User,
    OpiCorrection,
    /// Unknown value (newer opi-hub may send it, this hub never writes it)
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetTransport {
    Swd,
    Jtag,
    /// Compact JTAG (IEEE 1149.7), entered with the long activation sequence
    Cjtag,
    /// Compact JTAG entered with the short activation sequence
    CjtagShort,
}

impl TargetTransport {
    /// Wire name (`swd`, `jtag`, `cjtag`, `cjtag_short`) as serde writes it
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Swd => "swd",
            Self::Jtag => "jtag",
            Self::Cjtag => "cjtag",
            Self::CjtagShort => "cjtag_short",
        }
    }

    /// Whether a session that used `used` answers a request for `self`
    ///
    /// An asked `jtag` may come up over either cJTAG form (probe-rs moves a
    /// JTAG scan to cJTAG on its own), and the two cJTAG forms answer each
    /// other. Every other pair must match
    pub fn accepts_used(self, used: Self) -> bool {
        self == used
            || matches!(
                (self, used),
                (
                    Self::Jtag | Self::Cjtag | Self::CjtagShort,
                    Self::Cjtag | Self::CjtagShort
                )
            )
    }
}

/// `target.search` params
///
/// Blank query matches every catalog target
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetSearchParams {
    pub query: String,
}

/// `target.resolve` params
///
/// Absent or null transport leaves the wire protocol to probe-rs
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetResolveParams {
    pub probe: String,
    #[serde(default)]
    pub transport: Option<TargetTransport>,
}

/// `session.attach` params
///
/// Absent or null target attaches the one target observed on probe
/// Named target must be one of the observed candidates
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionAttachParams {
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub probe: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub transport: Option<TargetTransport>,
    /// Attach as session controller (true, default when absent)
    ///
    /// False attaches Free session, or joins probe session, as observer
    /// Written only when false (so default attach suits older hubs)
    #[serde(default = "holds", skip_serializing_if = "is_holding")]
    pub hold: bool,
    /// Absent means hot attach (as `OpenOCD` and `probe-rs` attach)
    #[serde(default)]
    pub under_reset: bool,
    /// Probe clock in kHz (absent keeps the probe driver default)
    #[serde(
        default,
        deserialize_with = "requested_speed",
        skip_serializing_if = "Option::is_none"
    )]
    pub speed_khz: Option<u32>,
    /// Serve semihosting console calls (absent is off, written only when on)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub semihosting: bool,
}

/// Largest kHz whose Hz value fits the 32-bit CMSIS-DAP clock field
pub(crate) const MAX_SPEED_KHZ: u32 = u32::MAX / 1_000;

// Present speed is 1 to MAX_SPEED_KHZ (null refused, absent is None)
fn requested_speed<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u32>, D::Error> {
    let speed = u32::deserialize(deserializer)?;
    if speed == 0 || speed > MAX_SPEED_KHZ {
        return Err(serde::de::Error::custom(format!(
            "speed_khz must be 1 to {MAX_SPEED_KHZ}, got {speed}"
        )));
    }
    Ok(Some(speed))
}

fn holds() -> bool {
    true
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
fn is_holding(hold: &bool) -> bool {
    *hold
}

/// Resolved, selected or session target
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetIdentity {
    pub probe_rs_target: String,
    pub transport: Lenient<TargetTransport>,
    pub provenance: TargetProvenance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_confidence: Option<IdentityConfidence>,
    /// Present only when target identity not verified, or chip core differs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_warning: Option<IdentityWarning>,
}

impl TargetIdentity {
    /// Erase token's `identity_unverified`: nothing verified the identity
    pub fn identity_unverified(&self) -> bool {
        matches!(
            self.identity_warning,
            Some(IdentityWarning::IdentityUnverified)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityConfidence {
    Explicit,
    Resolved,
    /// Unknown value (newer hub may send it, this hub never writes it)
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityWarning {
    /// Target from a user target file: nothing checks it is the chip
    IdentityUnverified,
    /// Named target has another kind of core than the chip
    CoreMismatch,
    /// Unknown value (newer hub may send it, this hub never writes it)
    #[serde(untagged)]
    Unknown(String),
}
