//! RPC and IPC versions, caret rule and `hub.negotiate` messages

use serde::{Deserialize, Serialize};

use crate::MethodBudgets;

pub const JSONRPC_VERSION: &str = "2.0";
pub const RPC_API_VERSION: &str = "0.3.0";
pub const WORKER_IPC_VERSION: u16 = 21;

/// Peer speaking `version` can use this API (caret rule)
///
/// Against `RPC_API_VERSION`, from 1.0 majors match
/// Below 1.0 major and minor match (pre-1.0 minor may remove things)
/// Not three dot-separated numbers means not compatible
pub fn api_compatible(version: &str) -> bool {
    caret_key(version).is_some_and(|key| Some(key) == caret_key(RPC_API_VERSION))
}

// Caret rule match key (major from 1.0, major and minor below)
fn caret_key(version: &str) -> Option<(u64, Option<u64>)> {
    let parts = version
        .split('.')
        .map(version_number)
        .collect::<Option<Vec<_>>>()?;
    let [major, minor, _patch] = parts[..] else {
        return None;
    };
    Some((major, (major == 0).then_some(minor)))
}

// Semver number (ASCII digits, no leading zero, so +1 and 01 fail)
fn version_number(part: &str) -> Option<u64> {
    let canonical =
        part.bytes().all(|byte| byte.is_ascii_digit()) && (part == "0" || !part.starts_with('0'));
    canonical.then(|| part.parse().ok()).flatten()
}

/// `hub.negotiate` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubNegotiateParams {
    pub client_api_version: String,
}

/// `hub.negotiate` result
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubNegotiateResult {
    pub accepted: bool,
    pub api_version: String,
    pub min_client_api_version: String,
    /// opi-hub call budgets (accepting result only, none from an older hub)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budgets: Option<MethodBudgets>,
    /// opi-hub honours request `start_within_ms` (accepting result only)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_within: Option<bool>,
}

impl HubNegotiateResult {
    /// opi-hub answer to a client speaking `client_api_version`
    ///
    /// Accepted by caret rule, this API as both hub and oldest version
    pub fn for_client(client_api_version: &str) -> Self {
        Self {
            accepted: api_compatible(client_api_version),
            api_version: RPC_API_VERSION.to_owned(),
            min_client_api_version: RPC_API_VERSION.to_owned(),
            budgets: None,
            start_within: None,
        }
    }

    /// Same answer carrying `budgets` when accepted (a refusal has none)
    #[must_use]
    pub fn with_budgets(self, budgets: &MethodBudgets) -> Self {
        Self {
            budgets: self.accepted.then(|| budgets.clone()),
            ..self
        }
    }

    /// Same answer saying the hub honours `start_within_ms` when accepted
    #[must_use]
    pub fn with_start_within(self) -> Self {
        Self {
            start_within: self.accepted.then_some(true),
            ..self
        }
    }
}
