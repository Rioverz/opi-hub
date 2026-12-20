//! Session control sets (seize approval, lease holder kind and hold)

use serde::{Deserialize, Serialize};

/// Approval of `session.force_control`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForceApproval {
    Interactive,
    Unattended,
}

/// `ControlOwner.kind` (how controller reaches opi-hub)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerKind {
    /// JSON-RPC WebSocket connection
    Rpc,
    /// GDB remote connection the hub serves
    Gdb,
}

/// Who an access token speaks for (the id between `opi_` and the secret)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Principal {
    /// Owner of the hub, the account that started it
    Owner,
}

impl Principal {
    /// Principal of a token id, none for an unknown one
    pub fn from_id(id: &str) -> Option<Principal> {
        match id {
            "owner" => Some(Principal::Owner),
            _ => None,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Principal::Owner => "owner",
        }
    }
}

/// `RpcErrorData.hold` (how holder named in a -32011 holds the key)
///
/// Later hub may add values (readers take `Lenient<ControlHold>`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlHold {
    /// Taken by attach, acquire or force, kept until released
    Explicit,
    /// Held by a GDB client of the session endpoint
    Gdb,
    /// Held by a write in a Free session for that one command
    OneShot,
}
