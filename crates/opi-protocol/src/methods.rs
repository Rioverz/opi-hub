//! Client method set, routes and frozen contract readers

use serde_json::Value;

/// One frozen `OpenRPC` method
///
/// `name()` is its contract string (a test checks set equals contract)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    HubStatus,
    HubNegotiate,
    HubStop,
    HubDoctor,
    ProbeList,
    ProbeVtref,
    ProbeTemperature,
    TargetList,
    TargetSearch,
    TargetResolve,
    SessionAttach,
    SessionDetach,
    SessionList,
    SessionStatus,
    SessionCapabilities,
    SessionSubscribe,
    SessionAcquireControl,
    SessionReleaseControl,
    SessionForceControl,
    DebugHalt,
    DebugRun,
    DebugStep,
    DebugReset,
    DebugResetHalt,
    DebugListRegisters,
    DebugReadRegister,
    DebugWriteRegister,
    DebugReadMemory,
    DebugWriteMemory,
    DebugSetBreakpoint,
    DebugClearBreakpoint,
    DebugSetWatchpoint,
    DebugClearWatchpoint,
    DebugLoadDebugInfo,
    DebugStackTrace,
    FlashProgram,
    FlashVerify,
    FlashErase,
    GdbInfo,
    RttSubscribe,
    RttUnsubscribe,
    RttRead,
    RttWrite,
    UploadCreate,
    UploadAppend,
    UploadDiscard,
    SemihostingRead,
}

impl Method {
    /// Every method in contract order
    pub const ALL: [Method; 47] = [
        Self::HubStatus,
        Self::HubNegotiate,
        Self::HubStop,
        Self::HubDoctor,
        Self::ProbeList,
        Self::ProbeVtref,
        Self::ProbeTemperature,
        Self::TargetList,
        Self::TargetSearch,
        Self::TargetResolve,
        Self::SessionAttach,
        Self::SessionDetach,
        Self::SessionList,
        Self::SessionStatus,
        Self::SessionCapabilities,
        Self::SessionSubscribe,
        Self::SessionAcquireControl,
        Self::SessionReleaseControl,
        Self::SessionForceControl,
        Self::DebugHalt,
        Self::DebugRun,
        Self::DebugStep,
        Self::DebugReset,
        Self::DebugResetHalt,
        Self::DebugListRegisters,
        Self::DebugReadRegister,
        Self::DebugWriteRegister,
        Self::DebugReadMemory,
        Self::DebugWriteMemory,
        Self::DebugSetBreakpoint,
        Self::DebugClearBreakpoint,
        Self::DebugSetWatchpoint,
        Self::DebugClearWatchpoint,
        Self::DebugLoadDebugInfo,
        Self::DebugStackTrace,
        Self::FlashProgram,
        Self::FlashVerify,
        Self::FlashErase,
        Self::GdbInfo,
        Self::RttSubscribe,
        Self::RttUnsubscribe,
        Self::RttRead,
        Self::RttWrite,
        Self::UploadCreate,
        Self::UploadAppend,
        Self::UploadDiscard,
        Self::SemihostingRead,
    ];

    /// Contract name (only place a method string is written)
    pub fn name(self) -> &'static str {
        match self {
            Self::HubStatus => "hub.status",
            Self::HubNegotiate => "hub.negotiate",
            Self::HubStop => "hub.stop",
            Self::HubDoctor => "hub.doctor",
            Self::ProbeList => "probe.list",
            Self::ProbeVtref => "probe.vtref",
            Self::ProbeTemperature => "probe.temperature",
            Self::TargetList => "target.list",
            Self::TargetSearch => "target.search",
            Self::TargetResolve => "target.resolve",
            Self::SessionAttach => "session.attach",
            Self::SessionDetach => "session.detach",
            Self::SessionList => "session.list",
            Self::SessionStatus => "session.status",
            Self::SessionCapabilities => "session.capabilities",
            Self::SessionSubscribe => "session.subscribe",
            Self::SessionAcquireControl => "session.acquire_control",
            Self::SessionReleaseControl => "session.release_control",
            Self::SessionForceControl => "session.force_control",
            Self::DebugHalt => "debug.halt",
            Self::DebugRun => "debug.run",
            Self::DebugStep => "debug.step",
            Self::DebugReset => "debug.reset",
            Self::DebugResetHalt => "debug.reset_halt",
            Self::DebugListRegisters => "debug.list_registers",
            Self::DebugReadRegister => "debug.read_register",
            Self::DebugWriteRegister => "debug.write_register",
            Self::DebugReadMemory => "debug.read_memory",
            Self::DebugWriteMemory => "debug.write_memory",
            Self::DebugSetBreakpoint => "debug.set_breakpoint",
            Self::DebugClearBreakpoint => "debug.clear_breakpoint",
            Self::DebugSetWatchpoint => "debug.set_watchpoint",
            Self::DebugClearWatchpoint => "debug.clear_watchpoint",
            Self::DebugLoadDebugInfo => "debug.load_debug_info",
            Self::DebugStackTrace => "debug.stack_trace",
            Self::FlashProgram => "flash.program",
            Self::FlashVerify => "flash.verify",
            Self::FlashErase => "flash.erase",
            Self::GdbInfo => "gdb.info",
            Self::RttSubscribe => "rtt.subscribe",
            Self::RttUnsubscribe => "rtt.unsubscribe",
            Self::RttRead => "rtt.read",
            Self::RttWrite => "rtt.write",
            Self::UploadCreate => "upload.create",
            Self::UploadAppend => "upload.append",
            Self::UploadDiscard => "upload.discard",
            Self::SemihostingRead => "semihosting.read",
        }
    }

    pub fn from_name(name: &str) -> Option<Method> {
        Self::ALL.into_iter().find(|method| method.name() == name)
    }

    /// False only for the two methods callable before negotiation
    pub fn needs_negotiation(self) -> bool {
        !matches!(self, Self::HubStatus | Self::HubNegotiate)
    }

    /// Worker route of a target operation (None for the rest)
    pub fn route(self) -> Option<&'static str> {
        TARGET_OPERATION_ROUTES
            .iter()
            .find(|(method, _)| *method == self)
            .map(|(_, route)| *route)
    }
}

// Contract name on the wire through name and from_name
impl serde::Serialize for Method {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> serde::Deserialize<'de> for Method {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::from_name(&name)
            .ok_or_else(|| serde::de::Error::custom(format_args!("unknown method {name}")))
    }
}

pub const TARGET_OPERATION_ROUTES: &[(Method, &str)] = &[
    (Method::SessionAttach, "attach"),
    (Method::SessionDetach, "detach"),
    (Method::DebugHalt, "halt"),
    (Method::DebugRun, "run"),
    (Method::DebugStep, "step"),
    (Method::DebugReset, "reset"),
    (Method::DebugResetHalt, "reset_halt"),
    (Method::DebugReadMemory, "read_memory"),
    (Method::DebugWriteMemory, "write_memory"),
    (Method::DebugReadRegister, "read_register"),
    (Method::DebugWriteRegister, "write_register"),
    (Method::DebugListRegisters, "list_registers"),
    (Method::DebugSetBreakpoint, "breakpoint_set"),
    (Method::DebugClearBreakpoint, "breakpoint_clear"),
    (Method::DebugSetWatchpoint, "watchpoint_set"),
    (Method::DebugClearWatchpoint, "watchpoint_clear"),
    (Method::FlashProgram, "flash_program"),
    (Method::FlashVerify, "flash_verify"),
    (Method::FlashErase, "flash_erase"),
    (Method::RttWrite, "rtt_write"),
];

pub fn frozen_openrpc() -> Value {
    serde_json::from_str(include_str!("../../../contracts/openrpc.json"))
        .expect("the frozen OpenRPC contract must parse")
}

pub fn method_names() -> Vec<String> {
    frozen_openrpc()["methods"]
        .as_array()
        .expect("methods must be an array")
        .iter()
        .map(|method| {
            method["name"]
                .as_str()
                .expect("method name must be a string")
                .to_owned()
        })
        .collect()
}

/// Error codes any method can answer with (`x-universal-errors`)
///
/// JSON-RPC own rejections and a hub-internal failure
pub fn universal_errors() -> Vec<i64> {
    frozen_openrpc()["x-universal-errors"]
        .as_array()
        .expect("x-universal-errors must be an array")
        .iter()
        .map(|error| {
            error["code"]
                .as_i64()
                .expect("error code must be an integer")
        })
        .collect()
}

/// Error codes the frozen contract declares for `method`
///
/// Empty for a method it does not know
pub fn method_errors(method: &str) -> Vec<i64> {
    frozen_openrpc()["methods"]
        .as_array()
        .expect("methods must be an array")
        .iter()
        .find(|entry| entry["name"].as_str() == Some(method))
        .and_then(|entry| entry["errors"].as_array())
        .map(|errors| {
            errors
                .iter()
                .map(|error| {
                    error["code"]
                        .as_i64()
                        .expect("error code must be an integer")
                })
                .collect()
        })
        .unwrap_or_default()
}
