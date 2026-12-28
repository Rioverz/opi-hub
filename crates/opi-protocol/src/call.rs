//! Typed call and notice markers (name bound to types at compile time)

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{
    Ack, Capabilities, ControlOwner, DebugAddressParams, DebugHaltParams, DebugListRegistersResult,
    DebugLoadDebugInfoParams, DebugLoadDebugInfoResult, DebugReadMemoryParams,
    DebugReadRegisterParams, DebugSetBreakpointParams, DebugSetWatchpointParams,
    DebugStackTraceParams, DebugStackTraceResult, DebugWriteMemoryParams, DebugWriteRegisterParams,
    FlashEraseParams, FlashProgramParams, FlashProgressParams, FlashResult, FlashVerifyParams,
    GdbInfoParams, GdbInfoResult, HubNegotiateParams, HubNegotiateResult, HubStatusResult,
    HubStopParams, HubStopResult, HubStoppingParams, MemoryBlock, Method, ProbeListResult,
    ProbeTemperatureResult, ProbeVtrefParams, ProbeVtrefResult, RegisterValue, RttReadParams,
    RttSubscribeParams, RttSubscribed, RttText, RttUnsubscribeParams, RttUnsubscribed,
    RttWriteParams, RttWritten, SemihostingReadParams, SemihostingText, SessionAttachParams,
    SessionAttachResult, SessionControlChangedParams, SessionDetachResult,
    SessionForceControlParams, SessionForceControlResult, SessionListResult,
    SessionOperationParams, SessionParams, SessionReadParams, SessionReleaseControlResult,
    SessionSnapshot, SessionStateChangedParams, SessionStatus, SessionSubscriptionOverflowedParams,
    SessionTargetRecoveredParams, TargetIdentity, TargetListResult, TargetResolveParams,
    TargetSearchParams, UploadAppendParams, UploadAppended, UploadCreateParams, UploadCreated,
    UploadDiscardParams, UploadDiscarded,
};

/// Contract method with its params and result types
///
/// Params of `()` means the request carries no params member
pub trait Call {
    const METHOD: Method;
    type Params: Serialize + DeserializeOwned;
    type Result: Serialize + DeserializeOwned;
}

// One line per typed method (marker, method, params, result)
macro_rules! calls {
    ($($(#[$doc:meta])* $marker:ident => $method:ident, $params:ty, $result:ty;)*) => {
        $(
            #[doc = concat!("The `", stringify!($method), "` call.")]
            $(#[$doc])*
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            pub struct $marker;

            impl Call for $marker {
                const METHOD: Method = Method::$method;
                type Params = $params;
                type Result = $result;
            }
        )*

        /// Marked methods in table order
        ///
        /// A test holds it to the methods this slice types
        #[cfg(test)]
        pub(crate) const CALLS: &[Method] = &[$(Method::$method),*];
    };
}

calls! {
    HubStatus => HubStatus, (), HubStatusResult;
    HubNegotiate => HubNegotiate, HubNegotiateParams, HubNegotiateResult;
    ///
    /// Connection closes after reply (later or waiting calls fail as closed)
    HubStop => HubStop, HubStopParams, HubStopResult;
    TargetList => TargetList, (), TargetListResult;
    TargetSearch => TargetSearch, TargetSearchParams, TargetListResult;
    TargetResolve => TargetResolve, TargetResolveParams, TargetIdentity;
    ProbeList => ProbeList, (), ProbeListResult;
    ProbeVtref => ProbeVtref, ProbeVtrefParams, ProbeVtrefResult;
    ProbeTemperature => ProbeTemperature, ProbeVtrefParams, ProbeTemperatureResult;
    SessionAttach => SessionAttach, SessionAttachParams, SessionAttachResult;
    SessionDetach => SessionDetach, SessionParams, SessionDetachResult;
    SessionList => SessionList, (), SessionListResult;
    GetSessionStatus => SessionStatus, SessionReadParams, SessionStatus;
    SessionCapabilities => SessionCapabilities, SessionReadParams, Capabilities;
    SessionSubscribe => SessionSubscribe, (), SessionSnapshot;
    SessionAcquireControl => SessionAcquireControl, SessionParams, ControlOwner;
    SessionReleaseControl => SessionReleaseControl, SessionParams, SessionReleaseControlResult;
    SessionForceControl => SessionForceControl, SessionForceControlParams, SessionForceControlResult;
    DebugHalt => DebugHalt, DebugHaltParams, Ack;
    DebugRun => DebugRun, SessionParams, Ack;
    DebugStep => DebugStep, SessionParams, Ack;
    DebugReset => DebugReset, SessionParams, Ack;
    DebugResetHalt => DebugResetHalt, DebugHaltParams, Ack;
    DebugListRegisters => DebugListRegisters, SessionReadParams, DebugListRegistersResult;
    DebugReadRegister => DebugReadRegister, DebugReadRegisterParams, RegisterValue;
    DebugWriteRegister => DebugWriteRegister, DebugWriteRegisterParams, Ack;
    DebugReadMemory => DebugReadMemory, DebugReadMemoryParams, MemoryBlock;
    DebugWriteMemory => DebugWriteMemory, DebugWriteMemoryParams, Ack;
    DebugSetBreakpoint => DebugSetBreakpoint, DebugSetBreakpointParams, Ack;
    DebugClearBreakpoint => DebugClearBreakpoint, DebugAddressParams, Ack;
    DebugSetWatchpoint => DebugSetWatchpoint, DebugSetWatchpointParams, Ack;
    DebugClearWatchpoint => DebugClearWatchpoint, DebugAddressParams, Ack;
    DebugLoadDebugInfo => DebugLoadDebugInfo, DebugLoadDebugInfoParams, DebugLoadDebugInfoResult;
    DebugStackTrace => DebugStackTrace, DebugStackTraceParams, DebugStackTraceResult;
    FlashProgram => FlashProgram, FlashProgramParams, FlashResult;
    FlashVerify => FlashVerify, FlashVerifyParams, FlashResult;
    FlashErase => FlashErase, FlashEraseParams, FlashResult;
    GdbInfo => GdbInfo, GdbInfoParams, GdbInfoResult;
    RttSubscribe => RttSubscribe, RttSubscribeParams, RttSubscribed;
    RttUnsubscribe => RttUnsubscribe, RttUnsubscribeParams, RttUnsubscribed;
    ///
    /// Wait holds the next request on this connection (use its own)
    RttRead => RttRead, RttReadParams, RttText;
    ///
    /// Short write left to caller (opi-hub does not retry)
    RttWrite => RttWrite, RttWriteParams, RttWritten;
    UploadCreate => UploadCreate, UploadCreateParams, UploadCreated;
    ///
    /// Piece lands at the upload's end (offset names that length)
    UploadAppend => UploadAppend, UploadAppendParams, UploadAppended;
    UploadDiscard => UploadDiscard, UploadDiscardParams, UploadDiscarded;
    ///
    /// Wait holds the next request on this connection (as `rtt.read`)
    SemihostingRead => SemihostingRead, SemihostingReadParams, SemihostingText;
}

/// One frozen notification (`name()` is its contract string)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Notification {
    SessionStateChanged,
    SessionControlChanged,
    SessionOperation,
    FlashProgress,
    SessionTargetRecovered,
    SessionSubscriptionOverflowed,
    HubStopping,
}

impl Notification {
    /// Every frozen notification in contract order
    pub const ALL: [Notification; 7] = [
        Self::SessionStateChanged,
        Self::SessionControlChanged,
        Self::SessionOperation,
        Self::FlashProgress,
        Self::SessionTargetRecovered,
        Self::SessionSubscriptionOverflowed,
        Self::HubStopping,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::SessionStateChanged => "session.state_changed",
            Self::SessionControlChanged => "session.control_changed",
            Self::SessionOperation => "session.operation",
            Self::FlashProgress => "flash.progress",
            Self::SessionTargetRecovered => "session.target_recovered",
            Self::SessionSubscriptionOverflowed => "session.subscription_overflowed",
            Self::HubStopping => "hub.stopping",
        }
    }

    pub fn from_name(name: &str) -> Option<Notification> {
        Self::ALL
            .into_iter()
            .find(|notification| notification.name() == name)
    }
}

/// File-only session log line (`name()` is its `method`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionFileLine {
    LogGap,
    LogSegment,
    LogRtt,
    Read,
    ReadRepeated,
}

impl SessionFileLine {
    /// Every file-only line
    pub const ALL: [SessionFileLine; 5] = [
        Self::LogGap,
        Self::LogSegment,
        Self::LogRtt,
        Self::Read,
        Self::ReadRepeated,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::LogGap => "log.gap",
            Self::LogSegment => "log.segment",
            Self::LogRtt => "log.rtt",
            Self::Read => "log.read",
            Self::ReadRepeated => "log.read_repeated",
        }
    }

    pub fn from_name(name: &str) -> Option<SessionFileLine> {
        Self::ALL.into_iter().find(|line| line.name() == name)
    }
}

/// Contract notification with the params it carries
pub trait Notice {
    const NOTIFICATION: Notification;
    type Params: Serialize + DeserializeOwned;
}

// One line per typed notification (marker, notification, params)
macro_rules! notices {
    ($($marker:ident => $notification:ident, $params:ty;)*) => {
        $(
            #[doc = concat!("The `", stringify!($notification), "` notification.")]
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            pub struct $marker;

            impl Notice for $marker {
                const NOTIFICATION: Notification = Notification::$notification;
                type Params = $params;
            }
        )*

        /// Marked notifications in table order
        ///
        /// A test holds it to the ones this slice types
        #[cfg(test)]
        pub(crate) const NOTICES: &[Notification] = &[$(Notification::$notification),*];
    };
}

notices! {
    SessionStateChanged => SessionStateChanged, SessionStateChangedParams;
    SessionControlChanged => SessionControlChanged, SessionControlChangedParams;
    SessionOperation => SessionOperation, SessionOperationParams;
    FlashProgress => FlashProgress, FlashProgressParams;
    SessionTargetRecovered => SessionTargetRecovered, SessionTargetRecoveredParams;
    SessionSubscriptionOverflowed => SessionSubscriptionOverflowed, SessionSubscriptionOverflowedParams;
    HubStopping => HubStopping, HubStoppingParams;
}
