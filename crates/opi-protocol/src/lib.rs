//! Wire types, frozen contract, pure rules (no workspace deps or I/O)
// Used by opi-hub, opi-spawn, workers, worker runtime and client tests
#[cfg(test)]
use serde::Serialize;
#[cfg(test)]
use serde_json::Value;

mod bounds;
mod budgets;
mod call;
mod control;
mod deadlines;
mod debug;
mod error;
mod flash;
mod hub;
mod ipc;
mod methods;
mod probe;
mod rpc;
mod rtt;
mod run_dir;
mod semihosting;
mod session;
mod target;
mod timing;
mod upload;
mod version;
mod worker_error;
mod worker_flags;

pub use bounds::{
    CONNECT_BOUND, CallBound, GDB_FIRST_PACKET_BOUND, GDB_REFUSAL_ACK_BOUND, GDB_WRITE_STALL_BOUND,
    HubBounds, MAX_REQUEST_MESSAGE_BYTES, SESSION_LOG_EXIT_WAIT, STOP_NOTICE_WAIT, STOP_REPLY_WAIT,
    TransferClock, WORKER_KILL_BOUND, WORKER_START_BOUND, WRITE_CHUNK_BYTES, call_ceiling,
    honours_start_within,
};
pub use budgets::{BUDGETS_VERSION, FlashBudget, MethodBudget, MethodBudgets};
pub use call::{
    Call, DebugClearBreakpoint, DebugClearWatchpoint, DebugHalt, DebugListRegisters,
    DebugLoadDebugInfo, DebugReadMemory, DebugReadRegister, DebugReset, DebugResetHalt, DebugRun,
    DebugSetBreakpoint, DebugSetWatchpoint, DebugStackTrace, DebugStep, DebugWriteMemory,
    DebugWriteRegister, FlashErase, FlashProgram, FlashProgress, FlashVerify, GdbInfo,
    GetSessionStatus, HubNegotiate, HubStatus, HubStop, HubStopping, Notice, Notification,
    ProbeList, ProbeTemperature, ProbeVtref, RttRead, RttSubscribe, RttUnsubscribe, RttWrite,
    SemihostingRead, SessionAcquireControl, SessionAttach, SessionCapabilities,
    SessionControlChanged, SessionDetach, SessionFileLine, SessionForceControl, SessionList,
    SessionOperation, SessionReleaseControl, SessionStateChanged, SessionSubscribe,
    SessionSubscriptionOverflowed, SessionTargetRecovered, TargetList, TargetResolve, TargetSearch,
    UploadAppend, UploadCreate, UploadDiscard,
};
pub use control::{ControlHold, ForceApproval, OwnerKind, Principal};
pub use deadlines::{
    CMSIS_DAP_USB_TIMEOUT_MS, CommandDeadlines, DEFAULT_HALT_TIMEOUT_MS, DeadlineClass,
    FLASH_BLANK_CHECK_STEP, FLASH_FIXED_STEP, FlashSteps, IdleClock, JLINK_USB_TIMEOUT_MS,
    RTT_ID_TAIL, RTT_SCAN_STEP_BYTES, STLINK_USB_TIMEOUT_MS, STLINK_WAIT_ATTEMPTS,
    STLINK_WAIT_BACKOFF_US, max_halt_timeout_ms,
};
pub use debug::{
    AccessWidth, Ack, DEFAULT_STACK_FRAMES, DebugAddressParams, DebugHaltParams,
    DebugListRegistersResult, DebugLoadDebugInfoParams, DebugLoadDebugInfoResult,
    DebugReadMemoryParams, DebugReadRegisterParams, DebugSetBreakpointParams,
    DebugSetWatchpointParams, DebugStackTraceParams, DebugStackTraceResult, DebugWriteMemoryParams,
    DebugWriteRegisterParams, FrameLocation, MAX_STACK_FRAMES, MAX_STACK_TEXT_BYTES, MemoryBlock,
    RegisterValue, STACK_REPLY_BUDGET_BYTES, StackFrameInfo, UnknownAccessWidth,
};
pub use error::{
    CapabilityWord, DebugUnit, DetectionReason, DetectionWord, ErrorAction, ErrorCode, ErrorOrigin,
    ErrorReason, FlashGateReason, FlashLastProgress, HubStateReason, MutationRefusal,
    ProbeHeldWord, ReasonCondition, RpcErrorData, SetupCode, SetupFault, UncertaintyRule,
    UserFileCheck, WorkerCrashWord,
};
pub use flash::{
    CHIP_ERASE_BY_SECTOR_WARNING, ERASE_ALL_BY_SECTOR_WARNING, ERASE_ALL_OTP_WARNING,
    ERASE_ALL_SEQUENCE_WARNING, ERASE_ALL_SKIPPED_WARNING, ERASE_ALL_WARNING, EraseToken,
    FALLBACK_ERASE_WARNING, FlashEraseParams, FlashProgramParams, FlashProgressParams,
    FlashProgressStage, FlashResult, FlashVerifyParams, RESET_HALT_FAILED_WARNING,
    UserFileAcceptance, VERIFY_RAN_WARNING, VERIFY_SEQUENCE_WARNING, outside_boot_warnings,
    unused_base_warning,
};
pub use hub::{
    ACCESS_KEY_FILE, AccessKeyRecord, CutFlash, CutProbe, DISCOVERY_FILE, DiscoveryRecord,
    FLASH_UNCERTAIN_FILE, ForceRefusal, HubStatusResult, HubStopCause, HubStopParams,
    HubStopResult, HubStoppingParams, Liveness, LogHealth, LogSink, OPERATOR_TOKEN_FILE,
    PENDING_REQUEST_LIMIT, SinkStopReason, StopAuthority, StopCaller, StoppedSink,
};
pub use ipc::{
    BreakpointKind, CUT_MARKER, CommandEnvelope, DetachResultReason, DetachState, EnvelopeHeader,
    EraseRegion, FlashOutcome, FlashRange, FlashRegion, FlashStage, GdbRegister, GdbRegisterSource,
    IPC_LINE_READ_LIMIT, ImageFormat, ImageRun, IpcLineError, MAX_IPC_LINE_BYTES,
    MAX_MEMORY_BLOCK_BYTES, MAX_RTT_SCAN_BYTES, RamRegion, ReplyEnvelope, ResetAfterProgram,
    RttChannelMode, RttDownChannel, RttRange, RttRangeError, RttReadBytes, RttReadBytesError,
    RttScan, RttUpChannel, RttWriteData, RttWriteDataError, SemihostingPiece, SemihostingReport,
    StopReason, VerifyEffect, WatchAccess, WorkerCapabilities, WorkerCommand, WorkerDetachReason,
    WorkerEvent, WorkerReply, WorkerRunState, cut_text, ipc_line,
};
pub use methods::{
    Method, TARGET_OPERATION_ROUTES, frozen_openrpc, method_errors, method_names, universal_errors,
};
pub use probe::{
    NamedProbe, ProbeAccess, ProbeIdentity, ProbeKind, ProbeListResult, ProbeProtocol,
    ProbeTemperatureResult, ProbeVtrefParams, ProbeVtrefResult, probes_named,
};
pub use rpc::{RpcError, RpcId, RpcNotification, RpcRequest, RpcResponse};
pub use rtt::{
    MAX_RTT_READ_BYTES, MAX_RTT_WAIT_MS, RttControlBlock, RttFrom, RttFromWord, RttReadLimit,
    RttReadLimitError, RttReadParams, RttStopped, RttSubscribeParams, RttSubscribed, RttText,
    RttUnsubscribeParams, RttUnsubscribed, RttWaitMs, RttWaitMsError, RttWriteParams, RttWritten,
};
pub use run_dir::{
    HUB_LOG_FILE, HUB_LOG_ROLLED_FILE, HostOs, HubPaths, NoUserDirectory, SESSION_FILE_FORMAT,
    SESSION_FILE_SUFFIX, SESSIONS_DIR, SegmentHeader, SessionFileName, discovery_path_in,
    families_file_digest, families_file_name,
};
pub use semihosting::{SemihostingExit, SemihostingReadParams, SemihostingStream, SemihostingText};
pub use session::{
    Capabilities, ControlHow, ControlOwner, ControlRole, DetachOutcome, GdbDoorWithheld,
    GdbInfoParams, GdbInfoResult, HaltCounts, InFlightOperation, InvalidSessionId, Lenient,
    LostEvents, MAX_OVERFLOW_SESSIONS, MissedEvents, MissedInSession, OPERATION_VALUE_BYTES,
    OVERFLOW_LAG, OperationEventRef, OperationOrigin, OperationPhase, OperationSummary, RunState,
    SessionAttachResult, SessionControlChangedParams, SessionDetachResult, SessionDetachedReason,
    SessionEntry, SessionForceControlParams, SessionForceControlResult, SessionId,
    SessionListResult, SessionOperationParams, SessionParams, SessionProbe, SessionReadParams,
    SessionReleaseControlResult, SessionSnapshot, SessionStateChangedParams, SessionStatus,
    SessionSubscriptionOverflowedParams, SessionTargetRecoveredParams,
};
pub use target::{
    IdentityConfidence, IdentityWarning, SessionAttachParams, TargetCatalogEntry, TargetIdentity,
    TargetListResult, TargetProvenance, TargetResolveParams, TargetSearchParams, TargetTransport,
};
pub use timing::{TIMING_ENV, timing_clock_ms, timing_enabled, timing_enabled_by};
pub use upload::{
    MAX_OPEN_UPLOADS, UPLOAD_PIECE_BYTES, UploadAppendParams, UploadAppended, UploadCreateParams,
    UploadCreated, UploadDiscardParams, UploadDiscarded, UploadId,
};
pub use version::{
    HubNegotiateParams, HubNegotiateResult, JSONRPC_VERSION, RPC_API_VERSION, WORKER_IPC_VERSION,
    api_compatible,
};
pub use worker_error::{TargetStateKnowledge, WorkerErrorCode};
pub use worker_flags::{
    DISCOVER_FLAG, PROBE_SELECTOR_FLAG, TARGET_FAMILIES_ENV, TARGET_VOLTAGE_FLAG,
};

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;
