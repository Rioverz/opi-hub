//! Worker IPC envelopes, enums, commands, replies, events, block limit

use std::fmt;
use std::string::FromUtf8Error;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::debug::{AccessWidth, StackFrameInfo};
use crate::semihosting::{SemihostingExit, SemihostingStream};
use crate::session::Lenient;
use crate::target::TargetTransport;
use crate::worker_error::{TargetStateKnowledge, WorkerErrorCode};

/// Fields every worker IPC envelope carries beside its body
///
/// Read first, so a version mismatch is named before the body parses
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct EnvelopeHeader {
    pub version: u16,
    pub generation: u64,
    pub request_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandEnvelope {
    pub version: u16,
    pub generation: u64,
    pub request_id: u64,
    pub body: WorkerCommand,
}

/// Breakpoint kind a client asks for
///
/// probe-rs worker sets hardware ones only
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointKind {
    Hardware,
    Software,
}

impl BreakpointKind {
    pub const ALL: [BreakpointKind; 2] = [Self::Hardware, Self::Software];
}

/// Accesses a watchpoint traps
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchAccess {
    Read,
    Write,
    Access,
}

impl WatchAccess {
    pub const ALL: [WatchAccess; 3] = [Self::Read, Self::Write, Self::Access];
}

/// Image encodings `flash.program` takes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    Elf,
    Hex,
    Raw,
}

impl ImageFormat {
    pub const ALL: [ImageFormat; 3] = [Self::Elf, Self::Hex, Self::Raw];
}

/// One run of a GDB load image file (the runs lie back to back)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRun {
    pub address: u64,
    pub length: u64,
}

/// Flash addresses start..end (end not included)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlashRange {
    pub start: u64,
    pub end: u64,
}

/// Flash region of a full erase (every one that is not an alias)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EraseRegion {
    pub start: u64,
    /// First address after the region
    pub end: u64,
    /// Name in the target description (none when it has none)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// False when probe-rs uses no flash algorithm for it, or it is OTP
    pub erasable: bool,
}

/// Reset after a good flash write
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResetAfterProgram {
    Run,
    Halt,
}

/// Flash region kind (contract `FlashRegionKind`)
///
/// probe-rs worker erases `Main` only
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashRegion {
    Main,
    Option,
    Otp,
    External,
}

impl FlashRegion {
    pub const ALL: [FlashRegion; 4] = [Self::Main, Self::Option, Self::Otp, Self::External];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum WorkerCommand {
    Hello {
        parent_pid: u32,
    },
    Attach {
        /// Absent means probe-rs picks the target (auto selection)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        /// Absent means probe-rs picks
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transport: Option<TargetTransport>,
        under_reset: bool,
        /// Probe clock to set before the target is touched
        ///
        /// Absent keeps the driver clock
        #[serde(default, skip_serializing_if = "Option::is_none")]
        speed_khz: Option<u32>,
        /// Serve semihosting console calls of a core the client ran
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        semihosting: bool,
        /// Rebuild of a semihosting session whose client had the core running
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        client_running: bool,
    },
    Detach,
    Halt {
        timeout_ms: u64,
    },
    Run,
    Step,
    Reset,
    ResetHalt {
        timeout_ms: u64,
    },
    ReadMemory {
        address: u64,
        length: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_width: Option<AccessWidth>,
    },
    WriteMemory {
        address: u64,
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_width: Option<AccessWidth>,
    },
    ReadRegister {
        name: String,
    },
    WriteRegister {
        name: String,
        value: u64,
    },
    ListRegisters,
    /// GDB view of attached core
    ///
    /// Target and memory-map XML, registers in GDB numbering
    DescribeTarget,
    BreakpointSet {
        address: u64,
        kind: BreakpointKind,
    },
    BreakpointClear {
        address: u64,
    },
    WatchpointSet {
        address: u64,
        /// Bytes watched: a power of two, `address` a multiple of it
        length: u32,
        access: WatchAccess,
    },
    WatchpointClear {
        address: u64,
    },
    FlashProgram {
        /// Absolute path of a file the hub wrote (the worker never deletes it)
        image_path: String,
        format: ImageFormat,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_address: Option<u64>,
        verify: bool,
        /// GDB load runs in file order (format raw, no `base_address`)
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        runs: Vec<ImageRun>,
        reset: ResetAfterProgram,
        /// GDB load whose sectors it already erased (no erase, no kept bytes)
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        skip_erase: bool,
        /// Keep the unwritten bytes of each erased sector
        ///
        /// probe-rs `keep_unwritten_bytes`
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        restore_unwritten: bool,
        /// Skip the sectors that hold the image already
        ///
        /// probe-rs `preverify`
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        preverify: bool,
        /// probe-rs `disable_double_buffering`
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disable_double_buffering: bool,
        /// ELF sections left out (probe-rs `skip_sections`)
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        skip_sections: Vec<String>,
        /// Erase the whole chip first (probe-rs `do_chip_erase`)
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        chip_erase: bool,
    },
    /// Compare flash with the image (no erase, no write)
    ///
    /// May load the flash algorithm, which resets and halts the core first
    FlashVerify {
        /// Absolute path of a file the hub wrote (the worker never deletes it)
        image_path: String,
        format: ImageFormat,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_address: Option<u64>,
        /// ELF sections left out (probe-rs `skip_sections`)
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        skip_sections: Vec<String>,
    },
    FlashErase {
        region: FlashRegion,
        authorize_destructive: bool,
        /// Only the sectors that meet this range (none erases the region)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        range: Option<FlashRange>,
        /// Every flash region, not only main (probe-rs `erase_all`)
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        erase_all: bool,
    },
    /// Erase boot flash sectors that meet address..address + length
    ///
    /// Bordering bytes stay erased (GDB vFlashErase)
    FlashEraseRange {
        address: u64,
        length: u64,
    },
    /// Stop `target_request_id` at its safe point
    ///
    /// Worker answers `CancelAck` at once, while target runs
    Cancel {
        target_request_id: u64,
    },
    Shutdown,
    /// Chip probe-rs detects (auto attach) before any target session exists
    ///
    /// Runs the probe-rs attach sequence, then drops it (not read-only)
    /// `target.resolve` only (no reset, driver clock)
    Detect {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transport: Option<TargetTransport>,
    },
    /// Read core running or halted, without changing it
    ///
    /// Production worker reads DHCSR
    Status,
    /// Find RTT control block in scan region
    ///
    /// Replaces any earlier RTT handle
    RttAttach {
        scan: RttScan,
    },
    /// One consuming read of one RTT up channel
    RttPoll {
        channel: u32,
        max_bytes: RttReadBytes,
    },
    /// One non-blocking write to one RTT down channel
    ///
    /// Takes only what fits in target buffer
    RttWrite {
        channel: u32,
        data: RttWriteData,
    },
    /// Parse debug info of ELF file and keep it for attached session
    ///
    /// Replaces earlier one, failed parse keeps it
    LoadDebugInfo {
        /// Absolute path of a file the hub wrote (the worker never deletes it)
        elf_path: String,
    },
    /// Walk the halted core's call stack with the held debug info
    ///
    /// Reads registers and stack memory only, at most `max_frames` frames
    StackTrace {
        max_frames: u32,
    },
}

impl WorkerCommand {
    /// Variant name, as written in the enum
    pub fn name(&self) -> &'static str {
        match self {
            Self::Hello { .. } => "Hello",
            Self::Attach { .. } => "Attach",
            Self::Detach => "Detach",
            Self::Halt { .. } => "Halt",
            Self::Run => "Run",
            Self::Step => "Step",
            Self::Reset => "Reset",
            Self::ResetHalt { .. } => "ResetHalt",
            Self::ReadMemory { .. } => "ReadMemory",
            Self::WriteMemory { .. } => "WriteMemory",
            Self::ReadRegister { .. } => "ReadRegister",
            Self::WriteRegister { .. } => "WriteRegister",
            Self::ListRegisters => "ListRegisters",
            Self::DescribeTarget => "DescribeTarget",
            Self::BreakpointSet { .. } => "BreakpointSet",
            Self::BreakpointClear { .. } => "BreakpointClear",
            Self::WatchpointSet { .. } => "WatchpointSet",
            Self::WatchpointClear { .. } => "WatchpointClear",
            Self::FlashProgram { .. } => "FlashProgram",
            Self::FlashVerify { .. } => "FlashVerify",
            Self::FlashErase { .. } => "FlashErase",
            Self::FlashEraseRange { .. } => "FlashEraseRange",
            Self::Cancel { .. } => "Cancel",
            Self::Shutdown => "Shutdown",
            Self::Detect { .. } => "Detect",
            Self::Status => "Status",
            Self::RttAttach { .. } => "RttAttach",
            Self::RttPoll { .. } => "RttPoll",
            Self::RttWrite { .. } => "RttWrite",
            Self::LoadDebugInfo { .. } => "LoadDebugInfo",
            Self::StackTrace { .. } => "StackTrace",
        }
    }

    /// Flash command that asks for a chip erase (timed by its own step)
    pub fn erases_chip(&self) -> bool {
        matches!(
            self,
            Self::FlashErase {
                erase_all: true,
                ..
            } | Self::FlashProgram {
                chip_erase: true,
                ..
            }
        )
    }

    /// Is a flash command
    ///
    /// Only kind that sends `FlashProgress` before its final reply
    pub fn is_flash(&self) -> bool {
        match self {
            Self::FlashProgram { .. }
            | Self::FlashVerify { .. }
            | Self::FlashErase { .. }
            | Self::FlashEraseRange { .. } => true,
            Self::Hello { .. }
            | Self::Attach { .. }
            | Self::Detach
            | Self::Halt { .. }
            | Self::Run
            | Self::Step
            | Self::Reset
            | Self::ResetHalt { .. }
            | Self::ReadMemory { .. }
            | Self::WriteMemory { .. }
            | Self::ReadRegister { .. }
            | Self::WriteRegister { .. }
            | Self::ListRegisters
            | Self::DescribeTarget
            | Self::BreakpointSet { .. }
            | Self::BreakpointClear { .. }
            | Self::WatchpointSet { .. }
            | Self::WatchpointClear { .. }
            | Self::Cancel { .. }
            | Self::Shutdown
            | Self::Detect { .. }
            | Self::Status
            | Self::RttAttach { .. }
            | Self::RttPoll { .. }
            | Self::RttWrite { .. }
            | Self::LoadDebugInfo { .. }
            | Self::StackTrace { .. } => false,
        }
    }

    /// Kind a cancel may stop before it ends
    ///
    /// Flash at its one safe point, memory read or write between chunks
    /// (a worker without stop points answers it will not stop)
    pub fn stops_on_cancel(&self) -> bool {
        match self {
            Self::FlashProgram { .. }
            | Self::FlashVerify { .. }
            | Self::FlashErase { .. }
            | Self::FlashEraseRange { .. }
            | Self::ReadMemory { .. }
            | Self::WriteMemory { .. } => true,
            Self::Hello { .. }
            | Self::Attach { .. }
            | Self::Detach
            | Self::Halt { .. }
            | Self::Run
            | Self::Step
            | Self::Reset
            | Self::ResetHalt { .. }
            | Self::ReadRegister { .. }
            | Self::WriteRegister { .. }
            | Self::ListRegisters
            | Self::DescribeTarget
            | Self::BreakpointSet { .. }
            | Self::BreakpointClear { .. }
            | Self::WatchpointSet { .. }
            | Self::WatchpointClear { .. }
            | Self::Cancel { .. }
            | Self::Shutdown
            | Self::Detect { .. }
            | Self::Status
            | Self::RttAttach { .. }
            | Self::RttPoll { .. }
            | Self::RttWrite { .. }
            | Self::LoadDebugInfo { .. }
            | Self::StackTrace { .. } => false,
        }
    }

    /// Command after which RTT handle may point at garbage
    ///
    /// Target may restart or its RAM change under it
    pub fn ends_rtt_handle(&self) -> bool {
        match self {
            Self::Attach { .. }
            | Self::Detach
            | Self::Reset
            | Self::ResetHalt { .. }
            | Self::FlashProgram { .. }
            | Self::FlashErase { .. }
            | Self::FlashEraseRange { .. } => true,
            // A verify ends it after, see `WorkerReply::verify_kept`
            Self::FlashVerify { .. }
            | Self::Hello { .. }
            | Self::Halt { .. }
            | Self::Run
            | Self::Step
            | Self::ReadMemory { .. }
            | Self::WriteMemory { .. }
            | Self::ReadRegister { .. }
            | Self::WriteRegister { .. }
            | Self::ListRegisters
            | Self::DescribeTarget
            | Self::BreakpointSet { .. }
            | Self::BreakpointClear { .. }
            | Self::WatchpointSet { .. }
            | Self::WatchpointClear { .. }
            | Self::Cancel { .. }
            | Self::Shutdown
            | Self::Detect { .. }
            | Self::Status
            | Self::RttAttach { .. }
            | Self::RttPoll { .. }
            | Self::RttWrite { .. }
            | Self::LoadDebugInfo { .. }
            | Self::StackTrace { .. } => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyEnvelope {
    pub version: u16,
    pub generation: u64,
    pub request_id: u64,
    pub body: WorkerReply,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerCapabilities {
    pub debug: bool,
    pub flash: bool,
    pub hardware_breakpoints: bool,
    pub watchpoints: bool,
    pub trace: bool,
}

/// Core stop reason (frozen contract vocabulary)
///
/// Shared by worker IPC `ack.stop_reason` and `SessionStatus.stop_reason`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    UserHalt,
    Breakpoint,
    Watchpoint,
    /// Firmware asked to end its run (semihosting exit, core kept halted)
    SemihostingExit,
    Fault,
    Reset,
    Step,
    Unknown,
}

/// Core run state as worker reports it
///
/// Subset `running`, `halted`, `locked_up` of session vocabulary
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerRunState {
    Running,
    Halted,
    LockedUp,
}

/// Core state around a detach
///
/// Worker run states, or `Unknown` when not observed
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetachState {
    Running,
    Halted,
    LockedUp,
    Unknown,
}

impl From<WorkerRunState> for DetachState {
    fn from(state: WorkerRunState) -> Self {
        match state {
            WorkerRunState::Running => Self::Running,
            WorkerRunState::Halted => Self::Halted,
            WorkerRunState::LockedUp => Self::LockedUp,
        }
    }
}

/// Why a detach did not leave an observed running core running
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetachResultReason {
    ResumeFailed,
    StateReadFailed,
    ReleaseStepFailed,
    ReleaseNotObserved,
    SessionRecovering,
    SessionLost,
    ReattachFailed,
    TransportLoss,
    CommandOutcomeUnknown,
    OperationCancelled,
    OperationTimeout,
    WorkerCrashed,
    QueueFull,
}

/// Detach reasons a worker itself can give
///
/// A hub-only reason fails to parse in a worker reply
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerDetachReason {
    ResumeFailed,
    StateReadFailed,
    ReleaseStepFailed,
    ReleaseNotObserved,
}

impl From<WorkerDetachReason> for DetachResultReason {
    fn from(reason: WorkerDetachReason) -> Self {
        match reason {
            WorkerDetachReason::ResumeFailed => Self::ResumeFailed,
            WorkerDetachReason::StateReadFailed => Self::StateReadFailed,
            WorkerDetachReason::ReleaseStepFailed => Self::ReleaseStepFailed,
            WorkerDetachReason::ReleaseNotObserved => Self::ReleaseNotObserved,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum WorkerReply {
    Ready {
        engine: String,
        engine_version: String,
    },
    Ack {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop_reason: Option<StopReason>,
        /// Halt, step and reset: watchpoints that matched, in set order
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        watchpoints: Vec<u64>,
        /// Halt on a semihosting call: what no status told yet, its exit too
        #[serde(default, skip_serializing_if = "Option::is_none")]
        semihosting: Option<SemihostingReport>,
    },
    Attached {
        target: String,
        /// Protocol attach used, read from probe
        transport: TargetTransport,
        /// Core 0 is Cortex-M (probe-rs core type): bit 0 is no address bit
        cortex_m: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        probe_serial: Option<String>,
        /// Capabilities established for attached target and probe
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capabilities: Option<WorkerCapabilities>,
        /// Comparator counts and memory limit for this target and probe
        ///
        /// Established by worker (append-only fields)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hardware_breakpoint_count: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        watchpoint_count: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_memory_block_bytes: Option<u32>,
        /// Longest step of the algorithms over every non-alias NVM region in ms
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flash_step_ms: Option<u32>,
        /// Longest silent time of a chip erase in ms, never below the flash step
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chip_erase_step_ms: Option<u32>,
        /// Regions of a full erase, in address order
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        erase_all_regions: Vec<EraseRegion>,
        /// The target has a debug erase sequence (probe-rs `erase_all` runs it)
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        erase_sequence: bool,
        /// Non-alias RAM of core 0 in address order (probe-rs RAM scan)
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ram_regions: Vec<RamRegion>,
        /// Clock the probe driver reports with the session open (asked or not)
        ///
        /// probe-rs worker reports it on every attach
        #[serde(default, skip_serializing_if = "Option::is_none")]
        speed_khz: Option<u32>,
        /// Core of named target and part of chip, only when they differ
        #[serde(default, skip_serializing_if = "Option::is_none")]
        core_mismatch: Option<String>,
        /// Clear of watchpoints an earlier worker left failed
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        watchpoints_may_stay: bool,
    },
    /// Core state before release and as left
    ///
    /// `reason` says why it was not left running
    Detached {
        initial_state: DetachState,
        resulting_state: DetachState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<WorkerDetachReason>,
        target_state_uncertain: TargetStateKnowledge,
    },
    Memory {
        address: u64,
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
    },
    Register {
        name: String,
        value: u64,
        available: bool,
    },
    RegisterList {
        registers: Vec<String>,
    },
    /// Answer to `DescribeTarget`
    TargetDescription {
        target_xml: String,
        memory_map_xml: String,
        /// List position is the GDB register number
        registers: Vec<GdbRegister>,
    },
    /// Interim flash command progress (before final reply)
    FlashProgress {
        stage: FlashStage,
        bytes_done: u64,
        total_bytes: u64,
    },
    FlashResult {
        bytes_written: u64,
        outcome: FlashOutcome,
        /// Core restarted to run new image (finished program, run reset done)
        restarted: bool,
        /// RTT block address of a finished ELF program (symbol defined)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rtt_control_block: Option<u64>,
        /// Lowest flash address of the image,
        /// none for an erase or an image with no data
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lowest_address: Option<u64>,
        /// Warning lines of a program outside boot flash,
        /// of a base address the image does not use,
        /// of a failed reset halt after a program (last line)
        /// or of an erase that could not keep the core
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        warnings: Vec<String>,
        /// What a verify did to the target (set on every verify reply)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verify_effect: Option<VerifyEffect>,
        /// Core sits at a reset halt probe-rs reported Ok, nothing ran
        /// on it after (absent: not known)
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        reset_halted: bool,
    },
    /// Final reply of target command stopped at its safe point
    ///
    /// Not the reply to the cancel itself
    /// Flash stopped before doing anything, read or write at a chunk end
    Cancelled {
        target_request_id: u64,
        /// Bytes a memory write completed before it stopped (else 0)
        #[serde(default, skip_serializing_if = "is_zero")]
        completed_bytes: u64,
    },
    /// Cancel reply (whether target will stop at its safe point)
    CancelAck {
        target_request_id: u64,
        will_stop: bool,
    },
    Shutdown,
    Error {
        code: WorkerErrorCode,
        message: String,
        target_state_uncertain: TargetStateKnowledge,
        /// probe-rs started no step that may change flash (absent: it may have)
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        flash_unchanged: bool,
        /// What a verify did to the target (set on every verify reply)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verify_effect: Option<VerifyEffect>,
    },
    /// Target probe-rs detected and the wire protocol used (session dropped)
    Detected {
        target: String,
        transport: TargetTransport,
    },
    /// Core run state
    ///
    /// `stop_reason` present exactly when halted
    Status {
        run_state: WorkerRunState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop_reason: Option<StopReason>,
        /// Reset since last status (worker read DHCSR `S_RESET_ST`)
        reset_seen: bool,
        /// Semihosting calls answered since last status
        #[serde(default, skip_serializing_if = "Option::is_none")]
        semihosting: Option<SemihostingReport>,
        /// Watchpoints that matched at this halt, in the order they were set
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        watchpoints: Vec<u64>,
    },
    /// Part-way `write_memory` fault
    ///
    /// Write still all or nothing for caller
    /// `address`: start of failing chunk
    /// `completed_bytes`: bytes accepted before it (confirmed lower bound)
    WriteFault {
        code: WorkerErrorCode,
        message: String,
        target_state_uncertain: TargetStateKnowledge,
        address: u64,
        completed_bytes: u64,
    },
    /// Part-way `read_memory` fault
    ///
    /// Read still all or nothing (no data comes back)
    /// `address`: start of failing chunk
    ReadFault {
        code: WorkerErrorCode,
        message: String,
        target_state_uncertain: TargetStateKnowledge,
        address: u64,
    },
    /// Answer to `RttAttach` (channels in control block order)
    RttAttached {
        up_channels: Vec<RttUpChannel>,
        down_channels: Vec<RttDownChannel>,
        /// Address of the control block found
        #[serde(default, skip_serializing_if = "Option::is_none")]
        control_block: Option<u64>,
    },
    /// Answer to `RttPoll` (empty when target wrote nothing)
    ///
    /// `lost`: bytes the source saw dropped since last poll
    RttData {
        channel: u32,
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
        lost: u64,
    },
    /// Answer to `RttWrite` (fewer bytes when target buffer full)
    RttWritten {
        channel: u32,
        bytes_written: u32,
    },
    /// Answer to `LoadDebugInfo` (length of file read)
    DebugInfoLoaded {
        elf_bytes: u64,
    },
    /// Answer to `StackTrace`, frame 0 the current pc
    ///
    /// `truncated`: walk reached `max_frames` or the budget dropped frames
    StackTrace {
        frames: Vec<StackFrameInfo>,
        truncated: bool,
    },
}

impl WorkerReply {
    /// Ack with no matched watchpoint
    pub const fn ack(stop_reason: Option<StopReason>) -> Self {
        Self::Ack {
            stop_reason,
            watchpoints: Vec::new(),
            semihosting: None,
        }
    }

    /// What a verify reply says the verify did, None when it does not say
    pub fn verify_effect(&self) -> Option<VerifyEffect> {
        match self {
            Self::FlashResult { verify_effect, .. } | Self::Error { verify_effect, .. } => {
                *verify_effect
            }
            _ => None,
        }
    }

    /// Whether a verify reply says it left the target as it was
    ///
    /// A reply that does not say counts as changed (the safe side)
    pub fn verify_kept(&self) -> bool {
        self.verify_effect() == Some(VerifyEffect::None)
    }

    /// Whether a verify with this reply may have changed the core
    ///
    /// A stop at the safe point ran nothing, any other reply that does
    /// not say it kept the target may have
    pub fn verify_touched(&self) -> bool {
        !matches!(self, Self::Cancelled { .. }) && !self.verify_kept()
    }

    /// Erase answer: nothing written, no reset, with its warning lines
    pub fn erased(warnings: Vec<String>) -> Self {
        Self::FlashResult {
            bytes_written: 0,
            outcome: FlashOutcome::Erased,
            restarted: false,
            rtt_control_block: None,
            lowest_address: None,
            warnings,
            verify_effect: None,
            reset_halted: false,
        }
    }

    /// Leaves its command outstanding (progress only)
    pub fn is_interim(&self) -> bool {
        match self {
            Self::FlashProgress { .. } => true,
            Self::Ready { .. }
            | Self::Ack { .. }
            | Self::Attached { .. }
            | Self::Detached { .. }
            | Self::Memory { .. }
            | Self::Register { .. }
            | Self::RegisterList { .. }
            | Self::TargetDescription { .. }
            | Self::FlashResult { .. }
            | Self::Cancelled { .. }
            | Self::CancelAck { .. }
            | Self::Shutdown
            | Self::Error { .. }
            | Self::Detected { .. }
            | Self::Status { .. }
            | Self::WriteFault { .. }
            | Self::ReadFault { .. }
            | Self::RttAttached { .. }
            | Self::RttData { .. }
            | Self::RttWritten { .. }
            | Self::DebugInfoLoaded { .. }
            | Self::StackTrace { .. } => false,
        }
    }
}

/// GDB target description register
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GdbRegister {
    pub bits: u32,
    pub source: GdbRegisterSource,
}

/// GDB register value source
///
/// By core register names (as `ReadRegister` takes them)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GdbRegisterSource {
    Single {
        name: String,
    },
    /// Two half-size registers, `low` in low half
    ///
    /// FPU d register from its two s registers
    TwoWord {
        low: String,
        high: String,
    },
    /// In GDB layout, unreadable by core
    Unavailable,
}

/// Flash stage
///
/// `Fill` (read back bytes a program keeps) is worker-only
/// Client stage is one of the other four
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashStage {
    /// Flash compared with the image before the erase (preverify)
    Compare,
    Fill,
    Erase,
    Program,
    Verify,
}

/// What a verify did to the target, worker to hub only
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyEffect {
    /// Left the target as it was
    None,
    /// Loaded a flash algorithm into target RAM and ran it
    Algorithm,
    /// Ran the target's host flash sequence
    HostSequence,
}

/// How a flash ended (frozen client words)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashOutcome {
    Programmed,
    Verified,
    VerifyFailed,
    Erased,
}

/// Semihosting calls answered since the last status
///
/// `calls` counts every call, those not served (`unsupported`) included
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemihostingReport {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pieces: Vec<SemihostingPiece>,
    pub calls: u32,
    pub unsupported: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<SemihostingExit>,
}

/// Console bytes of one stream, as the firmware wrote them
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemihostingPiece {
    pub stream: SemihostingStream,
    #[serde(with = "base64_bytes")]
    pub bytes: Vec<u8>,
}

// Memory data on wire (base64 string per contract)
pub(crate) mod base64_bytes {
    use super::{BASE64, Deserialize, Deserializer, Engine, Serializer};

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64.encode(bytes))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        BASE64.decode(text).map_err(serde::de::Error::custom)
    }
}

/// Largest RTT range scan in bytes (whole range read at once)
pub const MAX_RTT_SCAN_BYTES: u64 = 16 * 1024 * 1024;

/// Where `RttAttach` looks for control block
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RttScan {
    /// Every RAM region of target
    Ram,
    Range(RttRange),
    /// Control block at this address only
    Exact {
        address: u64,
    },
}

/// RTT scan range `start..end` (end exclusive)
///
/// Not empty and at most `MAX_RTT_SCAN_BYTES` long
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RttRangeWire", into = "RttRangeWire")]
pub struct RttRange {
    start: u64,
    end: u64,
}

impl RttRange {
    /// Range from `start` up to `end` (refused when empty or too long)
    pub fn new(start: u64, end: u64) -> Result<Self, RttRangeError> {
        if end <= start || end - start > MAX_RTT_SCAN_BYTES {
            return Err(RttRangeError { start, end });
        }
        Ok(Self { start, end })
    }

    pub fn start(self) -> u64 {
        self.start
    }

    pub fn end(self) -> u64 {
        self.end
    }
}

// RTT scan range as on wire (checked into RttRange)
#[derive(Serialize, Deserialize)]
struct RttRangeWire {
    start: u64,
    end: u64,
}

impl TryFrom<RttRangeWire> for RttRange {
    type Error = RttRangeError;

    fn try_from(wire: RttRangeWire) -> Result<Self, Self::Error> {
        Self::new(wire.start, wire.end)
    }
}

impl From<RttRange> for RttRangeWire {
    fn from(range: RttRange) -> Self {
        Self {
            start: range.start,
            end: range.end,
        }
    }
}

/// RTT scan range empty or over `MAX_RTT_SCAN_BYTES`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttRangeError {
    pub(crate) start: u64,
    pub(crate) end: u64,
}

impl fmt::Display for RttRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rtt scan range {:#x}..{:#x} is empty or over {MAX_RTT_SCAN_BYTES} bytes",
            self.start, self.end
        )
    }
}

impl std::error::Error for RttRangeError {}

/// Non-alias RAM range `start..end` of core 0, as probe-rs scans it
///
/// Not empty, no length cap (a region can pass `MAX_RTT_SCAN_BYTES`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RamRegionWire")]
pub struct RamRegion {
    pub start: u64,
    pub end: u64,
}

impl RamRegion {
    /// Length in bytes
    pub fn bytes(self) -> u64 {
        self.end.saturating_sub(self.start)
    }
}

// RAM region as on wire (checked into RamRegion)
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RamRegionWire {
    start: u64,
    end: u64,
}

impl TryFrom<RamRegionWire> for RamRegion {
    type Error = String;

    fn try_from(wire: RamRegionWire) -> Result<Self, Self::Error> {
        if wire.end <= wire.start {
            return Err(format!(
                "ram region {:#x}..{:#x} is empty",
                wire.start, wire.end
            ));
        }
        Ok(Self {
            start: wire.start,
            end: wire.end,
        })
    }
}

/// RTT up channel read length (1 to `MAX_MEMORY_BLOCK_BYTES`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "usize", into = "usize")]
pub struct RttReadBytes(usize);

impl RttReadBytes {
    pub fn new(bytes: usize) -> Result<Self, RttReadBytesError> {
        if (1..=MAX_MEMORY_BLOCK_BYTES).contains(&bytes) {
            Ok(Self(bytes))
        } else {
            Err(RttReadBytesError(bytes))
        }
    }

    pub fn get(self) -> usize {
        self.0
    }
}

impl TryFrom<usize> for RttReadBytes {
    type Error = RttReadBytesError;

    fn try_from(bytes: usize) -> Result<Self, Self::Error> {
        Self::new(bytes)
    }
}

impl From<RttReadBytes> for usize {
    fn from(bytes: RttReadBytes) -> Self {
        bytes.0
    }
}

/// RTT read length of 0 or over `MAX_MEMORY_BLOCK_BYTES`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttReadBytesError(pub(crate) usize);

impl fmt::Display for RttReadBytesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rtt read length {} is not between 1 and {MAX_MEMORY_BLOCK_BYTES}",
            self.0
        )
    }
}

impl std::error::Error for RttReadBytesError {}

/// RTT down channel bytes (at most `MAX_MEMORY_BLOCK_BYTES`)
///
/// Base64 string on wire like memory data
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RttWriteData(Vec<u8>);

impl RttWriteData {
    pub fn new(data: Vec<u8>) -> Result<Self, RttWriteDataError> {
        if data.len() > MAX_MEMORY_BLOCK_BYTES {
            return Err(RttWriteDataError(data.len()));
        }
        Ok(Self(data))
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Serialize for RttWriteData {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        base64_bytes::serialize(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for RttWriteData {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(base64_bytes::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// RTT write over `MAX_MEMORY_BLOCK_BYTES`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttWriteDataError(pub(crate) usize);

impl fmt::Display for RttWriteDataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rtt write of {} bytes is over {MAX_MEMORY_BLOCK_BYTES}",
            self.0
        )
    }
}

impl std::error::Error for RttWriteDataError {}

/// RTT up channel (target to host)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttUpChannel {
    pub number: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Buffer size in bytes
    pub size: u32,
    pub mode: Lenient<RttChannelMode>,
}

/// RTT down channel (host to target)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttDownChannel {
    pub number: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Buffer size in bytes
    pub size: u32,
}

/// What target does when its up channel buffer is full
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RttChannelMode {
    /// Drops whole write
    Skip,
    /// Writes what fits
    Trim,
    /// Waits for host to read
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerEvent {
    ProbeDisconnected,
    TargetLost,
    WorkerCrashed,
    OperationTimedOut,
    OperationCancelled,
    OutcomeUncertain,
}

/// Largest block one memory read or write moves (16 KiB)
///
/// opi-hub maximum (session `max_memory_block_bytes` is at most this)
pub const MAX_MEMORY_BLOCK_BYTES: usize = 16384;

/// Largest IPC line in bytes, both ways (content without its line ending)
pub const MAX_IPC_LINE_BYTES: usize = 1024 * 1024;

/// Marker ending a text cut to its byte limit
pub const CUT_MARKER: &str = " [cut]";

/// Cut at a char boundary so text plus [`CUT_MARKER`] fits `max_bytes`
///
/// Text within the limit comes back unchanged
pub fn cut_text(mut text: String, max_bytes: usize) -> String {
    if text.len() > max_bytes {
        text.truncate(text.floor_char_boundary(max_bytes - CUT_MARKER.len()));
        text.push_str(CUT_MARKER);
    }
    text
}

/// Bytes a peer reads for one IPC line (the cap plus a `\r\n`)
pub const IPC_LINE_READ_LIMIT: u64 = MAX_IPC_LINE_BYTES as u64 + 2;

/// IPC line refused
#[derive(Debug)]
pub enum IpcLineError {
    /// Content over [`MAX_IPC_LINE_BYTES`]
    TooLong,
    /// Content not UTF-8
    NotUtf8(FromUtf8Error),
}

impl fmt::Display for IpcLineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TooLong => "line too long",
            Self::NotUtf8(_) => "stream did not contain valid UTF-8",
        })
    }
}

impl std::error::Error for IpcLineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TooLong => None,
            Self::NotUtf8(error) => Some(error),
        }
    }
}

/// IPC line text from the bytes read for it (`\n` or `\r\n` stripped)
pub fn ipc_line(mut bytes: Vec<u8>) -> Result<String, IpcLineError> {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.len() > MAX_IPC_LINE_BYTES {
        return Err(IpcLineError::TooLong);
    }
    String::from_utf8(bytes).map_err(IpcLineError::NotUtf8)
}

// Serde skip test of a zero count
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde passes the field by reference"
)]
fn is_zero(value: &u64) -> bool {
    *value == 0
}
