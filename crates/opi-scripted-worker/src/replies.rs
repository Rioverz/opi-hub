//! Scenario and plain replies to each worker command, and detach

use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use opi_protocol::{
    DetachState, FALLBACK_ERASE_WARNING, FlashOutcome, FlashRegion, FlashStage, FrameLocation,
    ImageFormat, ImageRun, MAX_MEMORY_BLOCK_BYTES, RESET_HALT_FAILED_WARNING, RamRegion,
    ResetAfterProgram, RttChannelMode, RttDownChannel, RttReadBytes, RttUpChannel, RttWriteData,
    StackFrameInfo, StopReason, TargetStateKnowledge, TargetTransport, VERIFY_RAN_WARNING,
    VerifyEffect, WorkerCommand, WorkerDetachReason, WorkerErrorCode, WorkerReply, WorkerRunState,
    outside_boot_warnings, unused_base_warning,
};
use opi_worker_runtime::Answer;

use crate::adapter::ScriptedAdapter;
use crate::consts::{
    DELAYED, FLASH_FAULT_PAGE, FLASH_FAULT_SECTOR, HOLD_READ_LIMIT, IMAGE_CONTROL,
    IMAGE_COUNTER_WORD, IMAGE_MAGIC, IMAGE_WORDS, IMAGE_WRITTEN_WORD, RTT_DOWN_SIZE, RTT_ECHO_SIZE,
    RTT_FLOOD_BUFFER, RTT_FLOOD_LINE, RTT_FLOOD_SIZE, RTT_SCRIPTED_TEXT, RTT_SLOW_POLL, RTT_STALL,
    RTT_STALL_AFTER, RTT_TERMINAL_SIZE, SLOW_DETACH, SLOW_HELLO, SLOW_REGISTER_ROUNDS, SLOW_STATUS,
    SLOW_STEP, SLOW_WRITE, SMALL_MEMORY_BLOCK_BYTES, UNANSWERED_FOR, UNAVAILABLE_REGISTER,
};
use crate::description::{CORE_REGISTERS, erase_all_regions, full_erase_line};
use crate::detection::scripted_detection;
use crate::fixture::{CHIP_ERASE_STEP_MS, attaches_before};
use crate::log::{log, log_failed, untimed};
use crate::scenario::Scenario;
use crate::semihosting::ConsoleStatus;
use crate::startup::wait_for;

// Log line of a failed reset halt after a program
const PROGRAM_HALT_FAILED: &str = "program-reset-halt-failed";
// Log line of a failed run reset after a program
const PROGRAM_RUN_FAILED: &str = "program-reset-run-failed";
// Status that reads a reset (the attach status is the first)
const RESET_STATUS: usize = 3;
// Fixture RAM, one region a single opi-hub scan step covers
const SCRIPTED_RAM: RamRegion = RamRegion {
    start: 0x2000_0000,
    end: 0x2000_4000,
};
// Control block address any scan finds (inside the fixture RAM)
const SCRIPTED_BLOCK: u64 = 0x2000_0400;
// List R0-R7 too (--list-core-registers, set once at start)
static CORE_REGISTERS_LISTED: OnceLock<bool> = OnceLock::new();
// R0 to R7 listed with it (as the real worker names r0-r7)
const LISTED_CORE_REGISTERS: usize = 8;

pub(crate) fn set_core_registers_listed(on: bool) {
    let _ = CORE_REGISTERS_LISTED.set(on);
}

/// Refusal detail of wrong-image-on-program (worker gate wording)
pub(crate) const WRONG_IMAGE_DETAIL: &str =
    "image built for v7E-M cannot run on this target's Armv6m core";

pub(crate) fn scripted_error(code: WorkerErrorCode) -> WorkerReply {
    WorkerReply::Error {
        code,
        message: format!("scripted {}", code.as_str()),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}

// Asked cJTAG form refused as probe-rs refuses it on a CMSIS-DAP probe
// (the scripted probe is CMSIS-DAP, which cannot drive cJTAG)
fn cjtag_refused(asked: Option<TargetTransport>) -> Option<WorkerReply> {
    let form = match asked? {
        TargetTransport::Cjtag => "cJTAG",
        TargetTransport::CjtagShort => "cJTAG (Short OAC)",
        TargetTransport::Swd | TargetTransport::Jtag => return None,
    };
    Some(WorkerReply::Error {
        code: WorkerErrorCode::TransportSelectFailed,
        message: format!("The probe does not support the {form} protocol."),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    })
}

// First bytes of every ELF file
const ELF_MAGIC: &[u8] = b"\x7fELF";

// Fixed frames a stack trace answers (leaf, inlined caller, main)
fn scripted_frames() -> [StackFrameInfo; 3] {
    [
        StackFrameInfo {
            function: "scripted_leaf".into(),
            pc: 0x0800_0140,
            inlined: false,
            location: Some(FrameLocation {
                file: "src/main.rs".into(),
                line: Some(12),
                column: Some(5),
            }),
        },
        StackFrameInfo {
            function: "scripted_inline".into(),
            pc: 0x0800_0120,
            inlined: true,
            location: Some(FrameLocation {
                file: "src/main.rs".into(),
                line: Some(20),
                column: None,
            }),
        },
        StackFrameInfo {
            function: "scripted_main".into(),
            pc: 0x0800_0100,
            inlined: false,
            location: None,
        },
    ]
}

// Command log holds this line (a worker before this one wrote it)
pub(crate) fn logged(path: Option<&std::path::Path>, line: &str) -> bool {
    path.and_then(|path| std::fs::read_to_string(path).ok())
        .is_some_and(|logged| logged.lines().any(|logged| untimed(logged) == line))
}

impl ScriptedAdapter {
    // Scenario reply over plain one (slow ones sleep, stay plain)
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per scenario, every scenario named"
    )]
    pub(crate) fn scenario_reply(&mut self, command: &WorkerCommand) -> Option<WorkerReply> {
        // Run refused after an acked breakpoint set (as refused-on-run)
        if self.refuse_run_after_breakpoint
            && self.breakpoint_acked
            && matches!(command, WorkerCommand::Run)
        {
            return Some(scripted_error(WorkerErrorCode::TargetOperationFailed));
        }
        if matches!(command, WorkerCommand::FlashEraseRange { .. })
            && std::mem::take(&mut self.erase_warning_owed)
        {
            return Some(WorkerReply::erased(vec![FALLBACK_ERASE_WARNING.to_owned()]));
        }
        if self.refuses_rearm(command) {
            return Some(scripted_error(WorkerErrorCode::TargetOperationFailed));
        }
        match self.scenario {
            // Refuse non-detect (proves caller only detects)
            Scenario::DetectOnly if !matches!(command, WorkerCommand::Detect { .. }) => {
                Some(WorkerReply::Error {
                    code: WorkerErrorCode::InvalidWorkerState,
                    message: "scripted unexpected_command".into(),
                    target_state_uncertain: TargetStateKnowledge::Known,
                    flash_unchanged: false,
                    verify_effect: None,
                })
            }
            // Probe refuses every asked clock
            Scenario::RefusesSpeed
                if matches!(
                    command,
                    WorkerCommand::Attach {
                        speed_khz: Some(_),
                        ..
                    }
                ) =>
            {
                Some(scripted_error(WorkerErrorCode::UnsupportedSpeed))
            }
            // Range erase refused before any erase: outside boot flash, or no
            // single flash algorithm (known error once, later erases done)
            scenario @ (Scenario::EraseRangeOutsideBoot | Scenario::EraseRangeKnownError)
                if matches!(command, WorkerCommand::FlashEraseRange { .. }) =>
            {
                Some(scripted_error(
                    if scenario == Scenario::EraseRangeOutsideBoot {
                        WorkerErrorCode::UnsupportedFlashRegion
                    } else {
                        self.scenario = Scenario::Success;
                        WorkerErrorCode::FlashEraseFailed
                    },
                ))
            }
            // Erase that could not keep the core (ran as plain probe-rs)
            Scenario::KeepCoreRefused
                if matches!(
                    command,
                    WorkerCommand::FlashErase { .. } | WorkerCommand::FlashEraseRange { .. }
                ) =>
            {
                Some(WorkerReply::erased(vec![FALLBACK_ERASE_WARNING.to_owned()]))
            }
            Scenario::TypedFailure => Some(WorkerReply::Error {
                code: WorkerErrorCode::ReadFailed,
                message: "requested typed failure".into(),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            }),
            Scenario::UncertainOnDetach if matches!(command, WorkerCommand::Detach) => {
                Some(WorkerReply::Error {
                    code: WorkerErrorCode::TargetOperationFailed,
                    message: "scripted uncertain detach".into(),
                    target_state_uncertain: TargetStateKnowledge::Uncertain,
                    flash_unchanged: false,
                    verify_effect: None,
                })
            }
            Scenario::WrongImageOnProgram
                if matches!(command, WorkerCommand::FlashProgram { .. }) =>
            {
                Some(WorkerReply::Error {
                    code: WorkerErrorCode::FlashGateRejected,
                    message: WRONG_IMAGE_DETAIL.into(),
                    target_state_uncertain: TargetStateKnowledge::Known,
                    flash_unchanged: false,
                    verify_effect: None,
                })
            }
            // A verify writes nothing, so it has no write to fail
            Scenario::UncertainOnFlash | Scenario::UncertainAfterProgress
                if command.is_flash() && !matches!(command, WorkerCommand::FlashVerify { .. }) =>
            {
                let (code, message) = if matches!(
                    command,
                    WorkerCommand::FlashErase { .. } | WorkerCommand::FlashEraseRange { .. }
                ) {
                    (
                        WorkerErrorCode::FlashEraseFailed,
                        format!(
                            "Failed to erase flash sector at address {FLASH_FAULT_SECTOR:#010x}."
                        ),
                    )
                } else {
                    (
                        WorkerErrorCode::FlashFailed,
                        format!(
                            "The page write of the page at address {FLASH_FAULT_PAGE:#010x} failed."
                        ),
                    )
                };
                Some(WorkerReply::Error {
                    code,
                    message,
                    target_state_uncertain: TargetStateKnowledge::Uncertain,
                    flash_unchanged: false,
                    verify_effect: None,
                })
            }
            // Verify alone compares, writes nothing
            Scenario::VerifyFailedOnProgram
                if matches!(command, WorkerCommand::FlashVerify { .. }) =>
            {
                Some(WorkerReply::FlashResult {
                    bytes_written: 0,
                    outcome: FlashOutcome::VerifyFailed,
                    restarted: false,
                    rtt_control_block: None,
                    lowest_address: None,
                    warnings: Vec::new(),
                    verify_effect: Some(VerifyEffect::None),
                    reset_halted: false,
                })
            }
            // Program readback differs (written, known wrong)
            Scenario::VerifyFailedOnProgram
                if matches!(command, WorkerCommand::FlashProgram { .. }) =>
            {
                Some(WorkerReply::FlashResult {
                    bytes_written: FLASH_BYTES,
                    outcome: FlashOutcome::VerifyFailed,
                    restarted: false,
                    rtt_control_block: None,
                    lowest_address: None,
                    warnings: Vec::new(),
                    verify_effect: None,
                    reset_halted: false,
                })
            }
            Scenario::LossOnDetach if matches!(command, WorkerCommand::Detach) => {
                Some(target_lost("scripted link loss"))
            }
            Scenario::RefusedOnDetach if matches!(command, WorkerCommand::Detach) => {
                Some(scripted_error(WorkerErrorCode::CoreNotHalted))
            }
            // Resume refused, state known (core stays halted)
            Scenario::RefusedOnRun if matches!(command, WorkerCommand::Run) => {
                Some(scripted_error(WorkerErrorCode::TargetOperationFailed))
            }
            // Reset halt refused, state known (runs on after load)
            Scenario::RefusedOnResetHalt if matches!(command, WorkerCommand::ResetHalt { .. }) => {
                Some(scripted_error(WorkerErrorCode::TargetOperationFailed))
            }
            // Register read of the running core refused (as production)
            Scenario::RefusedOnResetHalt
                if self.halted.is_none()
                    && matches!(command, WorkerCommand::ReadRegister { .. }) =>
            {
                Some(scripted_error(WorkerErrorCode::CoreNotHalted))
            }
            // Halt refused, state known (nothing changes)
            Scenario::RefusedOnHalt if matches!(command, WorkerCommand::Halt { .. }) => {
                Some(scripted_error(WorkerErrorCode::CoreNotHalted))
            }
            // Worker cannot describe core
            Scenario::DescribeRefused if matches!(command, WorkerCommand::DescribeTarget) => {
                Some(scripted_error(WorkerErrorCode::ReadFailed))
            }
            // Core with FPU (description adds d0 from S0 and S1)
            Scenario::FpuRegisters if matches!(command, WorkerCommand::DescribeTarget) => {
                Some(crate::description::with_fpu())
            }
            // Memory block limit far below largest GDB read, or zero
            Scenario::SmallMemoryBlocks | Scenario::ZeroMemoryBlocks
                if matches!(command, WorkerCommand::Attach { .. }) =>
            {
                let mut attached = self.plain_reply(command.clone());
                if let WorkerReply::Attached {
                    max_memory_block_bytes,
                    ..
                } = &mut attached
                {
                    *max_memory_block_bytes =
                        Some(if self.scenario == Scenario::ZeroMemoryBlocks {
                            0
                        } else {
                            SMALL_MEMORY_BLOCK_BYTES
                        });
                }
                Some(attached)
            }
            // Flash map of 2 MiB in 128 KiB blocks, large GDB load and H743
            Scenario::LargeFlash | Scenario::H743Silicon
                if matches!(command, WorkerCommand::DescribeTarget) =>
            {
                Some(crate::description::with_large_flash())
            }
            // Main flash plus the second region (load outside boot flash)
            Scenario::SecondFlashRegion if matches!(command, WorkerCommand::DescribeTarget) => {
                Some(crate::description::with_second_region())
            }
            // Registers wider than opi-hub reads as one or two words
            Scenario::WideRegisters if matches!(command, WorkerCommand::DescribeTarget) => {
                Some(crate::description::with_wide_registers())
            }
            // One register core cannot give
            Scenario::UnavailableRegister if matches!(command, WorkerCommand::ReadRegister { name } if name == UNAVAILABLE_REGISTER) => {
                Some(WorkerReply::Register {
                    name: UNAVAILABLE_REGISTER.into(),
                    value: 0,
                    available: false,
                })
            }
            // Reads refused while running (session stays as it was)
            Scenario::ReadRefused
                if matches!(
                    command,
                    WorkerCommand::ReadRegister { .. }
                        | WorkerCommand::ListRegisters
                        | WorkerCommand::ReadMemory { .. }
                ) =>
            {
                Some(WorkerReply::Error {
                    code: WorkerErrorCode::CoreNotHalted,
                    message: "scripted running core".into(),
                    target_state_uncertain: TargetStateKnowledge::Known,
                    flash_unchanged: false,
                    verify_effect: None,
                })
            }
            // Read faults half way in whole words (no data back)
            Scenario::ReadFault => read_fault(command),
            // Read fault answering a write (no worker may send it)
            Scenario::ReadFaultOnWrite if matches!(command, WorkerCommand::WriteMemory { .. }) => {
                Some(WorkerReply::ReadFault {
                    code: WorkerErrorCode::AccessFault,
                    message: "scripted read fault".into(),
                    target_state_uncertain: TargetStateKnowledge::Known,
                    address: 0,
                })
            }
            // Write faults half way (first half accepted in words)
            Scenario::WriteFault if matches!(command, WorkerCommand::WriteMemory { .. }) => {
                let WorkerCommand::WriteMemory { address, data, .. } = command else {
                    unreachable!()
                };
                let completed_bytes = (data.len() as u64 / 8) * 4;
                Some(WorkerReply::WriteFault {
                    code: WorkerErrorCode::AccessFault,
                    message: "scripted write fault".into(),
                    target_state_uncertain: TargetStateKnowledge::Known,
                    address: address + completed_bytes,
                    completed_bytes,
                })
            }
            // Write fault answering a read (no worker may send it)
            Scenario::WriteFaultOnRead if matches!(command, WorkerCommand::ReadMemory { .. }) => {
                Some(WorkerReply::WriteFault {
                    code: WorkerErrorCode::AccessFault,
                    message: "scripted write fault".into(),
                    target_state_uncertain: TargetStateKnowledge::Known,
                    address: 0,
                    completed_bytes: 0,
                })
            }
            // Core refuses one register (as a running core does)
            Scenario::RegisterRefused if matches!(command, WorkerCommand::ReadRegister { name } if name == "sp") => {
                Some(WorkerReply::Error {
                    code: WorkerErrorCode::CoreNotHalted,
                    message: "scripted register refusal".into(),
                    target_state_uncertain: TargetStateKnowledge::Known,
                    flash_unchanged: false,
                    verify_effect: None,
                })
            }
            Scenario::UncertainOnRead if matches!(command, WorkerCommand::ReadMemory { .. }) => {
                Some(WorkerReply::Error {
                    code: WorkerErrorCode::TargetOperationFailed,
                    message: "scripted uncertain outcome".into(),
                    target_state_uncertain: TargetStateKnowledge::Uncertain,
                    flash_unchanged: false,
                    verify_effect: None,
                })
            }
            // Target lost on read, state uncertain
            // Hub-side fixture, production read losses answer known
            Scenario::LostOnRead if matches!(command, WorkerCommand::ReadMemory { .. }) => {
                Some(WorkerReply::Error {
                    code: WorkerErrorCode::TargetLost,
                    message: "scripted uncertain loss".into(),
                    target_state_uncertain: TargetStateKnowledge::Uncertain,
                    flash_unchanged: false,
                    verify_effect: None,
                })
            }
            Scenario::Delayed => {
                self.sleep(DELAYED);
                None
            }
            // Console replay (answered calls as the real worker reports them)
            Scenario::SemihostingConsole | Scenario::SemihostingRdimon
                if matches!(command, WorkerCommand::Status) =>
            {
                Some(self.console_status())
            }
            // Reading halt reason clears it (as DFSR on silicon)
            // Later status on same halt says unknown
            Scenario::WatchpointHit => self.watchpoint_hit(command),
            Scenario::StatusReasonClears if matches!(command, WorkerCommand::Status) => {
                Some(match self.plain_reply(command.clone()) {
                    WorkerReply::Status {
                        run_state: WorkerRunState::Halted,
                        stop_reason,
                        ..
                    } => WorkerReply::Status {
                        run_state: WorkerRunState::Halted,
                        stop_reason: if std::mem::replace(&mut self.reason_read, true) {
                            Some(StopReason::Unknown)
                        } else {
                            stop_reason
                        },
                        reset_seen: false,
                        semihosting: None,
                        watchpoints: Vec::new(),
                    },
                    reply => {
                        self.reason_read = false;
                        reply
                    }
                })
            }
            // Reads drift, writes never hold (no readback, no undo)
            Scenario::RegisterDrift
                if matches!(
                    command,
                    WorkerCommand::ReadRegister { .. } | WorkerCommand::WriteRegister { .. }
                ) =>
            {
                // Ack write without holding it
                let WorkerCommand::ReadRegister { name } = command else {
                    return Some(WorkerReply::ack(None));
                };
                self.drift += 1;
                Some(WorkerReply::Register {
                    name: name.clone(),
                    value: self.drift,
                    available: true,
                })
            }
            // External resume (register reads find core running)
            Scenario::ExternalResume if matches!(command, WorkerCommand::ReadRegister { .. }) => {
                self.halted = None;
                Some(scripted_error(WorkerErrorCode::CoreNotHalted))
            }
            // Nth status since attach reads a reset (halted core then runs)
            // Replacement after --crash-after-reset reports none
            Scenario::ExternalResetRunning | Scenario::ExternalResetHalted
                if matches!(command, WorkerCommand::Status)
                    && self.attached
                    && !(self.crash_after_reset && self.replacement) =>
            {
                self.statuses += 1;
                (self.statuses == RESET_STATUS).then(|| self.reset_status())
            }
            // Second poll finds the block id gone (target reset)
            Scenario::RttHeaderChanged if matches!(command, WorkerCommand::RttPoll { .. }) => {
                self.rtt_polls += 1;
                (self.rtt_polls == 2).then(|| scripted_error(WorkerErrorCode::RttCorrupted))
            }
            Scenario::SlowStatus if matches!(command, WorkerCommand::Status) => {
                self.sleep(SLOW_STATUS);
                None
            }
            Scenario::SlowDetach if matches!(command, WorkerCommand::Detach) => {
                self.sleep(SLOW_DETACH);
                None
            }
            Scenario::SlowCore
                if matches!(
                    command,
                    WorkerCommand::ReadRegister { .. } | WorkerCommand::WriteRegister { .. }
                ) =>
            {
                let round = self.register_rounds.saturating_sub(1) % SLOW_REGISTER_ROUNDS.len();
                self.sleep(SLOW_REGISTER_ROUNDS[round]);
                None
            }
            Scenario::SlowCore if matches!(command, WorkerCommand::Step) => {
                self.sleep(SLOW_STEP);
                None
            }
            Scenario::SlowRead if matches!(command, WorkerCommand::ReadMemory { .. }) => {
                if let Some(release) = &self.read_hold {
                    wait_for(release, HOLD_READ_LIMIT);
                } else {
                    self.sleep(SLOW_HELLO);
                }
                None
            }
            Scenario::SlowWrite if matches!(command, WorkerCommand::WriteMemory { .. }) => {
                self.sleep(SLOW_WRITE);
                None
            }
            Scenario::RttFloodSlowPoll if matches!(command, WorkerCommand::RttPoll { .. }) => {
                self.sleep(RTT_SLOW_POLL);
                None
            }
            // First poll once the stall time is due stalls (only once)
            Scenario::RttFloodStallOnce if matches!(command, WorkerCommand::RttPoll { .. }) => {
                let due = self
                    .flood_started
                    .is_some_and(|started| started.elapsed() >= RTT_STALL_AFTER);
                if due && !self.rtt_stalled {
                    self.rtt_stalled = true;
                    self.sleep(RTT_STALL);
                }
                None
            }
            // Rebuild of a hung session fails (first worker attached)
            Scenario::StatusHang
                if matches!(command, WorkerCommand::Attach { .. }) && self.replacement =>
            {
                Some(scripted_error(WorkerErrorCode::TargetAttachFailed))
            }
            // First worker loses target on read, state known as production
            // Replacement reads normally
            Scenario::KnownLossOnRead
                if matches!(command, WorkerCommand::ReadMemory { .. }) && !self.replacement =>
            {
                Some(target_lost("scripted known loss"))
            }
            Scenario::SlowRecovery
            | Scenario::ProbeSwappedOnRestart
            | Scenario::FactsChangeOnRestart
                if matches!(command, WorkerCommand::ReadMemory { .. }) =>
            {
                Some(target_lost("scripted target loss"))
            }
            Scenario::AttachBlockOnce
            | Scenario::BlockOnDetach
            | Scenario::BlockOnDetachIgnoreShutdown
            | Scenario::SlowDetach
            | Scenario::Crash
            | Scenario::CrashAfterProgress
            | Scenario::CrashOnDetach
            | Scenario::CrashOnFirstFlash
            | Scenario::CrashOnFlash
            | Scenario::CrashOnFlashRestartFails
            | Scenario::RttPollLostOnce
            | Scenario::SemihostingConsole
            | Scenario::SemihostingRdimon
            | Scenario::ExternalResetHalted
            | Scenario::ExternalResetRunning
            | Scenario::RttHeaderChanged
            | Scenario::CrashOnRead
            | Scenario::CrashOnReadReattachBlock
            | Scenario::CrashOnReadReattachFailsTwice
            | Scenario::CrashOnReadRegister
            | Scenario::CrashOnReadRestartFails
            | Scenario::CrashOnRunningStatus
            | Scenario::DescribeRefused
            | Scenario::DiscoverFail
            | Scenario::EraseRangeOutsideBoot
            | Scenario::EraseRangeKnownError
            | Scenario::DiscoverHang
            | Scenario::ExitOnCancel
            | Scenario::ExternalResume
            | Scenario::FactsChangeOnRestart
            | Scenario::FillProgress
            | Scenario::FpuRegisters
            | Scenario::H743Silicon
            | Scenario::HelloOtherVersion
            | Scenario::HoldBeforeSafePoint
            | Scenario::HoldProgress
            | Scenario::DetectBlockOnce
            | Scenario::DetectOnly
            | Scenario::IdleExitOnce
            | Scenario::IgnoreShutdown
            | Scenario::VerifyRunsAlgorithm
            | Scenario::JtagOnly
            | Scenario::AttachLocked
            | Scenario::KnownLossOnRead
            | Scenario::LargeFlash
            | Scenario::SecondFlashRegion
            | Scenario::LossOnDetach
            | Scenario::LostOnRead
            | Scenario::Malformed
            | Scenario::MalformedOnRead
            | Scenario::MissingSerial
            | Scenario::OldVersionOnRead
            | Scenario::OtherProbe
            | Scenario::ProbeGone
            | Scenario::ProbeSwappedOnRestart
            | Scenario::ProgressPastIdle
            | Scenario::KeepCoreRefused
            | Scenario::VerifyProgressPastIdle
            | Scenario::StallInVerify
            | Scenario::Pinned
            | Scenario::PinnedBreakpoints
            | Scenario::PinnedComparators
            | Scenario::PinnedNoCapabilities
            | Scenario::ReadFaultOnWrite
            | Scenario::ReadRefused
            | Scenario::RefusedOnDetach
            | Scenario::RefusedOnHalt
            | Scenario::RefusedOnResetHalt
            | Scenario::RefusedOnRun
            | Scenario::RefusesSpeed
            | Scenario::RegisterDrift
            | Scenario::RegisterRefused
            | Scenario::RepeatedProgress
            | Scenario::ResetCatch
            | Scenario::ResetFailsAfterProgram
            | Scenario::Rtt
            | Scenario::RttFlood
            | Scenario::RttFloodSlowPoll
            | Scenario::RttFloodStallOnce
            | Scenario::SlowHello
            | Scenario::SlowRead
            | Scenario::SlowCore
            | Scenario::SlowRecovery
            | Scenario::SlowExit
            | Scenario::SlowShutdown
            | Scenario::SlowStatus
            | Scenario::SlowWrite
            | Scenario::SmallMemoryBlocks
            | Scenario::StaleGeneration
            | Scenario::StallAfterProgress
            | Scenario::StallBetweenChunks
            | Scenario::StallIgnoringCancel
            | Scenario::StatusHang
            | Scenario::StatusReasonClears
            | Scenario::StatusUnknownReason
            | Scenario::Success
            | Scenario::Timeout
            | Scenario::TimeoutOnDetach
            | Scenario::TimeoutOnFlash
            | Scenario::TimeoutOnLaterStatus
            | Scenario::TimeoutOnRead
            | Scenario::TimeoutOnReadRegister
            | Scenario::TimeoutOnStepReattachBlock
            | Scenario::UnavailableRegister
            | Scenario::UncertainAfterProgress
            | Scenario::UncertainOnDetach
            | Scenario::UncertainOnFlash
            | Scenario::UncertainOnRead
            | Scenario::UnknownCode
            | Scenario::UnknownSilicon
            | Scenario::UnknownStopReason
            | Scenario::VerifyFailedOnProgram
            | Scenario::WideRegisters
            | Scenario::WriteFault
            | Scenario::WriteFaultOnRead
            | Scenario::WrongImageOnProgram
            | Scenario::ZeroMemoryBlocks => None,
        }
    }

    // Watchpoint-hit replies (None leaves the plain reply)
    // A running core stops at the watched data by the next status
    fn watchpoint_hit(&mut self, command: &WorkerCommand) -> Option<WorkerReply> {
        let armed = self.watch_armed && !self.watched.is_empty();
        match command {
            WorkerCommand::WatchpointSet { address, .. } => {
                if !self.watched.contains(address) {
                    self.watched.push(*address);
                }
                self.watch_armed = true;
                None
            }
            WorkerCommand::WatchpointClear { address } => {
                self.watched.retain(|watched| watched != address);
                None
            }
            WorkerCommand::Status if armed && self.halted.is_none() => {
                self.watch_armed = false;
                self.halted = Some(StopReason::Watchpoint);
                Some(self.watched_status())
            }
            WorkerCommand::Status if self.halted == Some(StopReason::Watchpoint) => {
                Some(self.watched_status())
            }
            WorkerCommand::Halt { .. } | WorkerCommand::Step if armed => {
                match self.plain_reply(command.clone()) {
                    WorkerReply::Ack {
                        stop_reason: Some(_),
                        ..
                    } => {
                        self.watch_armed = false;
                        self.halted = Some(StopReason::Watchpoint);
                        Some(WorkerReply::Ack {
                            stop_reason: Some(StopReason::Watchpoint),
                            watchpoints: self.watched.clone(),
                            semihosting: None,
                        })
                    }
                    other => Some(other),
                }
            }
            _ => None,
        }
    }

    // Status naming the set watchpoints (core halted on them)
    fn watched_status(&mut self) -> WorkerReply {
        match self.plain_reply(WorkerCommand::Status) {
            WorkerReply::Status {
                run_state,
                stop_reason,
                reset_seen,
                semihosting,
                ..
            } => WorkerReply::Status {
                run_state,
                stop_reason,
                reset_seen,
                semihosting,
                watchpoints: self.watched.clone(),
            },
            other => other,
        }
    }

    // Sleep as probe library time (reply stays plain)
    fn sleep(&mut self, delay: Duration) {
        self.simulated = delay;
        thread::sleep(delay);
    }

    // Session RAM byte (last written, else 0)
    // Unwritten byte on small blocks XORs its address (blocks differ)
    fn memory_byte(&self, address: u64) -> u8 {
        if let Some(byte) = self.image_byte(address) {
            return byte;
        }
        self.memory.get(&address).copied().unwrap_or_else(|| {
            // Fold all address bytes (low byte alone repeats every 256 B)
            if self.scenario == Scenario::SmallMemoryBlocks {
                address
                    .to_le_bytes()
                    .into_iter()
                    .fold(0, |folded, byte| folded ^ byte)
            } else {
                0
            }
        })
    }

    // Image control words with the flag (magic, made, kept, else 0)
    // Shadows session RAM (a write there never shows on a read)
    fn image_byte(&self, address: u64) -> Option<u8> {
        let offset = address
            .checked_sub(IMAGE_CONTROL)
            .filter(|offset| self.flood_image && *offset < 4 * IMAGE_WORDS)?;
        let flood = self.flood.as_ref();
        let word = match offset / 4 {
            0 => u64::from(IMAGE_MAGIC),
            IMAGE_COUNTER_WORD => flood.map_or(0, |flood| flood.made),
            IMAGE_WRITTEN_WORD => flood.map_or(0, |flood| flood.kept),
            _ => 0,
        };
        word.to_le_bytes()
            .get(usize::try_from(offset % 4).ok()?)
            .copied()
    }

    fn read_memory(&self, address: u64, length: usize) -> WorkerReply {
        WorkerReply::Memory {
            address,
            data: (0_u64..)
                .take(length)
                .map(|offset| self.memory_byte(address.wrapping_add(offset)))
                .collect(),
        }
    }

    fn write_memory(&mut self, address: u64, data: &[u8]) -> WorkerReply {
        for (offset, byte) in (0_u64..).zip(data) {
            self.memory.insert(address.wrapping_add(offset), *byte);
        }
        WorkerReply::ack(None)
    }

    // Reply with no scenario in the way
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per command, every command named"
    )]
    pub(crate) fn plain_reply(&mut self, command: WorkerCommand) -> WorkerReply {
        match command {
            WorkerCommand::Attach { .. } if self.attached => {
                scripted_error(WorkerErrorCode::AlreadyAttached)
            }
            WorkerCommand::Attach { .. } if self.probe_gone => {
                scripted_error(WorkerErrorCode::ProbeSelectionRequired)
            }
            // Detect opens the probe too (a killed holder leaves it held)
            WorkerCommand::Attach { .. } | WorkerCommand::Detect { .. } if !self.open_probe() => {
                scripted_error(WorkerErrorCode::ProbeOpenFailed)
            }
            WorkerCommand::Attach {
                target,
                transport,
                under_reset,
                speed_khz,
                ..
            } => self.attach(target, transport, under_reset, speed_khz),
            WorkerCommand::Detach => self.detach(),
            WorkerCommand::Detect { transport } => self.detect_asked(transport),
            // Erase gate and region checked first (as production)
            WorkerCommand::FlashErase {
                authorize_destructive: false,
                ..
            } => scripted_error(WorkerErrorCode::FlashGateRejected),
            WorkerCommand::FlashErase { region, .. } if region != FlashRegion::Main => {
                scripted_error(WorkerErrorCode::UnsupportedFlashRegion)
            }
            _ if !self.attached => scripted_error(WorkerErrorCode::NotAttached),
            WorkerCommand::Status => {
                self.take_self_halt();
                WorkerReply::Status {
                    run_state: if self.halted.is_some() {
                        WorkerRunState::Halted
                    } else if self.lock_up {
                        WorkerRunState::LockedUp
                    } else {
                        WorkerRunState::Running
                    },
                    stop_reason: self.halted,
                    reset_seen: false,
                    semihosting: None,
                    watchpoints: Vec::new(),
                }
            }
            WorkerCommand::ReadMemory {
                address, length, ..
            } => {
                if self.flood_image {
                    self.fill_flood();
                }
                self.read_memory(address, length)
            }
            WorkerCommand::ReadRegister { name } => WorkerReply::Register {
                value: self.registers.get(&name).copied().unwrap_or(0),
                name,
                available: true,
            },
            WorkerCommand::WriteRegister { name, value } => {
                self.registers.insert(name, value);
                WorkerReply::ack(None)
            }
            WorkerCommand::ListRegisters => {
                let mut registers = vec!["pc".into(), "sp".into()];
                if CORE_REGISTERS_LISTED.get() == Some(&true) {
                    registers.extend(
                        CORE_REGISTERS[..LISTED_CORE_REGISTERS]
                            .iter()
                            .map(|name| (*name).to_owned()),
                    );
                }
                WorkerReply::RegisterList { registers }
            }
            WorkerCommand::DescribeTarget => crate::description::description(),
            WorkerCommand::FlashProgram {
                image_path,
                format,
                base_address,
                verify,
                runs,
                reset,
                ..
            } => {
                let base = base_address.filter(|_| format == ImageFormat::Raw);
                self.program(&image_path, base, &runs, verify, reset)
            }
            WorkerCommand::FlashVerify { image_path, .. } => self.verify(&image_path),
            // Names its regions as the worker does
            WorkerCommand::FlashErase {
                erase_all: true, ..
            } => WorkerReply::erased(vec![full_erase_line()]),
            WorkerCommand::FlashErase { .. } | WorkerCommand::FlashEraseRange { .. } => {
                WorkerReply::erased(Vec::new())
            }
            WorkerCommand::Halt { .. } => self.run_control(RunControl::Halt),
            WorkerCommand::Step => self.run_control(RunControl::Step),
            WorkerCommand::ResetHalt { .. } => self.run_control(RunControl::ResetHalt),
            WorkerCommand::Run => self.run_control(RunControl::Run),
            WorkerCommand::Reset => self.run_control(RunControl::Reset),
            WorkerCommand::WriteMemory { address, data, .. } => self.write_memory(address, &data),
            WorkerCommand::RttAttach { .. } => self.rtt_attach(),
            WorkerCommand::RttPoll { channel, max_bytes } => self.rtt_poll(channel, max_bytes),
            WorkerCommand::RttWrite { channel, data } => self.rtt_write(channel, &data),
            WorkerCommand::LoadDebugInfo { elf_path } => self.load_debug_info(&elf_path),
            WorkerCommand::StackTrace { max_frames } => self.stack_trace(max_frames),
            WorkerCommand::BreakpointSet { .. }
            | WorkerCommand::BreakpointClear { .. }
            | WorkerCommand::WatchpointSet { .. }
            | WorkerCommand::WatchpointClear { .. }
            // Runtime answers these itself (never reach here)
            | WorkerCommand::Hello { .. }
            | WorkerCommand::Shutdown
            | WorkerCommand::Cancel { .. } => WorkerReply::ack(None),
        }
    }

    // A core that halted on its own reads halted
    fn take_self_halt(&mut self) {
        if self.halted.is_none() && (self.text_read || !self.self_halt_after_text) {
            self.halted = self.self_halt;
        }
    }

    // Production worker stop reasons (a halt keeps those of a halted core)
    // Then one image flood clock step after the halt state is set
    fn run_control(&mut self, command: RunControl) -> WorkerReply {
        let reply = match command {
            RunControl::Halt => {
                if let Some(delay) = self.halt_delay {
                    thread::sleep(delay);
                }
                self.take_self_halt();
                let held = self.console.holds().or(self.halted);
                self.halt(held.unwrap_or(StopReason::UserHalt))
            }
            // Core not halted is refused (as production), nothing changes
            RunControl::Step => {
                self.take_self_halt();
                if self.halted.is_none() {
                    return scripted_error(WorkerErrorCode::CoreNotHalted);
                }
                self.halt(StopReason::Step)
            }
            RunControl::ResetHalt => self.halt(StopReason::Reset),
            RunControl::Reset if self.scenario == Scenario::ResetCatch => {
                self.halt(StopReason::Reset)
            }
            RunControl::Run | RunControl::Reset => {
                self.halted = None;
                self.text_read = false;
                WorkerReply::ack(None)
            }
        };
        match command {
            RunControl::Halt | RunControl::Step => self.pause_flood(),
            RunControl::ResetHalt | RunControl::Reset => self.restart_flood(),
            RunControl::Run => self.resume_flood(),
        }
        reply
    }

    // Control block only under rtt scenarios (any scan finds it)
    // Flood up 0 starts empty, its lines count from first attach
    fn rtt_attach(&mut self) -> WorkerReply {
        if !matches!(
            self.scenario,
            Scenario::Rtt
                // Halted try at the old block after a failed program
                | Scenario::VerifyFailedOnProgram
                | Scenario::RttFlood
                | Scenario::RttFloodSlowPoll
                | Scenario::RttFloodStallOnce
                | Scenario::RttPollLostOnce
                | Scenario::RttHeaderChanged
                | Scenario::ExternalResetHalted
                | Scenario::ExternalResetRunning
        ) {
            return scripted_error(WorkerErrorCode::RttNotFound);
        }
        let flood = self.flood.is_some();
        let text = if flood {
            if self.flood_started.is_none() {
                let now = Instant::now();
                self.flood_started = Some(now);
                // A halted core starts the image clock stopped
                if self.flood_image && self.halted.is_some() {
                    self.flood_paused = Some(now);
                }
            }
            // The image keeps up 0 unread bytes (its buffer is target RAM)
            match self.rtt.take() {
                Some([up, _]) if self.flood_image => up,
                _ => Vec::new(),
            }
        } else {
            RTT_SCRIPTED_TEXT.as_bytes().to_vec()
        };
        self.rtt = Some([text, Vec::new()]);
        let name = |name: &str| Some(name.to_owned());
        WorkerReply::RttAttached {
            up_channels: vec![
                RttUpChannel {
                    number: 0,
                    name: name("Terminal"),
                    size: if flood {
                        RTT_FLOOD_SIZE
                    } else {
                        RTT_TERMINAL_SIZE
                    },
                    mode: RttChannelMode::Skip.into(),
                },
                RttUpChannel {
                    number: 1,
                    name: name("Echo"),
                    size: RTT_ECHO_SIZE,
                    mode: RttChannelMode::Block.into(),
                },
            ],
            down_channels: vec![RttDownChannel {
                number: 0,
                name: name("Terminal"),
                size: u32::from(RTT_DOWN_SIZE),
            }],
            control_block: Some(SCRIPTED_BLOCK),
        }
    }

    // Up 0 scripted text and up 1 echo of down 0 (each polled once)
    // Flood fills up 0 to now before it drains
    fn rtt_poll(&mut self, channel: u32, max_bytes: RttReadBytes) -> WorkerReply {
        // Flood poll cost adds to any scenario delay
        if channel == 0
            && self.flood.is_some()
            && let Some(cost) = self.rtt_poll_cost
        {
            self.simulated += cost;
            thread::sleep(cost);
        }
        if channel == 0 {
            self.fill_flood();
        }
        let Some(up) = self.rtt.as_mut() else {
            return scripted_error(WorkerErrorCode::RttNotAttached);
        };
        let Some(pending) = usize::try_from(channel)
            .ok()
            .and_then(|channel| up.get_mut(channel))
        else {
            return scripted_error(WorkerErrorCode::RttChannelMissing);
        };
        let data: Vec<u8> = pending
            .drain(..pending.len().min(max_bytes.get()))
            .collect();
        self.text_read |= !data.is_empty();
        WorkerReply::RttData {
            channel,
            data,
            lost: std::mem::take(&mut self.rtt_lost),
        }
    }

    // Flood up 0 filled to now (nothing with no rtt handle)
    // An image flood counts no time while the core is halted
    fn fill_flood(&mut self) {
        let (Some(up), Some(flood), Some(started)) =
            (self.rtt.as_mut(), self.flood.as_mut(), self.flood_started)
        else {
            return;
        };
        let now = self.flood_paused.unwrap_or_else(Instant::now);
        flood.fill(&mut up[0], now.saturating_duration_since(started));
    }

    // Image flood clock stops on a halt or step
    fn pause_flood(&mut self) {
        if self.flood_image && self.flood_started.is_some() && self.flood_paused.is_none() {
            self.flood_paused = Some(Instant::now());
        }
    }

    // Image flood clock goes on from where it stopped
    fn resume_flood(&mut self) {
        if let (Some(paused), Some(started)) = (self.flood_paused.take(), self.flood_started) {
            self.flood_started = Some(started + paused.elapsed());
        }
    }

    // Image flood starts again at line 0 (reset, reflash, boot)
    // Stopped while the reset leaves the core halted
    fn restart_flood(&mut self) {
        if !self.flood_image {
            return;
        }
        if let Some(flood) = self.flood.as_mut() {
            flood.restart();
        }
        let now = Instant::now();
        let started = self.flood_started.is_some();
        if started {
            self.flood_started = Some(now);
        }
        self.flood_paused = (started && self.halted.is_some()).then_some(now);
    }

    // Down 0 takes at most its size and echoes it on up 1
    fn rtt_write(&mut self, channel: u32, data: &RttWriteData) -> WorkerReply {
        let Some(up) = self.rtt.as_mut() else {
            return scripted_error(WorkerErrorCode::RttNotAttached);
        };
        if channel != 0 {
            return scripted_error(WorkerErrorCode::RttChannelMissing);
        }
        // Data over u16 bytes is over down size too
        let count = u16::try_from(data.as_slice().len())
            .map_or(RTT_DOWN_SIZE, |len| len.min(RTT_DOWN_SIZE));
        up[1].extend(data.as_slice().iter().take(usize::from(count)));
        WorkerReply::RttWritten {
            channel,
            bytes_written: u32::from(count),
        }
    }

    // Status of a console scenario (exit halts as semihosting exit)
    fn console_status(&mut self) -> WorkerReply {
        let (halt, report) = match self.console.status(self.scenario) {
            ConsoleStatus::Running(report) => (None, Some(report)),
            ConsoleStatus::Exited(report) => (Some(StopReason::SemihostingExit), Some(report)),
            ConsoleStatus::Breakpoint => (Some(StopReason::Breakpoint), None),
            ConsoleStatus::Plain(report) => (None, report),
        };
        if halt.is_some() {
            self.halted = halt;
        }
        match self.plain_reply(WorkerCommand::Status) {
            WorkerReply::Status {
                run_state,
                stop_reason,
                reset_seen,
                ..
            } => WorkerReply::Status {
                run_state,
                stop_reason,
                reset_seen,
                semihosting: report,
                watchpoints: Vec::new(),
            },
            other => other,
        }
    }

    // Status reply reporting an outside reset
    // Halted variant runs from then on (as a reset with no catch)
    fn reset_status(&mut self) -> WorkerReply {
        if self.scenario == Scenario::ExternalResetHalted {
            self.halted = None;
            self.self_halt = None;
        }
        self.reset_reported = true;
        match self.plain_reply(WorkerCommand::Status) {
            WorkerReply::Status {
                run_state,
                stop_reason,
                ..
            } => WorkerReply::Status {
                run_state,
                stop_reason,
                reset_seen: true,
                semihosting: None,
                watchpoints: Vec::new(),
            },
            other => other,
        }
    }

    // Refuse first set at --refuse-rearm address after the reset
    fn refuses_rearm(&mut self, command: &WorkerCommand) -> bool {
        let (WorkerCommand::BreakpointSet { address, .. }
        | WorkerCommand::WatchpointSet { address, .. }) = command
        else {
            return false;
        };
        if !self.reset_reported || self.refuse_rearm != Some(*address) {
            return false;
        }
        self.refuse_rearm = None;
        true
    }

    // Detected reply, or the cJTAG refusal before any detection
    fn detect_asked(&self, transport: Option<TargetTransport>) -> WorkerReply {
        cjtag_refused(transport).unwrap_or_else(|| self.detect(transport))
    }

    // Attached reply with the fixture facts
    // Named on asked transport or SWD (jtag-only JTAG), else detection
    fn attach(
        &mut self,
        target: Option<String>,
        transport: Option<TargetTransport>,
        under_reset: bool,
        speed_khz: Option<u32>,
    ) -> WorkerReply {
        if let Some(refused) = cjtag_refused(transport) {
            return refused;
        }
        if self.scenario == Scenario::AttachLocked {
            return scripted_error(WorkerErrorCode::TargetLocked);
        }
        // Second and third logged attach fail as a lost probe link
        if self.scenario == Scenario::CrashOnReadReattachFailsTwice
            && matches!(attaches_before(self.command_log.as_deref()), 2 | 3)
        {
            return scripted_error(WorkerErrorCode::ProbeFailed);
        }
        let (target, transport) = match target {
            Some(name) if self.scenario == Scenario::JtagOnly => (name, TargetTransport::Jtag),
            Some(name) => (name, transport.unwrap_or(TargetTransport::Swd)),
            None => match scripted_detection(self.detection_file.as_deref(), transport) {
                Ok(detected) => detected,
                Err(reply) => return *reply,
            },
        };
        self.attached = true;
        self.halted = under_reset.then_some(StopReason::Reset);
        // An attach under reset boots the image again
        if under_reset {
            self.restart_flood();
        } else {
            self.resume_flood();
        }
        WorkerReply::Attached {
            target,
            transport,
            // Fixture targets are Cortex-M unless --other-core
            cortex_m: !self.other_core,
            probe_serial: self.opened_serial.clone(),
            capabilities: self.capabilities,
            // Fixture facts beside fixture capabilities (none: counts read as 0)
            hardware_breakpoint_count: self.restart_breakpoint_units.or(Some(
                match self.capabilities {
                    Some(caps) if caps.hardware_breakpoints => 4,
                    _ => 0,
                },
            )),
            watchpoint_count: Some(match self.capabilities {
                Some(caps) if caps.watchpoints => 2,
                _ => 0,
            }),
            max_memory_block_bytes: self
                .capabilities
                .and_then(|_| u32::try_from(MAX_MEMORY_BLOCK_BYTES).ok()),
            // None keeps the hub default flash idle
            flash_step_ms: self.flash_step_ms,
            chip_erase_step_ms: self.flash_step_ms.map(|_| CHIP_ERASE_STEP_MS),
            erase_all_regions: erase_all_regions(),
            erase_sequence: false,
            ram_regions: vec![SCRIPTED_RAM],
            // Echo asked clock as CMSIS-DAP does, else --report-speed-khz
            speed_khz: speed_khz.or(self.reported_speed_khz),
            core_mismatch: None,
            watchpoints_may_stay: false,
        }
    }

    // Finished program resets core and runs or halts it (as production)
    // bytes_written: file length, or the runs total of a GDB load
    fn program(
        &mut self,
        image_path: &str,
        base_address: Option<u64>,
        runs: &[ImageRun],
        verify: bool,
        reset: ResetAfterProgram,
    ) -> WorkerReply {
        let file_bytes = match std::fs::metadata(image_path) {
            Ok(metadata) => metadata.len(),
            Err(error) => {
                return WorkerReply::Error {
                    code: WorkerErrorCode::ImageStagingFailed,
                    message: format!("image file not read: {error}"),
                    target_state_uncertain: TargetStateKnowledge::Known,
                    flash_unchanged: false,
                    verify_effect: None,
                };
            }
        };
        let bytes_written = if runs.is_empty() {
            file_bytes
        } else {
            runs.iter().map(|run| run.length).sum()
        };
        let (halted, restarted) = match reset {
            // Failed run reset logged, core left running, not restarted
            ResetAfterProgram::Run if self.scenario == Scenario::ResetFailsAfterProgram => {
                log(self.command_log.as_deref(), PROGRAM_RUN_FAILED)
                    .unwrap_or_else(|error| log_failed(&error));
                (None, false)
            }
            ResetAfterProgram::Run => (None, true),
            // Failed reset halt logged, result kept, core runs (as production)
            ResetAfterProgram::Halt if self.scenario == Scenario::RefusedOnResetHalt => {
                log(self.command_log.as_deref(), PROGRAM_HALT_FAILED)
                    .unwrap_or_else(|error| log_failed(&error));
                (None, false)
            }
            // The reset catch reads as a fault, the reply names the reset
            ResetAfterProgram::Halt => (Some(StopReason::Fault), false),
        };
        // Failed reset halt also warns, last (as production)
        let mut warnings = self.second_region_warnings(base_address, runs, file_bytes);
        if reset == ResetAfterProgram::Halt && halted.is_none() {
            warnings.push(format!("{RESET_HALT_FAILED_WARNING}{PROGRAM_HALT_FAILED}"));
        }
        self.halted = halted;
        self.text_read = false;
        // A reflash counts as a reset
        self.restart_flood();
        WorkerReply::FlashResult {
            bytes_written,
            outcome: if verify {
                FlashOutcome::Verified
            } else {
                FlashOutcome::Programmed
            },
            restarted,
            rtt_control_block: None,
            lowest_address: None,
            warnings,
            verify_effect: None,
            reset_halted: reset == ResetAfterProgram::Halt && halted.is_some(),
        }
    }

    // Verify that matches, its effect scripted by the scenario
    fn verify(&mut self, image_path: &str) -> WorkerReply {
        if let Err(error) = std::fs::metadata(image_path) {
            return WorkerReply::Error {
                code: WorkerErrorCode::ImageStagingFailed,
                message: format!("image file not read: {error}"),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: Some(VerifyEffect::None),
            };
        }
        // A read-back verify leaves the core as it was
        let mut warnings = Vec::new();
        let mut effect = VerifyEffect::None;
        if self.scenario == Scenario::VerifyRunsAlgorithm {
            // The flash algorithm reset and halted the core
            self.halted = Some(StopReason::Reset);
            self.restart_flood();
            warnings.push(VERIFY_RAN_WARNING.to_owned());
            effect = VerifyEffect::Algorithm;
        }
        WorkerReply::FlashResult {
            bytes_written: 0,
            outcome: FlashOutcome::Verified,
            restarted: false,
            rtt_control_block: None,
            lowest_address: None,
            warnings,
            verify_effect: Some(effect),
            reset_halted: false,
        }
    }

    // Warning lines of image bytes in the second region (that scenario)
    // Client image from its base address, a GDB load from its runs
    fn second_region_warnings(
        &self,
        base_address: Option<u64>,
        runs: &[ImageRun],
        file_bytes: u64,
    ) -> Vec<String> {
        if self.scenario != Scenario::SecondFlashRegion {
            return Vec::new();
        }
        // Saturate each end so a base near the top cannot overflow
        let chunks: Vec<_> = if runs.is_empty() {
            base_address
                .map(|base| base..base.saturating_add(file_bytes))
                .into_iter()
                .collect()
        } else {
            runs.iter()
                .map(|run| run.address..run.address.saturating_add(run.length))
                .collect()
        };
        let region = (
            crate::description::data_flash_range(),
            Some(crate::description::DATA_FLASH_NAME),
        );
        outside_boot_warnings(&chunks, &[region])
    }

    // Load answer with file length, no parse; a loaded answer sets the flag
    // File without ELF magic refused (as production refuses non-ELF)
    fn load_debug_info(&mut self, elf_path: &str) -> WorkerReply {
        match std::fs::read(elf_path) {
            Ok(bytes) if bytes.starts_with(ELF_MAGIC) => {
                self.debug_info_loaded = true;
                WorkerReply::DebugInfoLoaded {
                    elf_bytes: bytes.len() as u64,
                }
            }
            Ok(_) => scripted_error(WorkerErrorCode::InvalidDebugInfo),
            Err(error) => WorkerReply::Error {
                code: WorkerErrorCode::ImageStagingFailed,
                message: format!("debug info file not read: {error}"),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            },
        }
    }

    // First max_frames of the fixed frames, in the production check order
    // truncated: at least max_frames frames (the worker's count rule)
    fn stack_trace(&mut self, max_frames: u32) -> WorkerReply {
        if !self.debug_info_loaded {
            return scripted_error(WorkerErrorCode::NoDebugInfo);
        }
        self.take_self_halt();
        if self.halted.is_none() {
            return scripted_error(WorkerErrorCode::CoreNotHalted);
        }
        let all = scripted_frames();
        let truncated = all.len() >= max_frames as usize;
        let frames = all.into_iter().take(max_frames as usize).collect();
        WorkerReply::StackTrace { frames, truncated }
    }

    // Detach as production worker (prior state, release unobserved)
    fn detach(&mut self) -> WorkerReply {
        let initial_state = if !self.attached {
            DetachState::Unknown
        } else if self.halted.is_some() {
            DetachState::Halted
        } else if self.lock_up {
            DetachState::LockedUp
        } else {
            DetachState::Running
        };
        self.attached = false;
        self.halted = None;
        self.debug_info_loaded = false;
        WorkerReply::Detached {
            initial_state,
            resulting_state: DetachState::Unknown,
            reason: Some(WorkerDetachReason::ReleaseNotObserved),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
        }
    }
}

// The five run commands plain_reply sends to run_control
#[derive(Clone, Copy)]
enum RunControl {
    Halt,
    Step,
    ResetHalt,
    Run,
    Reset,
}

// Numbered lines made at a rate (whole lines into a buffer)
#[derive(Debug)]
pub(crate) struct Flood {
    // Bytes a second
    rate: u64,
    // Lines made so far (kept or dropped; a waiting flood keeps every one)
    made: u64,
    // Lines put in the buffer
    kept: u64,
    // Full buffer holds due lines for a later fill (else drops them)
    waits: bool,
}

// Flood of an image (drops and counts on a full buffer) or plain (waits for room)
pub(crate) fn scenario_flood(rate: u64, image: bool) -> Flood {
    if image {
        Flood::new(rate)
    } else {
        Flood::waiting(rate)
    }
}

impl Flood {
    // Full buffer drops lines (their numbers stay used)
    pub(crate) fn new(rate: u64) -> Self {
        Self {
            rate,
            made: 0,
            kept: 0,
            waits: false,
        }
    }

    // Full buffer holds lines until a fill finds room (made equals kept)
    pub(crate) fn waiting(rate: u64) -> Self {
        Self {
            waits: true,
            ..Self::new(rate)
        }
    }

    // Image restart (numbers and counts from 0)
    fn restart(&mut self) {
        self.made = 0;
        self.kept = 0;
    }

    // Append lines made by elapsed (whole lines that fit, rest dropped or held)
    pub(crate) fn fill(&mut self, buffer: &mut Vec<u8>, elapsed: Duration) {
        let line = RTT_FLOOD_LINE as u128;
        let due = u64::try_from(u128::from(self.rate) * elapsed.as_millis() / 1000 / line)
            .unwrap_or(u64::MAX);
        for number in self.made..due {
            if buffer.len() + RTT_FLOOD_LINE <= RTT_FLOOD_BUFFER {
                buffer.extend(flood_line(number));
                self.kept += 1;
            } else if self.waits {
                // A waiting flood holds this line and the rest for a fill with room
                self.made = number;
                return;
            }
            // A dropping flood drops the line, its number stays used
        }
        self.made = self.made.max(due);
    }
}

// Flood line (ten digit number, space, filler, newline)
pub(crate) fn flood_line(number: u64) -> Vec<u8> {
    let mut line = format!("{number:010} ").into_bytes();
    line.resize(RTT_FLOOD_LINE - 1, b'.');
    line.push(b'\n');
    line
}

// Sleep past every test deadline, leave command unanswered
pub(crate) fn unanswered() -> Answer {
    thread::sleep(UNANSWERED_FOR);
    Answer::Raw(Vec::new())
}

// Read fault half way in whole words (None for other commands)
fn read_fault(command: &WorkerCommand) -> Option<WorkerReply> {
    let WorkerCommand::ReadMemory {
        address, length, ..
    } = command
    else {
        return None;
    };
    Some(WorkerReply::ReadFault {
        code: WorkerErrorCode::AccessFault,
        message: "scripted read fault".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        address: address.wrapping_add((*length as u64 / 8) * 4),
    })
}

// Lost target, state known (rebuild scenarios keep lost cause)
// Known as production read losses (uncertain here is a mutation)
fn target_lost(message: &str) -> WorkerReply {
    WorkerReply::Error {
        code: WorkerErrorCode::TargetLost,
        message: message.into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}

/// Scripted program bytes and each stage total
pub(crate) const FLASH_BYTES: u64 = 1;

/// Lowest image address of a flash command, and its unused base line
///
/// An elf or hex image is not parsed, main flash start stands in
pub(crate) fn image_lowest(command: &WorkerCommand) -> Option<(u64, Option<String>)> {
    let (format, base_address, runs) = match command {
        WorkerCommand::FlashProgram {
            format,
            base_address,
            runs,
            ..
        } => (*format, *base_address, runs.as_slice()),
        WorkerCommand::FlashVerify {
            format,
            base_address,
            ..
        } => (*format, *base_address, &[][..]),
        _ => return None,
    };
    let lowest = runs
        .iter()
        .map(|run| run.address)
        .min()
        .or(base_address.filter(|_| format == ImageFormat::Raw))
        .unwrap_or(crate::description::MAIN_FLASH_START.into());
    Some((lowest, unused_base_warning(format, base_address, lowest)))
}

/// Stages a flash command claims
///
/// Program erases unless told to skip it, programs, verifies when asked
/// Erase erases, any other command none
pub(crate) fn flash_stages(command: &WorkerCommand) -> Vec<FlashStage> {
    let mut stages = write_stages(command);
    // Compared before anything else, never when the erase is skipped
    if let WorkerCommand::FlashProgram {
        preverify: true,
        skip_erase: false,
        ..
    } = command
    {
        stages.insert(0, FlashStage::Compare);
    }
    stages
}

// Stages past the compare
fn write_stages(command: &WorkerCommand) -> Vec<FlashStage> {
    match command {
        // Kept bytes are read before the erase (probe-rs fill)
        WorkerCommand::FlashProgram {
            verify: true,
            skip_erase: false,
            restore_unwritten: true,
            ..
        } => vec![
            FlashStage::Fill,
            FlashStage::Erase,
            FlashStage::Program,
            FlashStage::Verify,
        ],
        WorkerCommand::FlashProgram {
            skip_erase: false,
            restore_unwritten: true,
            ..
        } => vec![FlashStage::Fill, FlashStage::Erase, FlashStage::Program],
        WorkerCommand::FlashProgram {
            verify: true,
            skip_erase: false,
            ..
        } => vec![FlashStage::Erase, FlashStage::Program, FlashStage::Verify],
        WorkerCommand::FlashProgram { verify: true, .. } => {
            vec![FlashStage::Program, FlashStage::Verify]
        }
        WorkerCommand::FlashProgram {
            skip_erase: false, ..
        } => vec![FlashStage::Erase, FlashStage::Program],
        WorkerCommand::FlashProgram { .. } => vec![FlashStage::Program],
        WorkerCommand::FlashVerify { .. } => vec![FlashStage::Verify],
        WorkerCommand::FlashErase { .. } | WorkerCommand::FlashEraseRange { .. } => {
            vec![FlashStage::Erase]
        }
        WorkerCommand::Hello { .. }
        | WorkerCommand::Attach { .. }
        | WorkerCommand::Detach
        | WorkerCommand::Halt { .. }
        | WorkerCommand::Run
        | WorkerCommand::Step
        | WorkerCommand::Reset
        | WorkerCommand::ResetHalt { .. }
        | WorkerCommand::ReadMemory { .. }
        | WorkerCommand::WriteMemory { .. }
        | WorkerCommand::ReadRegister { .. }
        | WorkerCommand::WriteRegister { .. }
        | WorkerCommand::ListRegisters
        | WorkerCommand::DescribeTarget
        | WorkerCommand::BreakpointSet { .. }
        | WorkerCommand::BreakpointClear { .. }
        | WorkerCommand::WatchpointSet { .. }
        | WorkerCommand::WatchpointClear { .. }
        | WorkerCommand::Cancel { .. }
        | WorkerCommand::Shutdown
        | WorkerCommand::Detect { .. }
        | WorkerCommand::Status
        | WorkerCommand::RttAttach { .. }
        | WorkerCommand::RttPoll { .. }
        | WorkerCommand::RttWrite { .. }
        | WorkerCommand::LoadDebugInfo { .. }
        | WorkerCommand::StackTrace { .. } => Vec::new(),
    }
}
