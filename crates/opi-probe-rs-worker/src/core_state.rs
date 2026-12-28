//! Core state replies, stop reasons, register lookup, watchpoint units
use opi_protocol::TargetStateKnowledge::Known;
use opi_protocol::{
    EraseRegion, MAX_MEMORY_BLOCK_BYTES, RamRegion, StopReason, TargetTransport, WatchAccess,
    WorkerErrorCode, WorkerReply, WorkerRunState,
};
use probe_rs::config::{MemoryRegion, Target};
use probe_rs::{CoreStatus, CoreType, HaltReason, MemoryInterface, Session};

use crate::failure::{CoreCall, chain_message, classify_call, error, error_text};
use crate::probe_time::probed;

// Find register by architectural name (ASCII case-insensitive, exact)
//   first core name (R15), else role (PC, SP, FP, LR, PSR, MSP, PSP)
//   never ABI alias (a1, probe-rs return value r1 on R0) or FPU role
pub(crate) fn find_register<'a>(
    registers: &'a probe_rs::CoreRegisters,
    name: &str,
) -> Option<&'a probe_rs::CoreRegister> {
    use probe_rs::RegisterRole;
    registers
        .all_registers()
        .find(|register| register.name().eq_ignore_ascii_case(name))
        .or_else(|| {
            registers.all_registers().find(|register| {
                register.roles.iter().any(|role| {
                    matches!(
                        role,
                        RegisterRole::ProgramCounter
                            | RegisterRole::StackPointer
                            | RegisterRole::FramePointer
                            | RegisterRole::ReturnAddress
                            | RegisterRole::ProcessorStatus
                            | RegisterRole::MainStackPointer
                            | RegisterRole::ProcessStackPointer
                    ) && role.to_string().eq_ignore_ascii_case(name)
                })
            })
        })
}

// Frozen stop reason after halting command (not halted gives unknown)
pub(crate) fn stop_reason(status: CoreStatus) -> StopReason {
    match status {
        CoreStatus::Halted(reason) => match reason {
            HaltReason::Request | HaltReason::External => StopReason::UserHalt,
            HaltReason::Breakpoint(_) => StopReason::Breakpoint,
            HaltReason::Watchpoint => StopReason::Watchpoint,
            HaltReason::Exception => StopReason::Fault,
            HaltReason::Step => StopReason::Step,
            HaltReason::Multiple | HaltReason::Unknown => StopReason::Unknown,
        },
        CoreStatus::Running | CoreStatus::LockedUp | CoreStatus::Sleeping | CoreStatus::Unknown => {
            StopReason::Unknown
        }
    }
}

// Status reply from probe-rs core status (sleeping reads as running)
// Unknown state refused (so opi-hub keeps its last state)
// Watchpoints: the matched addresses probe-rs kept at the halt
pub(crate) fn status_reply(status: CoreStatus, watchpoints: Vec<u64>) -> WorkerReply {
    match status {
        CoreStatus::Halted(_) => WorkerReply::Status {
            run_state: WorkerRunState::Halted,
            stop_reason: Some(stop_reason(status)),
            reset_seen: false,
            semihosting: None,
            watchpoints,
        },
        CoreStatus::Running | CoreStatus::Sleeping => WorkerReply::Status {
            run_state: WorkerRunState::Running,
            stop_reason: None,
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        },
        CoreStatus::LockedUp => WorkerReply::Status {
            run_state: WorkerRunState::LockedUp,
            stop_reason: None,
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        },
        CoreStatus::Unknown => error_text(
            WorkerErrorCode::CoreStateUnknown,
            format!("probe-rs reports the core as {status:?}"),
            Known,
        ),
    }
}

// Run mutating core operation (other failures leave state unknown)
pub(crate) fn with_core(
    session: &mut Session,
    operation: impl FnOnce(probe_rs::Core<'_>) -> Result<WorkerReply, probe_rs::Error>,
) -> WorkerReply {
    run_core(session, operation, CoreCall::Mutation)
}

// Run core read (failure is refusal or fault unless link gone)
pub(crate) fn with_core_read(
    session: &mut Session,
    operation: impl FnOnce(probe_rs::Core<'_>) -> Result<WorkerReply, probe_rs::Error>,
) -> WorkerReply {
    run_core(session, operation, CoreCall::Read)
}

// Run core wait (halt, step), a timed out wait is not a loss
pub(crate) fn with_core_wait(
    session: &mut Session,
    operation: impl FnOnce(probe_rs::Core<'_>) -> Result<WorkerReply, probe_rs::Error>,
) -> WorkerReply {
    run_core(session, operation, CoreCall::CoreWait)
}

// Run reset halt, a timed out wait leaves state unknown
pub(crate) fn with_core_reset_halt(
    session: &mut Session,
    operation: impl FnOnce(probe_rs::Core<'_>) -> Result<WorkerReply, probe_rs::Error>,
) -> WorkerReply {
    run_core(session, operation, CoreCall::ResetHalt)
}

// Run run or reset, a core that does not settle is no loss
pub(crate) fn with_core_settle(
    session: &mut Session,
    operation: impl FnOnce(probe_rs::Core<'_>) -> Result<WorkerReply, probe_rs::Error>,
) -> WorkerReply {
    run_core(session, operation, CoreCall::Settle)
}

fn run_core(
    session: &mut Session,
    operation: impl FnOnce(probe_rs::Core<'_>) -> Result<WorkerReply, probe_rs::Error>,
    call: CoreCall,
) -> WorkerReply {
    match probed(|| session.core(0).and_then(operation)) {
        Ok(reply) => reply,
        Err(failure) => {
            let (code, target_state_uncertain) = classify_call(&failure, call);
            error(code, &failure, target_state_uncertain)
        }
    }
}

// Build attach reply (Cortex-M from core 0 type, none gives false)
#[allow(
    clippy::too_many_arguments,
    reason = "attach facts are separate inputs, one caller"
)]
pub(crate) fn attached_reply(
    target: &str,
    transport: TargetTransport,
    probe_serial: Option<String>,
    hardware_breakpoint_count: Option<u32>,
    watchpoint_count: Option<u32>,
    flash_step_ms: Option<u32>,
    chip_erase_step_ms: Option<u32>,
    erase_all_regions: Vec<EraseRegion>,
    core_type: Option<CoreType>,
    ram_regions: Vec<RamRegion>,
    speed_khz: Option<u32>,
    clear_failed: Option<&[String; 2]>,
) -> WorkerReply {
    WorkerReply::Attached {
        target: target.into(),
        transport,
        cortex_m: core_type.is_some_and(|core| core.is_cortex_m()),
        probe_serial,
        capabilities: None,
        hardware_breakpoint_count,
        watchpoint_count,
        max_memory_block_bytes: u32::try_from(MAX_MEMORY_BLOCK_BYTES).ok(),
        flash_step_ms,
        chip_erase_step_ms,
        erase_all_regions,
        erase_sequence: false,
        ram_regions,
        speed_khz,
        core_mismatch: None,
        watchpoints_may_stay: clear_failed.is_some(),
    }
}
// Core types an Arm CPUID part number can be, None for an unknown part
// v7-M and v7E-M are one kind (a chip file may name either for the same core)
fn part_core_types(part: u32) -> Option<&'static [CoreType]> {
    match part {
        // Cortex-M0, M1, M0+
        0xC20 | 0xC21 | 0xC60 => Some(&[CoreType::Armv6m]),
        // Cortex-M3, M4, M7
        0xC23 | 0xC24 | 0xC27 => Some(&[CoreType::Armv7m, CoreType::Armv7em]),
        // Cortex-M23, M33, M55, M85
        0xD20..=0xD23 => Some(&[CoreType::Armv8m]),
        _ => None,
    }
}

// Text on a named core that is not the chip's, None when same or not known
// CPUID read only for a Cortex-M name, only Arm's own part numbers compared
pub(crate) fn core_mismatch(
    named: Option<CoreType>,
    read_cpuid: impl FnOnce() -> Option<u32>,
) -> Option<String> {
    let named = named.filter(CoreType::is_cortex_m)?;
    let cpuid = read_cpuid()?;
    if cpuid >> 24 != ARM_IMPLEMENTER {
        return None;
    }
    let part = (cpuid >> 4) & 0xFFF;
    (!part_core_types(part)?.contains(&named))
        .then(|| format!("target core {named:?}, chip CPUID part {part:#X}"))
}

// RAM the probe-rs RTT scan reads, in address order, no open Core
// Filter RAM and not alias as probe-rs does, plus core 0 and non-empty
pub(crate) fn ram_regions(target: &Target) -> Vec<RamRegion> {
    let Some(core) = target.cores.first() else {
        return Vec::new();
    };
    let mut regions: Vec<RamRegion> = target
        .memory_map
        .iter()
        .filter(|region| region.cores().contains(&core.name))
        .filter_map(MemoryRegion::as_ram_region)
        .filter(|region| !region.is_alias && region.range.start < region.range.end)
        .map(|region| RamRegion {
            start: region.range.start,
            end: region.range.end,
        })
        .collect();
    regions.sort_by_key(|region| region.start);
    regions
}

// Old watchpoints may stay (clear failed)
const WATCHPOINTS_MAY_STAY: &str = "opi-probe-rs-worker: attach: probe-rs could not read the watchpoint count or clear the watchpoints, so watchpoints set before this attach may still be set.";

/// Clear watchpoints an earlier worker left, at attach
///
///   units: None when the count could not be read (clear still tried)
///   return: two log lines when the clear failed, the attach goes on
pub(crate) fn clear_left_watchpoints<E: std::error::Error + 'static>(
    units: Option<u32>,
    clear: impl FnOnce() -> Result<(), E>,
) -> Option<[String; 2]> {
    if units == Some(0) {
        return None;
    }
    let failure = clear().err()?;
    Some([
        WATCHPOINTS_MAY_STAY.to_owned(),
        format!(
            "opi-probe-rs-worker: attach: clearing hardware watchpoints failed: {}",
            chain_message(&failure)
        ),
    ])
}

/// Wipe watchpoints before a set or clear while the attach wipe is owed
///
///   owed: cleared once a wipe works, kept when it fails
///   return: the wipe failure, which answers the command
pub(crate) fn wipe_if_owed(
    core: &mut probe_rs::Core<'_>,
    owed: &mut bool,
) -> Result<(), probe_rs::Error> {
    if *owed {
        core.wipe_hw_watchpoints()?;
        *owed = false;
    }
    Ok(())
}

pub(crate) fn watch_access(access: WatchAccess) -> probe_rs::WatchpointAccess {
    match access {
        WatchAccess::Read => probe_rs::WatchpointAccess::Read,
        WatchAccess::Write => probe_rs::WatchpointAccess::Write,
        WatchAccess::Access => probe_rs::WatchpointAccess::ReadWrite,
    }
}

// CPUID base register (same address on v6-M, v7-M, v8-M)
// Implementer in bits 31:24, part number in bits 15:4
pub(crate) const CPUID: u64 = 0xE000_ED00;
const ARM_IMPLEMENTER: u32 = 0x41;
// Debug halting control and status register (same on v6-M, v7-M, v8-M)
// probe-rs fork armv6m.rs:32, armv7m.rs:42, armv8m.rs:691
pub(crate) const DHCSR: u64 = 0xE000_EDF0;
// Sticky reset bit, cleared by any DHCSR read (DDI 0419E C1.6.3)
const S_RESET_ST: u32 = 1 << 25;
// Breakpoint unit control (FP_CTRL on v7-M and v8-M, BP_CTRL on v6-M)
// probe-rs fork armv6m.rs:206, armv7m.rs:436, armv8m.rs:1117
pub(crate) const FP_CTRL: u64 = 0xE000_2000;
// KEY (bit 1) must be set for ENABLE (bit 0) to be written
const FP_CTRL_KEY_ENABLE: u32 = 0b11;
// Debug exception and monitor control
pub(crate) const DEMCR: u64 = 0xE000_EDFC;
// TRCENA on v7-M and v8-M, DWTENA on v6-M (local reset clears it there)
// probe-rs fork armv6m.rs:384, armv7m.rs:325, armv8m.rs:1043
const DEMCR_DWT_ENABLE: u32 = 1 << 24;
// VC_CORERESET, halts the core at a reset (same on v6-M, v7-M, v8-M)
const DEMCR_RESET_CATCH: u32 = 1;

// Reset seen by a DHCSR read, kept until a status reports it
#[derive(Debug, Default)]
pub(crate) struct ResetLatch(bool);

impl ResetLatch {
    pub(crate) fn note(&mut self, dhcsr: u32) {
        self.0 |= dhcsr & S_RESET_ST != 0;
    }

    // Report once (latch then clear)
    pub(crate) fn take(&mut self) -> bool {
        std::mem::take(&mut self.0)
    }

    pub(crate) fn clear(&mut self) {
        self.0 = false;
    }

    pub(crate) fn is_set(&self) -> bool {
        self.0
    }
}

// Read DHCSR and keep its reset bit (probe-rs never keeps it)
pub(crate) fn note_reset(
    memory: &mut impl MemoryInterface,
    latch: &mut ResetLatch,
) -> Result<(), probe_rs::Error> {
    latch.note(memory.read_word_32(DHCSR)?);
    Ok(())
}

// Note the reset bit on a Cortex-M core only (others read nothing)
pub(crate) fn note_reset_if(
    memory: &mut impl MemoryInterface,
    cortex_m: bool,
    latch: &mut ResetLatch,
) -> Result<(), probe_rs::Error> {
    if cortex_m {
        note_reset(memory, latch)?;
    }
    Ok(())
}

// Note reset bit first (probe-rs clears it on its reads)
pub(crate) fn note_core_reset(
    core: &mut probe_rs::Core<'_>,
    latch: &mut ResetLatch,
) -> Result<(), probe_rs::Error> {
    let cortex_m = core.core_type().is_cortex_m();
    note_reset_if(core, cortex_m, latch)
}

// Whether the reset catch is on (Cortex-M only, others read nothing)
pub(crate) fn reset_catch_set(
    memory: &mut impl MemoryInterface,
    cortex_m: bool,
) -> Result<bool, probe_rs::Error> {
    Ok(cortex_m && memory.read_word_32(DEMCR)? & DEMCR_RESET_CATCH != 0)
}

// Turn breakpoint and DWT units on again after reset, then report it
//   return: false and nothing written when no reset is latched
//   a failed write keeps the latch
pub(crate) fn restore_after_reset(
    memory: &mut impl MemoryInterface,
    latch: &mut ResetLatch,
) -> Result<bool, probe_rs::Error> {
    if !latch.is_set() {
        return Ok(false);
    }
    memory.write_word_32(FP_CTRL, FP_CTRL_KEY_ENABLE)?;
    let demcr = memory.read_word_32(DEMCR)?;
    memory.write_word_32(DEMCR, demcr | DEMCR_DWT_ENABLE)?;
    Ok(latch.take())
}
