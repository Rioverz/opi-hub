//! probe-rs adapter (open, attach, detect, commands, wire protocol)
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use opi_protocol::TargetStateKnowledge::{Known, Uncertain};
use opi_protocol::{
    DEFAULT_HALT_TIMEOUT_MS, DetachState, EraseRegion, HostOs, RESET_HALT_FAILED_WARNING,
    ResetAfterProgram, StopReason, TargetTransport, WorkerCapabilities, WorkerCommand,
    WorkerDetachReason, WorkerErrorCode, WorkerReply,
};
use opi_worker_runtime::{OpenTime, Running, WorkerAdapter, stderr_line};
use probe_rs::architecture::arm::{ArmDebugInterface, ArmError};
use probe_rs::config::TargetSelector;
use probe_rs::probe::list::Lister;
use probe_rs::probe::{CjtagActivation, Probe, WireProtocol};
use probe_rs::rtt::{Rtt, RttTarget};
use probe_rs::{CoreStatus, MemoryInterface, Permissions, Session};

use crate::attached::{
    describe_target, flash_erase, flash_erase_all, flash_erase_range, flash_erase_sectors,
    flash_program, flash_verify, list_registers, read_register, step_instruction, target_status,
    write_register,
};
use crate::core_state::{
    CPUID, ResetLatch, attached_reply, clear_left_watchpoints, core_mismatch, note_core_reset,
    ram_regions, reset_catch_set, stop_reason, watch_access, wipe_if_owed, with_core,
    with_core_read, with_core_reset_halt, with_core_settle, with_core_wait,
};
use crate::debug_info::{self, LoadedDebugInfo};
use crate::detach::detach;
use crate::discovery::{probe_protocol, select_one, usb_probe};
use crate::failure::{
    chain_message, error, error_text, failed_attach, gone_comparator_cleared, open_failure,
    speed_refused, watchpoint_refusal,
};
use crate::families::TargetRegistry;
use crate::flash::{
    ProgramFlags, ProgramImage, chip_erase_step, erase_all_regions, erase_mark, erase_refusal,
    erase_sequence, flash_refused, has_flash_algorithm, longest_flash_step, read_memory,
    write_memory,
};
use crate::pin::probe_rs_version;
use crate::probe_time::{OPEN_TIME, PROBE_SCOPES, PROBE_TIME, probed};
use crate::probe_warn::WarnCounts;
use crate::progress::Report;
use crate::rtt;
use crate::semihosting::Console;
use crate::stack_trace;

// Core calls a run needs (probe-rs core or test double)
pub(crate) trait RunCore {
    fn status(&mut self) -> Result<CoreStatus, probe_rs::Error>;
    fn resume(&mut self) -> Result<(), probe_rs::Error>;
}

impl RunCore for probe_rs::Core<'_> {
    fn status(&mut self) -> Result<CoreStatus, probe_rs::Error> {
        probe_rs::Core::status(self)
    }

    fn resume(&mut self) -> Result<(), probe_rs::Error> {
        probe_rs::Core::run(self)
    }
}

// Core calls a reset needs (probe-rs core or test double)
pub(crate) trait ResetCore: RunCore {
    fn reset(&mut self) -> Result<(), probe_rs::Error>;
    fn reset_and_halt(&mut self, timeout: Duration) -> Result<(), probe_rs::Error>;
    fn halt(&mut self, timeout: Duration) -> Result<(), probe_rs::Error>;
    fn clear_rtt_block(&mut self, block: u64) -> Result<(), probe_rs::Error>;
    /// Whether a reset stops the core before its first instruction
    fn catches_reset(&mut self) -> Result<bool, probe_rs::Error>;
}

impl ResetCore for probe_rs::Core<'_> {
    fn reset(&mut self) -> Result<(), probe_rs::Error> {
        probe_rs::Core::reset(self)
    }

    fn reset_and_halt(&mut self, timeout: Duration) -> Result<(), probe_rs::Error> {
        probe_rs::Core::reset_and_halt(self, timeout).map(drop)
    }

    fn halt(&mut self, timeout: Duration) -> Result<(), probe_rs::Error> {
        probe_rs::Core::halt(self, timeout).map(drop)
    }

    fn clear_rtt_block(&mut self, block: u64) -> Result<(), probe_rs::Error> {
        let target = RttTarget::from(&*self);
        rtt::clear_block(self, &target, block)
    }

    fn catches_reset(&mut self) -> Result<bool, probe_rs::Error> {
        let cortex_m = self.core_type().is_cortex_m();
        reset_catch_set(self, cortex_m)
    }
}

/// Run core only if it reads halted (as probe-rs resume)
pub(crate) fn run(core: &mut (impl RunCore + ?Sized)) -> Result<WorkerReply, probe_rs::Error> {
    if !core.status()?.is_halted() {
        return Ok(WorkerReply::ack(None));
    }
    core.resume()?;
    Ok(WorkerReply::ack(None))
}

/// Halt core only if it does not read halted (as probe-rs tools do)
///
/// A halt request on a halted core would set its reason to `user_halt`
pub(crate) fn halt(
    core: &mut impl ResetCore,
    timeout: Duration,
) -> Result<WorkerReply, probe_rs::Error> {
    if !core.status()?.is_halted() {
        core.halt(timeout)?;
    }
    Ok(WorkerReply::ack(Some(stop_reason(core.status()?))))
}

/// Plain reset, first halting to clear a last attached RTT block if any
pub(crate) fn reset(
    core: &mut impl ResetCore,
    block: Option<u64>,
) -> Result<WorkerReply, probe_rs::Error> {
    let Some(block) = block else {
        core.reset()?;
        return Ok(WorkerReply::ack(None));
    };
    core.halt(Duration::from_millis(DEFAULT_HALT_TIMEOUT_MS))?;
    core.clear_rtt_block(block)?;
    core.reset()?;
    Ok(WorkerReply::ack(None))
}

/// Why the core is halted right after a plain reset (None: it runs)
///
/// Call the console serves counts as running, next status answers it
/// A failed status read says nothing, the next status tells
pub(crate) fn halted_after_reset(
    core: &mut impl ResetCore,
    console: &Console,
) -> Option<StopReason> {
    let status = core.status().ok()?;
    if !status.is_halted() || console.answers(status) {
        return None;
    }
    // probe-rs reads a reset catch as an exception, as a caught fault
    Some(if core.catches_reset().unwrap_or(false) {
        StopReason::Reset
    } else {
        stop_reason(status)
    })
}

/// Reset-halt, clear the image block then the last attached one, run
// A failed clear of the last attached block is skipped and returned
pub(crate) fn reset_clear_run(
    core: &mut impl ResetCore,
    image: Option<u64>,
    last: Option<u64>,
) -> Result<Option<probe_rs::Error>, probe_rs::Error> {
    core.reset_and_halt(Duration::from_millis(DEFAULT_HALT_TIMEOUT_MS))?;
    if let Some(image) = image {
        core.clear_rtt_block(image)?;
    }
    let skipped = last.and_then(|last| core.clear_rtt_block(last).err());
    run(core)?;
    Ok(skipped)
}

/// Reset and halt, then clear a last attached RTT block if any
pub(crate) fn reset_halt(
    core: &mut impl ResetCore,
    timeout: Duration,
    block: Option<u64>,
) -> Result<WorkerReply, probe_rs::Error> {
    core.reset_and_halt(timeout)?;
    if let Some(block) = block {
        core.clear_rtt_block(block)?;
    }
    Ok(WorkerReply::ack(Some(StopReason::Reset)))
}

/// RTT block a command clears: the last attached one, for a reset only
pub(crate) fn reset_block(command: &WorkerCommand, held: Option<u64>) -> Option<u64> {
    match command {
        WorkerCommand::Reset | WorkerCommand::ResetHalt { .. } => held,
        WorkerCommand::Hello { .. }
        | WorkerCommand::Attach { .. }
        | WorkerCommand::Detach
        | WorkerCommand::FlashProgram { .. }
        | WorkerCommand::FlashVerify { .. }
        | WorkerCommand::FlashErase { .. }
        | WorkerCommand::FlashEraseRange { .. }
        | WorkerCommand::Halt { .. }
        | WorkerCommand::Run
        | WorkerCommand::Step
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
        | WorkerCommand::StackTrace { .. } => None,
    }
}

/// Last attached RTT block after a command (pure)
pub(crate) fn last_rtt_block(forgets: bool, held: Option<u64>, last: Option<u64>) -> Option<u64> {
    if forgets { None } else { held.or(last) }
}

/// RTT block of the last image flashed that had one
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PreviousBlock(pub(crate) u64);

/// Previous block after a reply (pure)
///
/// A reply without a block keeps it (data-only image leaves it in RAM)
pub(crate) fn previous_block(
    reply: &WorkerReply,
    held: Option<PreviousBlock>,
) -> Option<PreviousBlock> {
    if let WorkerReply::FlashResult {
        rtt_control_block: Some(block),
        ..
    } = reply
    {
        Some(PreviousBlock(*block))
    } else {
        held
    }
}

/// Whether a command forgets the last attached RTT block
pub(crate) fn forgets_last_rtt_block(command: &WorkerCommand) -> bool {
    match command {
        WorkerCommand::Attach { .. } | WorkerCommand::Detach => true,
        WorkerCommand::Hello { .. }
        | WorkerCommand::FlashProgram { .. }
        | WorkerCommand::FlashVerify { .. }
        | WorkerCommand::FlashErase { .. }
        | WorkerCommand::FlashEraseRange { .. }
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
        | WorkerCommand::StackTrace { .. } => false,
    }
}

/// Whether a command keeps the erase mark (writes no flash, runs no core)
pub(crate) fn keeps_erase_mark(command: &WorkerCommand) -> bool {
    match command {
        WorkerCommand::Hello { .. }
        | WorkerCommand::Cancel { .. }
        | WorkerCommand::Status
        | WorkerCommand::ReadMemory { .. }
        | WorkerCommand::ReadRegister { .. }
        | WorkerCommand::ListRegisters
        | WorkerCommand::DescribeTarget
        | WorkerCommand::LoadDebugInfo { .. }
        | WorkerCommand::StackTrace { .. } => true,
        WorkerCommand::Attach { .. }
        | WorkerCommand::Detach
        | WorkerCommand::FlashProgram { .. }
        | WorkerCommand::FlashVerify { .. }
        | WorkerCommand::FlashErase { .. }
        | WorkerCommand::FlashEraseRange { .. }
        | WorkerCommand::Halt { .. }
        | WorkerCommand::Run
        | WorkerCommand::Step
        | WorkerCommand::Reset
        | WorkerCommand::ResetHalt { .. }
        | WorkerCommand::WriteMemory { .. }
        | WorkerCommand::WriteRegister { .. }
        | WorkerCommand::BreakpointSet { .. }
        | WorkerCommand::BreakpointClear { .. }
        | WorkerCommand::WatchpointSet { .. }
        | WorkerCommand::WatchpointClear { .. }
        | WorkerCommand::Shutdown
        | WorkerCommand::Detect { .. }
        | WorkerCommand::RttAttach { .. }
        | WorkerCommand::RttPoll { .. }
        | WorkerCommand::RttWrite { .. } => false,
    }
}

#[derive(Debug, Default)]
pub(crate) struct ProbeRsAdapter {
    pub(crate) session: Option<Session>,
    pub(crate) selector: Option<String>,
    // Built-ins plus user families from opi-hub (attach)
    pub(crate) registry: TargetRegistry,
    // Attached core watchpoint units (0 when detached, None when not read)
    pub(crate) watchpoint_units: Option<u32>,
    // Attach wipe failed and no wipe has worked since
    pub(crate) wipe_owed: bool,
    // RTT control block handle (dropped when target may restart)
    pub(crate) rtt: Option<Rtt>,
    // Block of the last RTT attach, kept after its handle drops
    pub(crate) rtt_last: Option<u64>,
    // Block of the last image flashed that had one
    pub(crate) rtt_previous: Option<PreviousBlock>,
    // probe-rs warnings since last command
    pub(crate) warns: Arc<WarnCounts>,
    // Reset read from DHCSR not yet reported by a status
    pub(crate) reset_latch: ResetLatch,
    // Main ranges a whole-main erase left blank, until a command that may change flash
    pub(crate) erased: Option<Vec<Range<u64>>>,
    // Debug info of last loaded ELF (dropped with session)
    pub(crate) debug_info: Option<LoadedDebugInfo>,
    // Semihosting console of this attach
    pub(crate) console: Console,
    // Bench lag before the named command (lag-hook builds only)
    #[cfg(feature = "lag-hook")]
    pub(crate) lag: Option<(String, std::time::Duration)>,
}

impl WorkerAdapter for ProbeRsAdapter {
    fn engine(&self) -> (&'static str, &'static str) {
        ("probe-rs", probe_rs_version())
    }

    // Memory chunk loops check their stop points
    fn stops_between_chunks(&self) -> bool {
        true
    }

    fn execute(&mut self, command: WorkerCommand) -> WorkerReply {
        self.execute_running(command, &Running::unwatched())
    }

    fn execute_running(&mut self, command: WorkerCommand, running: &Running<'_>) -> WorkerReply {
        // Named as the hub timing line names it
        #[cfg(feature = "lag-hook")]
        if let Some((name, lag)) = &self.lag
            && command.name() == name.as_str()
        {
            std::thread::sleep(*lag);
        }
        // Last attached block a reset clears
        let block = reset_block(&command, self.rtt_last);
        let forgets = forgets_last_rtt_block(&command);
        // A command that may change flash ends the mark; the next program takes it
        let erased = if keeps_erase_mark(&command) {
            None
        } else {
            self.erased.take()
        };
        self.console.note(&command);
        let flash = matches!(
            command,
            WorkerCommand::FlashProgram { .. }
                | WorkerCommand::FlashErase { .. }
                | WorkerCommand::FlashEraseRange { .. }
        );
        // Drop RTT handle whether command succeeds or fails
        let ends = command.ends_rtt_handle();
        let verify = matches!(command, WorkerCommand::FlashVerify { .. });
        if ends {
            self.rtt = None;
        }
        let reply = match command {
            WorkerCommand::Attach {
                target,
                transport,
                under_reset,
                speed_khz,
                ..
            } => self.attach(target.as_deref(), transport, under_reset, speed_khz),
            WorkerCommand::Detach => {
                let watchpoints = self.watchpoint_units != Some(0);
                let reply = self.session.as_mut().map_or(
                    // Nothing attached (nothing released or observed)
                    WorkerReply::Detached {
                        initial_state: DetachState::Unknown,
                        resulting_state: DetachState::Unknown,
                        reason: Some(WorkerDetachReason::ReleaseNotObserved),
                        target_state_uncertain: Uncertain,
                    },
                    |session| detach(session, watchpoints),
                );
                self.session = None;
                self.debug_info = None;
                self.watchpoint_units = Some(0);
                reply
            }
            WorkerCommand::Detect { transport } => self.detect_target(transport),
            // Answer refused erase before probe is needed
            command => erase_refusal(&command).unwrap_or_else(|| {
                self.execute_attached(command, running, block, erased.as_deref())
            }),
        };
        // A verify that may have run code ends the handle and the run
        let verify_ran = verify && reply.verify_touched();
        if verify_ran {
            self.rtt = None;
            self.console.verified(&reply);
        }
        let flash_kept = flash && flash_refused(&reply);
        if flash && !flash_kept {
            self.console.flashed(&reply);
        }
        // Commanded reset is no news (reset latched before it is dropped)
        if (ends && !flash_kept) || verify_ran {
            self.reset_latch.clear();
        }
        self.rtt_last = last_rtt_block(forgets, self.rtt.as_ref().map(Rtt::ptr), self.rtt_last);
        self.rtt_previous = previous_block(&reply, self.rtt_previous);
        reply
    }

    fn take_probe_time(&mut self) -> Option<Duration> {
        Some(PROBE_TIME.take())
    }

    fn take_probe_scopes(&mut self) -> Option<u64> {
        Some(PROBE_SCOPES.take())
    }

    fn take_open_time(&mut self) -> Option<OpenTime> {
        OPEN_TIME.take()
    }

    fn take_warn_tail(&mut self) -> Option<String> {
        self.warns.take_tail()
    }

    // Stop worker (release as detach, then drop session)
    fn release(&mut self) {
        let watchpoints = self.watchpoint_units != Some(0);
        if let Some(session) = self.session.as_mut() {
            detach(session, watchpoints);
        }
        self.session = None;
        self.debug_info = None;
        self.watchpoint_units = Some(0);
        self.rtt = None;
        self.erased = None;
    }
}

// Opened probe, ready for a probe-rs attach
pub(crate) struct Opened {
    pub(crate) probe: Probe,
    pub(crate) serial: Option<String>,
    // Probe's own protocol before attach (ST-LINK attach uses it)
    pub(crate) before: Option<WireProtocol>,
}

impl ProbeRsAdapter {
    // Open probe of this worker once (no retry)
    // opi-hub starts worker only after earlier voltage reads end
    //   return: probe and serial, or error reply
    fn open_selected(&self) -> Result<(Probe, Option<String>), Box<WorkerReply>> {
        let started = Instant::now();
        let opened = self.open_selected_once();
        // Adds to an earlier open of this command, if any
        let earlier = OPEN_TIME.take().map_or(Duration::ZERO, |open| open.total);
        OPEN_TIME.set(Some(OpenTime {
            total: earlier + started.elapsed(),
        }));
        opened
    }

    fn open_selected_once(&self) -> Result<(Probe, Option<String>), Box<WorkerReply>> {
        let listed = probed(|| Lister::new().list_all());
        let probe = select_one(listed, self.selector.as_deref())?;
        let serial = usb_probe(&probe).and_then(|usb| usb.serial_number.clone());
        match probed(|| probe.open()) {
            Ok(opened) => Ok((opened, serial)),
            Err(failure) => Err(Box::new(open_failure(
                &failure,
                probe_protocol(&probe),
                HostOs::current(),
            ))),
        }
    }

    // Flash step, chip erase step and erase-all regions of the target
    // Read from the target description only, defaults with no session
    fn flash_facts(&self) -> (Option<u32>, Option<u32>, Vec<EraseRegion>) {
        self.session
            .as_ref()
            .map(|session| {
                let target = session.target();
                (
                    longest_flash_step(target),
                    chip_erase_step(target),
                    erase_all_regions(target),
                )
            })
            .unwrap_or_default()
    }

    // Attach target, probe-rs auto selection when none named
    fn attach(
        &mut self,
        target: Option<&str>,
        transport: Option<TargetTransport>,
        under_reset: bool,
        speed_khz: Option<u32>,
    ) -> WorkerReply {
        if self.session.is_some() {
            return error_text(
                WorkerErrorCode::AlreadyAttached,
                "the worker already owns a session",
                Known,
            );
        }
        match self.opened_for_attach(transport, speed_khz) {
            Ok(opened) => self.attach_opened(target, opened, transport, under_reset, speed_khz),
            Err(reply) => *reply,
        }
    }

    // Attach target on an opened probe
    pub(crate) fn attach_opened(
        &mut self,
        target: Option<&str>,
        opened: Opened,
        transport: Option<TargetTransport>,
        under_reset: bool,
        speed_khz: Option<u32>,
    ) -> WorkerReply {
        let Opened {
            probe,
            serial,
            before,
        } = opened;
        let selector = target.map_or(TargetSelector::Auto, TargetSelector::from);
        let session =
            probed(|| open_session(probe, selector, under_reset, self.registry.registry()));
        match session {
            Ok(mut session) => {
                // Name probe-rs reports, the sent one when named
                let attached = session.target().name.clone();
                // Session drops (closes) on refusal, before any reply
                let used = match used_transport(session_route(&mut session), before, transport) {
                    Ok(used) => used,
                    Err((code, text)) => return error_text(code, text, Known),
                };
                // probe-rs attach cleared breakpoints of every core it can reach
                // and turned off core 0 watchpoints, best effort
                // Clear again, so a unit it left on is reported
                let units = probed(|| {
                    session
                        .core(0)
                        .and_then(|mut core| core.available_watchpoint_units())
                })
                .ok();
                let clear_failed = clear_left_watchpoints(units, || {
                    probed(|| {
                        session
                            .core(0)
                            .and_then(|mut core| core.wipe_hw_watchpoints())
                    })
                });
                for line in clear_failed.iter().flatten() {
                    stderr_line(line);
                }
                for line in release_caught_cores(&mut session, under_reset) {
                    stderr_line(&line);
                }
                self.session = Some(session);
                self.watchpoint_units = units;
                self.wipe_owed = clear_failed.is_some();
                let speed_khz = self.session.as_mut().and_then(reported_clock);
                // Comparator count from core breakpoint unit (absent if unknown)
                let hardware_breakpoint_count = probed(|| {
                    self.session
                        .as_mut()
                        .and_then(|session| session.core(0).ok())
                        .and_then(|mut core| core.available_breakpoint_units().ok())
                });
                let (flash_step_ms, chip_erase_step_ms, erase_all_regions) = self.flash_facts();
                // Core 0 type from target description (no core access, cannot fail)
                let core_type = self
                    .session
                    .as_ref()
                    .and_then(|session| session.target().cores.first().map(|core| core.core_type));
                let ram_regions = self
                    .session
                    .as_ref()
                    .map(|session| ram_regions(session.target()))
                    .unwrap_or_default();
                // Named target only (a detected name comes from the chip)
                let mismatch = core_mismatch(target.and(core_type), || {
                    probed(|| {
                        self.session
                            .as_mut()
                            .and_then(|session| session.core(0).ok())
                            .and_then(|mut core| core.read_word_32(CPUID).ok())
                    })
                });
                let mut reply = attached_reply(
                    &attached,
                    used,
                    serial,
                    hardware_breakpoint_count,
                    units,
                    flash_step_ms,
                    chip_erase_step_ms,
                    erase_all_regions,
                    core_type,
                    ram_regions,
                    speed_khz,
                    clear_failed.as_ref(),
                );
                let chip_sequence = self.session.as_ref().is_some_and(erase_sequence);
                if let WorkerReply::Attached {
                    core_mismatch,
                    capabilities,
                    erase_sequence,
                    ..
                } = &mut reply
                {
                    *core_mismatch = mismatch;
                    *capabilities = Some(self.capabilities(hardware_breakpoint_count, units));
                    *erase_sequence = chip_sequence;
                }
                reply
            }
            Err(failure) => failed_attach(target, speed_khz, &failure),
        }
    }

    // What this target can do, for the attach reply
    pub(crate) fn capabilities(
        &self,
        breakpoints: Option<u32>,
        watchpoints: Option<u32>,
    ) -> WorkerCapabilities {
        WorkerCapabilities {
            debug: true,
            flash: self
                .session
                .as_ref()
                .is_some_and(|session| has_flash_algorithm(session.target())),
            hardware_breakpoints: breakpoints.is_some_and(|count| count > 0),
            watchpoints: watchpoints.is_some_and(|count| count > 0),
            trace: false,
        }
    }

    // Open probe, select protocol, set clock (attach and detect)
    // Failures keep their typed replies (open, select, clock)
    fn opened_for_attach(
        &self,
        transport: Option<TargetTransport>,
        speed_khz: Option<u32>,
    ) -> Result<Opened, Box<WorkerReply>> {
        let (mut probe, serial) = self.open_selected()?;
        // No transport asked: probe keeps its own default
        if let Some(requested) = transport {
            let protocol = wire_protocol(requested);
            if let Err(failure) = probed(|| probe.select_protocol(protocol)) {
                return Err(Box::new(error(
                    WorkerErrorCode::TransportSelectFailed,
                    &failure,
                    Known,
                )));
            }
        }
        clocked(&mut probe, speed_khz)?;
        // Protocol field of probe, used by its own attach (ST-LINK)
        let before = probe.protocol();
        Ok(Opened {
            probe,
            serial,
            before,
        })
    }

    // Detect chip by probe-rs auto attach, then drop session
    // Runs probe-rs attach sequence (not read-only), no reset, driver clock
    fn detect_target(&self, transport: Option<TargetTransport>) -> WorkerReply {
        let Opened { probe, before, .. } = match self.opened_for_attach(transport, None) {
            Ok(opened) => opened,
            Err(reply) => return *reply,
        };
        let registry = self.registry.registry();
        match probed(|| open_session(probe, TargetSelector::Auto, false, registry)) {
            // Session drops (closes) at the end of the arm
            Ok(mut session) => {
                match used_transport(session_route(&mut session), before, transport) {
                    Ok(used) => WorkerReply::Detected {
                        target: session.target().name.clone(),
                        transport: used,
                    },
                    Err((code, text)) => error_text(code, text, Known),
                }
            }
            Err(failure) => failed_attach(None, None, &failure),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per attached command, every command named"
    )]
    fn execute_attached(
        &mut self,
        command: WorkerCommand,
        running: &Running<'_>,
        block: Option<u64>,
        erased: Option<&[Range<u64>]>,
    ) -> WorkerReply {
        let Some(session) = self.session.as_mut() else {
            return error_text(
                WorkerErrorCode::NotAttached,
                "attach a target before issuing target operations",
                Known,
            );
        };
        match command {
            WorkerCommand::Halt { timeout_ms } => with_core_wait(session, |mut core| {
                note_core_reset(&mut core, &mut self.reset_latch)?;
                if self.reset_latch.is_set() {
                    self.console.restarted();
                }
                // On a semihosting call the console knows the reason (its exit too)
                if let Some(reply) = self.console.holds(&mut core)? {
                    return Ok(reply);
                }
                let mut reply = halt(&mut core, Duration::from_millis(timeout_ms))?;
                // The core may have reached a call before the halt did
                if let Some(reply) = self.console.holds(&mut core)? {
                    return Ok(reply);
                }
                if let WorkerReply::Ack { watchpoints, .. } = &mut reply {
                    // A halt names the watchpoints that matched, as a status does
                    *watchpoints = core.matched_hw_watchpoints();
                }
                Ok(reply)
            }),
            WorkerCommand::Run => with_core_settle(session, |mut core| {
                note_core_reset(&mut core, &mut self.reset_latch)?;
                self.console.before_run(&mut core)?;
                run(&mut core)
            }),
            WorkerCommand::Step => with_core_wait(session, |mut core| {
                note_core_reset(&mut core, &mut self.reset_latch)?;
                self.console.before_run(&mut core)?;
                step_instruction(&mut core)
            }),
            // Fork reset clears DHCSR step state (provenance/probe-rs-fork.md)
            WorkerCommand::Reset => with_core_settle(session, |mut core| {
                let mut reply = reset(&mut core, block)?;
                if let WorkerReply::Ack {
                    stop_reason,
                    watchpoints,
                    ..
                } = &mut reply
                {
                    *stop_reason = halted_after_reset(&mut core, &self.console);
                    if stop_reason.is_some() {
                        *watchpoints = core.matched_hw_watchpoints();
                    }
                }
                Ok(reply)
            }),
            // Stop reason is reset (probe-rs vector catch reads as exception)
            WorkerCommand::ResetHalt { timeout_ms } => with_core_reset_halt(session, |mut core| {
                reset_halt(&mut core, Duration::from_millis(timeout_ms), block)
            }),
            WorkerCommand::ReadMemory {
                address,
                length,
                access_width,
            } => with_core_read(session, |mut core| {
                read_memory(&mut core, address, length, access_width, |done| {
                    running.stop_point(done)
                })
            }),
            WorkerCommand::WriteMemory {
                address,
                data,
                access_width,
            } => with_core(session, |mut core| {
                write_memory(&mut core, address, &data, access_width, |done| {
                    running.stop_point(done)
                })
            }),
            WorkerCommand::ReadRegister { name } => {
                read_register(session, name, &mut self.reset_latch)
            }
            WorkerCommand::WriteRegister { name, value } => write_register(
                session,
                &name,
                value,
                &mut self.reset_latch,
                &mut self.console,
            ),
            WorkerCommand::ListRegisters => list_registers(session),
            WorkerCommand::DescribeTarget => describe_target(session),
            WorkerCommand::BreakpointSet { address, .. } => {
                // The hub forgets a breakpoint it could not set again
                self.console.breakpoint_cleared(address);
                with_core(session, |mut core| {
                    core.set_hw_breakpoint(address)?;
                    self.console.breakpoint_set(address);
                    Ok(WorkerReply::ack(None))
                })
            }
            // Kept on a failed clear, since the unit may still be set
            WorkerCommand::BreakpointClear { address } => with_core(session, |mut core| {
                gone_comparator_cleared(core.clear_hw_breakpoint(address), core.architecture())?;
                self.console.breakpoint_cleared(address);
                Ok(WorkerReply::ack(None))
            }),
            WorkerCommand::WatchpointSet {
                address,
                length,
                access,
            } => with_core(session, |mut core| {
                wipe_if_owed(&mut core, &mut self.wipe_owed)?;
                match core.set_hw_watchpoint(address, length, watch_access(access)) {
                    Ok(()) => Ok(WorkerReply::ack(None)),
                    Err(failure) => watchpoint_refusal(&failure).ok_or(failure),
                }
            }),
            WorkerCommand::WatchpointClear { address } => with_core(session, |mut core| {
                wipe_if_owed(&mut core, &mut self.wipe_owed)?;
                gone_comparator_cleared(core.clear_hw_watchpoint(address), core.architecture())?;
                Ok(WorkerReply::ack(None))
            }),
            WorkerCommand::FlashProgram {
                image_path,
                format,
                base_address,
                verify,
                runs,
                reset,
                skip_erase,
                restore_unwritten,
                preverify,
                disable_double_buffering,
                skip_sections,
                chip_erase,
            } => {
                let image = ProgramImage {
                    path: Path::new(&image_path),
                    format,
                    base_address,
                    runs: &runs,
                    skip_sections: &skip_sections,
                };
                let flags = ProgramFlags {
                    verify,
                    skip_erase,
                    restore_unwritten,
                    preverify,
                    disable_double_buffering,
                    chip_erase,
                };
                let user_file = self.registry.is_from_user_file(session.target());
                flash_program(
                    session,
                    self.registry.registry(),
                    running,
                    &image,
                    flags,
                    reset,
                    erased,
                    self.rtt_last,
                    self.rtt_previous,
                    user_file,
                )
            }
            WorkerCommand::FlashVerify {
                image_path,
                format,
                base_address,
                skip_sections,
            } => {
                let image = ProgramImage {
                    path: Path::new(&image_path),
                    format,
                    base_address,
                    runs: &[],
                    skip_sections: &skip_sections,
                };
                flash_verify(
                    session,
                    self.registry.registry(),
                    &mut self.reset_latch,
                    running,
                    &image,
                )
            }
            // Authorization and region checked in execute
            // A range leaves the rest of main flash as it was (no erase mark)
            WorkerCommand::FlashErase {
                range: Some(range), ..
            } => {
                let user_file = self.registry.is_from_user_file(session.target());
                flash_erase_sectors(session, running, range, user_file)
            }
            WorkerCommand::FlashErase {
                range: None,
                erase_all,
                ..
            } => {
                let user_file = self.registry.is_from_user_file(session.target());
                let reply = if erase_all {
                    flash_erase_all(session, running, user_file)
                } else {
                    flash_erase(session, running, user_file)
                };
                self.erased = erase_mark(&reply, &session.target().memory_map);
                reply
            }
            WorkerCommand::FlashEraseRange { address, length } => {
                let user_file = self.registry.is_from_user_file(session.target());
                flash_erase_range(session, running, address, length, user_file)
            }
            WorkerCommand::Status => {
                target_status(session, &mut self.reset_latch, &mut self.console)
            }
            WorkerCommand::RttAttach { scan } => rtt::attach(session, &mut self.rtt, &scan),
            WorkerCommand::RttPoll { channel, max_bytes } => {
                rtt::poll(session, &mut self.rtt, channel, max_bytes)
            }
            WorkerCommand::RttWrite { channel, data } => {
                rtt::write(session, &mut self.rtt, channel, &data)
            }
            WorkerCommand::LoadDebugInfo { elf_path } => {
                debug_info::load(&mut self.debug_info, &elf_path)
            }
            WorkerCommand::StackTrace { max_frames } => stack_trace::stack_trace(
                session,
                self.debug_info.as_ref(),
                max_frames,
                &mut self.reset_latch,
            ),
            WorkerCommand::Hello { .. }
            | WorkerCommand::Attach { .. }
            | WorkerCommand::Detach
            | WorkerCommand::Detect { .. }
            | WorkerCommand::Cancel { .. }
            | WorkerCommand::Shutdown => error_text(
                WorkerErrorCode::InvalidWorkerState,
                "command handled by worker runtime",
                Known,
            ),
        }
    }
}

pub(crate) fn send(running: &Running<'_>, report: Report) {
    running.progress(report.stage, report.bytes_done, report.total_bytes);
}

// Reset core after program, flasher leaves it at RAM algo breakpoint
// Failed reset only logs, flash reply stands (write happened)
pub(crate) fn reset_after_program(
    session: &mut Session,
    after: ResetAfterProgram,
    image: Option<u64>,
    last: Option<u64>,
    previous: Option<PreviousBlock>,
    reply: WorkerReply,
) -> WorkerReply {
    let reset = probed(|| {
        session.core(0).and_then(|mut core| {
            clear_then_reset(&mut core, previous, program_reset(after, image, last))
        })
    });
    let (reply, line) = after_program_reset(after, reply, reset);
    if let Some(line) = line {
        stderr_line(&line);
    }
    reply
}

// Halt, clear the previous block, then reset as chosen
// Failed halt or clear only logs, the reset still runs
pub(crate) fn clear_then_reset(
    core: &mut impl ResetCore,
    previous: Option<PreviousBlock>,
    choice: ProgramReset,
) -> Result<Option<probe_rs::Error>, probe_rs::Error> {
    if let Some(PreviousBlock(block)) = previous {
        let cleared = core
            .halt(Duration::from_millis(DEFAULT_HALT_TIMEOUT_MS))
            .and_then(|()| core.clear_rtt_block(block));
        if let Err(failure) = cleared {
            stderr_line(&format!(
                "opi-probe-rs-worker: clearing the RTT block of the previously flashed image failed, skipped: {}",
                chain_message(&failure)
            ));
        }
    }
    program_reset_on(core, choice)
}

// Run the chosen post-program reset on core (Ok carries a skipped clear)
pub(crate) fn program_reset_on(
    core: &mut impl ResetCore,
    choice: ProgramReset,
) -> Result<Option<probe_rs::Error>, probe_rs::Error> {
    match choice {
        ProgramReset::Plain => core.reset().map(|()| None),
        ProgramReset::Block(image) => reset_clear_run(core, Some(image), None),
        ProgramReset::Clear { image, last } => reset_clear_run(core, image, Some(last)),
        ProgramReset::Halt => core
            .reset_and_halt(Duration::from_millis(DEFAULT_HALT_TIMEOUT_MS))
            .map(|()| None),
        ProgramReset::HaltClear(last) => {
            core.reset_and_halt(Duration::from_millis(DEFAULT_HALT_TIMEOUT_MS))?;
            Ok(core.clear_rtt_block(last).err())
        }
    }
}

/// Reset after a finished program (pure choice, no session)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProgramReset {
    /// Plain reset (no image block, no last attached block)
    Plain,
    /// Reset-halt, clear the image block header, then run
    Block(u64),
    /// Reset-halt, clear the image block then the last attached one, run
    Clear { image: Option<u64>, last: u64 },
    /// Reset and halt (GDB load)
    Halt,
    /// Reset and halt, clear the last attached block (GDB load)
    HaltClear(u64),
}

// Run clears the image block then the last attached one (once if same)
// Halt clears only the last attached block (the debugger runs the image)
pub(crate) fn program_reset(
    after: ResetAfterProgram,
    image: Option<u64>,
    last: Option<u64>,
) -> ProgramReset {
    match (after, image, last) {
        (ResetAfterProgram::Run, None, None) => ProgramReset::Plain,
        (ResetAfterProgram::Run, Some(image), None) => ProgramReset::Block(image),
        (ResetAfterProgram::Run, Some(image), Some(last)) if image == last => {
            ProgramReset::Block(image)
        }
        (ResetAfterProgram::Run, image, Some(last)) => ProgramReset::Clear { image, last },
        (ResetAfterProgram::Halt, _, None) => ProgramReset::Halt,
        (ResetAfterProgram::Halt, _, Some(last)) => ProgramReset::HaltClear(last),
    }
}

// Mark reply restarted when run reset succeeded (failed reset logs)
// A skipped clear of the last attached block logs its own line
// A failed reset halt also adds a warning line to the reply
pub(crate) fn after_program_reset(
    after: ResetAfterProgram,
    mut reply: WorkerReply,
    reset: Result<Option<probe_rs::Error>, probe_rs::Error>,
) -> (WorkerReply, Option<String>) {
    if let WorkerReply::FlashResult {
        restarted,
        warnings,
        reset_halted,
        ..
    } = &mut reply
    {
        *restarted = after == ResetAfterProgram::Run && reset.is_ok();
        // The worker's own reset and halt is the last thing that ran
        *reset_halted = after == ResetAfterProgram::Halt && reset.is_ok();
        if let (ResetAfterProgram::Halt, Err(failure)) = (after, &reset) {
            warnings.push(format!(
                "{RESET_HALT_FAILED_WARNING}{}",
                chain_message(failure)
            ));
        }
    }
    let line = match reset {
        Ok(None) => None,
        Ok(Some(skipped)) => Some(format!(
            "opi-probe-rs-worker: clearing the RTT block of the last attach after a flash program failed, skipped: {}",
            chain_message(&skipped)
        )),
        Err(failure) => Some(format!(
            "opi-probe-rs-worker: reset after a finished flash program failed: {}",
            chain_message(&failure)
        )),
    };
    (reply, line)
}

// Attach with the worker registry (built-ins plus user families)
pub(crate) fn open_session(
    probe: Probe,
    target: impl Into<TargetSelector>,
    under_reset: bool,
    registry: &probe_rs::config::Registry,
) -> Result<Session, probe_rs::Error> {
    let permissions = attach_permissions();
    if under_reset {
        probe.attach_under_reset_with_registry(target, permissions, registry)
    } else {
        probe.attach_with_registry(target, permissions, registry)
    }
}

// Clock the probe driver reports with the session open (0 as none)
pub(crate) fn reported_clock(session: &mut Session) -> Option<u32> {
    session
        .driver_mut()
        .map(|driver| driver.speed_khz())
        .filter(|&speed| speed > 0)
}

// Set asked probe clock
//   return: clock probe-rs reports, None if none asked, or refusal
pub(crate) fn clocked(
    probe: &mut Probe,
    speed_khz: Option<u32>,
) -> Result<Option<u32>, Box<WorkerReply>> {
    let Some(speed) = speed_khz else {
        return Ok(None);
    };
    match probed(|| probe.set_speed(speed)) {
        Ok(set) => Ok(Some(set)),
        Err(failure) => Err(Box::new(speed_refused(speed, &failure))),
    }
}

// No erase-all as probe-rs default (vendor unlock fails, no mass erase)
pub(crate) fn attach_permissions() -> Permissions {
    Permissions::default()
}

pub(crate) fn wire_protocol(transport: TargetTransport) -> WireProtocol {
    match transport {
        TargetTransport::Swd => WireProtocol::Swd,
        TargetTransport::Jtag => WireProtocol::Jtag,
        TargetTransport::Cjtag => WireProtocol::CJtag(CjtagActivation::Long),
        TargetTransport::CjtagShort => WireProtocol::CJtag(CjtagActivation::Short),
    }
}

// Transport for wire protocol
fn wire_transport(protocol: WireProtocol) -> TargetTransport {
    match protocol {
        WireProtocol::Swd => TargetTransport::Swd,
        WireProtocol::Jtag => TargetTransport::Jtag,
        WireProtocol::CJtag(CjtagActivation::Long) => TargetTransport::Cjtag,
        WireProtocol::CJtag(CjtagActivation::Short) => TargetTransport::CjtagShort,
    }
}

// Route probe-rs built session on
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionRoute {
    // No Arm interface and protocol probe holds after attach
    Jtag(Option<WireProtocol>),
    // Arm interface, wire protocol it reports if any
    Arm(Option<WireProtocol>),
    // Arm interface unreadable for other reason
    Unknown,
}

fn session_route(session: &mut Session) -> SessionRoute {
    match session.get_arm_interface() {
        Ok(interface) => {
            return SessionRoute::Arm(ArmDebugInterface::active_wire_protocol(&*interface));
        }
        Err(ArmError::NoArmTarget) => {}
        Err(_) => return SessionRoute::Unknown,
    }
    // attach_jtag selects cJTAG from target scan mode
    SessionRoute::Jtag(
        session
            .driver_mut()
            .and_then(|driver| driver.active_protocol()),
    )
}

// Protocol attach used, checked against one asked for
//   before: probe's protocol before attach (ST-LINK: no DAP probe)
//   JTAG route is JTAG unless probe-rs chose cJTAG in attach
//   asked jtag may come up as cJTAG from probe-rs scan mode
pub(crate) fn used_transport(
    route: SessionRoute,
    before: Option<WireProtocol>,
    asked: Option<TargetTransport>,
) -> Result<TargetTransport, (WorkerErrorCode, &'static str)> {
    let used = match route {
        SessionRoute::Jtag(after) => Some(after.map_or(TargetTransport::Jtag, wire_transport)),
        SessionRoute::Arm(after) => after.or(before).map(wire_transport),
        SessionRoute::Unknown => None,
    };
    let Some(used) = used else {
        return Err((
            WorkerErrorCode::TransportUnknown,
            "the probe did not report its protocol",
        ));
    };
    if asked.is_some_and(|requested| !requested.accepts_used(used)) {
        return Err((
            WorkerErrorCode::TransportMismatch,
            "the probe used another protocol",
        ));
    }
    Ok(used)
}

// Cores an under-reset attach caught (probe-rs session or test double)
pub(crate) trait CaughtCores {
    fn core_count(&self) -> usize;
    fn with_core(
        &mut self,
        index: usize,
        step: &mut dyn FnMut(&mut dyn RunCore) -> Result<(), probe_rs::Error>,
    ) -> Result<(), probe_rs::Error>;
}

impl CaughtCores for Session {
    // Session core list, read with no probe access
    fn core_count(&self) -> usize {
        self.list_cores().len()
    }

    fn with_core(
        &mut self,
        index: usize,
        step: &mut dyn FnMut(&mut dyn RunCore) -> Result<(), probe_rs::Error>,
    ) -> Result<(), probe_rs::Error> {
        probed(|| self.core(index).and_then(|mut core| step(&mut core)))
    }
}

/// Run each halted core but core 0 after an under-reset attach
pub(crate) fn release_caught_cores(cores: &mut impl CaughtCores, under_reset: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if !under_reset {
        return lines;
    }
    for index in 1..cores.core_count() {
        match cores.with_core(index, &mut |core| run(core).map(drop)) {
            Ok(()) | Err(probe_rs::Error::CoreDisabled(_)) => {}
            Err(failure) => lines.push(format!(
                "opi-probe-rs-worker: attach: releasing core {index} failed: {}",
                chain_message(&failure)
            )),
        }
    }
    lines
}
