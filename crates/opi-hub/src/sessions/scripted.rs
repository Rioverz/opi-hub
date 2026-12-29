use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use opi_protocol::{
    CommandDeadlines, EraseRegion, RamRegion, RttScan, RttUpChannel, StopReason,
    TargetStateKnowledge, TargetTransport, WorkerCommand, WorkerErrorCode, WorkerReply,
    WorkerRunState,
};

use super::{DiscoveryFailure, DiscoverySource, ProbeRecord, SessionWorker, SessionWorkerFactory};
use crate::WorkerError;
use crate::worker::VoltageFailure;

// Mock step whose idle is 6 s (step plus margin)
const DEFAULT_FLASH_STEP_MS: u32 = 4000;
// RAM an attach reports without scripted RAM (one scan step covers it)
const DEFAULT_RAM: RamRegion = RamRegion {
    start: 0x2000_0000,
    end: 0x2000_4000,
};
// RTT ID length (a block is found only when its whole ID is in range)
const RTT_ID_BYTES: u64 = 16;

#[derive(Debug, Clone)]
pub struct ScriptedDiscoverySource {
    result: Result<Vec<ProbeRecord>, DiscoveryFailure>,
    // Target voltage answer of every probe (none by default)
    voltage: Result<Option<u64>, VoltageFailure>,
    // Target voltage calls, shared by clones
    voltage_calls: Arc<AtomicUsize>,
}

impl ScriptedDiscoverySource {
    pub fn probes(probes: Vec<ProbeRecord>) -> Self {
        Self::with_result(Ok(probes))
    }

    pub fn failure(failure: DiscoveryFailure) -> Self {
        Self::with_result(Err(failure))
    }

    fn with_result(result: Result<Vec<ProbeRecord>, DiscoveryFailure>) -> Self {
        Self {
            result,
            voltage: Ok(None),
            voltage_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Answer every target voltage read with `voltage`
    #[must_use]
    pub fn with_voltage(mut self, voltage: Result<Option<u64>, VoltageFailure>) -> Self {
        self.voltage = voltage;
        self
    }

    /// Target voltage reads asked of this source and its clones
    pub fn voltage_calls(&self) -> usize {
        self.voltage_calls.load(Ordering::SeqCst)
    }
}

impl DiscoverySource for ScriptedDiscoverySource {
    fn discover(&self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        self.result.clone()
    }

    fn target_voltage(
        &self,
        _probe: &ProbeRecord,
        _since: Instant,
    ) -> Result<Option<u64>, VoltageFailure> {
        self.voltage_calls.fetch_add(1, Ordering::SeqCst);
        self.voltage.clone()
    }
}

#[derive(Debug, Clone)]
pub struct ScriptedWorker {
    generation: u64,
    probe_serial: Option<String>,
    script: Arc<WorkerScript>,
    // Worker answered a load, no detach since (a restart starts clear)
    debug_info_loaded: Arc<AtomicBool>,
}

/// Attach answer of every [`ScriptedWorkerFactory`] worker
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ScriptedAttach {
    /// Attached as requested, no silicon identity (as production worker)
    #[default]
    Echo,
    /// Attached on probe with other serial
    OtherProbe,
    /// Attached to other target than requested
    OtherTarget,
    /// Attached as first worker, other comparator counts
    OtherFacts,
    /// Attached with other facts plus two watchpoint units
    Watchpoints,
    /// Same, and the clear of the watchpoints left before failed
    WatchpointsStay,
    /// Attached with these breakpoint and watchpoint counts (None: not read)
    /// and the worker flags they give
    Counts(Option<u32>, Option<u32>),
    /// Attached on the other transport than asked, else JTAG
    OtherTransport,
    /// Attach fails with typed error
    Fails,
    /// Attached at this probe clock when a speed was asked
    Reports(u32),
    /// Attach refuses the asked probe clock
    RefusesSpeed,
    /// Probe drives cJTAG: attached on the asked cJTAG form, cJTAG for
    /// JTAG or no transport asked (probe-rs scan mode), else SWD
    CjtagProbe,
    /// Attached as asked, the worker says the named core is not the chip's
    CoreMismatch,
}

/// Shared worker script (attach reply, every command received)
#[derive(Debug, Default)]
pub struct WorkerScript {
    attach: Mutex<ScriptedAttach>,
    // Worker start fails (as with a gone probe)
    start_fails: Mutex<bool>,
    // Target refuses every comparator set (as unmatchable address)
    refuse_breakpoints: Mutex<bool>,
    // Target refuses every flash program and erase
    refuse_flash: Mutex<bool>,
    // Flash and memory read fail with state uncertain (worker loss)
    lose_commands: Mutex<bool>,
    // Attach reports no flash step (else the default step)
    no_flash_step: Mutex<bool>,
    // Chip erase step and full erase regions an attach reports
    chip_erase: Mutex<(Option<u32>, Vec<EraseRegion>)>,
    // Attach says the target has a debug erase sequence
    erase_sequence: Mutex<bool>,
    // Program failure (None: the program reply as set)
    program_error: Mutex<Option<WorkerError>>,
    // Verify failure (None: the program reply as set)
    verify_error: Mutex<Option<WorkerError>>,
    // Probe clock a no-ask attach reports (None reports none)
    speed_khz: Mutex<Option<u32>>,
    // Probe clock of the last attached reply (the deadlines follow it)
    attached_clock: Mutex<Option<u32>>,
    // Target an unnamed attach or detect finds (None: not detected)
    detection: Mutex<Option<String>>,
    // Next status fails with core state uncertain (loss), then normal
    lose_status_once: Mutex<bool>,
    // Next breakpoint set is lost
    lose_breakpoint_once: Mutex<bool>,
    // Attaches left to fail and their code, then attach as set
    fail_attaches: Mutex<Option<(u32, WorkerErrorCode)>>,
    // Next watched command expires at the driver (not received), then normal
    expire_once: Mutex<bool>,
    // Status answer (None answers running core)
    status: Mutex<Option<Result<WorkerReply, WorkerError>>>,
    // Time every status takes before its answer
    status_delay: Mutex<Option<Duration>>,
    // Reason the core halted for by a command (None once it may run)
    held: Mutex<Option<StopReason>>,
    commands: Mutex<Vec<WorkerCommand>>,
    // Commands with a watch (only ones a cancel can reach)
    watched: Mutex<Vec<WorkerCommand>>,
    // Flash interim replies before result
    flash_progress: Mutex<Vec<WorkerReply>>,
    // Program answer (None answers Ack)
    program_reply: Mutex<Option<WorkerReply>>,
    // Erase answer (None answers erased with no warnings)
    erase_reply: Mutex<Option<WorkerReply>>,
    // Worker shutdown count
    shutdowns: Mutex<usize>,
    // Shutdowns from this count on wait until let go (counted first)
    shutdown_held: Mutex<Option<usize>>,
    shutdown_gate: Condvar,
    // Detach answer waits while held (received first)
    detach_held: Mutex<bool>,
    detach_gate: Condvar,
    // Detach answer error (None answers Detached)
    detach_error: Mutex<Option<WorkerError>>,
    // Worker start count (a start through a factory clone counts too)
    starts: Mutex<u64>,
    rtt: Mutex<ScriptedRtt>,
}

/// Scripted RTT target (attach answer and bytes per up channel)
#[derive(Debug, Default)]
pub struct ScriptedRtt {
    /// Attach answer (None refuses with `rtt_not_found` and target known)
    pub attach: Option<Result<Vec<RttUpChannel>, WorkerError>>,
    /// Bytes target wrote per up channel (a poll takes up to its max)
    pub pending: BTreeMap<u32, VecDeque<u8>>,
    /// Lost count next poll reports (then 0)
    pub lost: u64,
    /// Every poll answer until cleared
    pub poll_error: Option<WorkerError>,
    /// Bytes a down write takes at most (None takes all)
    pub write_room: Option<u32>,
    /// Every write answer until cleared
    pub write_error: Option<WorkerError>,
    /// Time every poll takes before its answer (script lock free)
    pub poll_delay: Option<Duration>,
    /// Exact attaches refused as not found before the attach answer
    pub exact_misses: u32,
    /// Time every attach takes before its answer (script lock free)
    pub attach_delay: Option<Duration>,
    /// Target RAM the attach reports and scans read (read before attach)
    pub ram: Option<ScriptedRam>,
}

/// Scripted target RAM (regions, control blocks, read time)
///
/// A RAM or range attach reads its bytes in virtual time (no sleep)
/// Past the frozen memory deadline it answers a worker timeout
#[derive(Debug, Clone, Default)]
pub struct ScriptedRam {
    pub regions: Vec<RamRegion>,
    /// Control block addresses (channels from the attach answer)
    pub blocks: Vec<u64>,
    pub read_per_byte: Duration,
}

impl ScriptedRam {
    // Answer of an attach over this RAM (block found or the refusal)
    fn attach(&self, scan: RttScan) -> Result<u64, WorkerError> {
        let ranges: Vec<(u64, u64)> = match scan {
            RttScan::Exact { address } => {
                return if self.blocks.contains(&address) {
                    Ok(address)
                } else {
                    Err(rtt_not_found())
                };
            }
            RttScan::Range(range) => vec![(range.start(), range.end())],
            RttScan::Ram => self
                .regions
                .iter()
                .map(|region| (region.start, region.end))
                .collect(),
        };
        let bytes = ranges.iter().fold(0_u64, |bytes, (start, end)| {
            bytes.saturating_add(end - start)
        });
        let read = self
            .read_per_byte
            .saturating_mul(u32::try_from(bytes).unwrap_or(u32::MAX));
        if read > CommandDeadlines::FROZEN.memory {
            return Err(WorkerError::Timeout);
        }
        // First block per range, as the probe-rs scan
        let found: Vec<u64> = ranges
            .iter()
            .filter_map(|(start, end)| {
                self.blocks
                    .iter()
                    .copied()
                    .filter(|block| *start <= *block && block.saturating_add(RTT_ID_BYTES) <= *end)
                    .min()
            })
            .collect();
        match found[..] {
            [] => Err(rtt_not_found()),
            [block] => Ok(block),
            _ => Err(WorkerError::Typed {
                code: WorkerErrorCode::RttAmbiguous,
                message: "scripted target has more than one control block".into(),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            }),
        }
    }
}

fn rtt_not_found() -> WorkerError {
    WorkerError::Typed {
        code: WorkerErrorCode::RttNotFound,
        message: "scripted target has no control block".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}

impl WorkerScript {
    pub fn set_attach(&self, attach: ScriptedAttach) {
        *self.attach.lock().unwrap() = attach;
    }

    /// Probe clock a no-ask attach reports (as default clock of a probe)
    pub fn set_speed_khz(&self, speed_khz: Option<u32>) {
        *self.speed_khz.lock().unwrap() = speed_khz;
    }

    pub fn set_start_fails(&self, fails: bool) {
        *self.start_fails.lock().unwrap() = fails;
    }

    pub fn set_refuse_breakpoints(&self, refuse: bool) {
        *self.refuse_breakpoints.lock().unwrap() = refuse;
    }

    pub fn set_refuse_flash(&self, refuse: bool) {
        *self.refuse_flash.lock().unwrap() = refuse;
    }

    pub fn set_lose_commands(&self, lose: bool) {
        *self.lose_commands.lock().unwrap() = lose;
    }

    pub fn set_no_flash_step(&self, none: bool) {
        *self.no_flash_step.lock().unwrap() = none;
    }

    /// Chip erase step and full erase regions an attach reports
    pub fn set_chip_erase(&self, step_ms: u32, regions: Vec<EraseRegion>) {
        *self.chip_erase.lock().unwrap() = (Some(step_ms), regions);
    }

    /// Target an unnamed attach or detect finds (None: not detected)
    pub fn set_detection(&self, detection: Option<&str>) {
        *self.detection.lock().unwrap() = detection.map(str::to_owned);
    }

    // Target an unnamed attach or detect finds, else probe-rs refusal
    fn detection(&self) -> Result<String, WorkerError> {
        self.detection
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| WorkerError::Typed {
                code: WorkerErrorCode::TargetNotDetected,
                message: "no scripted detection".into(),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            })
    }

    // Flash step an attach reports
    fn flash_step(&self) -> Option<u32> {
        (!*self.no_flash_step.lock().unwrap()).then_some(DEFAULT_FLASH_STEP_MS)
    }

    /// Attach says the target has a debug erase sequence
    pub fn set_erase_sequence(&self, on: bool) {
        *self.erase_sequence.lock().unwrap() = on;
    }

    /// Every program fails with this error (None: the program reply)
    pub fn set_program_error(&self, error: Option<WorkerError>) {
        *self.program_error.lock().unwrap() = error;
    }

    /// Every verify fails with this error (None: the program reply)
    pub fn set_verify_error(&self, error: Option<WorkerError>) {
        *self.verify_error.lock().unwrap() = error;
    }

    // Chip erase step and full erase regions an attach reports
    fn chip_erase(&self) -> (Option<u32>, Vec<EraseRegion>) {
        self.chip_erase.lock().unwrap().clone()
    }

    pub fn lose_next_status(&self) {
        *self.lose_status_once.lock().unwrap() = true;
    }

    /// Lose the worker at the next breakpoint set
    pub fn lose_next_breakpoint(&self) {
        *self.lose_breakpoint_once.lock().unwrap() = true;
    }

    /// Next `count` attaches fail with `code` (target known), then as set
    pub fn fail_next_attaches(&self, count: u32, code: WorkerErrorCode) {
        *self.fail_attaches.lock().unwrap() = (count > 0).then_some((count, code));
    }

    // Code of the next scripted attach failure (one fewer left)
    fn attach_failure(&self) -> Option<WorkerErrorCode> {
        let mut left = self.fail_attaches.lock().unwrap();
        let (count, code) = (*left)?;
        *left = (count > 1).then_some((count - 1, code));
        Some(code)
    }

    /// Next watched command answers Expired, as past its driver cutoff
    ///
    /// That command is not recorded
    pub fn expire_next(&self) {
        *self.expire_once.lock().unwrap() = true;
    }

    /// Scripted RTT target for a row to change
    pub fn rtt(&self) -> MutexGuard<'_, ScriptedRtt> {
        self.rtt.lock().unwrap()
    }

    // Without scripted RAM any scan finds the attach answer
    fn rtt_attach(&self, scan: RttScan) -> Result<WorkerReply, WorkerError> {
        let delay = self.rtt().attach_delay;
        if let Some(delay) = delay {
            std::thread::sleep(delay);
        }
        let mut rtt = self.rtt();
        if matches!(scan, RttScan::Exact { .. }) && rtt.exact_misses > 0 {
            rtt.exact_misses -= 1;
            return Err(rtt_not_found());
        }
        let control_block = match &rtt.ram {
            Some(ram) => ram.attach(scan)?,
            None => match scan {
                RttScan::Exact { address } => address,
                RttScan::Range(range) => range.start(),
                RttScan::Ram => DEFAULT_RAM.start,
            },
        };
        let answer = match &rtt.ram {
            Some(_) => rtt.attach.clone().unwrap_or(Ok(Vec::new())),
            None => rtt.attach.clone().unwrap_or_else(|| Err(rtt_not_found())),
        };
        answer.map(|up_channels| WorkerReply::RttAttached {
            up_channels,
            down_channels: Vec::new(),
            control_block: Some(control_block),
        })
    }

    // RAM an attach reports (scripted RAM, else one small region)
    fn ram_regions(&self) -> Vec<RamRegion> {
        self.rtt()
            .ram
            .as_ref()
            .map_or_else(|| vec![DEFAULT_RAM], |ram| ram.regions.clone())
    }

    // Non-attach answer: production erase, scripted program, else Ack
    fn reply_to(&self, command: &WorkerCommand) -> WorkerReply {
        if matches!(
            command,
            WorkerCommand::FlashErase { .. } | WorkerCommand::FlashEraseRange { .. }
        ) {
            return self
                .erase_reply
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| WorkerReply::erased(Vec::new()));
        }
        let program = matches!(command, WorkerCommand::FlashProgram { .. });
        let verify = matches!(command, WorkerCommand::FlashVerify { .. });
        match self.program_reply.lock().unwrap().clone() {
            Some(reply) if program || verify => reply,
            None if verify => WorkerReply::FlashResult {
                bytes_written: 0,
                outcome: opi_protocol::FlashOutcome::Verified,
                restarted: false,
                rtt_control_block: None,
                lowest_address: None,
                warnings: Vec::new(),
                verify_effect: Some(opi_protocol::VerifyEffect::None),
                reset_halted: false,
            },
            Some(_) | None => WorkerReply::ack(self.stop_reason(command)),
        }
    }

    // Stop reason as production worker reports it
    // A halt keeps the reason of a halted core (scripted status first)
    fn stop_reason(&self, command: &WorkerCommand) -> Option<StopReason> {
        let mut held = self.held.lock().unwrap();
        if let Some(Ok(WorkerReply::Status { stop_reason, .. })) = &*self.status.lock().unwrap() {
            *held = *stop_reason;
        }
        let mut answer = stop_reason(command);
        if matches!(command, WorkerCommand::Halt { .. }) {
            answer = held.or(answer);
        }
        if answer.is_some() || may_run(command) {
            *held = answer;
        }
        answer
    }

    // Status answer after its delay (running core unless scripted)
    fn status_reply(&self) -> Result<WorkerReply, WorkerError> {
        let delay = *self
            .status_delay
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(delay) = delay {
            std::thread::sleep(delay);
        }
        self.status
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(Ok(WorkerReply::Status {
                run_state: WorkerRunState::Running,
                stop_reason: None,
                reset_seen: false,
                semihosting: None,
                watchpoints: Vec::new(),
            }))
    }

    fn rtt_write(&self, channel: u32, len: usize) -> Result<WorkerReply, WorkerError> {
        let rtt = self.rtt();
        if let Some(error) = rtt.write_error.clone() {
            return Err(error);
        }
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        Ok(WorkerReply::RttWritten {
            channel,
            bytes_written: rtt.write_room.map_or(len, |room| len.min(room)),
        })
    }

    fn rtt_poll(&self, channel: u32, max_bytes: usize) -> Result<WorkerReply, WorkerError> {
        let delay = self.rtt().poll_delay;
        if let Some(delay) = delay {
            std::thread::sleep(delay);
        }
        let mut rtt = self.rtt();
        if let Some(error) = rtt.poll_error.clone() {
            return Err(error);
        }
        let lost = std::mem::take(&mut rtt.lost);
        let data = rtt
            .pending
            .get_mut(&channel)
            .map_or_else(Vec::new, |pending| {
                let count = pending.len().min(max_bytes);
                pending.drain(..count).collect()
            });
        Ok(WorkerReply::RttData {
            channel,
            data,
            lost,
        })
    }

    // Lost command error code (status and breakpoint once, flash, read,
    // halt, run, step and reset while losing)
    // Flash fails as flash failure, read as access fault
    fn loses(&self, command: &WorkerCommand) -> Option<WorkerErrorCode> {
        if matches!(command, WorkerCommand::Status) {
            let lost = std::mem::take(&mut *self.lose_status_once.lock().unwrap());
            return lost.then_some(WorkerErrorCode::CoreStateUnknown);
        }
        if matches!(command, WorkerCommand::BreakpointSet { .. }) {
            let lost = std::mem::take(&mut *self.lose_breakpoint_once.lock().unwrap());
            return lost.then_some(WorkerErrorCode::CoreStateUnknown);
        }
        if !*self.lose_commands.lock().unwrap() {
            return None;
        }
        match command {
            WorkerCommand::FlashProgram { .. }
            | WorkerCommand::FlashVerify { .. }
            | WorkerCommand::FlashErase { .. }
            | WorkerCommand::FlashEraseRange { .. } => Some(WorkerErrorCode::FlashFailed),
            WorkerCommand::ReadMemory { .. } => Some(WorkerErrorCode::AccessFault),
            WorkerCommand::Halt { .. }
            | WorkerCommand::Run
            | WorkerCommand::Step
            | WorkerCommand::Reset
            | WorkerCommand::ResetHalt { .. } => Some(WorkerErrorCode::CoreStateUnknown),
            WorkerCommand::Hello { .. }
            | WorkerCommand::Attach { .. }
            | WorkerCommand::Detach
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

    // Scripted failure (loss first, then refusal with target known)
    fn fails(&self, command: &WorkerCommand) -> Option<WorkerError> {
        if matches!(command, WorkerCommand::FlashProgram { .. })
            && let Some(error) = self.program_error.lock().unwrap().clone()
        {
            return Some(error);
        }
        if matches!(command, WorkerCommand::FlashVerify { .. })
            && let Some(error) = self.verify_error.lock().unwrap().clone()
        {
            return Some(error);
        }
        if matches!(command, WorkerCommand::Attach { .. })
            && let Some(code) = self.attach_failure()
        {
            return Some(WorkerError::Typed {
                code,
                message: "scripted failed attach".into(),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            });
        }
        if let Some(code) = self.loses(command) {
            return Some(WorkerError::Typed {
                code,
                message: "scripted lost command".into(),
                target_state_uncertain: TargetStateKnowledge::Uncertain,
                flash_unchanged: false,
                verify_effect: None,
            });
        }
        self.refuses(command).then(|| WorkerError::Typed {
            code: WorkerErrorCode::AccessFault,
            message: "scripted target refusal".into(),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        })
    }

    // Target refuses comparator set or flash (when enabled)
    fn refuses(&self, command: &WorkerCommand) -> bool {
        match command {
            WorkerCommand::BreakpointSet { .. } | WorkerCommand::WatchpointSet { .. } => {
                *self.refuse_breakpoints.lock().unwrap()
            }
            WorkerCommand::FlashProgram { .. }
            | WorkerCommand::FlashVerify { .. }
            | WorkerCommand::FlashErase { .. }
            | WorkerCommand::FlashEraseRange { .. } => *self.refuse_flash.lock().unwrap(),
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
            | WorkerCommand::BreakpointClear { .. }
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

    /// Watched flash reports (in order, before result)
    pub fn set_flash_progress(&self, reports: Vec<WorkerReply>) {
        *self.flash_progress.lock().unwrap() = reports;
    }

    pub fn set_status(&self, status: Result<WorkerReply, WorkerError>) {
        *self.status.lock().unwrap() = Some(status);
    }

    pub fn set_program_reply(&self, reply: WorkerReply) {
        *self.program_reply.lock().unwrap() = Some(reply);
    }

    /// Every erase answers this reply
    pub fn set_erase_reply(&self, reply: WorkerReply) {
        *self.erase_reply.lock().unwrap() = Some(reply);
    }

    /// Every status answers after delay
    pub fn set_status_delay(&self, delay: Duration) {
        *self
            .status_delay
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(delay);
    }

    pub fn commands(&self) -> Vec<WorkerCommand> {
        self.commands.lock().unwrap().clone()
    }

    pub fn shutdowns(&self) -> usize {
        *self.shutdowns.lock().unwrap()
    }

    /// Shutdowns numbered `from` on wait until a None lets them go
    pub fn hold_shutdown(&self, held: Option<usize>) {
        *self
            .shutdown_held
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = held;
        self.shutdown_gate.notify_all();
    }

    /// Detach answers wait until a false lets them go
    pub fn hold_detach(&self, held: bool) {
        *self
            .detach_held
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = held;
        self.detach_gate.notify_all();
    }

    /// Detach answers with error (None answers Detached)
    pub fn set_detach_error(&self, error: Option<WorkerError>) {
        *self
            .detach_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = error;
    }

    // Wait while Detach is held
    fn detach_wait(&self) {
        let held = self
            .detach_held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        drop(
            self.detach_gate
                .wait_while(held, |held| *held)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    fn detach_error(&self) -> Option<WorkerError> {
        self.detach_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn starts(&self) -> u64 {
        *self.starts.lock().unwrap()
    }

    pub fn watched(&self) -> Vec<WorkerCommand> {
        self.watched.lock().unwrap().clone()
    }
}

impl ScriptedWorker {
    // Attached reply as the script attach mode asks
    #[allow(
        clippy::too_many_lines,
        reason = "one match arm per scripted attach mode"
    )]
    fn attached(
        &self,
        target: Option<String>,
        transport: Option<TargetTransport>,
        speed_khz: Option<u32>,
    ) -> Result<WorkerReply, WorkerError> {
        let (chip_erase_step_ms, erase_all_regions) = self.script.chip_erase();
        // Unnamed: probe-rs auto selection (the scripted detection)
        let target = match target {
            Some(target) => target,
            None => self.script.detection()?,
        };
        let attached = |probe_serial| WorkerReply::Attached {
            target,
            // Transport asked, else SWD
            transport: transport.unwrap_or(TargetTransport::Swd),
            cortex_m: true,
            probe_serial,
            capabilities: None,
            hardware_breakpoint_count: None,
            watchpoint_count: None,
            max_memory_block_bytes: None,
            flash_step_ms: self.script.flash_step(),
            chip_erase_step_ms,
            erase_all_regions,
            erase_sequence: *self.script.erase_sequence.lock().unwrap(),
            ram_regions: self.script.ram_regions(),
            // Asked clock echoed (as CMSIS-DAP reports it), else scripted clock
            speed_khz: speed_khz.or(*self.script.speed_khz.lock().unwrap()),
            core_mismatch: None,
            watchpoints_may_stay: false,
        };
        match self.script.attach.lock().unwrap().clone() {
            ScriptedAttach::Echo => Ok(attached(self.probe_serial.clone())),
            ScriptedAttach::OtherProbe => Ok(attached(Some("OTHER".into()))),
            ScriptedAttach::OtherTarget => {
                let mut reply = attached(self.probe_serial.clone());
                if let WorkerReply::Attached { target, .. } = &mut reply {
                    *target = "OTHER-TARGET".into();
                }
                Ok(reply)
            }
            ScriptedAttach::OtherTransport => {
                let mut reply = attached(self.probe_serial.clone());
                if let WorkerReply::Attached { transport, .. } = &mut reply {
                    *transport = match transport {
                        TargetTransport::Swd => TargetTransport::Jtag,
                        TargetTransport::Jtag
                        | TargetTransport::Cjtag
                        | TargetTransport::CjtagShort => TargetTransport::Swd,
                    };
                }
                Ok(reply)
            }
            ScriptedAttach::OtherFacts => {
                let mut reply = attached(self.probe_serial.clone());
                if let WorkerReply::Attached {
                    hardware_breakpoint_count,
                    ..
                } = &mut reply
                {
                    *hardware_breakpoint_count = Some(2);
                }
                Ok(reply)
            }
            attach @ (ScriptedAttach::Watchpoints | ScriptedAttach::WatchpointsStay) => {
                let mut reply = attached(self.probe_serial.clone());
                if let WorkerReply::Attached {
                    hardware_breakpoint_count,
                    watchpoint_count,
                    watchpoints_may_stay,
                    ..
                } = &mut reply
                {
                    *hardware_breakpoint_count = Some(2);
                    *watchpoint_count = Some(2);
                    *watchpoints_may_stay = attach == ScriptedAttach::WatchpointsStay;
                }
                Ok(reply)
            }
            ScriptedAttach::Counts(breakpoints, watchpoints) => {
                let mut reply = attached(self.probe_serial.clone());
                if let WorkerReply::Attached {
                    capabilities,
                    hardware_breakpoint_count,
                    watchpoint_count,
                    ..
                } = &mut reply
                {
                    *hardware_breakpoint_count = breakpoints;
                    *watchpoint_count = watchpoints;
                    *capabilities = Some(opi_protocol::WorkerCapabilities {
                        debug: true,
                        flash: true,
                        hardware_breakpoints: breakpoints.is_some_and(|count| count > 0),
                        watchpoints: watchpoints.is_some_and(|count| count > 0),
                        trace: false,
                    });
                }
                Ok(reply)
            }
            ScriptedAttach::Fails => Err(WorkerError::Typed {
                code: WorkerErrorCode::ProbeSelectionRequired,
                message: "scripted attach failure".into(),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            }),
            ScriptedAttach::Reports(set) => {
                let mut reply = attached(self.probe_serial.clone());
                if let WorkerReply::Attached { speed_khz, .. } = &mut reply {
                    *speed_khz = speed_khz.map(|_| set);
                }
                Ok(reply)
            }
            ScriptedAttach::RefusesSpeed => Err(WorkerError::Typed {
                code: WorkerErrorCode::UnsupportedSpeed,
                message: "scripted speed refusal".into(),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            }),
            ScriptedAttach::CoreMismatch => {
                let mut reply = attached(self.probe_serial.clone());
                if let WorkerReply::Attached { core_mismatch, .. } = &mut reply {
                    *core_mismatch = Some("target core Armv6m, chip CPUID part 0xC24".into());
                }
                Ok(reply)
            }
            ScriptedAttach::CjtagProbe => {
                let mut reply = attached(self.probe_serial.clone());
                if let WorkerReply::Attached {
                    transport: used, ..
                } = &mut reply
                {
                    *used = match transport {
                        Some(TargetTransport::Swd) => TargetTransport::Swd,
                        Some(TargetTransport::CjtagShort) => TargetTransport::CjtagShort,
                        Some(TargetTransport::Jtag | TargetTransport::Cjtag) | None => {
                            TargetTransport::Cjtag
                        }
                    };
                }
                Ok(reply)
            }
        }
    }

    // Asked cJTAG form refused as probe-rs refuses it on a CMSIS-DAP probe
    fn cjtag_refused(&self, transport: Option<TargetTransport>) -> Option<WorkerError> {
        if *self.script.attach.lock().unwrap() == ScriptedAttach::CjtagProbe {
            return None;
        }
        let form = match transport? {
            TargetTransport::Cjtag => "cJTAG",
            TargetTransport::CjtagShort => "cJTAG (Short OAC)",
            TargetTransport::Swd | TargetTransport::Jtag => return None,
        };
        Some(WorkerError::Typed {
            code: WorkerErrorCode::TransportSelectFailed,
            message: format!("The probe does not support the {form} protocol."),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        })
    }
}

impl SessionWorker for ScriptedWorker {
    fn generation(&self) -> u64 {
        self.generation
    }

    fn execute(&self, command: WorkerCommand) -> Result<WorkerReply, WorkerError> {
        self.script.commands.lock().unwrap().push(command.clone());
        if let Some(error) = self.script.fails(&command) {
            return Err(error);
        }
        if matches!(command, WorkerCommand::Status) {
            return self.script.status_reply();
        }
        if matches!(command, WorkerCommand::Detach) {
            self.script.detach_wait();
            if let Some(error) = self.script.detach_error() {
                return Err(error);
            }
            self.debug_info_loaded.store(false, Ordering::SeqCst);
            return Ok(WorkerReply::Detached {
                initial_state: opi_protocol::DetachState::Running,
                resulting_state: opi_protocol::DetachState::Unknown,
                reason: Some(opi_protocol::WorkerDetachReason::ReleaseNotObserved),
                target_state_uncertain: TargetStateKnowledge::Uncertain,
            });
        }
        if let WorkerCommand::RttAttach { scan } = command {
            return self.script.rtt_attach(scan);
        }
        if let WorkerCommand::RttPoll { channel, max_bytes } = command {
            return self.script.rtt_poll(channel, max_bytes.get());
        }
        if let WorkerCommand::RttWrite { channel, data } = &command {
            return self.script.rtt_write(*channel, data.as_slice().len());
        }
        if let WorkerCommand::LoadDebugInfo { elf_path } = &command {
            let reply = debug_info_loaded(elf_path);
            if reply.is_ok() {
                self.debug_info_loaded.store(true, Ordering::SeqCst);
            }
            return reply;
        }
        if let WorkerCommand::StackTrace { max_frames } = command {
            return scripted_stack_trace(self.debug_info_loaded.load(Ordering::SeqCst), max_frames);
        }
        if let WorkerCommand::Attach { transport, .. } | WorkerCommand::Detect { transport } =
            &command
            && let Some(error) = self.cjtag_refused(*transport)
        {
            return Err(error);
        }
        if let WorkerCommand::Detect { transport } = command {
            return Ok(WorkerReply::Detected {
                target: self.script.detection()?,
                transport: transport.unwrap_or(TargetTransport::Swd),
            });
        }
        let reply = self.script.reply_to(&command);
        let WorkerCommand::Attach {
            target,
            transport,
            speed_khz,
            ..
        } = command
        else {
            return Ok(reply);
        };
        let reply = self.attached(target, transport, speed_khz);
        if let Ok(WorkerReply::Attached { speed_khz, .. }) = &reply {
            *self.script.attached_clock.lock().unwrap() = *speed_khz;
        }
        reply
    }

    // Run in process (reports to watch, then reply)
    // Cutoff unused: caller checks it first, expire_next scripts expiry
    fn execute_watched_by(
        &self,
        command: WorkerCommand,
        mut watch: Box<dyn crate::worker::Watch>,
        _cutoff: Option<std::time::Instant>,
    ) -> Result<(), WorkerError> {
        if std::mem::take(&mut *self.script.expire_once.lock().unwrap()) {
            watch.finish(Err(WorkerError::Expired));
            return Ok(());
        }
        self.script.watched.lock().unwrap().push(command.clone());
        watch.start(std::time::Instant::now());
        for report in self.script.flash_progress.lock().unwrap().clone() {
            watch.report(&report, std::time::Instant::now());
        }
        watch.finish(self.execute(command));
        Ok(())
    }

    fn deadlines(&self) -> opi_protocol::CommandDeadlines {
        let clock = *self.script.attached_clock.lock().unwrap();
        opi_protocol::CommandDeadlines::FROZEN.at_clock(clock)
    }

    // No-op (commands answer at once, no safe point)
    fn cancel(&self) {}

    fn shutdown(&self) -> Result<(), WorkerError> {
        let number = {
            let mut shutdowns = self.script.shutdowns.lock().unwrap();
            *shutdowns += 1;
            *shutdowns
        };
        let held = self
            .script
            .shutdown_held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        drop(
            self.script
                .shutdown_gate
                .wait_while(held, |held| held.is_some_and(|from| number >= from))
                .unwrap_or_else(PoisonError::into_inner),
        );
        Ok(())
    }
}

// Load answer with file length (no parse, any readable file loads)
fn debug_info_loaded(elf_path: &str) -> Result<WorkerReply, WorkerError> {
    match std::fs::metadata(elf_path) {
        Ok(file) => Ok(WorkerReply::DebugInfoLoaded {
            elf_bytes: file.len(),
        }),
        Err(error) => Err(WorkerError::Typed {
            code: WorkerErrorCode::ImageStagingFailed,
            message: format!("debug info file not read: {error}"),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        }),
    }
}

// One fixed frame after a load, else no debug info
// truncated by the worker's count rule (true when max_frames is 1)
fn scripted_stack_trace(loaded: bool, max_frames: u32) -> Result<WorkerReply, WorkerError> {
    if !loaded {
        return Err(WorkerError::Typed {
            code: WorkerErrorCode::NoDebugInfo,
            message: "no debug info loaded, load debug info first".into(),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        });
    }
    let frames = vec![opi_protocol::StackFrameInfo {
        function: "scripted_main".into(),
        pc: 0x0800_0100,
        inlined: false,
        location: None,
    }];
    let truncated = frames.len() >= max_frames as usize;
    Ok(WorkerReply::StackTrace { frames, truncated })
}

// Commands that leave the core running or in an unknown state
fn may_run(command: &WorkerCommand) -> bool {
    matches!(
        command,
        WorkerCommand::Attach { .. }
            | WorkerCommand::Detach
            | WorkerCommand::Run
            | WorkerCommand::Reset
            | WorkerCommand::FlashProgram { .. }
    )
}

// Stop reason of a command on a running core
fn stop_reason(command: &WorkerCommand) -> Option<StopReason> {
    match command {
        WorkerCommand::Halt { .. } => Some(StopReason::UserHalt),
        WorkerCommand::Step => Some(StopReason::Step),
        WorkerCommand::ResetHalt { .. } => Some(StopReason::Reset),
        WorkerCommand::Hello { .. }
        | WorkerCommand::Attach { .. }
        | WorkerCommand::Detach
        | WorkerCommand::Run
        | WorkerCommand::Reset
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
        | WorkerCommand::FlashProgram { .. }
        | WorkerCommand::FlashVerify { .. }
        | WorkerCommand::FlashErase { .. }
        | WorkerCommand::FlashEraseRange { .. }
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

#[derive(Debug, Clone, Default)]
pub struct ScriptedWorkerFactory {
    script: Arc<WorkerScript>,
}

impl ScriptedWorkerFactory {
    pub fn starts(&self) -> u64 {
        self.script.starts()
    }

    pub fn script(&self) -> &Arc<WorkerScript> {
        &self.script
    }
}

impl SessionWorkerFactory for ScriptedWorkerFactory {
    type Worker = ScriptedWorker;

    fn start(&mut self, probe: &ProbeRecord) -> Result<Self::Worker, WorkerError> {
        if *self.script.start_fails.lock().unwrap() {
            return Err(WorkerError::Ipc("scripted start failure".into()));
        }
        *self.script.starts.lock().unwrap() += 1;
        Ok(ScriptedWorker {
            // Fresh supervisor generation (opi-hub counter advances on rebuild)
            generation: 1,
            probe_serial: probe.serial.clone(),
            script: Arc::clone(&self.script),
            debug_info_loaded: Arc::default(),
        })
    }
}
