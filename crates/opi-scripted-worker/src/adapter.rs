//! Scripted adapter (state, worker adapter impl and builder)

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use opi_protocol::{
    EnvelopeHeader, FlashStage, PROBE_SELECTOR_FLAG, ReplyEnvelope, StopReason, TargetTransport,
    WORKER_IPC_VERSION, WorkerCapabilities, WorkerCommand, WorkerErrorCode, WorkerReply,
};
use opi_worker_runtime::{Answer, Running, WorkerAdapter};

use crate::consts::{
    ABRUPT_EXIT, FLASH_GATE_LIMIT, FLASH_GATE_POLL, HOLD_PROGRESS_LIMIT, HOLD_REATTACH_LIMIT,
    IDLE_EXIT_LIMIT, IGNORED_SHUTDOWN_LIFETIME, PROGRESS_STEP, PROGRESS_STEPS, ROUND_REGISTER,
    SCRIPTED_ENGINE, SCRIPTED_PROBE, SCRIPTED_SERIAL, SLOW_SHUTDOWN, UNANSWERED_FOR,
};
use crate::detection::scripted_detection;
use crate::fixture::{
    DEFAULT_FLASH_STEP_MS, attached_before, command_log, option, own_probe, probe_selector,
    probe_serial,
};
use crate::log::{flush, heartbeat_for, heartbeat_forever, log, log_command, log_failed};
use crate::replies::{
    FLASH_BYTES, Flood, flash_stages, image_lowest, logged, scripted_error, unanswered,
};
use crate::scenario::Scenario;
use crate::semihosting::ScriptedConsole;

// Chunk of the stall scenarios (as the probe-rs worker)
const STALL_CHUNK_BYTES: usize = 1024;
// Hold per chunk of the stall scenarios (well under the cancel wait)
const STALL_PER_CHUNK: Duration = Duration::from_millis(400);
use crate::startup::{HelloDelay, HoldHello, held_start, hello_delayed, ready, wait_for};

#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent fixture switches and per-process facts, not a state machine"
)]
pub(crate) struct ScriptedAdapter {
    pub(crate) scenario: Scenario,
    // Command log (one tag per line, heartbeat while a block holds)
    pub(crate) command_log: Option<PathBuf>,
    pub(crate) hold: Option<HoldHello>,
    // Hello delay of chosen starts (--hello-delay-ms)
    pub(crate) hello_delay: Option<HelloDelay>,
    // Release file (frees a held flash, ends an idle-exit worker)
    release: Option<PathBuf>,
    // Replaces a worker that already attached (read once at start)
    pub(crate) replacement: bool,
    // Halt reason already reported (status-reason-clears)
    pub(crate) reason_read: bool,
    // Last register read value (register-drift)
    pub(crate) drift: u64,
    // Register rounds begun (slow-core and timeout-on-read-register)
    pub(crate) register_rounds: usize,
    // Scripted delay of last command
    pub(crate) simulated: Duration,
    selector: Option<String>,
    // Listed probe index (--scripted-probes, else one probe)
    probe: Option<usize>,
    // Probe serial an attach reports opened
    pub(crate) opened_serial: Option<String>,
    pub(crate) capabilities: Option<WorkerCapabilities>,
    // Replacement worker comparator units (facts change on restart)
    pub(crate) restart_breakpoint_units: Option<u32>,
    // Probe gone when an attach opens it
    pub(crate) probe_gone: bool,
    // Attached (target commands need it, as in production worker)
    pub(crate) attached: bool,
    // Debug info load answered since the last detach (stack trace needs it)
    pub(crate) debug_info_loaded: bool,
    // Run received (status-hang hangs from then on)
    pub(crate) ran: bool,
    // Halt reason (None while core runs)
    pub(crate) halted: Option<StopReason>,
    // Semihosting console replay of this attach
    pub(crate) console: ScriptedConsole,
    // Self halt reason (running core halts, seen by next status)
    pub(crate) self_halt: Option<StopReason>,
    // Self halt waits for RTT text (--self-halt-after-text)
    pub(crate) self_halt_after_text: bool,
    // An RTT read returned text since the core last started
    pub(crate) text_read: bool,
    // Lockup unless halted (seen by next status)
    // Relocks after every run or reset (as hardware does)
    pub(crate) lock_up: bool,
    // Attached reply says core 0 is not Cortex-M (--other-core)
    pub(crate) other_core: bool,
    // Refuse every run once a breakpoint set was acked
    pub(crate) refuse_run_after_breakpoint: bool,
    // A breakpoint set was acked
    pub(crate) breakpoint_acked: bool,
    // First range erase answers with a warning (--first-erase-warns)
    pub(crate) erase_warning_owed: bool,
    // Last written register values (unwritten reads 0)
    pub(crate) registers: BTreeMap<String, u64>,
    // Session RAM by address (read finds last written bytes)
    pub(crate) memory: BTreeMap<u64, u8>,
    // RTT up channel bytes not yet polled (None until rtt_attach)
    pub(crate) rtt: Option<[Vec<u8>; 2]>,
    // Lost count next rtt_data reports once (--rtt-lost)
    pub(crate) rtt_lost: u64,
    // Flash step an attach reports (--flash-step-ms)
    pub(crate) flash_step_ms: Option<u32>,
    // Scripted detection of an unnamed attach or a detect, read each time
    pub(crate) detection_file: Option<PathBuf>,
    // Silence before a flash first reports (--flash-silent-ms)
    pub(crate) flash_silent: Option<Duration>,
    // Flood scenarios line maker (main sets it with the rate)
    pub(crate) flood: Option<Flood>,
    // First rtt_attach of a flood (lines count from here)
    pub(crate) flood_started: Option<Instant>,
    // Flood like the image (--rtt-image) stops while halted
    pub(crate) flood_image: bool,
    // When the core halted (None while it runs, image flood only)
    pub(crate) flood_paused: Option<Instant>,
    // Stall-once scenario stalled its poll
    pub(crate) rtt_stalled: bool,
    // Probe time each flood poll takes (--rtt-poll-ms)
    pub(crate) rtt_poll_cost: Option<Duration>,
    // One-holder probe file (--probe-hold, a second open is refused)
    probe_hold: Option<PathBuf>,
    // This worker holds the probe file (attach made it)
    holding: bool,
    // Slow-read release file (--hold-read, each read waits for it)
    pub(crate) read_hold: Option<PathBuf>,
    // Probe clock a no-ask attach reports (--report-speed-khz)
    pub(crate) reported_speed_khz: Option<u32>,
    // Status commands since attach, its own included (external resets)
    pub(crate) statuses: usize,
    // Reset reported (later comparator sets are the opi-hub re-arm)
    pub(crate) reset_reported: bool,
    // First set at this address after the reset refused (--refuse-rearm)
    pub(crate) refuse_rearm: Option<u64>,
    // First read after the reset reply exits (--crash-after-reset)
    pub(crate) crash_after_reset: bool,
    // RTT polls answered (rtt-header-changed refuses the second)
    pub(crate) rtt_polls: usize,
    // Flash gate directory (--flash-gate, holds before and after safe point)
    pub(crate) flash_gate: Option<PathBuf>,
    // Delay between flash settle and its reply (--settle-delay-ms)
    pub(crate) settle_delay: Option<Duration>,
    // Delay before a halt reply (--halt-delay-ms)
    pub(crate) halt_delay: Option<Duration>,
    // Set watchpoint addresses in set order (watchpoint-hit)
    pub(crate) watched: Vec<u64>,
    // A set since the last hit, the next stop matches
    pub(crate) watch_armed: bool,
}

impl ScriptedAdapter {
    // Detected reply of the scripted detection (detection file)
    pub(crate) fn detect(&self, transport: Option<TargetTransport>) -> WorkerReply {
        let listed = self
            .probe
            .map_or_else(|| SCRIPTED_PROBE.to_owned(), probe_selector);
        if self.selector.as_deref() != Some(listed.as_str()) {
            return scripted_error(WorkerErrorCode::ProbeSelectionRequired);
        }
        match scripted_detection(self.detection_file.as_deref(), transport) {
            Ok((target, transport)) => WorkerReply::Detected { target, transport },
            Err(reply) => *reply,
        }
    }
}

// Read or write of round register (each g and G starts there)
fn starts_round(command: &WorkerCommand) -> bool {
    matches!(
        command,
        WorkerCommand::ReadRegister { name } | WorkerCommand::WriteRegister { name, .. }
            if name == ROUND_REGISTER
    )
}

// Command a block-once scenario holds
fn blocks(scenario: Scenario, command: &WorkerCommand) -> bool {
    (scenario == Scenario::DetectBlockOnce && matches!(command, WorkerCommand::Detect { .. }))
        || (scenario == Scenario::AttachBlockOnce
            && matches!(command, WorkerCommand::Attach { .. }))
}

fn blocked_before(path: Option<&Path>) -> bool {
    logged(path, "heartbeat")
}

// Log pid for the test, exit once released (idle-exit-once)
//   release: file that ends worker (unreleased, lives on as success)
fn exit_when_released(release: PathBuf, command_log: Option<PathBuf>) {
    log(
        command_log.as_deref(),
        &format!("pid {}", std::process::id()),
    )
    .unwrap_or_else(|error| log_failed(&error));
    thread::spawn(move || {
        if wait_for(&release, IDLE_EXIT_LIMIT) {
            log(command_log.as_deref(), "idle-exit").unwrap_or_else(|error| log_failed(&error));
            std::process::exit(ABRUPT_EXIT)
        }
    });
}

impl ScriptedAdapter {
    pub(crate) fn halt(&mut self, reason: StopReason) -> WorkerReply {
        self.halted = Some(reason);
        WorkerReply::ack(Some(reason))
    }
}

impl ScriptedAdapter {
    // Send scenario progress reports before the usual stage reports
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per scenario, every scenario named"
    )]
    fn clock_scenario(&self, running: &Running<'_>) {
        // Silence before any report (--flash-silent-ms)
        if let Some(silent) = self.flash_silent {
            thread::sleep(silent);
        }
        let rising = |stage: FlashStage, steps: u64| {
            for done in 0..steps {
                running.progress(stage, done, steps);
                thread::sleep(PROGRESS_STEP);
            }
        };
        let until_stopped = UNANSWERED_FOR.as_millis() / PROGRESS_STEP.as_millis();
        match self.scenario {
            Scenario::FillProgress => {
                running.progress(FlashStage::Fill, 0, FLASH_BYTES);
                running.progress(FlashStage::Fill, FLASH_BYTES, FLASH_BYTES);
            }
            Scenario::HoldProgress => {
                running.progress(FlashStage::Erase, 0, FLASH_BYTES);
                if let Some(release) = &self.release {
                    wait_for(release, HOLD_PROGRESS_LIMIT);
                }
            }
            Scenario::ProgressPastIdle => rising(FlashStage::Program, PROGRESS_STEPS),
            Scenario::StallAfterProgress => {
                running.progress(FlashStage::Program, 0, FLASH_BYTES);
                thread::sleep(UNANSWERED_FOR);
            }
            // Program done, then a read-back verify with rising counts
            Scenario::VerifyProgressPastIdle => {
                running.progress(FlashStage::Program, FLASH_BYTES, FLASH_BYTES);
                rising(FlashStage::Verify, PROGRESS_STEPS);
            }
            // Program done, then one verify report and silence
            Scenario::StallInVerify => {
                running.progress(FlashStage::Program, FLASH_BYTES, FLASH_BYTES);
                running.progress(FlashStage::Verify, 0, FLASH_BYTES);
                thread::sleep(UNANSWERED_FOR);
            }
            // Two reports then worker exit, last report kept
            Scenario::CrashAfterProgress => {
                running.progress(FlashStage::Program, 0, FLASH_BYTES);
                running.progress(FlashStage::Program, FLASH_BYTES, FLASH_BYTES);
                std::process::exit(ABRUPT_EXIT)
            }
            // Two reports then typed flash fault, last report kept
            Scenario::UncertainAfterProgress => {
                running.progress(FlashStage::Program, 0, FLASH_BYTES);
                running.progress(FlashStage::Program, FLASH_BYTES, FLASH_BYTES);
            }
            Scenario::RepeatedProgress => {
                for _ in 0..until_stopped {
                    running.progress(FlashStage::Program, 0, FLASH_BYTES);
                    thread::sleep(PROGRESS_STEP);
                }
            }
            Scenario::AttachBlockOnce
            | Scenario::BlockOnDetach
            | Scenario::BlockOnDetachIgnoreShutdown
            | Scenario::SlowDetach
            | Scenario::Crash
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
            | Scenario::Delayed
            | Scenario::DescribeRefused
            | Scenario::DiscoverFail
            | Scenario::DiscoverHang
            | Scenario::EraseRangeOutsideBoot
            | Scenario::EraseRangeKnownError
            | Scenario::ExitOnCancel
            | Scenario::ExternalResume
            | Scenario::FactsChangeOnRestart
            | Scenario::FpuRegisters
            | Scenario::H743Silicon
            | Scenario::HelloOtherVersion
            | Scenario::HoldBeforeSafePoint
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
            | Scenario::Pinned
            | Scenario::PinnedBreakpoints
            | Scenario::PinnedComparators
            | Scenario::PinnedNoCapabilities
            | Scenario::ReadFault
            | Scenario::ReadFaultOnWrite
            | Scenario::ReadRefused
            | Scenario::RefusedOnDetach
            | Scenario::RefusedOnHalt
            | Scenario::RefusedOnResetHalt
            | Scenario::RefusedOnRun
            | Scenario::RefusesSpeed
            | Scenario::RegisterDrift
            | Scenario::RegisterRefused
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
            | Scenario::StallBetweenChunks
            | Scenario::StallIgnoringCancel
            | Scenario::SmallMemoryBlocks
            | Scenario::StaleGeneration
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
            | Scenario::TypedFailure
            | Scenario::UnavailableRegister
            | Scenario::UncertainOnDetach
            | Scenario::UncertainOnFlash
            | Scenario::KeepCoreRefused
            | Scenario::UncertainOnRead
            | Scenario::UnknownCode
            | Scenario::UnknownSilicon
            | Scenario::UnknownStopReason
            | Scenario::VerifyFailedOnProgram
            | Scenario::WideRegisters
            | Scenario::WriteFault
            | Scenario::WriteFaultOnRead
            | Scenario::WrongImageOnProgram
            | Scenario::ResetCatch
            | Scenario::WatchpointHit
            | Scenario::ZeroMemoryBlocks => {}
        }
    }
}

impl WorkerAdapter for ScriptedAdapter {
    fn engine(&self) -> (&'static str, &'static str) {
        SCRIPTED_ENGINE
    }

    // Stall scenarios run memory commands chunk by chunk
    fn stops_between_chunks(&self) -> bool {
        matches!(
            self.scenario,
            Scenario::StallBetweenChunks | Scenario::StallIgnoringCancel | Scenario::ExitOnCancel
        )
    }

    fn execute(&mut self, command: WorkerCommand) -> WorkerReply {
        // Cleared whether command succeeds or fails (as production)
        if command.ends_rtt_handle() {
            self.rtt = None;
        }
        let verify = matches!(command, WorkerCommand::FlashVerify { .. });
        let breakpoint_set = matches!(command, WorkerCommand::BreakpointSet { .. });
        let placed = image_lowest(&command);
        self.console.note(self.scenario, &command);
        let mut reply = match self.scenario_reply(&command) {
            Some(reply) => reply,
            None => self.plain_reply(command),
        };
        if let WorkerReply::FlashResult {
            lowest_address,
            warnings,
            ..
        } = &mut reply
            && let Some((lowest, unused)) = placed
        {
            *lowest_address = Some(lowest);
            warnings.splice(0..0, unused);
        }
        if breakpoint_set && matches!(reply, WorkerReply::Ack { .. }) {
            self.breakpoint_acked = true;
        }
        // A verify that may have run code ends the handle and the run
        if verify && reply.verify_touched() {
            self.rtt = None;
            self.console.verified(&reply);
        }
        reply
    }

    // Run command (flash passes safe point first, as in production)
    fn execute_running(&mut self, command: WorkerCommand, running: &Running<'_>) -> WorkerReply {
        // Cleared before safe point too (as production)
        if command.ends_rtt_handle() {
            self.rtt = None;
        }
        if self.scenario == Scenario::ExitOnCancel
            && matches!(command, WorkerCommand::ReadMemory { .. })
        {
            exit_on_cancel(running);
            return self.execute(command);
        }
        if let Some(stopped) = self.stall_chunks(&command, running) {
            return stopped;
        }
        if command.is_flash()
            && let Some(gate) = &self.flash_gate
            && let Some(ended) = gate_flash(gate, running)
        {
            return ended;
        }
        // Hold flash until released (so a cancel still stops it)
        if command.is_flash()
            && self.scenario == Scenario::HoldBeforeSafePoint
            && let Some(release) = &self.release
        {
            wait_for(release, HOLD_PROGRESS_LIMIT);
        }
        if command.is_flash()
            && let Some(stopped) = running.safe_point()
        {
            return stopped;
        }
        if command.is_flash() {
            self.clock_scenario(running);
        }
        let stages = flash_stages(&command);
        let reply = self.execute(command);
        // First and last report of each claimed stage before result
        if matches!(reply, WorkerReply::FlashResult { .. }) {
            for stage in stages {
                running.progress(stage, 0, FLASH_BYTES);
                running.progress(stage, FLASH_BYTES, FLASH_BYTES);
            }
        }
        reply
    }

    fn hello(&mut self) -> WorkerReply {
        let command_log = self.command_log.as_deref();
        if let Some(delay) = hello_delayed(self.hello_delay.as_ref(), command_log) {
            thread::sleep(delay);
        }
        ready(
            self.scenario,
            command_log,
            held_start(self.hold.as_ref(), command_log),
        )
    }

    // Log command, answer raw lines, crash, block or silence
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per scenario, every scenario named"
    )]
    fn intercept(&mut self, header: EnvelopeHeader, command: &WorkerCommand) -> Option<Answer> {
        self.simulated = Duration::ZERO;
        log_command(self.command_log.as_deref(), command)
            .unwrap_or_else(|error| log_failed(&error));
        // Reset reason read (any other command can move core)
        if !matches!(command, WorkerCommand::Status) {
            self.reason_read = false;
        }
        if starts_round(command) {
            self.register_rounds += 1;
        }
        if matches!(command, WorkerCommand::Hello { .. }) {
            // Ready reply in another IPC version envelope
            return (self.scenario == Scenario::HelloOtherVersion).then(|| {
                let ready = ReplyEnvelope {
                    version: WORKER_IPC_VERSION + 1,
                    generation: header.generation,
                    request_id: header.request_id,
                    body: self.hello(),
                };
                Answer::Raw(vec![
                    serde_json::to_string(&ready).expect("a reply envelope is JSON"),
                ])
            });
        }
        let command_log = self.command_log.as_deref();
        match self.scenario {
            // Block first logged detect or attach until killed
            // Later workers answer normally
            Scenario::DetectBlockOnce | Scenario::AttachBlockOnce
                if blocks(self.scenario, command) && !blocked_before(command_log) =>
            {
                heartbeat_forever(command_log)
            }
            Scenario::Malformed => Some(Answer::Raw(vec!["{not-json".into()])),
            // Unknown error code (raw JSON, no typed form)
            Scenario::UnknownCode => {
                let mut reply = serde_json::to_value(ReplyEnvelope {
                    version: WORKER_IPC_VERSION,
                    generation: header.generation,
                    request_id: header.request_id,
                    body: scripted_error(WorkerErrorCode::ReadFailed),
                })
                .expect("a reply envelope is JSON");
                reply["body"]["code"] = "not_a_code".into();
                Some(Answer::Raw(vec![reply.to_string()]))
            }
            // Broken reply on reads only (replacement answers rest)
            Scenario::MalformedOnRead if matches!(command, WorkerCommand::ReadMemory { .. }) => {
                Some(Answer::Raw(vec!["{not-json".into()]))
            }
            // Ack stop reason outside frozen vocabulary (opi-hub refuses)
            Scenario::UnknownStopReason => Some(Answer::Raw(vec![format!(
                "{{\"version\":{},\"generation\":{},\"request_id\":{},\"body\":{{\"reply\":\"ack\",\"stop_reason\":\"halted\"}}}}",
                WORKER_IPC_VERSION, header.generation, header.request_id
            )])),
            // Read reply in older IPC version envelope (opi-hub refuses)
            Scenario::OldVersionOnRead if matches!(command, WorkerCommand::ReadMemory { .. }) => {
                Some(Answer::Raw(vec![format!(
                    "{{\"version\":{},\"generation\":{},\"request_id\":{},\"body\":{{\"reply\":\"memory\",\"address\":0,\"data\":[]}}}}",
                    WORKER_IPC_VERSION - 1,
                    header.generation,
                    header.request_id
                )]))
            }
            // Status reason outside frozen vocabulary (opi-hub refuses)
            Scenario::StatusUnknownReason if matches!(command, WorkerCommand::Status) => {
                Some(Answer::Raw(vec![format!(
                    "{{\"version\":{},\"generation\":{},\"request_id\":{},\"body\":{{\"reply\":\"status\",\"run_state\":\"halted\",\"stop_reason\":\"halted\"}}}}",
                    WORKER_IPC_VERSION, header.generation, header.request_id
                )]))
            }
            Scenario::Timeout => Some(unanswered()),
            // Status never answered once run (replacement attach fails)
            Scenario::StatusHang if matches!(command, WorkerCommand::Run) => {
                self.ran = true;
                None
            }
            Scenario::StatusHang
                if matches!(command, WorkerCommand::Status) && self.ran && !self.replacement =>
            {
                Some(unanswered())
            }
            Scenario::Crash => {
                flush();
                std::process::exit(ABRUPT_EXIT)
            }
            // Lost after an outside reset (rebuild follows the reset)
            Scenario::ExternalResetRunning | Scenario::ExternalResetHalted
                if self.crash_after_reset
                    && self.reset_reported
                    && matches!(command, WorkerCommand::ReadMemory { .. }) =>
            {
                std::process::exit(ABRUPT_EXIT)
            }
            // Faults after attach (so a session exists to rebuild)
            Scenario::CrashOnRead if matches!(command, WorkerCommand::ReadMemory { .. }) => {
                std::process::exit(ABRUPT_EXIT)
            }
            // Lost on register read (register listing meets a loss)
            Scenario::CrashOnReadRegister
                if matches!(command, WorkerCommand::ReadRegister { .. }) =>
            {
                std::process::exit(ABRUPT_EXIT)
            }
            // First worker lost on running status, replacement answers
            Scenario::CrashOnRunningStatus
                if matches!(command, WorkerCommand::Status)
                    && self.attached
                    && self.halted.is_none()
                    && !self.replacement =>
            {
                flush();
                std::process::exit(ABRUPT_EXIT)
            }
            // Detach faults (each must still release the session)
            Scenario::CrashOnDetach if matches!(command, WorkerCommand::Detach) => {
                std::process::exit(ABRUPT_EXIT)
            }
            Scenario::TimeoutOnDetach if matches!(command, WorkerCommand::Detach) => {
                Some(unanswered())
            }
            // Program or erase faults after attach
            Scenario::CrashOnFlash | Scenario::CrashOnFlashRestartFails if command.is_flash() => {
                std::process::exit(ABRUPT_EXIT)
            }
            Scenario::TimeoutOnFlash if command.is_flash() => Some(unanswered()),
            // First worker lost on flash, replacement flashes as success
            Scenario::CrashOnFirstFlash if command.is_flash() && !self.replacement => {
                std::process::exit(ABRUPT_EXIT)
            }
            // First worker lost on RTT poll, replacement polls as rtt
            Scenario::RttPollLostOnce
                if matches!(command, WorkerCommand::RttPoll { .. }) && !self.replacement =>
            {
                flush();
                std::process::exit(ABRUPT_EXIT)
            }
            // Detach never answers (so its client can leave)
            Scenario::BlockOnDetach | Scenario::BlockOnDetachIgnoreShutdown
                if matches!(command, WorkerCommand::Detach) =>
            {
                heartbeat_forever(command_log)
            }
            // First worker lost on read, replacement blocks reattach
            // Session stays recovering until replacement is stopped
            Scenario::CrashOnReadReattachBlock
            | Scenario::CrashOnReadRestartFails
            | Scenario::CrashOnReadReattachFailsTwice
                if matches!(command, WorkerCommand::ReadMemory { .. }) && !self.replacement =>
            {
                std::process::exit(ABRUPT_EXIT)
            }
            // Held reattach answers once --release file exists
            Scenario::CrashOnReadReattachBlock
                if matches!(command, WorkerCommand::Attach { .. })
                    && self.replacement
                    && self.release.is_some() =>
            {
                if let Some(release) = &self.release {
                    // Margin on record (attach to release, against the limit)
                    let held = Instant::now();
                    let released = wait_for(release, HOLD_REATTACH_LIMIT);
                    eprintln!(
                        "scripted worker: reattach hold {} after {} ms (limit {} ms)",
                        if released { "released" } else { "not released" },
                        held.elapsed().as_millis(),
                        HOLD_REATTACH_LIMIT.as_millis()
                    );
                }
                None
            }
            Scenario::CrashOnReadReattachBlock | Scenario::TimeoutOnStepReattachBlock
                if matches!(command, WorkerCommand::Attach { .. }) && self.replacement =>
            {
                heartbeat_forever(command_log)
            }
            Scenario::TimeoutOnRead if matches!(command, WorkerCommand::ReadMemory { .. }) => {
                Some(unanswered())
            }
            // First worker answers the status of its attach, never a later one
            // Replacement answers every status (rebuild succeeds)
            Scenario::TimeoutOnLaterStatus
                if matches!(command, WorkerCommand::Status) && !self.replacement =>
            {
                self.statuses += 1;
                (self.statuses > 1).then(unanswered)
            }
            // First round answered, later register reads never
            Scenario::TimeoutOnReadRegister
                if matches!(command, WorkerCommand::ReadRegister { .. })
                    && self.register_rounds > 1 =>
            {
                Some(unanswered())
            }
            // First worker misses step, replacement blocks attach
            // opi-hub attach deadline ends recovery
            Scenario::TimeoutOnStepReattachBlock
                if matches!(command, WorkerCommand::Step) && !self.replacement =>
            {
                Some(unanswered())
            }
            // First worker exits idle after attach once released
            // Attach answered as in success, replacement never waits
            Scenario::IdleExitOnce
                if matches!(command, WorkerCommand::Attach { .. }) && !self.replacement =>
            {
                if let Some(release) = &self.release {
                    exit_when_released(release.clone(), self.command_log.clone());
                }
                None
            }
            Scenario::StaleGeneration => {
                let stale = ReplyEnvelope {
                    version: WORKER_IPC_VERSION,
                    generation: header.generation.saturating_sub(1),
                    request_id: header.request_id,
                    body: WorkerReply::ack(None),
                };
                let stale = serde_json::to_string(&stale).expect("a reply envelope is JSON");
                Some(Answer::RawThen(vec![stale], self.execute(command.clone())))
            }
            Scenario::AttachBlockOnce
            | Scenario::BlockOnDetach
            | Scenario::BlockOnDetachIgnoreShutdown
            | Scenario::SlowDetach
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
            | Scenario::Delayed
            | Scenario::DescribeRefused
            | Scenario::DiscoverFail
            | Scenario::DiscoverHang
            | Scenario::EraseRangeOutsideBoot
            | Scenario::EraseRangeKnownError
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
            | Scenario::ReadFault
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
            | Scenario::StallAfterProgress
            | Scenario::StallBetweenChunks
            | Scenario::StallIgnoringCancel
            | Scenario::StatusHang
            | Scenario::StatusReasonClears
            | Scenario::StatusUnknownReason
            | Scenario::Success
            | Scenario::TimeoutOnDetach
            | Scenario::TimeoutOnFlash
            | Scenario::TimeoutOnLaterStatus
            | Scenario::TimeoutOnRead
            | Scenario::TimeoutOnReadRegister
            | Scenario::TimeoutOnStepReattachBlock
            | Scenario::TypedFailure
            | Scenario::UnavailableRegister
            | Scenario::UncertainAfterProgress
            | Scenario::UncertainOnDetach
            | Scenario::UncertainOnFlash
            | Scenario::UncertainOnRead
            | Scenario::UnknownSilicon
            | Scenario::VerifyFailedOnProgram
            | Scenario::WideRegisters
            | Scenario::WriteFault
            | Scenario::WriteFaultOnRead
            | Scenario::WrongImageOnProgram
            | Scenario::ResetCatch
            | Scenario::WatchpointHit
            | Scenario::ZeroMemoryBlocks => None,
        }
    }

    // Log shutdown, then release as scenario says
    fn release(&mut self) {
        let command_log = self.command_log.as_deref();
        log_command(command_log, &WorkerCommand::Shutdown)
            .unwrap_or_else(|error| log_failed(&error));
        // Keep running after shutdown until killed or lifetime ends
        if matches!(
            self.scenario,
            Scenario::IgnoreShutdown | Scenario::BlockOnDetachIgnoreShutdown
        ) {
            heartbeat_for(command_log, IGNORED_SHUTDOWN_LIFETIME)
                .unwrap_or_else(|error| log_failed(&error));
            std::process::exit(ABRUPT_EXIT)
        }
        if self.scenario == Scenario::SlowShutdown {
            thread::sleep(SLOW_SHUTDOWN);
        }
        self.release_probe();
    }

    // Log the settle, then hold the reply (a cancel now will not stop)
    fn after_settle(&mut self, request_id: u64) {
        let Some(delay) = self.settle_delay else {
            return;
        };
        log(
            self.command_log.as_deref(),
            &format!("settled {request_id}"),
        )
        .unwrap_or_else(|error| log_failed(&error));
        thread::sleep(delay);
    }

    // Last scripted delay (stand-in for probe library time)
    fn take_probe_time(&mut self) -> Option<Duration> {
        Some(std::mem::take(&mut self.simulated))
    }
}

pub(crate) fn adapter(scenario: Scenario, args: &[String]) -> ScriptedAdapter {
    let command_log = command_log(args);
    let probe = own_probe(args);
    let replacement = attached_before(command_log.as_deref());
    ScriptedAdapter {
        scenario,
        replacement,
        command_log,
        hold: None,
        hello_delay: None,
        release: option(args, "--release").map(PathBuf::from),
        reason_read: false,
        drift: 0,
        register_rounds: 0,
        simulated: Duration::ZERO,
        selector: option(args, PROBE_SELECTOR_FLAG),
        probe,
        opened_serial: if scenario == Scenario::OtherProbe {
            Some("OTHER".to_owned())
        } else if scenario == Scenario::MissingSerial {
            None
        } else if scenario == Scenario::ProbeSwappedOnRestart && replacement {
            // First worker opens selected probe, replacements another
            Some("OTHER".to_owned())
        } else {
            Some(probe.map_or_else(|| SCRIPTED_SERIAL.to_owned(), probe_serial))
        },
        capabilities: (scenario.pinned() || scenario.holds_comparators())
            .then_some(WorkerCapabilities {
                debug: true,
                flash: true,
                hardware_breakpoints: scenario == Scenario::PinnedBreakpoints
                    || scenario.holds_comparators(),
                watchpoints: scenario.holds_comparators(),
                trace: false,
            })
            .filter(|_| scenario != Scenario::PinnedNoCapabilities),
        restart_breakpoint_units: (scenario == Scenario::FactsChangeOnRestart && replacement)
            .then_some(2),
        probe_gone: scenario == Scenario::ProbeGone,
        attached: false,
        debug_info_loaded: false,
        ran: false,
        halted: None,
        console: ScriptedConsole::default(),
        self_halt: None,
        self_halt_after_text: args.iter().any(|arg| arg == "--self-halt-after-text"),
        text_read: false,
        lock_up: args.iter().any(|arg| arg == "--lock-up"),
        other_core: args.iter().any(|arg| arg == "--other-core"),
        refuse_run_after_breakpoint: args
            .iter()
            .any(|arg| arg == "--refuse-run-after-breakpoint"),
        breakpoint_acked: false,
        erase_warning_owed: args.iter().any(|arg| arg == "--first-erase-warns"),
        registers: BTreeMap::new(),
        memory: BTreeMap::new(),
        rtt: None,
        rtt_lost: 0,
        flash_step_ms: Some(DEFAULT_FLASH_STEP_MS),
        detection_file: option(args, "--detection-file").map(PathBuf::from),
        flash_silent: None,
        flood: None,
        flood_started: None,
        flood_image: args.iter().any(|arg| arg == "--rtt-image"),
        flood_paused: None,
        rtt_stalled: false,
        rtt_poll_cost: None,
        probe_hold: option(args, "--probe-hold").map(PathBuf::from),
        holding: false,
        read_hold: option(args, "--hold-read").map(PathBuf::from),
        reported_speed_khz: option(args, "--report-speed-khz")
            .map(|khz| khz.parse().expect("--report-speed-khz takes kHz")),
        statuses: 0,
        reset_reported: false,
        refuse_rearm: option(args, "--refuse-rearm").map(|address| {
            let hex = address.trim_start_matches("0x");
            u64::from_str_radix(hex, 16).expect("--refuse-rearm takes a hex address")
        }),
        rtt_polls: 0,
        crash_after_reset: args.iter().any(|arg| arg == "--crash-after-reset"),
        flash_gate: option(args, "--flash-gate").map(PathBuf::from),
        settle_delay: option(args, "--settle-delay-ms").map(|ms| {
            Duration::from_millis(ms.parse().expect("--settle-delay-ms takes milliseconds"))
        }),
        halt_delay: option(args, "--halt-delay-ms").map(|ms| {
            Duration::from_millis(ms.parse().expect("--halt-delay-ms takes milliseconds"))
        }),
        watched: Vec::new(),
        watch_armed: false,
    }
}

impl ScriptedAdapter {
    // Stall a memory command per chunk, stop point between unless ignored
    //   return: the cancelled reply once stopped, else None (plain reply)
    fn stall_chunks(&self, command: &WorkerCommand, running: &Running<'_>) -> Option<WorkerReply> {
        if !self.stops_between_chunks() {
            return None;
        }
        let honours = self.scenario == Scenario::StallBetweenChunks;
        let (bytes, written) = if let WorkerCommand::ReadMemory { length, .. } = command {
            (*length, false)
        } else if let WorkerCommand::WriteMemory { data, .. } = command {
            (data.len(), true)
        } else {
            return None;
        };
        let chunks = bytes.div_ceil(STALL_CHUNK_BYTES).max(1);
        for chunk in 0..chunks {
            let done = if written {
                (chunk * STALL_CHUNK_BYTES).min(bytes) as u64
            } else {
                0
            };
            if honours && let Some(stopped) = running.stop_point(done) {
                return Some(stopped);
            }
            thread::sleep(STALL_PER_CHUNK);
        }
        None
    }

    // Open the one-holder probe (false when another worker holds it)
    // True with no hold file or when this worker holds it already
    pub(crate) fn open_probe(&mut self) -> bool {
        let Some(path) = self.probe_hold.as_deref() else {
            return true;
        };
        if self.holding {
            return true;
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return false,
            // Bad hold path refuses every attach (never an open guard)
            Err(error) => {
                eprintln!("scripted worker: probe hold {}: {error}", path.display());
                return false;
            }
        }
        self.holding = true;
        log(
            self.command_log.as_deref(),
            &format!("open {}", std::process::id()),
        )
        .unwrap_or_else(|error| log_failed(&error));
        true
    }

    // Free the one-holder probe this worker holds (a kill leaves it)
    fn release_probe(&mut self) {
        let Some(path) = self.probe_hold.as_deref().filter(|_| self.holding) else {
            return;
        };
        std::fs::remove_file(path).unwrap_or_else(|error| log_failed(&error));
        self.holding = false;
        log(
            self.command_log.as_deref(),
            &format!("release {}", std::process::id()),
        )
        .unwrap_or_else(|error| log_failed(&error));
    }
}

// Hold a read until its cancel, then exit with no reply (reads only)
// Returns once the hold limit passes with no cancel
fn exit_on_cancel(running: &Running<'_>) {
    let started = Instant::now();
    while started.elapsed() < HOLD_PROGRESS_LIMIT {
        if running.stop_point(0).is_some() {
            std::process::exit(ABRUPT_EXIT);
        }
        thread::sleep(FLASH_GATE_POLL);
    }
}

// Flash gate (two sessions, one held each side of its safe point)
//   return: reply that ends the flash now, None to run it
fn gate_flash(gate: &Path, running: &Running<'_>) -> Option<WorkerReply> {
    let pid = std::process::id();
    let file = |suffix: &str| gate.join(format!("{pid}.{suffix}"));
    // Write pid.held, hold before safe point until pid.pass or a cancel
    std::fs::write(file("held"), b"").unwrap_or_else(|error| log_failed(&error));
    let started = Instant::now();
    while !file("pass").exists() {
        if running.cancel_asked() {
            return running.safe_point();
        }
        if started.elapsed() >= FLASH_GATE_LIMIT {
            return Some(scripted_error(WorkerErrorCode::FlashFailed));
        }
        thread::sleep(FLASH_GATE_POLL);
    }
    if let Some(stopped) = running.safe_point() {
        return Some(stopped);
    }
    // Write pid.passed (tests wait on it), hold until pid.done
    std::fs::write(file("passed"), b"").unwrap_or_else(|error| log_failed(&error));
    if !wait_for(&file("done"), FLASH_GATE_LIMIT) {
        return Some(scripted_error(WorkerErrorCode::FlashFailed));
    }
    None
}
