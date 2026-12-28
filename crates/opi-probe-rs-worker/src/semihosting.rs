//! Semihosting console calls of a core the client ran

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use opi_protocol::{
    SemihostingExit, SemihostingPiece, SemihostingReport, SemihostingStream, StopReason,
    WorkerCommand, WorkerReply,
};
use probe_rs::semihosting::SemihostingCommand;
use probe_rs::{BreakpointCause, Core, CoreStatus, HaltReason, MemoryInterface};

/// Calls one status read answers at most
pub(crate) const SEMIHOSTING_CALLS_PER_POLL: u32 = 16;
/// Bytes after which one status read answers no further call
///
/// One call reads at most 64 KiB (probe-rs caps)
pub(crate) const SEMIHOSTING_BYTES_PER_POLL: usize = 4096;
/// Handles given for `:tt` opened to write and to append
pub(crate) const STDOUT_HANDLE: NonZeroU32 = NonZeroU32::MIN;
pub(crate) const STDERR_HANDLE: NonZeroU32 = NonZeroU32::MIN.saturating_add(1);

/// `BKPT 0xAB`, the call instruction of a Cortex-M
const CALL_INSTRUCTION: u16 = 0xBEAB;

const CONSOLE_PATH: &str = ":tt";
/// File a C library opens to learn which extensions are served
const FEATURES_PATH: &str = ":semihosting-features";
/// Its bytes: the magic, then bit 0 exit-extended and bit 1 stdout-stderr
const FEATURES: [u8; 5] = *b"SHFB\x03";
/// Handle given for the features file
const FEATURES_HANDLE: NonZeroU32 = NonZeroU32::MIN.saturating_add(2);

/// Console state of one attach
///
/// Answers only while option is on and client ran core
#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts of the session and the last run, not one state"
)]
pub(crate) struct Console {
    enabled: bool,
    client_run: bool,
    // Core still halted on the exit reported
    exited: bool,
    // No status since attach
    fresh: bool,
    // No status since the attach of a rebuild whose client ran the core
    left_running: bool,
    // PC written since the last run, step or reset
    pc_written: bool,
    // Breakpoint addresses the client set, bit 0 clear
    breakpoints: BTreeSet<u64>,
    // Opens not closed yet, stdout and stderr
    open: [u32; 2],
    // Read position in the features file, None while it is closed
    features: Option<usize>,
    // Answered since last status reply
    held: SemihostingReport,
}

// What the core does after one call
enum Handled {
    Resume { read: usize },
    Exit,
}

impl Console {
    /// After a verify reply, a verify that ran code left the core halted
    pub(crate) fn verified(&mut self, reply: &WorkerReply) {
        if reply.verify_touched() {
            self.restart(false);
        }
    }

    /// Track who runs core, called before every command
    pub(crate) fn note(&mut self, command: &WorkerCommand) {
        match command {
            WorkerCommand::Attach {
                semihosting,
                client_running,
                ..
            } => {
                let left_running = *semihosting && *client_running;
                *self = Self {
                    enabled: *semihosting,
                    client_run: left_running,
                    fresh: !left_running,
                    left_running,
                    // Firmware opened its console before the loss, not again
                    open: [u32::from(left_running); 2],
                    ..Self::default()
                };
            }
            // before_run ends the PC mark
            WorkerCommand::Run => {
                self.client_run = true;
                self.exited = false;
            }
            WorkerCommand::Step => {
                self.client_run = false;
                self.exited = false;
            }
            WorkerCommand::Reset => self.restart(true),
            // Core stays where it is, so an exit halt keeps its reason
            WorkerCommand::Halt { .. } => self.client_run = false,
            WorkerCommand::Detach | WorkerCommand::ResetHalt { .. } => self.restart(false),
            // A flash is judged by its reply (flashed)
            WorkerCommand::FlashProgram { .. }
            | WorkerCommand::FlashErase { .. }
            | WorkerCommand::FlashEraseRange { .. }
            // A verify that ran code ends the run after its reply
            | WorkerCommand::FlashVerify { .. }
            | WorkerCommand::Hello { .. }
            | WorkerCommand::Detect { .. }
            | WorkerCommand::Status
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
            | WorkerCommand::RttAttach { .. }
            | WorkerCommand::RttPoll { .. }
            | WorkerCommand::RttWrite { .. }
            | WorkerCommand::LoadDebugInfo { .. }
            | WorkerCommand::StackTrace { .. } => {}
        }
    }

    /// Take the reply of a program or erase that got past its refusals
    pub(crate) fn flashed(&mut self, reply: &WorkerReply) {
        self.restart(matches!(
            reply,
            WorkerReply::FlashResult {
                restarted: true,
                ..
            }
        ));
    }

    // Core left its call and exit
    //   client_run: the client's reset runs it
    fn restart(&mut self, client_run: bool) {
        self.client_run = client_run;
        self.exited = false;
        self.pc_written = false;
    }

    /// Outside reset seen, core no longer stands on the exit
    ///
    /// Answers nothing until the next run, which then serves the call
    /// the core halted on after the reset
    pub(crate) fn restarted(&mut self) {
        self.exited = false;
    }

    /// Client wrote the PC, so the core may have left its call
    ///
    /// probe-rs reports the call until the core runs again
    pub(crate) fn pc_written(&mut self) {
        self.pc_written = true;
    }

    /// Client set a breakpoint at this address
    pub(crate) fn breakpoint_set(&mut self, address: u64) {
        self.breakpoints.insert(address & !1);
    }

    /// Client cleared the breakpoint at this address
    pub(crate) fn breakpoint_cleared(&mut self, address: u64) {
        self.breakpoints.remove(&(address & !1));
    }

    /// Whether status read answers this halt (never a user halt)
    ///
    /// First status after attach only reports. A core it finds running is
    /// the client's, a halted one waits for a run
    pub(crate) fn serves(&mut self, status: CoreStatus) -> bool {
        if std::mem::take(&mut self.fresh) {
            self.client_run = matches!(status, CoreStatus::Running | CoreStatus::Sleeping);
            return false;
        }
        self.answers(status)
    }

    /// Whether the core stands on a call of the client run
    pub(crate) fn answers(&self, status: CoreStatus) -> bool {
        self.enabled && self.client_run && !self.pc_written && call_of(status).is_some()
    }

    /// Whether the first status after a rebuild finds a core halted that
    /// the client had running
    ///
    /// True once at most, never for a halt that shows its call
    pub(crate) fn found_halted(&mut self, status: CoreStatus) -> bool {
        std::mem::take(&mut self.left_running)
            && matches!(status, CoreStatus::Halted(_))
            && call_of(status).is_none()
    }

    /// Run a core the lost worker left on a call, so the call halts it again
    ///
    /// Any other halt stays, it is a stop the client was never told
    ///   return: status to report
    pub(crate) fn run_on(
        &mut self,
        core: &mut Core<'_>,
        status: CoreStatus,
    ) -> Result<CoreStatus, probe_rs::Error> {
        let id = core.program_counter().id();
        let pc: u64 = core.read_core_reg(id)?;
        let on_call = core.core_type().is_cortex_m()
            && core
                .read_word_16(pc)
                .is_ok_and(|instruction| instruction == CALL_INSTRUCTION);
        if !on_call {
            self.client_run = false;
            return Ok(status);
        }
        // Without a PC write probe-rs run (armv7m.rs, pc_written) steps over
        // a breakpoint the attach read, and drops the call
        core.write_core_reg(id, pc)?;
        core.run()?;
        let status = core.status()?;
        self.serve(core, status)
    }

    /// Answer calls until core runs, halts otherwise or a bound stops
    ///
    /// A call on a breakpoint the client set halts the core unanswered
    ///
    ///   return: status to report (running when a bound left a call waiting)
    pub(crate) fn serve(
        &mut self,
        core: &mut Core<'_>,
        mut status: CoreStatus,
    ) -> Result<CoreStatus, probe_rs::Error> {
        let (mut calls, mut bytes) = (0, 0);
        while let Some(command) = call_of(status) {
            let exit = matches!(
                command,
                SemihostingCommand::ExitSuccess | SemihostingCommand::ExitError(_)
            );
            // The next run or step answers it in before_run
            if !exit && self.breakpoint_holds(core) {
                self.client_run = false;
                return Ok(status);
            }
            // probe-rs keeps the call for next poll
            if calls == SEMIHOSTING_CALLS_PER_POLL || bytes >= SEMIHOSTING_BYTES_PER_POLL {
                return Ok(CoreStatus::Running);
            }
            calls += 1;
            match self.answer(core, command) {
                Handled::Resume { read } => bytes += read,
                Handled::Exit => {
                    self.client_run = false;
                    self.exited = true;
                    return Ok(status);
                }
            }
            core.run()?;
            status = core.status()?;
        }
        Ok(status)
    }

    /// Answer the call a halted core stands on before a run or step
    ///
    /// An exit is passed, whether reported before or not. After a PC write
    /// nothing is answered: run then skips its step over the BKPT, so a core
    /// still on the call halts there again and the next status answers it
    pub(crate) fn before_run(&mut self, core: &mut Core<'_>) -> Result<(), probe_rs::Error> {
        if std::mem::take(&mut self.pc_written) || !self.enabled {
            return Ok(());
        }
        match call_of(core.status()?) {
            Some(command) if !is_exit(command) => {
                self.answer(core, command);
            }
            Some(_) | None => {}
        }
        Ok(())
    }

    /// Halt reply of a core that already stands on a call (None else)
    ///
    /// A halt request there can hide the call from the next status, and
    /// probe-rs then decodes it again with its operation number gone
    /// An exit not told yet goes with the reply
    pub(crate) fn holds(
        &mut self,
        core: &mut Core<'_>,
    ) -> Result<Option<WorkerReply>, probe_rs::Error> {
        if !self.enabled {
            return Ok(None);
        }
        let Some(command) = call_of(core.status()?) else {
            return Ok(None);
        };
        // After a PC write the core may have left the call
        if !self.exited && !self.pc_written && is_exit(command) {
            self.exited = matches!(self.answer(core, command), Handled::Exit);
        }
        Ok(Some(WorkerReply::Ack {
            stop_reason: Some(if self.exited {
                StopReason::SemihostingExit
            } else {
                StopReason::Breakpoint
            }),
            watchpoints: Vec::new(),
            semihosting: self.take_report(),
        }))
    }

    // Text, counts and exit not told yet (None without any)
    fn take_report(&mut self) -> Option<SemihostingReport> {
        let held = std::mem::take(&mut self.held);
        (held != SemihostingReport::default()).then_some(held)
    }

    /// Status reply with the text held and the exit as stop reason
    pub(crate) fn finish(&mut self, reply: WorkerReply) -> WorkerReply {
        let WorkerReply::Status {
            run_state,
            stop_reason,
            reset_seen,
            watchpoints,
            ..
        } = reply
        else {
            return reply;
        };
        WorkerReply::Status {
            run_state,
            stop_reason: stop_reason.map(|reason| {
                if self.exited {
                    StopReason::SemihostingExit
                } else {
                    reason
                }
            }),
            reset_seen,
            semihosting: self.take_report(),
            watchpoints,
        }
    }

    // Whether a breakpoint the client set holds the PC
    // No target read with none set, and a failed PC read counts as none
    fn breakpoint_holds(&self, core: &mut Core<'_>) -> bool {
        if self.breakpoints.is_empty() {
            return false;
        }
        let Ok(pc) = core.read_core_reg::<u64>(core.program_counter()) else {
            return false;
        };
        self.breakpoints.contains(&(pc & !1))
    }

    // Answer one call and count it
    // An unreadable call is not served, a lost link fails the next run
    fn answer(&mut self, core: &mut Core<'_>, command: SemihostingCommand) -> Handled {
        self.held.calls += 1;
        let handled = self.handle(core, command).ok().flatten();
        handled.unwrap_or_else(|| {
            self.held.unsupported += 1;
            Handled::Resume { read: 0 }
        })
    }

    // Answer the calls the probe-rs tool answers, and the features file
    //   return: None for a call not served (r0 stays as decoded)
    fn handle(
        &mut self,
        core: &mut Core<'_>,
        command: SemihostingCommand,
    ) -> Result<Option<Handled>, probe_rs::Error> {
        let mut read = 0;
        match command {
            SemihostingCommand::ExitSuccess => {
                self.held.exit = Some(SemihostingExit {
                    success: true,
                    reason: None,
                    exit_status: None,
                    subcode: None,
                });
                return Ok(Some(Handled::Exit));
            }
            SemihostingCommand::ExitError(details) => {
                self.held.exit = Some(SemihostingExit {
                    success: false,
                    reason: Some(details.reason),
                    exit_status: details.exit_status,
                    subcode: details.subcode,
                });
                return Ok(Some(Handled::Exit));
            }
            SemihostingCommand::WriteConsole(request) => {
                // A character can come one byte per call, so opi-hub decodes
                let bytes = request.read_bytes(core)?;
                read = bytes.len();
                self.push(SemihostingStream::Stdout, bytes);
            }
            SemihostingCommand::Open(request) => {
                let path = request.path(core)?;
                if path == FEATURES_PATH && matches!(request.mode(), "r" | "rb") {
                    request.respond_with_handle(core, FEATURES_HANDLE)?;
                    self.features = Some(0);
                    return Ok(Some(Handled::Resume { read }));
                }
                if path != CONSOLE_PATH {
                    return Ok(None);
                }
                let handle = match request.mode().as_bytes().first() {
                    Some(b'w') => STDOUT_HANDLE,
                    Some(b'a') => STDERR_HANDLE,
                    _ => return Ok(None),
                };
                request.respond_with_handle(core, handle)?;
                if let Some(opens) = self.opens(handle.get()) {
                    *opens += 1;
                }
            }
            SemihostingCommand::Write(request) => {
                let handle = request.file_handle();
                let (Some(stream), Some(1..)) = (stream_of(handle), self.opens(handle)) else {
                    return Ok(None);
                };
                let bytes = request.read(core)?;
                read = bytes.len();
                // Bytes past one transfer are reported not written
                let unwritten = request.bytes_to_write() as usize - read;
                request.write_status(core, i32::try_from(unwritten).unwrap_or(i32::MAX))?;
                self.push(stream, bytes);
            }
            SemihostingCommand::Close(request)
                if self.features_at(request.file_handle()).is_some() =>
            {
                self.features = None;
                request.success(core)?;
            }
            SemihostingCommand::Read(request) => {
                let Some(position) = self.features_at(request.file_handle()) else {
                    return Ok(None);
                };
                let left = &FEATURES[position..];
                let count = left.len().min(request.bytes_to_read() as usize);
                // Answers the bytes not read, so 0 left is the end of the file
                request.write_buffer_to_target(core, &left[..count])?;
                self.features = Some(position + count);
            }
            SemihostingCommand::Seek(request) => {
                let position = request.position() as usize;
                if self.features_at(request.file_handle()).is_none() || position > FEATURES.len() {
                    return Ok(None);
                }
                self.features = Some(position);
                request.success(core)?;
            }
            SemihostingCommand::FileLength(request) => {
                if self.features_at(request.file_handle()).is_none() {
                    return Ok(None);
                }
                request.write_length(core, i32::try_from(FEATURES.len()).unwrap_or(i32::MAX))?;
            }
            SemihostingCommand::Close(request) => match self.opens(request.file_handle()) {
                Some(opens @ 1..) => {
                    *opens -= 1;
                    request.success(core)?;
                }
                _ => return Ok(None),
            },
            SemihostingCommand::Time(request) => request.write_current_time(core)?,
            SemihostingCommand::GetCommandLine(_)
            | SemihostingCommand::Remove(_)
            | SemihostingCommand::Rename(_)
            | SemihostingCommand::Errno(_)
            | SemihostingCommand::Unknown(_) => return Ok(None),
        }
        Ok(Some(Handled::Resume { read }))
    }

    // Read position of the features file when handle is its open handle
    fn features_at(&self, handle: u32) -> Option<usize> {
        self.features.filter(|_| handle == FEATURES_HANDLE.get())
    }

    // Open count of a console handle (None for any other handle)
    fn opens(&mut self, handle: u32) -> Option<&mut u32> {
        let [stdout, stderr] = &mut self.open;
        stream_of(handle).map(|stream| match stream {
            SemihostingStream::Stdout => stdout,
            SemihostingStream::Stderr => stderr,
        })
    }

    // Add text to report (a call of the same stream extends last piece)
    fn push(&mut self, stream: SemihostingStream, bytes: Vec<u8>) {
        match self.held.pieces.last_mut() {
            Some(last) if last.stream == stream => last.bytes.extend(bytes),
            _ => self.held.pieces.push(SemihostingPiece { stream, bytes }),
        }
    }
}

// Semihosting call a halt carries
fn call_of(status: CoreStatus) -> Option<SemihostingCommand> {
    match status {
        CoreStatus::Halted(HaltReason::Breakpoint(BreakpointCause::Semihosting(command))) => {
            Some(command)
        }
        _ => None,
    }
}

// Whether a call is the firmware's exit
fn is_exit(command: SemihostingCommand) -> bool {
    matches!(
        command,
        SemihostingCommand::ExitSuccess | SemihostingCommand::ExitError(_)
    )
}

// Stream of a console handle
fn stream_of(handle: u32) -> Option<SemihostingStream> {
    if handle == STDOUT_HANDLE.get() {
        Some(SemihostingStream::Stdout)
    } else if handle == STDERR_HANDLE.get() {
        Some(SemihostingStream::Stderr)
    } else {
        None
    }
}
