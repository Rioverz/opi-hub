//! gdbstub target (core calls as RPC requests on GDB client connection)

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::ops::Range;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use gdbstub::common::Signal;
use gdbstub::stub::SingleThreadStopReason;
use gdbstub::target::ext::base::BaseOps;
use gdbstub::target::ext::base::single_register_access::{
    SingleRegisterAccess, SingleRegisterAccessOps,
};
use gdbstub::target::ext::base::singlethread::{
    SingleThreadBase, SingleThreadResume, SingleThreadResumeOps, SingleThreadSingleStep,
    SingleThreadSingleStepOps,
};
use gdbstub::target::ext::breakpoints::{
    Breakpoints, BreakpointsOps, HwBreakpoint, HwBreakpointOps, HwWatchpoint, HwWatchpointOps,
    SwBreakpoint, SwBreakpointOps, WatchKind,
};
use gdbstub::target::ext::flash::{Flash, FlashOps};
use gdbstub::target::ext::memory_map::{MemoryMap, MemoryMapOps};
use gdbstub::target::ext::monitor_cmd::{ConsoleOutput, MonitorCmd, MonitorCmdOps, outputln};
use gdbstub::target::ext::target_description_xml_override::{
    TargetDescriptionXmlOverride, TargetDescriptionXmlOverrideOps,
};
use gdbstub::target::{Target, TargetError, TargetResult};
use opi_protocol::{
    GdbRegister, GdbRegisterSource, Method, MutationRefusal, RpcError, StopReason,
    UserFileAcceptance, UserFileCheck, WatchAccess, WorkerErrorCode,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::arch::{RuntimeArch, RuntimeRegId, RuntimeRegisters};
use super::errno::{EFAULT, EINVAL, EIO, refused};
use super::load::{FlashImage, flash_ranges, inside, within};
use crate::rpc::user_file_last_check;
use crate::sessions::{UserFileRefusal, wire_word};
use crate::{ConnectionCredential, RpcState, SessionId};

// GDB client label where the method takes one
const CLIENT_ID: &str = "gdb";
const TARGET_XML_ANNEX: &[u8] = b"target.xml";
// Only flash.program outcome ending a load well (load asks for verify)
const LOADED: &str = "verified";

/// Worker core description (`DescribeTarget`)
#[derive(Debug, Deserialize)]
pub(super) struct Description {
    target_xml: String,
    memory_map_xml: String,
    /// Index is GDB register number
    registers: Vec<GdbRegister>,
}

/// Served `monitor` commands
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum MonitorCommand {
    Reset,
    ResetHalt,
    /// Stops the core where it runs, as RPC `debug.halt` does
    Halt,
    /// Warning lines of the last load on this connection
    LoadWarnings,
    /// No argument lists the failed checks, a word arms that check
    AcceptUserFile(Option<Vec<u8>>),
}

impl MonitorCommand {
    /// Command named by `text`, if served
    pub(super) fn parse(text: &[u8]) -> Option<Self> {
        match text {
            b"reset" => Some(Self::Reset),
            b"reset halt" => Some(Self::ResetHalt),
            b"halt" => Some(Self::Halt),
            b"load-warnings" => Some(Self::LoadWarnings),
            b"accept-user-file" => Some(Self::AcceptUserFile(None)),
            _ => text
                .strip_prefix(b"accept-user-file ")
                .map(|word| Self::AcceptUserFile(Some(word.to_vec()))),
        }
    }
}

/// Session as reached from GDB client connection
///
/// Same session queue, lease, checks and events as RPC debug methods
#[derive(Clone)]
pub(super) struct Link {
    pub(super) state: RpcState,
    pub(super) credential: ConnectionCredential,
    pub(super) session: SessionId,
}

impl Link {
    /// Read request (`params` plus session)
    fn read(&self, method: Method, mut params: Value) -> Result<Value, RpcError> {
        params["session_id"] = json!(self.session.to_string());
        let answered = self.state.request_for(&self.credential, method, &params);
        self.logged(method, answered)
    }

    /// GDB load as one flash program of `runs` (client label as commands)
    fn load(
        &self,
        runs: Vec<(u64, Vec<u8>)>,
        acceptance: Option<UserFileAcceptance>,
        skip_erase: bool,
    ) -> Result<Value, RpcError> {
        self.label_client();
        let answered =
            self.state
                .flash_load_for(&self.credential, self.session, runs, acceptance, skip_erase);
        if let Err(error) = &answered {
            self.log_user_file_refusal(error);
        }
        self.logged(Method::FlashProgram, answered)
    }

    /// GDB erase of one range (client label and logs as a load)
    ///
    /// Range outside boot flash is not logged here (the caller logs it)
    ///   return: gate refusal, or the worker answer
    fn erase(
        &self,
        address: u64,
        length: u64,
        acceptance: Option<UserFileAcceptance>,
    ) -> Result<Result<Value, RpcError>, RpcError> {
        self.label_client();
        let gated = self.state.flash_erase_range_for(
            &self.credential,
            self.session,
            address,
            length,
            acceptance,
        );
        match gated {
            Err(refusal) => {
                self.log_user_file_refusal(&refusal);
                self.logged(Method::FlashErase, Err(refusal)).map(Ok)
            }
            Ok(Err(error))
                if worker_code(&error) == Some(WorkerErrorCode::UnsupportedFlashRegion) =>
            {
                Ok(Err(error))
            }
            Ok(answered) => Ok(self.logged(Method::FlashErase, answered)),
        }
    }

    // Client label of a load as for commands (a load sends no client_id)
    fn label_client(&self) {
        self.state
            .with_hub(|hub| hub.set_label(self.credential.connection_id(), CLIENT_ID));
    }

    /// Session target's user file failures (in process, no opi-hub request)
    fn user_file_refusal(&self) -> Option<(String, UserFileRefusal)> {
        self.state
            .with_hub(|hub| hub.user_file_refusal_of(self.session))
    }

    // Log next step after user file check refusal (GDB shows no text)
    fn log_user_file_refusal(&self, error: &RpcError) {
        let Some(data) = &error.data else {
            return;
        };
        let cause = serde_json::from_value::<MutationRefusal>(data["code"].clone()).ok();
        if cause != Some(MutationRefusal::UserFileCheckFailed) {
            return;
        }
        let Some((target, refusal)) = self.user_file_refusal() else {
            return;
        };
        self.log(&format!(
            "load refused: target {target} failed user target file checks {}; arm each with \
             monitor accept-user-file <check>, then load again",
            words(&refusal.checks)
        ));
    }

    // Warning lines of a load or erase result (GDB shows no text)
    // Returns the lines logged
    fn log_warnings(&self, kind: &str, result: &Value) -> Vec<String> {
        let Some(lines) = result["warnings"].as_array() else {
            return Vec::new();
        };
        let lines: Vec<String> = lines
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        for line in &lines {
            self.log(&format!("{kind} warning: {line}"));
        }
        lines
    }

    // opi-hub log line naming this session and connection
    fn log(&self, message: &str) {
        crate::lifecycle::hub_log(&format!(
            "gdb: session {} connection {}: {message}",
            self.session,
            self.credential.connection_id().value()
        ));
    }

    /// Refusal logged with code and message here (every request passes)
    ///
    /// GDB gets only an error packet
    fn logged(&self, method: Method, answered: Result<Value, RpcError>) -> Result<Value, RpcError> {
        if let Err(error) = &answered {
            self.log(&format!(
                "{} failed: {} {}",
                method.name(),
                error.code,
                error.message
            ));
        }
        answered
    }

    /// Target-changing request (`params` plus session and client label)
    fn command(&self, method: Method, mut params: Value) -> Result<Value, RpcError> {
        params["client_id"] = json!(CLIENT_ID);
        self.read(method, params)
    }

    /// Removes every watchpoint of the session. Returns how many went, and
    /// each address that stayed with its error
    pub(super) fn remove_watchpoints(&self) -> (usize, Vec<(u64, RpcError)>) {
        let addresses = self
            .state
            .with_hub(|hub| hub.watchpoints(self.session))
            .unwrap_or_default();
        let mut removed = 0;
        let mut kept = Vec::new();
        for address in addresses {
            match self.command(Method::DebugClearWatchpoint, json!({"address": address})) {
                Ok(_) => removed += 1,
                Err(error) => kept.push((address, error)),
            }
        }
        (removed, kept)
    }

    /// Worker core description (session list registers operation)
    pub(super) fn describe(&self) -> Result<Description, RpcError> {
        let described = self.state.describe_for(&self.credential, self.session)?;
        serde_json::from_value(described).map_err(|error| RpcError {
            code: -32603,
            message: format!("a malformed description: {error}"),
            data: None,
        })
    }
}

pub(super) struct HubTarget {
    link: Link,
    // None if worker could not describe core (packets needing it error)
    description: Option<Description>,
    // Memory map flash regions for load blocks (none without description)
    flash_ranges: Vec<Range<u64>>,
    // Load blocks kept until vFlashDone (None once an erase was refused)
    // Close drops them with the connection, nothing written
    load: Option<FlashImage>,
    // Accepted user file checks for the next vFlashDone (monitor command)
    armed: Option<Armed>,
    // Ranges erased in this load (cleared at vFlashDone or a refusal)
    erased: Vec<Range<u64>>,
    // Lines of the erases of this load, for monitor load-warnings
    erase_lines: Vec<String>,
    // Erase or block refused, so the next erase starts another load
    load_refused: bool,
    // Warning lines of the last vFlashDone (None: no load yet)
    pub(super) load_warnings: Option<Vec<String>>,
}

// Session target is fixed for the connection, the gate compares it anyway
struct Armed {
    target: String,
    checks: BTreeSet<UserFileCheck>,
}

impl Armed {
    // Acceptance of the armed checks (an erase reads it, the arm stays)
    fn acceptance(&self) -> UserFileAcceptance {
        UserFileAcceptance {
            target: self.target.clone(),
            checks: self.checks.iter().copied().collect(),
        }
    }
}

impl HubTarget {
    pub(super) fn new(link: Link, description: Option<Description>) -> Self {
        let flash_ranges = description
            .as_ref()
            .map(|description| flash_ranges(&description.memory_map_xml))
            .unwrap_or_default();
        Self {
            link,
            description,
            flash_ranges,
            load: Some(FlashImage::default()),
            armed: None,
            erased: Vec::new(),
            erase_lines: Vec::new(),
            load_refused: false,
            load_warnings: None,
        }
    }

    // Bytes inside one flash region of the memory map
    fn inside_flash(&self, start: u64, length: u64) -> bool {
        within(&self.flash_ranges, start, length)
    }

    /// Stop reply for core halted with `reason`
    ///
    /// Breakpoint gives plain `SIGTRAP`, as `OpenOCD` does: GDB matches the
    /// PC to its own breakpoints, and drops a `hwbreak` stop at a PC it set
    /// nothing at, so a `BKPT` in the firmware would never stop GDB
    ///
    /// Watchpoint names the first that matched, as `OpenOCD` does, with the
    /// kind it was set with. None matched (a firmware unit) gives `SIGTRAP`
    pub(super) fn stop_reply(&self, reason: StopReason) -> SingleThreadStopReason<u64> {
        match reason {
            StopReason::Step => SingleThreadStopReason::DoneStep,
            StopReason::UserHalt => SingleThreadStopReason::Signal(Signal::SIGINT),
            StopReason::Watchpoint => {
                let matched = self
                    .link
                    .state
                    .with_hub(|hub| hub.matched_watchpoints(self.link.session))
                    .unwrap_or_default();
                let named = matched
                    .first()
                    .map(|&(addr, access)| SingleThreadStopReason::Watch {
                        tid: (),
                        kind: match access {
                            WatchAccess::Write => WatchKind::Write,
                            WatchAccess::Read => WatchKind::Read,
                            WatchAccess::Access => WatchKind::ReadWrite,
                        },
                        addr,
                    });
                named.unwrap_or(SingleThreadStopReason::Signal(Signal::SIGTRAP))
            }
            StopReason::Breakpoint
            | StopReason::Fault
            | StopReason::Reset
            | StopReason::SemihostingExit
            | StopReason::Unknown => SingleThreadStopReason::Signal(Signal::SIGTRAP),
        }
    }

    fn registers(&self) -> TargetResult<&[GdbRegister], Self> {
        self.description
            .as_ref()
            .map(|description| description.registers.as_slice())
            .ok_or(TargetError::Errno(EIO))
    }

    // Register value by core name (None when core reports unavailable)
    fn read_value(&self, name: &str) -> TargetResult<Option<u64>, Self> {
        let read = self
            .link
            .read(Method::DebugReadRegister, json!({"name": name}))
            .map_err(|error| refused(&error))?;
        if read["available"].as_bool() == Some(false) {
            return Ok(None);
        }
        read["value"]
            .as_u64()
            .map(Some)
            .ok_or(TargetError::Errno(EIO))
    }

    fn write_value(&self, name: &str, value: u64) -> TargetResult<(), Self> {
        self.link
            .command(
                Method::DebugWriteRegister,
                json!({"name": name, "value": value}),
            )
            .map(drop)
            .map_err(|error| refused(&error))
    }

    // Register bytes in target order (unreadable byte None, never made up)
    fn read_bytes(&self, register: &GdbRegister) -> TargetResult<Vec<Option<u8>>, Self> {
        let size = byte_size(register);
        let unavailable = vec![None; size];
        Ok(match &register.source {
            GdbRegisterSource::Single { name } if size <= WORD_BYTES => self
                .read_value(name)?
                .map_or(unavailable, |value| little_endian(value, size)),
            GdbRegisterSource::TwoWord { low, high } if size <= 2 * WORD_BYTES => {
                match (self.read_value(low)?, self.read_value(high)?) {
                    (Some(low), Some(high)) => {
                        let mut bytes = little_endian(low, size / 2);
                        bytes.extend(little_endian(high, size / 2));
                        bytes
                    }
                    _ => unavailable,
                }
            }
            GdbRegisterSource::Single { .. }
            | GdbRegisterSource::TwoWord { .. }
            | GdbRegisterSource::Unavailable => unavailable,
        })
    }

    // Refuse value of wrong size (never cut or widened)
    fn write_bytes(&self, register: &GdbRegister, bytes: &[u8]) -> TargetResult<(), Self> {
        let size = byte_size(register);
        if bytes.len() != size {
            return Err(TargetError::Errno(EINVAL));
        }
        match &register.source {
            GdbRegisterSource::Single { name } if size <= WORD_BYTES => {
                self.write_value(name, from_little_endian(bytes))
            }
            GdbRegisterSource::TwoWord { low, high } if size <= 2 * WORD_BYTES => {
                let (low_bytes, high_bytes) = bytes.split_at(size / 2);
                self.write_value(low, from_little_endian(low_bytes))?;
                self.write_value(high, from_little_endian(high_bytes))
            }
            GdbRegisterSource::Single { .. } | GdbRegisterSource::TwoWord { .. } => {
                Err(TargetError::Errno(EINVAL))
            }
            // Nothing writable where nothing readable
            GdbRegisterSource::Unavailable => Ok(()),
        }
    }

    // Session memory block cap (from session.capabilities)
    fn block_bytes(&self) -> TargetResult<usize, Self> {
        self.link
            .read(Method::SessionCapabilities, json!({}))
            .ok()
            .and_then(|capabilities| capabilities["max_memory_block_bytes"].as_u64())
            .and_then(|limit| usize::try_from(limit).ok())
            .filter(|limit| *limit > 0)
            .ok_or(TargetError::Errno(EIO))
    }

    // Refusal is error packet with errno, ENOSPC when no comparator free
    // GDB then says Cannot insert breakpoint
    fn set_breakpoint(&self, address: u64) -> TargetResult<bool, Self> {
        // All opi-hub breakpoints are hardware (Z0 too)
        self.link
            .command(
                Method::DebugSetBreakpoint,
                json!({"address": address, "kind": "hardware"}),
            )
            .map(|_| true)
            .map_err(|error| refused(&error))
    }

    fn clear_breakpoint(&self, address: u64) -> TargetResult<bool, Self> {
        self.link
            .command(Method::DebugClearBreakpoint, json!({"address": address}))
            .map(|_| true)
            .map_err(|error| refused(&error))
    }
}

const WORD_BYTES: usize = 8;

fn byte_size(register: &GdbRegister) -> usize {
    usize::try_from(register.bits / 8).unwrap_or(0)
}

fn little_endian(value: u64, size: usize) -> Vec<Option<u8>> {
    value
        .to_le_bytes()
        .into_iter()
        .take(size)
        .map(Some)
        .collect()
}

fn from_little_endian(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0, |value, byte| (value << 8) | u64::from(*byte))
}

// Copy document from offset, up to length bytes (gdbstub qXfer read)
fn copy_range(document: &[u8], offset: u64, length: usize, buf: &mut [u8]) -> usize {
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(document.len());
    let end = start
        .saturating_add(length.min(buf.len()))
        .min(document.len());
    let part = &document[start..end];
    buf[..part.len()].copy_from_slice(part);
    part.len()
}

impl Target for HubTarget {
    type Arch = RuntimeArch;
    type Error = Infallible;

    fn base_ops(&mut self) -> BaseOps<'_, Self::Arch, Self::Error> {
        BaseOps::SingleThread(self)
    }

    fn support_breakpoints(&mut self) -> Option<BreakpointsOps<'_, Self>> {
        Some(self)
    }

    fn support_monitor_cmd(&mut self) -> Option<MonitorCmdOps<'_, Self>> {
        Some(self)
    }

    fn support_target_description_xml_override(
        &mut self,
    ) -> Option<TargetDescriptionXmlOverrideOps<'_, Self>> {
        Some(self)
    }

    fn support_memory_map(&mut self) -> Option<MemoryMapOps<'_, Self>> {
        Some(self)
    }

    fn support_flash_operations(&mut self) -> Option<FlashOps<'_, Self>> {
        Some(self)
    }

    // No-ack mode not offered (opi-hub answers QStartNoAckMode unsupported)
    fn use_no_ack_mode(&self) -> bool {
        false
    }
}

impl SingleThreadBase for HubTarget {
    // Read every described register (one debug.read_register each)
    fn read_registers(&mut self, regs: &mut RuntimeRegisters) -> TargetResult<(), Self> {
        let mut bytes = Vec::new();
        for register in self.registers()? {
            bytes.extend(self.read_bytes(register)?);
        }
        regs.regs = bytes;
        Ok(())
    }

    // Write each register in order from its part of the value
    fn write_registers(&mut self, regs: &RuntimeRegisters) -> TargetResult<(), Self> {
        let bytes: Vec<u8> = regs.regs.iter().map(|byte| byte.unwrap_or(0)).collect();
        let registers = self.registers()?;
        // G value of wrong total size writes nothing (as P of wrong size)
        if bytes.len() != registers.iter().map(byte_size).sum::<usize>() {
            return Err(TargetError::Errno(EINVAL));
        }
        let mut rest = bytes.as_slice();
        for register in registers {
            let (value, after) = rest.split_at(byte_size(register));
            self.write_bytes(register, value)?;
            rest = after;
        }
        Ok(())
    }

    // Read in session cap blocks, session refuses a block over its cap
    // Refused or short block fails whole read, never a short count
    fn read_addrs(&mut self, start_addr: u64, data: &mut [u8]) -> TargetResult<usize, Self> {
        if start_addr.checked_add(data.len() as u64).is_none() {
            return Err(TargetError::Errno(EINVAL));
        }
        let block = self.block_bytes()?;
        let mut address = start_addr;
        for chunk in data.chunks_mut(block) {
            let read = self
                .link
                .read(
                    Method::DebugReadMemory,
                    json!({"address": address, "length": chunk.len()}),
                )
                .map_err(|error| refused(&error))?;
            let bytes = read["data"]
                .as_str()
                .and_then(|text| BASE64.decode(text).ok())
                .filter(|bytes| bytes.len() == chunk.len())
                .ok_or(TargetError::Errno(EIO))?;
            chunk.copy_from_slice(&bytes);
            address += chunk.len() as u64;
        }
        Ok(data.len())
    }

    // No memory write without description, never blind
    // Without memory map GDB load would send M or X packets to flash
    fn write_addrs(&mut self, start_addr: u64, data: &[u8]) -> TargetResult<(), Self> {
        if self.description.is_none() {
            return Err(TargetError::Errno(EIO));
        }
        // Write in cap blocks, session refuses a block over its cap
        let block = self.block_bytes()?;
        let mut address = start_addr;
        for chunk in data.chunks(block) {
            self.link
                .command(
                    Method::DebugWriteMemory,
                    json!({"address": address, "data": BASE64.encode(chunk)}),
                )
                .map_err(|error| refused(&error))?;
            address += chunk.len() as u64;
        }
        Ok(())
    }

    fn support_resume(&mut self) -> Option<SingleThreadResumeOps<'_, Self>> {
        Some(self)
    }

    fn support_single_register_access(&mut self) -> Option<SingleRegisterAccessOps<'_, (), Self>> {
        Some(self)
    }
}

// Refused run or step leaves core halted
// Client reports halt at once, as OpenOCD does for failed resume
impl SingleThreadResume for HubTarget {
    fn resume(&mut self, _signal: Option<Signal>) -> Result<(), Self::Error> {
        let _ = self.link.command(Method::DebugRun, json!({}));
        Ok(())
    }

    fn support_single_step(&mut self) -> Option<SingleThreadSingleStepOps<'_, Self>> {
        Some(self)
    }
}

impl SingleThreadSingleStep for HubTarget {
    fn step(&mut self, _signal: Option<Signal>) -> Result<(), Self::Error> {
        let _ = self.link.command(Method::DebugStep, json!({}));
        Ok(())
    }
}

impl SingleRegisterAccess<()> for HubTarget {
    // Unreadable register answers error, RSP cannot mark it unavailable
    // xx needs known size (none for RuntimeRegId), empty read ends client
    fn read_register(
        &mut self,
        _tid: (),
        reg_id: RuntimeRegId,
        buf: &mut [u8],
    ) -> TargetResult<usize, Self> {
        let register = self
            .registers()?
            .get(reg_id.number())
            .ok_or(TargetError::Errno(EINVAL))?;
        let bytes = self.read_bytes(register)?;
        if bytes.iter().any(Option::is_none) || bytes.len() > buf.len() {
            return Err(TargetError::Errno(EIO));
        }
        for (slot, byte) in buf.iter_mut().zip(bytes.iter().flatten()) {
            *slot = *byte;
        }
        Ok(bytes.len())
    }

    fn write_register(
        &mut self,
        _tid: (),
        reg_id: RuntimeRegId,
        val: &[u8],
    ) -> TargetResult<(), Self> {
        let register = self
            .registers()?
            .get(reg_id.number())
            .ok_or(TargetError::Errno(EINVAL))?;
        self.write_bytes(register, val)
    }
}

impl Breakpoints for HubTarget {
    fn support_sw_breakpoint(&mut self) -> Option<SwBreakpointOps<'_, Self>> {
        Some(self)
    }

    fn support_hw_breakpoint(&mut self) -> Option<HwBreakpointOps<'_, Self>> {
        Some(self)
    }

    fn support_hw_watchpoint(&mut self) -> Option<HwWatchpointOps<'_, Self>> {
        Some(self)
    }
}

impl SwBreakpoint for HubTarget {
    fn add_sw_breakpoint(&mut self, addr: u64, _kind: usize) -> TargetResult<bool, Self> {
        self.set_breakpoint(addr)
    }

    fn remove_sw_breakpoint(&mut self, addr: u64, _kind: usize) -> TargetResult<bool, Self> {
        self.clear_breakpoint(addr)
    }
}

impl HwBreakpoint for HubTarget {
    fn add_hw_breakpoint(&mut self, addr: u64, _kind: usize) -> TargetResult<bool, Self> {
        self.set_breakpoint(addr)
    }

    fn remove_hw_breakpoint(&mut self, addr: u64, _kind: usize) -> TargetResult<bool, Self> {
        self.clear_breakpoint(addr)
    }
}

// GDB's length goes to debug.set_watchpoint (length rule checked there)
// Every refusal is EFAULT, the hub log line says why
impl HwWatchpoint for HubTarget {
    fn add_hw_watchpoint(
        &mut self,
        addr: u64,
        len: u64,
        kind: WatchKind,
    ) -> TargetResult<bool, Self> {
        let access = match kind {
            WatchKind::Write => "write",
            WatchKind::Read => "read",
            WatchKind::ReadWrite => "access",
        };
        self.link
            .command(
                Method::DebugSetWatchpoint,
                json!({"address": addr, "length": len, "access": access}),
            )
            .map_err(|_| TargetError::Errno(EFAULT))?;
        Ok(true)
    }

    fn remove_hw_watchpoint(
        &mut self,
        addr: u64,
        _len: u64,
        _kind: WatchKind,
    ) -> TargetResult<bool, Self> {
        self.link
            .command(Method::DebugClearWatchpoint, json!({"address": addr}))
            .map_err(|_| TargetError::Errno(EFAULT))?;
        Ok(true)
    }
}

const NO_USER_FILE_FAILURE: &str = "The session target has no failed check to accept.";

impl HubTarget {
    // Line after a reset on a target whose user file failed a check
    fn warn_user_file(&self, out: &mut ConsoleOutput<'_>) {
        if let Some((target, refusal)) = self.link.user_file_refusal() {
            outputln!(
                out,
                "Warning: the user target file of {target} failed checks {}; a load is refused \
                 until each is accepted (monitor accept-user-file).",
                words(&refusal.checks)
            );
        }
    }

    // Failed checks with the command arming each (changes nothing)
    fn list_user_file(&self, out: &mut ConsoleOutput<'_>) {
        let Some((_, refusal)) = self.link.user_file_refusal() else {
            outputln!(out, "{NO_USER_FILE_FAILURE}");
            return;
        };
        outputln!(out, "{}", refusal.detail);
        for check in &refusal.checks {
            outputln!(out, "Run: monitor accept-user-file {}", wire_word(*check));
        }
        outputln!(out, "Run load again; {}", user_file_last_check());
    }

    // Arm typed check for next load if it is a failed check of target
    fn arm_user_file(&mut self, typed: &[u8], out: &mut ConsoleOutput<'_>) {
        let Some((target, refusal)) = self.link.user_file_refusal() else {
            outputln!(out, "{NO_USER_FILE_FAILURE}");
            return;
        };
        let check = std::str::from_utf8(typed)
            .ok()
            .and_then(|typed| serde_json::from_value::<UserFileCheck>(json!(typed)).ok())
            .filter(|check| refusal.checks.contains(check));
        let Some(check) = check else {
            outputln!(
                out,
                "{} is not a failed check of target {target}; armed nothing",
                String::from_utf8_lossy(typed)
            );
            return;
        };
        let armed = self.armed.get_or_insert_with(|| Armed {
            target,
            checks: BTreeSet::new(),
        });
        armed.checks.insert(check);
        let to_arm: Vec<UserFileCheck> = refusal
            .checks
            .iter()
            .filter(|check| !armed.checks.contains(check))
            .copied()
            .collect();
        let to_arm = if to_arm.is_empty() {
            "none".to_owned()
        } else {
            words(&to_arm)
        };
        let armed_words = words(&armed.checks.iter().copied().collect::<Vec<_>>());
        outputln!(
            out,
            "Armed for the next load of {}: {armed_words}; still to arm: {to_arm}. Run load again; {}",
            armed.target,
            user_file_last_check()
        );
    }
}

fn words(checks: &[UserFileCheck]) -> String {
    checks
        .iter()
        .map(|check| wire_word(*check))
        .collect::<Vec<_>>()
        .join(", ")
}

// One done or error line, reset adds a warning line, halt does not
// load-warnings prints the last load's lines or a no-lines line
// accept-user-file gives a line or list, filter refuses other commands
impl MonitorCmd for HubTarget {
    fn handle_monitor_cmd(
        &mut self,
        cmd: &[u8],
        mut out: ConsoleOutput<'_>,
    ) -> Result<(), Self::Error> {
        match MonitorCommand::parse(cmd) {
            Some(MonitorCommand::Reset) => {
                match self.link.command(Method::DebugReset, json!({})) {
                    Ok(_) => outputln!(out, "Resetting target"),
                    Err(error) => outputln!(out, "Error while resetting target: {}", error.message),
                }
                self.warn_user_file(&mut out);
            }
            Some(MonitorCommand::ResetHalt) => {
                match self.link.command(Method::DebugResetHalt, json!({})) {
                    Ok(_) => outputln!(out, "Resetting and halting target"),
                    Err(error) => outputln!(out, "Error while halting target: {}", error.message),
                }
                self.warn_user_file(&mut out);
            }
            Some(MonitorCommand::Halt) => match self.link.command(Method::DebugHalt, json!({})) {
                Ok(_) => outputln!(out, "Target halted"),
                Err(error) => outputln!(out, "Error while halting target: {}", error.message),
            },
            Some(MonitorCommand::LoadWarnings) => match &self.load_warnings {
                None => outputln!(out, "No load yet on this connection"),
                Some(lines) if lines.is_empty() => outputln!(out, "No warnings from the last load"),
                Some(lines) => {
                    for line in lines {
                        outputln!(out, "{line}");
                    }
                }
            },
            Some(MonitorCommand::AcceptUserFile(None)) => self.list_user_file(&mut out),
            Some(MonitorCommand::AcceptUserFile(Some(word))) => self.arm_user_file(&word, &mut out),
            None => {}
        }
        Ok(())
    }
}

impl TargetDescriptionXmlOverride for HubTarget {
    fn target_description_xml(
        &self,
        annex: &[u8],
        offset: u64,
        length: usize,
        buf: &mut [u8],
    ) -> TargetResult<usize, Self> {
        let description = self.description.as_ref().ok_or(TargetError::Errno(EIO))?;
        if annex != TARGET_XML_ANNEX {
            return Err(TargetError::Errno(EINVAL));
        }
        Ok(copy_range(
            description.target_xml.as_bytes(),
            offset,
            length,
            buf,
        ))
    }
}

// Worker code of a worker refusal (its error data code), if any
fn worker_code(error: &RpcError) -> Option<WorkerErrorCode> {
    let data = error.data.as_ref()?;
    serde_json::from_value(data["code"].clone()).ok()
}

// Worker memory map (GDB sends load as flash packets)
impl MemoryMap for HubTarget {
    fn memory_map_xml(
        &self,
        offset: u64,
        length: usize,
        buf: &mut [u8],
    ) -> TargetResult<usize, Self> {
        let description = self.description.as_ref().ok_or(TargetError::Errno(EIO))?;
        Ok(copy_range(
            description.memory_map_xml.as_bytes(),
            offset,
            length,
            buf,
        ))
    }
}

// One GDB load is one flash program (same gate, events and result)
// Each erase sent at once, blocks kept until vFlashDone
impl Flash for HubTarget {
    // Erase GDB range in boot flash and start a fresh image
    // Drops blocks of an aborted load, their arm and its erase lines
    // An erase after a refused erase or block starts another load
    fn flash_erase(&mut self, start_addr: u64, length: u64) -> TargetResult<(), Self> {
        let blocks = self.load.as_ref().is_some_and(|image| !image.is_empty());
        if blocks {
            self.armed = None;
        }
        if blocks || self.load_refused {
            self.erase_lines.clear();
        }
        self.load_refused = false;
        self.load = Some(FlashImage::default());
        if !self.inside_flash(start_addr, length) {
            self.load_refused = true;
            return Err(TargetError::Errno(EINVAL));
        }
        let acceptance = self.armed.as_ref().map(Armed::acceptance);
        let answered = match self.link.erase(start_addr, length, acceptance) {
            Ok(answered) => answered,
            // Gate refused so nothing was sent and the load ends here
            Err(refusal) => {
                self.load = None;
                self.armed = None;
                self.erased.clear();
                self.erase_lines.clear();
                return Err(refused(&refusal));
            }
        };
        let end = start_addr + length;
        match answered {
            Ok(answer) => {
                self.erased.push(start_addr..end);
                self.erase_lines
                    .extend(self.link.log_warnings("erase", &answer));
                Ok(())
            }
            // Range outside boot flash is left as it is (the load goes on)
            Err(error) if worker_code(&error) == Some(WorkerErrorCode::UnsupportedFlashRegion) => {
                let line = format!(
                    "erase not done: {start_addr:#010x}..{end:#010x} is outside boot flash"
                );
                self.link.log(&line);
                self.erase_lines.push(line);
                Ok(())
            }
            Err(error) => {
                self.load_refused = true;
                Err(refused(&error))
            }
        }
    }

    // Refuse block outside flash ranges or overlapping a kept block
    // Load and arm stay, a dropped load refuses every block
    fn flash_write(&mut self, start_addr: u64, data: &[u8]) -> TargetResult<(), Self> {
        let kept = self.inside_flash(start_addr, data.len() as u64)
            && self
                .load
                .as_mut()
                .is_some_and(|image| image.insert(start_addr, data).is_ok());
        if kept {
            return Ok(());
        }
        self.load_refused = true;
        Err(TargetError::Errno(EINVAL))
    }

    // Program kept blocks, refusal errors, arm used up whatever the outcome
    // Worker resets and halts after write, failed reset logged, load OK
    // Erase then program lines kept for monitor load-warnings
    fn flash_done(&mut self) -> TargetResult<(), Self> {
        self.load_refused = false;
        let mut lines = std::mem::take(&mut self.erase_lines);
        self.load_warnings = Some(lines.clone());
        let acceptance = self.armed.take().as_ref().map(Armed::acceptance);
        let erased = std::mem::take(&mut self.erased);
        let image = self
            .load
            .replace(FlashImage::default())
            .ok_or(TargetError::Errno(EINVAL))?;
        if image.is_empty() {
            return Ok(());
        }
        let runs = image.into_runs();
        // Program skips the erase only over ranges this load erased
        let skip_erase = inside(&runs, &erased);
        let programmed = self
            .link
            .load(runs, acceptance, skip_erase)
            .map_err(|error| refused(&error))?;
        lines.extend(self.link.log_warnings("load", &programmed));
        self.load_warnings = Some(lines);
        if programmed["outcome"] != LOADED {
            return Err(TargetError::Errno(EIO));
        }
        Ok(())
    }
}
