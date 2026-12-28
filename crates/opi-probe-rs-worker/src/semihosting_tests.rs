//! Semihosting calls of a simulated Cortex-M0 through the worker commands

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use opi_protocol::{
    FlashRegion, ImageFormat, ResetAfterProgram, RttReadBytes, RttScan, SemihostingExit,
    SemihostingReport, SemihostingStream, StopReason, WatchAccess, WorkerCommand, WorkerReply,
    WorkerRunState,
};
use opi_worker_runtime::{Running, WorkerAdapter};
use probe_rs::architecture::arm::ap::CSW;
use probe_rs::architecture::arm::dp::{DpAddress, DpRegisterAddress};
use probe_rs::architecture::arm::memory::ArmMemoryInterface;
use probe_rs::architecture::arm::sequences::ArmDebugSequence;
use probe_rs::architecture::arm::{
    ArmDebugInterface, ArmError, DapAccess, FullyQualifiedApAddress, SwdSequence, SwoAccess,
    SwoConfig,
};
use probe_rs::config::{DebugSequence, Target};
use probe_rs::probe::fake_probe::FakeProbe;
use probe_rs::probe::{BitSequence, DebugProbe, DebugProbeError, Probe, WireProtocol};
use probe_rs::{MemoryInterface, Permissions};

use crate::ProbeRsAdapter;
use crate::algorithm_choice_tests::built_in;
use crate::chip_erase_tests::HostFlash;
use crate::tests::{flash, image_file};

// Debug registers the simulated core answers
const BP_CTRL: u32 = 0xE000_2000;
const BP_COMP0: u32 = 0xE000_2008;
const BP_COMP1: u32 = 0xE000_200C;
const AIRCR: u32 = 0xE000_ED0C;
const DFSR: u32 = 0xE000_ED30;
const DHCSR: u32 = 0xE000_EDF0;
const DCRSR: u32 = 0xE000_EDF4;
const DCRDR: u32 = 0xE000_EDF8;
const DEMCR: u32 = 0xE000_EDFC;
const DWT_CTRL: u32 = 0xE000_1000;
const DWT_FUNCTION0: u32 = 0xE000_1028;

const DEBUG_KEY: u32 = 0xA05F;
const C_DEBUGEN: u32 = 1 << 0;
const C_HALT: u32 = 1 << 1;
const C_STEP: u32 = 1 << 2;
const CONTROL_BITS: u32 = 0xF;
const S_REGRDY: u32 = 1 << 16;
const S_HALT: u32 = 1 << 17;
const S_RESET_ST: u32 = 1 << 25;
const DFSR_HALTED: u32 = 1 << 0;
const DFSR_BKPT: u32 = 1 << 1;
const DFSR_DWTTRAP: u32 = 1 << 2;
const DFSR_VCATCH: u32 = 1 << 3;
const SYSRESETREQ: u32 = 1 << 2;
const ONE_COMPARATOR: u32 = 1 << 28;
const FUNCTION_MATCHED: u32 = 1 << 24;
const VC_CORERESET: u32 = 1 << 0;
const REGISTER_WRITE: u32 = 1 << 16;
const REGISTER_SELECT: u32 = 0xFF;
// Four breakpoint units, a read-only field
const BP_NUM_CODE: u32 = 4 << 4;
// Enabled unit that matches neither halfword, which the engine cannot decode
const BP_UNDECODABLE: u32 = 1;

const LR: usize = 14;
const PC: usize = 15;
const REGISTERS: usize = 256;

// Each stop is one BKPT and three NOPs from here on
const CODE: u32 = 0x0800_0100;
const STOP_BYTES: u32 = 8;
const RESET_PC: u32 = 0x0800_0000;
const BKPT_SEMIHOSTING: u16 = 0xBEAB;
const BKPT_USER: u16 = 0xBE00;
const NOP: u16 = 0xBF00;
const THUMB_BYTES: u32 = 2;

// Parameter blocks and buffers of the simulated firmware
const BLOCK: u32 = 0x2000_0000;
const TEXT: u32 = 0x2000_1000;
const GARBAGE: u32 = 0xDEAD_BEEF;

// Semihosting operation numbers (Arm semihosting specification)
const SYS_OPEN: u32 = 0x01;
const SYS_CLOSE: u32 = 0x02;
const SYS_WRITEC: u32 = 0x03;
const SYS_WRITE0: u32 = 0x04;
const SYS_WRITE: u32 = 0x05;
const SYS_READ: u32 = 0x06;
const SYS_ISTTY: u32 = 0x09;
const SYS_SEEK: u32 = 0x0A;
const SYS_FLEN: u32 = 0x0C;
const SYS_REMOVE: u32 = 0x0E;
const SYS_RENAME: u32 = 0x0F;
const SYS_TIME: u32 = 0x11;
const SYS_ERRNO: u32 = 0x13;
const SYS_GET_CMDLINE: u32 = 0x15;
const SYS_HEAPINFO: u32 = 0x16;
const SYS_EXIT: u32 = 0x18;
const SYS_EXIT_EXTENDED: u32 = 0x20;
const SYS_UNLISTED: u32 = 0x99;
const APPLICATION_EXIT: u32 = 0x20026;
const RUN_TIME_ERROR: u32 = 0x20023;

const MODE_READ: u32 = 0;
const MODE_WRITE: u32 = 4;
const MODE_APPEND: u32 = 8;
const MODES: u32 = 12;

const NEVER_OPENED: u32 = 9;
// r0 the engine writes before a call is answered
const REFUSED: u32 = u32::MAX;

// Bounds of one status the plan names
const CALLS_PER_POLL: u32 = 16;
const BYTES_PER_POLL: usize = 4096;
const TRANSFER_LEN: u32 = 64 * 1024;

#[derive(Debug, Clone, Copy)]
enum Stop {
    Call {
        operation: u32,
        parameter: u32,
        // Stop of the open whose answer is the first word of the block
        opened_by: Option<usize>,
    },
    User,
}

// Firmware as a list of stops, memory and the debug registers
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one state of the fake board on its own"
)]
pub(crate) struct Board {
    memory: BTreeMap<u32, u8>,
    registers: [u32; REGISTERS],
    control: u32,
    halted: bool,
    // Reset seen by the core, cleared by a DHCSR read
    was_reset: bool,
    dfsr: u32,
    demcr: u32,
    transfer: u32,
    pc_reads: u32,
    // Which of them fails, counted from 1
    failed_pc_read: Option<u32>,
    stops: Vec<Stop>,
    // Stop the core is on or next to reach
    next: usize,
    // r0 when the core left each stop
    answers: Vec<u32>,
    left: usize,
    // DHCSR writes asking for a halt
    halt_requests: u32,
    // Running core gets to its next stop just before a halt request
    stops_before_halt: bool,
    // Halted core released, register written
    releases: u32,
    register_writes: u32,
    // Reads touching this address fail
    fails_at: Option<u32>,
    // The firmware touches the watched address all the time
    touches_watched: bool,
    blocks: u32,
    texts: u32,
}

impl Board {
    fn new() -> Self {
        Self {
            memory: BTreeMap::new(),
            registers: [0; REGISTERS],
            control: 0,
            halted: false,
            was_reset: false,
            dfsr: 0,
            demcr: 0,
            transfer: 0,
            pc_reads: 0,
            failed_pc_read: None,
            stops: Vec::new(),
            next: 0,
            answers: Vec::new(),
            left: 0,
            halt_requests: 0,
            stops_before_halt: false,
            releases: 0,
            register_writes: 0,
            fails_at: None,
            touches_watched: false,
            blocks: BLOCK,
            texts: TEXT,
        }
    }

    pub(crate) fn poke(&mut self, address: u32, bytes: &[u8]) {
        for (at, byte) in (address..).zip(bytes) {
            self.memory.insert(at, *byte);
        }
    }

    fn poke_words(&mut self, address: u32, words: &[u32]) {
        for (at, word) in (address..).step_by(4).zip(words) {
            self.poke(at, &word.to_le_bytes());
        }
    }

    pub(crate) fn word(&self, address: u32) -> u32 {
        let byte = |offset| self.memory.get(&(address + offset)).copied().unwrap_or(0);
        u32::from_le_bytes([byte(0), byte(1), byte(2), byte(3)])
    }

    // New parameter block holding words
    fn block(&mut self, words: &[u32]) -> u32 {
        let address = self.blocks;
        self.poke_words(address, words);
        self.blocks += 16;
        address
    }

    // New buffer holding bytes and a zero after them
    fn text(&mut self, bytes: &[u8]) -> u32 {
        let address = self.texts;
        self.poke(address, bytes);
        let length = u32::try_from(bytes.len()).unwrap();
        self.poke(address + length, &[0]);
        self.texts += (length + 4) & !3;
        address
    }

    fn stop_address(index: usize) -> u32 {
        CODE + STOP_BYTES * u32::try_from(index).unwrap()
    }

    fn stop(&mut self, stop: Stop) {
        let address = Self::stop_address(self.stops.len());
        let trap = match stop {
            Stop::Call { .. } => BKPT_SEMIHOSTING,
            Stop::User => BKPT_USER,
        };
        for (at, code) in (address..).step_by(2).zip([trap, NOP, NOP, NOP]) {
            self.poke(at, &code.to_le_bytes());
        }
        self.stops.push(stop);
    }

    fn call(&mut self, operation: u32, parameter: u32) {
        self.stop(Stop::Call {
            operation,
            parameter,
            opened_by: None,
        });
    }

    fn call_with(&mut self, operation: u32, words: &[u32]) {
        let block = self.block(words);
        self.call(operation, block);
    }

    // Stop of the open, names its handle in later calls
    fn open(&mut self, path: &str, mode: u32) -> usize {
        let text = self.text(path.as_bytes());
        let length = u32::try_from(path.len()).unwrap();
        self.call_with(SYS_OPEN, &[text, mode, length]);
        self.stops.len() - 1
    }

    // Call on the handle an open answered, then the other words
    fn call_on(&mut self, operation: u32, open: usize, words: &[u32]) {
        let parameter = self.block(&[&[GARBAGE][..], words].concat());
        self.stop(Stop::Call {
            operation,
            parameter,
            opened_by: Some(open),
        });
    }

    fn write(&mut self, open: usize, bytes: &[u8]) {
        let text = self.text(bytes);
        let length = u32::try_from(bytes.len()).unwrap();
        self.call_on(SYS_WRITE, open, &[text, length]);
    }

    fn write0(&mut self, text: &str) {
        let text = self.text(text.as_bytes());
        self.call(SYS_WRITE0, text);
    }

    // Free run to the next stop, or for ever after the last
    fn go(&mut self) {
        let Some(stop) = self.stops.get(self.next).copied() else {
            self.halted = false;
            return;
        };
        self.registers[PC] = Self::stop_address(self.next);
        self.load(stop);
        self.halted = true;
        self.dfsr |= DFSR_BKPT;
        self.next += 1;
    }

    // Firmware comes round to its first stop again
    fn round(&mut self) {
        self.next = 0;
        self.left = 0;
        self.go();
    }

    // Arguments the firmware has in r0 and r1 at this stop
    fn load(&mut self, stop: Stop) {
        if let Stop::Call {
            operation,
            parameter,
            opened_by,
        } = stop
        {
            if let Some(open) = opened_by {
                self.poke_words(parameter, &[self.answers[open]]);
            }
            self.registers[0] = operation;
            self.registers[1] = parameter;
        }
    }

    // Next stop when the pc is on its trap, not run into yet
    fn at_next(&self) -> Option<Stop> {
        let stop = self.stops.get(self.next).copied()?;
        (self.registers[PC] == Self::stop_address(self.next)).then_some(stop)
    }

    // Whether the core is halted on the trap of its last stop
    fn on_trap(&self) -> bool {
        self.next > 0 && self.registers[PC] == Self::stop_address(self.next - 1)
    }

    // r0 the core runs on with is the answer of the trap it left
    fn leave_stop(&mut self) {
        while self.left < self.next {
            self.answers.push(self.registers[0]);
            self.left += 1;
        }
    }

    // Core released from halt by a DHCSR write
    fn release(&mut self, step: bool) {
        self.releases += 1;
        // A trap at the pc is hit again, the debugger must move the pc
        if self.on_trap() {
            self.dfsr |= DFSR_BKPT;
            return;
        }
        // Debugger moved the pc past a trap the core never ran into
        if self.next < self.stops.len() && self.registers[PC] > Self::stop_address(self.next) {
            self.next += 1;
        }
        self.leave_stop();
        // Step or run off the trap the pc was stepped to runs into it
        if self.at_next().is_some() {
            self.go();
        } else if step {
            self.registers[PC] += THUMB_BYTES;
            self.dfsr |= DFSR_HALTED;
            if let Some(stop) = self.at_next() {
                self.load(stop);
            }
        } else if self.registers[LR] != 0 {
            self.return_from_routine();
        } else {
            self.go();
        }
    }

    // Routine the debugger called (it set lr) answers 0 at once and halts
    // on the trap it returns to, with the flash left as it was
    fn return_from_routine(&mut self) {
        self.registers[0] = 0;
        self.registers[PC] = self.registers[LR] & !1;
        self.registers[LR] = 0;
        self.halted = true;
        self.dfsr |= DFSR_BKPT;
    }

    fn reset(&mut self) {
        self.was_reset = true;
        self.next = 0;
        self.left = 0;
        self.answers.clear();
        self.registers[PC] = RESET_PC;
        if self.demcr & VC_CORERESET != 0 {
            self.halted = true;
            self.dfsr |= DFSR_VCATCH;
        } else {
            self.go();
        }
    }

    fn control_written(&mut self, word: u32) {
        if word >> 16 != DEBUG_KEY {
            return;
        }
        self.control = word & CONTROL_BITS;
        if self.control & C_HALT != 0 {
            if self.stops_before_halt && !self.halted {
                self.go();
            }
            // A halted core also notes the request (as limit e assumes)
            self.halt_requests += 1;
            self.halted = true;
            self.dfsr |= DFSR_HALTED;
        } else if self.halted {
            self.release(self.control & C_STEP != 0);
        }
    }

    fn transfer_asked(&mut self, word: u32) {
        let register = usize::try_from(word & REGISTER_SELECT).unwrap();
        if word & REGISTER_WRITE == 0 {
            self.transfer = self.registers[register];
            self.pc_reads += u32::from(register == PC);
            if self.failed_pc_read.is_some() {
                let fails = register == PC && self.failed_pc_read == Some(self.pc_reads);
                self.fails_at = fails.then_some(DCRDR);
            }
        } else {
            self.registers[register] = self.transfer;
            self.register_writes += 1;
        }
    }

    fn read_word(&self, address: u32) -> u32 {
        match address {
            DHCSR => {
                // The core sets C_HALT itself when it halts
                let halted = if self.halted { S_HALT | C_HALT } else { 0 };
                let was_reset = if self.was_reset { S_RESET_ST } else { 0 };
                self.control | S_REGRDY | halted | was_reset
            }
            DFSR => self.dfsr,
            DCRDR => self.transfer,
            DEMCR => self.demcr,
            BP_CTRL => self.word(address) | BP_NUM_CODE,
            _ => self.word(address),
        }
    }

    fn write_word(&mut self, address: u32, word: u32) {
        match address {
            DHCSR => self.control_written(word),
            DFSR => self.dfsr &= !word,
            DCRSR => self.transfer_asked(word),
            DCRDR => self.transfer = word,
            DEMCR => self.demcr = word,
            AIRCR if word & SYSRESETREQ != 0 => self.reset(),
            DWT_FUNCTION0 if word != 0 && self.touches_watched && !self.halted => {
                self.poke_words(address, &[word | FUNCTION_MATCHED]);
                self.halted = true;
                self.dfsr |= DFSR_DWTTRAP;
            }
            _ => self.poke_words(address, &[word]),
        }
    }

    fn check_read(&self, address: u32, bytes: usize) -> Result<(), ArmError> {
        let end = address + u32::try_from(bytes).unwrap();
        match self.fails_at {
            Some(at) if (address..end).contains(&at) => Err(ArmError::Timeout),
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Bench(Arc<Mutex<Board>>);

impl Bench {
    // A failed assert may hold this lock; a second panic in cleanup would abort the whole test binary
    pub(crate) fn board(&self) -> MutexGuard<'_, Board> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn at(address: u64) -> u32 {
    u32::try_from(address).unwrap()
}

impl MemoryInterface<ArmError> for Bench {
    fn supports_native_64bit_access(&mut self) -> bool {
        false
    }

    fn read_64(&mut self, _address: u64, _data: &mut [u64]) -> Result<(), ArmError> {
        Err(ArmError::NotImplemented("read_64"))
    }

    fn read_32(&mut self, address: u64, data: &mut [u32]) -> Result<(), ArmError> {
        let mut board = self.board();
        board.check_read(at(address), data.len() * 4)?;
        for (word, value) in (at(address)..).step_by(4).zip(data) {
            *value = board.read_word(word);
            if word == DHCSR {
                board.was_reset = false;
            }
        }
        Ok(())
    }

    fn read_16(&mut self, address: u64, data: &mut [u16]) -> Result<(), ArmError> {
        let mut bytes = vec![0; data.len() * 2];
        self.read_8(address, &mut bytes)?;
        for (pair, value) in bytes.chunks_exact(2).zip(data) {
            *value = u16::from_le_bytes([pair[0], pair[1]]);
        }
        Ok(())
    }

    fn read_8(&mut self, address: u64, data: &mut [u8]) -> Result<(), ArmError> {
        let board = self.board();
        board.check_read(at(address), data.len())?;
        for (byte, value) in (at(address)..).zip(data) {
            *value = board.memory.get(&byte).copied().unwrap_or(0);
        }
        Ok(())
    }

    fn write_64(&mut self, _address: u64, _data: &[u64]) -> Result<(), ArmError> {
        Err(ArmError::NotImplemented("write_64"))
    }

    fn write_32(&mut self, address: u64, data: &[u32]) -> Result<(), ArmError> {
        let mut board = self.board();
        for (word, value) in (at(address)..).step_by(4).zip(data) {
            board.write_word(word, *value);
        }
        Ok(())
    }

    fn write_16(&mut self, _address: u64, _data: &[u16]) -> Result<(), ArmError> {
        Err(ArmError::NotImplemented("write_16"))
    }

    fn write_8(&mut self, address: u64, data: &[u8]) -> Result<(), ArmError> {
        self.board().poke(at(address), data);
        Ok(())
    }

    fn supports_8bit_transfers(&self) -> Result<bool, ArmError> {
        Ok(true)
    }

    fn flush(&mut self) -> Result<(), ArmError> {
        Ok(())
    }
}

impl ArmMemoryInterface for Bench {
    fn fully_qualified_address(&self) -> FullyQualifiedApAddress {
        FullyQualifiedApAddress::v1_with_default_dp(0)
    }

    fn base_address(&mut self) -> Result<u64, ArmError> {
        Err(ArmError::NotImplemented("base_address"))
    }

    fn get_arm_debug_interface(&mut self) -> Result<&mut dyn ArmDebugInterface, DebugProbeError> {
        Err(DebugProbeError::NotImplemented {
            function_name: "get_arm_debug_interface",
        })
    }

    fn generic_status(&mut self) -> Result<CSW, ArmError> {
        Err(ArmError::NotImplemented("generic_status"))
    }
}

// Fake probe whose memory is the board
#[derive(Debug)]
struct BenchProbe {
    probe: Box<FakeProbe>,
    bench: Bench,
}

impl DebugProbe for BenchProbe {
    fn get_name(&self) -> &str {
        self.probe.get_name()
    }

    fn speed_khz(&self) -> u32 {
        self.probe.speed_khz()
    }

    fn set_speed(&mut self, speed_khz: u32) -> Result<u32, DebugProbeError> {
        self.probe.set_speed(speed_khz)
    }

    fn attach(&mut self) -> Result<(), DebugProbeError> {
        self.probe.attach()
    }

    fn detach(&mut self) -> Result<(), probe_rs::Error> {
        self.probe.detach()
    }

    fn target_reset(&mut self) -> Result<(), DebugProbeError> {
        self.probe.target_reset()
    }

    fn target_reset_assert(&mut self) -> Result<(), DebugProbeError> {
        self.probe.target_reset_assert()
    }

    fn target_reset_deassert(&mut self) -> Result<(), DebugProbeError> {
        self.probe.target_reset_deassert()
    }

    fn set_reset_line_connected(&mut self, connected: bool) {
        self.probe.set_reset_line_connected(connected);
    }

    fn select_protocol(&mut self, protocol: WireProtocol) -> Result<(), DebugProbeError> {
        self.probe.select_protocol(protocol)
    }

    fn active_protocol(&self) -> Option<WireProtocol> {
        self.probe.active_protocol()
    }

    fn has_arm_interface(&self) -> bool {
        true
    }

    fn try_get_arm_debug_interface<'probe>(
        self: Box<Self>,
        sequence: Arc<dyn ArmDebugSequence>,
    ) -> Result<Box<dyn ArmDebugInterface + 'probe>, (Box<dyn DebugProbe>, ArmError)> {
        let bench = self.bench;
        let probe = self.probe.try_get_arm_debug_interface(sequence)?;
        Ok(Box::new(BenchInterface { probe, bench }))
    }

    fn into_probe(self: Box<Self>) -> Box<dyn DebugProbe> {
        self
    }
}

struct BenchInterface<'probe> {
    probe: Box<dyn ArmDebugInterface + 'probe>,
    bench: Bench,
}

impl SwdSequence for BenchInterface<'_> {
    fn swj_sequence(&mut self, bits: &BitSequence) -> Result<(), DebugProbeError> {
        self.probe.swj_sequence(bits)
    }

    fn swj_pins(&mut self, out: u32, select: u32, wait: u32) -> Result<u32, DebugProbeError> {
        self.probe.swj_pins(out, select, wait)
    }
}

impl SwoAccess for BenchInterface<'_> {
    fn enable_swo(&mut self, config: &SwoConfig) -> Result<(), ArmError> {
        self.probe.enable_swo(config)
    }

    fn disable_swo(&mut self) -> Result<(), ArmError> {
        self.probe.disable_swo()
    }

    fn read_swo_timeout(&mut self, timeout: std::time::Duration) -> Result<Vec<u8>, ArmError> {
        self.probe.read_swo_timeout(timeout)
    }
}

impl DapAccess for BenchInterface<'_> {
    fn read_raw_dp_register(
        &mut self,
        dp: DpAddress,
        address: DpRegisterAddress,
    ) -> Result<u32, ArmError> {
        self.probe.read_raw_dp_register(dp, address)
    }

    fn write_raw_dp_register(
        &mut self,
        dp: DpAddress,
        address: DpRegisterAddress,
        value: u32,
    ) -> Result<(), ArmError> {
        self.probe.write_raw_dp_register(dp, address, value)
    }

    fn read_raw_ap_register(
        &mut self,
        ap: &FullyQualifiedApAddress,
        address: u64,
    ) -> Result<u32, ArmError> {
        self.probe.read_raw_ap_register(ap, address)
    }

    fn write_raw_ap_register(
        &mut self,
        ap: &FullyQualifiedApAddress,
        address: u64,
        value: u32,
    ) -> Result<(), ArmError> {
        self.probe.write_raw_ap_register(ap, address, value)
    }
}

impl ArmDebugInterface for BenchInterface<'_> {
    fn reinitialize(&mut self) -> Result<(), ArmError> {
        self.probe.reinitialize()
    }

    fn access_ports(
        &mut self,
        dp: DpAddress,
    ) -> Result<std::collections::BTreeSet<FullyQualifiedApAddress>, ArmError> {
        self.probe.access_ports(dp)
    }

    fn close(self: Box<Self>) -> Probe {
        self.probe.close()
    }

    fn select_debug_port(&mut self, dp: DpAddress) -> Result<(), ArmError> {
        self.probe.select_debug_port(dp)
    }

    fn current_debug_port(&self) -> Option<DpAddress> {
        self.probe.current_debug_port()
    }

    fn memory_interface(
        &mut self,
        _access_port: &FullyQualifiedApAddress,
    ) -> Result<Box<dyn ArmMemoryInterface + '_>, ArmError> {
        Ok(Box::new(self.bench.clone()))
    }
}

// Adapter attached to a board, its core halted or running freely
//   option: semihosting asked at attach
pub(crate) fn attached(option: bool, running: bool) -> (ProbeRsAdapter, Bench) {
    attached_as(built_in("STM32F072RB"), option, running)
}

// As `attached`, the board described by this target
fn attached_as(target: Target, option: bool, running: bool) -> (ProbeRsAdapter, Bench) {
    attached_to(target, Board::new(), option, running)
}

// As `attached_as`, on this board
fn attached_to(
    target: Target,
    board: Board,
    option: bool,
    running: bool,
) -> (ProbeRsAdapter, Bench) {
    let bench = Bench(Arc::new(Mutex::new(board)));
    let mut adapter = adapter_on(target, &bench);
    if running {
        let mut board = bench.board();
        board.halted = false;
        board.control = C_DEBUGEN;
    } else {
        acked(&mut adapter, WorkerCommand::Halt { timeout_ms: 100 });
        bench.board().registers[PC] = RESET_PC;
    }
    noted_attach(&mut adapter, option, false);
    // The hub reads one status with its attach, no call is served by it
    let (_, _, report) = status(&mut adapter);
    assert!(report.is_none_or(|report| report.calls == 0));
    (adapter, bench)
}

// Session and adapter of a new worker on this board
fn adapter_on(target: Target, bench: &Bench) -> ProbeRsAdapter {
    let probe = Probe::from_specific_probe(Box::new(BenchProbe {
        probe: Box::new(FakeProbe::new()),
        bench: bench.clone(),
    }));
    let session = probe.attach(target, Permissions::default()).unwrap();
    ProbeRsAdapter {
        session: Some(session),
        ..ProbeRsAdapter::default()
    }
}

fn noted_attach(adapter: &mut ProbeRsAdapter, semihosting: bool, client_running: bool) {
    adapter.console.note(&WorkerCommand::Attach {
        target: None,
        transport: None,
        under_reset: false,
        speed_khz: None,
        semihosting,
        client_running,
    });
}

// Worker after the loss of the one before, which had the option on
fn rebuilt(lost: ProbeRsAdapter, bench: &Bench, client_running: bool) -> ProbeRsAdapter {
    // A lost worker leaves the core as it is, a dropped session releases it
    let left = bench.board().clone();
    drop(lost);
    *bench.board() = left;
    let mut adapter = adapter_on(built_in("STM32F072RB"), bench);
    noted_attach(&mut adapter, true, client_running);
    adapter
}

// Board with this firmware, halted before its first stop, option on
fn loaded(firmware: impl FnOnce(&mut Board)) -> (ProbeRsAdapter, Bench) {
    let (adapter, bench) = attached(true, false);
    firmware(&mut bench.board());
    (adapter, bench)
}

fn acked(adapter: &mut ProbeRsAdapter, command: WorkerCommand) {
    let reply = adapter.execute(command);
    assert!(matches!(reply, WorkerReply::Ack { .. }), "{reply:?}");
}

type Seen = (
    WorkerRunState,
    Option<StopReason>,
    Option<SemihostingReport>,
);

fn status(adapter: &mut ProbeRsAdapter) -> Seen {
    match adapter.execute(WorkerCommand::Status) {
        WorkerReply::Status {
            run_state,
            stop_reason,
            semihosting,
            ..
        } => (run_state, stop_reason, semihosting),
        other => panic!("no status: {other:?}"),
    }
}

// Reports of every status joined, until one served nothing
fn drained(adapter: &mut ProbeRsAdapter) -> (WorkerRunState, Option<StopReason>, Told) {
    const STATUSES: usize = 64;
    let mut told = Told::default();
    for _ in 0..STATUSES {
        let (state, reason, report) = status(adapter);
        let served = report.is_some_and(|report| told.add(report));
        if !served {
            return (state, reason, told);
        }
    }
    panic!("every status served a call: {told:?}");
}

#[derive(Debug, Default)]
struct Told {
    // Bytes in order, joined while the stream stays
    text: Vec<(SemihostingStream, Vec<u8>)>,
    calls: u32,
    unsupported: u32,
    exits: Vec<SemihostingExit>,
}

impl Told {
    fn add(&mut self, report: SemihostingReport) -> bool {
        for piece in report.pieces {
            match self.text.last_mut() {
                Some((stream, bytes)) if *stream == piece.stream => bytes.extend(piece.bytes),
                _ => self.text.push((piece.stream, piece.bytes)),
            }
        }
        self.calls += report.calls;
        self.unsupported += report.unsupported;
        let exited = report.exit.is_some();
        self.exits.extend(report.exit);
        report.calls > 0 && !exited
    }
}

// Plain reset with and without an RTT block to clear: no reason when the
// core runs, reset when it stands at its catch, which stays as it was
#[test]
fn a_reset_answers_whether_the_core_runs_or_stands_at_its_reset() {
    const RTT_BLOCK: u32 = 0x2000_0800;
    const RTT_ID: &[u8] = b"SEGGER RTT\0\0\0\0\0\0";
    for block in [None, Some(u64::from(RTT_BLOCK))] {
        for (catch, reason) in [(0, None), (VC_CORERESET, Some(StopReason::Reset))] {
            let row = format!("{block:?} {catch}");
            let (mut adapter, bench) = attached(false, true);
            adapter.rtt_last = block;
            bench.board().poke(RTT_BLOCK, RTT_ID);
            bench.board().demcr |= catch;
            let reply = adapter.execute(WorkerCommand::Reset);
            assert_eq!(reply, WorkerReply::ack(reason), "{row}");
            let board = bench.board();
            assert_eq!(board.halted, reason.is_some(), "{row}");
            assert_eq!(board.demcr & VC_CORERESET, catch, "{row}");
            let kept = board.word(RTT_BLOCK) == u32::from_le_bytes(*b"SEGG");
            assert_eq!(kept, block.is_none(), "{row}");
        }
    }
}

// Semihosting call reached before the read: running while the console
// serves it, its text comes with the next status, else a halt as read
#[test]
fn a_reset_that_reaches_a_call_at_once_leaves_it_to_the_next_status() {
    let served = (WorkerRunState::Running, None, vec![stdout(b"boot")]);
    let halt = Some(StopReason::Breakpoint);
    let halted = (WorkerRunState::Halted, halt, Vec::new());
    for (option, reason, after) in [(true, None, served), (false, halt, halted)] {
        let (mut adapter, bench) = attached(option, true);
        bench.board().write0("boot");
        let reply = adapter.execute(WorkerCommand::Reset);
        assert_eq!(reply, WorkerReply::ack(reason), "{option}");
        let (state, reason, told) = drained(&mut adapter);
        assert_eq!((state, reason, told.text), after, "{option}");
    }
}

// The watchpoint is back on right after the reset and the core runs into it
// before the read: the reply names it, as a status does
#[test]
fn a_reset_that_halts_on_a_watchpoint_at_once_names_it() {
    const WATCHED: u64 = 0x2000_0400;
    // The attach counts the comparators
    let mut board = Board::new();
    board.poke_words(DWT_CTRL, &[ONE_COMPARATOR]);
    let (mut adapter, bench) = attached_to(built_in("STM32F072RB"), board, false, true);
    let set = WorkerCommand::WatchpointSet {
        address: WATCHED,
        length: 4,
        access: WatchAccess::Write,
    };
    acked(&mut adapter, set);
    bench.board().touches_watched = true;
    let reply = adapter.execute(WorkerCommand::Reset);
    let named = WorkerReply::Ack {
        stop_reason: Some(StopReason::Watchpoint),
        watchpoints: vec![WATCHED],
        semihosting: None,
    };
    assert_eq!(reply, named);
}

// A reset catch another tool left on stays on when preverify finds
// nothing to write: the core halts at it, the status reads a fault
#[test]
fn a_program_with_nothing_to_write_runs_into_a_left_reset_catch_as_a_fault() {
    let (mut adapter, bench) = attached(false, true);
    bench.board().demcr |= VC_CORERESET;
    // Unwritten flash reads as zero, as the image of a whole sector
    let path = image_file(&[0; 0x800]);
    let reply = adapter.execute(WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: path.to_str().unwrap().into(),
        format: ImageFormat::Raw,
        base_address: Some(FLASH),
        verify: false,
        runs: Vec::new(),
        reset: ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: true,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    });
    let _ = std::fs::remove_file(&path);
    assert!(
        matches!(
            reply,
            WorkerReply::FlashResult {
                restarted: true,
                ..
            }
        ),
        "{reply:?}"
    );
    let (state, reason, _) = status(&mut adapter);
    let caught = (WorkerRunState::Halted, Some(StopReason::Fault));
    assert_eq!((state, reason), caught);
}

fn stdout(text: &[u8]) -> (SemihostingStream, Vec<u8>) {
    (SemihostingStream::Stdout, text.to_vec())
}

fn stderr(text: &[u8]) -> (SemihostingStream, Vec<u8>) {
    (SemihostingStream::Stderr, text.to_vec())
}

// Text by stream in written order, each call answered, the core runs on
// First mode letter picks the stream: w stdout, a stderr
#[test]
fn console_calls_give_their_text_by_stream_and_the_core_runs_on() {
    let mut opens = Vec::new();
    let (mut adapter, bench) = loaded(|board| {
        for mode in MODE_WRITE..MODES {
            opens.push(board.open(":tt", mode));
        }
        board.write0("one ");
        let letter = board.text(b"2");
        board.call(SYS_WRITEC, letter);
        for open in &opens {
            board.write(*open, b"\xff\n");
        }
        board.write(opens[0], b"last\n");
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (state, reason, told) = drained(&mut adapter);
    assert_eq!((state, reason), (WorkerRunState::Running, None));
    assert_eq!(
        told.text,
        [
            stdout(b"one 2\xff\n\xff\n\xff\n\xff\n"),
            stderr(b"\xff\n\xff\n\xff\n\xff\n"),
            stdout(b"last\n")
        ]
    );
    assert_eq!((told.calls, told.unsupported), (19, 0));
    assert_eq!(told.exits, []);
    let answers = &bench.board().answers;
    let (handles, rest) = answers.split_at(opens.len());
    assert!(
        handles.iter().all(|handle| ![0, REFUSED].contains(handle)),
        "{handles:?}"
    );
    // WRITE0 and WRITEC have no answer, r0 keeps the operation
    assert_eq!(rest[..2], [SYS_WRITE0, SYS_WRITEC]);
    assert_eq!(rest[2..], [0; 9]);
}

// Start-up and exit calls of an ordinary printf program: the crt0
// calls, then the calls in the order the bench program made them with
// this features file, its own isatty(1) included. Console calls and the
// features file served, the others keep the value of the engine and are
// counted
#[test]
fn an_ordinary_printf_program_prints_and_its_unserved_calls_are_counted() {
    let mut blocks = (0, 0, 0);
    let (mut adapter, bench) = loaded(|board| {
        let heap = board.block(&[GARBAGE; 4]);
        board.call_with(SYS_HEAPINFO, &[heap]);
        board.open(":tt", MODE_READ);
        newlib_features_probe(board);
        let out = board.open(":tt", MODE_WRITE);
        let err = board.open(":tt", MODE_APPEND);
        let line = board.text(b"garbage");
        let command_line = board.block(&[line, 80]);
        board.call(SYS_GET_CMDLINE, command_line);
        board.call_on(SYS_FLEN, out, &[]);
        board.call(SYS_ERRNO, 0);
        board.write(out, b"hello\n");
        board.call_on(SYS_ISTTY, out, &[]);
        board.call(SYS_ERRNO, 0);
        board.call_on(SYS_CLOSE, out, &[]);
        board.call_on(SYS_CLOSE, err, &[]);
        board.call_with(SYS_EXIT_EXTENDED, &[APPLICATION_EXIT, 0]);
        blocks = (heap, command_line, line);
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (state, reason, told) = drained(&mut adapter);
    assert_eq!(
        (state, reason),
        (WorkerRunState::Halted, Some(StopReason::SemihostingExit))
    );
    assert_eq!(told.text, [stdout(b"hello\n")]);
    assert_eq!(told.unsupported, 7);
    assert_eq!(told.exits.len(), 1);
    assert!(told.exits[0].success, "{:?}", told.exits);
    let board = bench.board();
    let (features, out, err) = (board.answers[2], board.answers[8], board.answers[9]);
    assert!(![0, REFUSED, out, err].contains(&features), "{features}");
    assert_eq!(
        board.answers,
        [
            // heap, stdin
            REFUSED,
            REFUSED,
            // features file
            features,
            FEATURES_LEN,
            ALL_READ,
            0,
            ALL_READ,
            0,
            // stdout, stderr, command line
            out,
            err,
            REFUSED,
            // first printf
            REFUSED,
            SYS_ERRNO,
            0,
            // isatty and the closes
            REFUSED,
            SYS_ERRNO,
            0,
            0,
        ]
    );
    let (heap, command_line, line) = blocks;
    for word in 0..4 {
        assert_eq!(board.word(heap + 4 * word), GARBAGE, "heap word {word}");
    }
    assert_eq!(board.word(line), u32::from_le_bytes(*b"garb"));
    assert_eq!(board.word(command_line + 4), 80, "command line length");
}

const FEATURES_PATH: &str = ":semihosting-features";
const MODE_READ_BINARY: u32 = 1;
// Bytes of the features file: the magic, then the feature byte
const FEATURES_MAGIC: [u8; 4] = *b"SHFB";
const FEATURES_LEN: u32 = 5;
// Feature bits: exit-extended, and stdout-stderr (newlib opens :tt for
// stdout and stderr only with it, else printf writes nothing)
const FEATURE_EXIT_EXTENDED: u8 = 0x01;
const FEATURE_STDOUT_STDERR: u8 = 0x02;
const FEATURE_BYTE: u8 = FEATURE_EXIT_EXTENDED | FEATURE_STDOUT_STDERR;
// A read answers the bytes it did not fill, so 0 is all of them
const ALL_READ: u32 = 0;

// Word of a buffer filled with GARBAGE after its first bytes are read
fn read_into_garbage(bytes: &[u8]) -> u32 {
    let mut word = GARBAGE.to_le_bytes();
    word[..bytes.len()].copy_from_slice(bytes);
    u32::from_le_bytes(word)
}

// newlib's probe of the features file, as rdimon made it on the bench:
// open for read, length, read the magic, seek past it, read the byte, close
//   return: the buffers of the magic and of the byte
fn newlib_features_probe(board: &mut Board) -> (u32, u32) {
    let magic = board.block(&[GARBAGE]);
    let feature = board.block(&[GARBAGE]);
    let features = board.open(FEATURES_PATH, MODE_READ);
    board.call_on(SYS_FLEN, features, &[]);
    board.call_on(SYS_READ, features, &[magic, 4]);
    board.call_on(SYS_SEEK, features, &[4]);
    board.call_on(SYS_READ, features, &[feature, 1]);
    board.call_on(SYS_CLOSE, features, &[]);
    (magic, feature)
}

// A newlib program returning a status, its calls as rdimon made them on
// the bench: the features file gives both bits, so stdout opens and the
// text arrives, and the status reaches the client through
// SYS_EXIT_EXTENDED; only the stdin open is not served
#[test]
fn a_newlib_program_reads_the_features_file_and_its_exit_status_reaches_the_client() {
    let success = SemihostingExit {
        success: true,
        reason: None,
        exit_status: None,
        subcode: None,
    };
    let failed = |status| SemihostingExit {
        success: false,
        reason: Some(APPLICATION_EXIT),
        exit_status: Some(status),
        subcode: None,
    };
    for (status, expected) in [(0, success), (1, failed(1)), (255, failed(255))] {
        let mut buffers = (0, 0);
        let (mut adapter, bench) = loaded(|board| {
            board.open(":tt", MODE_READ);
            buffers = newlib_features_probe(board);
            let out = board.open(":tt", MODE_WRITE);
            board.open(":tt", MODE_APPEND);
            board.write(out, b"returning\n");
            board.call_with(SYS_EXIT_EXTENDED, &[APPLICATION_EXIT, status]);
        });
        acked(&mut adapter, WorkerCommand::Run);
        let (state, reason, told) = drained(&mut adapter);
        assert_eq!(
            (state, reason),
            (WorkerRunState::Halted, Some(StopReason::SemihostingExit)),
            "{status}"
        );
        assert_eq!(told.exits, [expected], "{status}");
        assert_eq!(told.text, [stdout(b"returning\n")], "{status}");
        assert_eq!((told.calls, told.unsupported), (11, 1), "{status}");
        let board = bench.board();
        let (handle, out, err) = (board.answers[1], board.answers[7], board.answers[8]);
        assert!(![0, REFUSED, out, err].contains(&handle), "{handle}");
        assert!(![0, REFUSED].contains(&out) && ![0, REFUSED, out].contains(&err));
        assert_eq!(board.answers[0], REFUSED, "stdin");
        // length, read, seek, read, close, then the write
        assert_eq!(
            board.answers[2..7],
            [FEATURES_LEN, ALL_READ, 0, ALL_READ, 0]
        );
        assert_eq!(board.answers[9..], [0]);
        let (magic, feature) = buffers;
        assert_eq!(board.word(magic), u32::from_le_bytes(FEATURES_MAGIC));
        assert_eq!(board.word(feature), read_into_garbage(&[FEATURE_BYTE]));
        let byte = board.word(feature).to_le_bytes()[0];
        assert_ne!(byte & FEATURE_STDOUT_STDERR, 0, "stdout-stderr bit");
        assert_ne!(byte & FEATURE_EXIT_EXTENDED, 0, "exit-extended bit");
    }
}

// picolibc reads twice in a row: each read goes on from where the last
// one ended, a read at the end fills nothing and answers its length
#[test]
fn reads_of_the_features_file_go_on_from_its_position_to_its_end() {
    let mut buffers = [0; 3];
    let (mut adapter, bench) = loaded(|board| {
        buffers = [(); 3].map(|()| board.block(&[GARBAGE]));
        let features = board.open(FEATURES_PATH, MODE_READ_BINARY);
        board.call_on(SYS_FLEN, features, &[]);
        board.call_on(SYS_READ, features, &[buffers[0], 4]);
        board.call_on(SYS_READ, features, &[buffers[1], 1]);
        board.call_on(SYS_READ, features, &[buffers[2], 4]);
        board.call_on(SYS_CLOSE, features, &[]);
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!(state, WorkerRunState::Running);
    assert_eq!(told.text, []);
    assert_eq!((told.calls, told.unsupported), (6, 0));
    let board = bench.board();
    assert!(![0, REFUSED].contains(&board.answers[0]));
    assert_eq!(board.answers[1..], [FEATURES_LEN, ALL_READ, ALL_READ, 4, 0]);
    assert_eq!(board.word(buffers[0]), u32::from_le_bytes(FEATURES_MAGIC));
    assert_eq!(board.word(buffers[1]), read_into_garbage(&[FEATURE_BYTE]));
    assert_eq!(board.word(buffers[2]), GARBAGE);
}

// A seek sets the read position anywhere up to the end; past the end it
// is not served and the position stays
#[test]
fn a_seek_moves_the_features_read_and_one_past_its_end_is_refused() {
    let mut buffers = [0; 5];
    let (mut adapter, bench) = loaded(|board| {
        buffers = [(); 5].map(|()| board.block(&[GARBAGE, GARBAGE]));
        let features = board.open(FEATURES_PATH, MODE_READ);
        board.call_on(SYS_READ, features, &[buffers[0], 2]);
        board.call_on(SYS_SEEK, features, &[0]);
        board.call_on(SYS_READ, features, &[buffers[1], 8]);
        board.call_on(SYS_SEEK, features, &[FEATURES_LEN]);
        board.call_on(SYS_READ, features, &[buffers[2], 1]);
        board.call_on(SYS_SEEK, features, &[FEATURES_LEN + 1]);
        board.call_on(SYS_READ, features, &[buffers[3], 1]);
        board.call_on(SYS_SEEK, features, &[1]);
        board.call_on(SYS_READ, features, &[buffers[4], 1]);
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!(state, WorkerRunState::Running);
    assert_eq!((told.calls, told.unsupported), (10, 1));
    let board = bench.board();
    assert!(![0, REFUSED].contains(&board.answers[0]));
    assert_eq!(
        board.answers[1..],
        [ALL_READ, 0, 8 - FEATURES_LEN, 0, 1, REFUSED, 1, 0, ALL_READ]
    );
    assert_eq!(board.word(buffers[0]), read_into_garbage(b"SH"));
    assert_eq!(board.word(buffers[1]), u32::from_le_bytes(FEATURES_MAGIC));
    assert_eq!(
        board.word(buffers[1] + 4),
        read_into_garbage(&[FEATURE_BYTE])
    );
    assert_eq!(board.word(buffers[2]), GARBAGE);
    assert_eq!(board.word(buffers[3]), GARBAGE);
    assert_eq!(board.word(buffers[4]), read_into_garbage(b"H"));
}

// Only a read open (r, rb) gets the file; once closed, the calls on its
// handle are not served
#[test]
fn only_a_read_open_gets_the_features_file_and_a_closed_one_serves_nothing() {
    let mut buffer = 0;
    let (mut adapter, bench) = loaded(|board| {
        for mode in MODE_READ_BINARY + 1..MODES {
            board.open(FEATURES_PATH, mode);
        }
        buffer = board.block(&[GARBAGE]);
        let features = board.open(FEATURES_PATH, MODE_READ_BINARY);
        board.call_on(SYS_CLOSE, features, &[]);
        board.call_on(SYS_READ, features, &[buffer, 4]);
        board.call_on(SYS_FLEN, features, &[]);
        board.call_on(SYS_SEEK, features, &[0]);
        board.call_on(SYS_CLOSE, features, &[]);
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!(state, WorkerRunState::Running);
    let refused = MODES - MODE_READ_BINARY - 1;
    assert_eq!((told.calls, told.unsupported), (refused + 6, refused + 4));
    let refused_opens = usize::try_from(refused).unwrap();
    let board = bench.board();
    assert_eq!(board.answers[..refused_opens], vec![REFUSED; refused_opens]);
    let handle = board.answers[refused_opens];
    assert!(![0, REFUSED].contains(&handle), "{handle}");
    assert_eq!(
        board.answers[refused_opens + 1..],
        [0, REFUSED, REFUSED, REFUSED, REFUSED]
    );
    assert_eq!(board.word(buffer), GARBAGE);
}

#[test]
fn the_time_call_gets_the_host_time_and_is_not_counted() {
    let now = || {
        let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        u32::try_from(since.unwrap().as_secs()).unwrap()
    };
    let (mut adapter, bench) = loaded(|board| board.call(SYS_TIME, 0));
    let before = now();
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    let after = now();
    assert_eq!(state, WorkerRunState::Running);
    assert_eq!((told.calls, told.unsupported), (1, 0));
    let answer = bench.board().answers[0];
    assert!((before..=after).contains(&answer), "{answer}");
}

// Files, and calls a console handle does not take: -1 kept, no text,
// counted, the core runs on
#[test]
fn unserved_calls_keep_their_failure_and_are_counted() {
    let mut buffer = 0;
    let (mut adapter, bench) = loaded(|board| {
        let out = board.open(":tt", MODE_WRITE);
        board.open("log.txt", MODE_WRITE);
        board.open(":tty", MODE_WRITE);
        for mode in (MODE_READ..MODE_WRITE).chain([MODES]) {
            board.open(":tt", mode);
        }
        buffer = board.text(b"kept");
        board.call_on(SYS_READ, out, &[buffer, 4]);
        board.call_on(SYS_SEEK, out, &[0]);
        for operation in [SYS_READ, SYS_WRITE, SYS_SEEK, SYS_FLEN, SYS_CLOSE] {
            board.call_with(operation, &[NEVER_OPENED, buffer, 4]);
        }
        board.call_with(SYS_REMOVE, &[buffer, 4]);
        board.call_with(SYS_RENAME, &[buffer, 4, buffer, 4]);
        board.call(SYS_UNLISTED, 0);
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!(state, WorkerRunState::Running);
    assert_eq!(told.text, []);
    assert_eq!((told.calls, told.unsupported), (18, 17));
    let board = bench.board();
    assert_eq!(board.answers[1..], [REFUSED; 17]);
    assert_eq!(board.word(buffer), u32::from_le_bytes(*b"kept"));
}

// Handle opened twice serves until its second close
#[test]
fn a_console_handle_serves_until_its_last_open_is_closed() {
    let (mut adapter, bench) = loaded(|board| {
        let first = board.open(":tt", MODE_WRITE);
        let second = board.open(":tt", MODE_WRITE);
        board.call_on(SYS_CLOSE, first, &[]);
        board.write(second, b"open");
        board.call_on(SYS_CLOSE, second, &[]);
        board.write(second, b"closed");
        board.call_on(SYS_CLOSE, second, &[]);
        board.write0(" still");
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!(state, WorkerRunState::Running);
    assert_eq!(told.text, [stdout(b"open still")]);
    assert_eq!((told.calls, told.unsupported), (8, 2));
    assert_eq!(
        bench.board().answers[2..],
        [0, 0, 0, REFUSED, REFUSED, SYS_WRITE0]
    );
}

// Option off: first call halts as a breakpoint and is never answered
#[test]
fn without_the_option_a_semihosting_call_stays_a_breakpoint_halt() {
    let (mut adapter, bench) = attached(false, false);
    bench.board().write0("unseen");
    acked(&mut adapter, WorkerCommand::Run);
    for _ in 0..3 {
        assert_eq!(
            status(&mut adapter),
            (WorkerRunState::Halted, Some(StopReason::Breakpoint), None)
        );
    }
    assert!(bench.board().answers.is_empty());
    // The next run goes past it with no text
    acked(&mut adapter, WorkerCommand::Run);
    assert_eq!(status(&mut adapter), (WorkerRunState::Running, None, None));
}

// User BKPT between two calls halts, the text before it is kept
#[test]
fn a_user_breakpoint_halts_and_is_not_resumed() {
    let (mut adapter, bench) = loaded(|board| {
        board.write0("before");
        board.stop(Stop::User);
        board.write0("after");
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (state, reason, told) = drained(&mut adapter);
    assert_eq!(
        (state, reason),
        (WorkerRunState::Halted, Some(StopReason::Breakpoint))
    );
    assert_eq!(told.text, [stdout(b"before")]);
    let (state, _, report) = status(&mut adapter);
    assert_eq!(state, WorkerRunState::Halted);
    assert!(report.is_none_or(|report| report.calls == 0));
    assert_eq!(bench.board().next, 2);
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!(state, WorkerRunState::Running);
    assert_eq!(told.text, [stdout(b"after")]);
}

// Client halt at a user breakpoint: still a breakpoint, no halt request
#[test]
fn a_client_halt_at_a_user_breakpoint_keeps_its_reason() {
    for option in [false, true] {
        let (mut adapter, bench) = attached(option, false);
        bench.board().stop(Stop::User);
        acked(&mut adapter, WorkerCommand::Run);
        let (_, reason, _) = drained(&mut adapter);
        assert_eq!(reason, Some(StopReason::Breakpoint), "{option}");
        halted_on_a_call(&mut adapter, &bench);
    }
}

fn breakpoint(adapter: &mut ProbeRsAdapter, index: usize) {
    let command = WorkerCommand::BreakpointSet {
        address: Board::stop_address(index).into(),
        kind: opi_protocol::BreakpointKind::Hardware,
    };
    acked(adapter, command);
}

// Status of a core stopped at a breakpoint, with no call answered
fn stopped_unanswered(adapter: &mut ProbeRsAdapter, bench: &Bench, index: usize) {
    let (state, reason, report) = status(adapter);
    assert_eq!(
        (state, reason),
        (WorkerRunState::Halted, Some(StopReason::Breakpoint))
    );
    assert!(report.is_none_or(|report| report.pieces.is_empty() && report.calls == 0));
    assert_eq!(bench.board().registers[PC], Board::stop_address(index));
}

// One run or step answers the call the core stopped at, once
fn answered_once(adapter: &mut ProbeRsAdapter, ended: (WorkerRunState, Option<StopReason>)) {
    let (state, reason, told) = drained(adapter);
    assert_eq!((state, reason), ended);
    assert_eq!(told.text, [stdout(b"text")]);
    assert_eq!(told.calls, 1);
}

// Core stopped at a breakpoint on its only call, a write of "text"
fn stopped_at_a_call() -> (ProbeRsAdapter, Bench) {
    let (mut adapter, bench) = loaded(|board| board.write0("text"));
    breakpoint(&mut adapter, 0);
    acked(&mut adapter, WorkerCommand::Run);
    stopped_unanswered(&mut adapter, &bench, 0);
    (adapter, bench)
}

const RUNNING: (WorkerRunState, Option<StopReason>) = (WorkerRunState::Running, None);

// Breakpoint on a call in a loop: each pass stops before the answer, and the
// next run answers it
#[test]
fn a_breakpoint_on_a_call_stops_each_pass_and_the_next_run_answers_it() {
    let (mut adapter, bench) = stopped_at_a_call();
    for _ in 0..3 {
        acked(&mut adapter, WorkerCommand::Run);
        answered_once(&mut adapter, RUNNING);
        bench.board().round();
        stopped_unanswered(&mut adapter, &bench, 0);
    }
}

// Client that sends the Thumb address of the call gets the same stop
#[test]
fn a_breakpoint_at_the_thumb_address_of_a_call_stops_there() {
    let (mut adapter, bench) = loaded(|board| board.write0("text"));
    let command = WorkerCommand::BreakpointSet {
        address: (Board::stop_address(0) | 1).into(),
        kind: opi_protocol::BreakpointKind::Hardware,
    };
    acked(&mut adapter, command);
    acked(&mut adapter, WorkerCommand::Run);
    stopped_unanswered(&mut adapter, &bench, 0);
}

// Step from a breakpoint on a call answers it and passes it
#[test]
fn a_step_from_a_breakpoint_on_a_call_answers_it() {
    let (mut adapter, bench) = stopped_at_a_call();
    acked(&mut adapter, WorkerCommand::Step);
    answered_once(
        &mut adapter,
        (WorkerRunState::Halted, Some(StopReason::Step)),
    );
    let pc = bench.board().registers[PC];
    assert_eq!(pc, Board::stop_address(0) + THUMB_BYTES);
}

// Breakpoint cleared while the core is stopped there: no status answers the
// call, the next run does
#[test]
fn a_breakpoint_cleared_at_a_call_leaves_the_core_stopped() {
    let (mut adapter, bench) = stopped_at_a_call();
    let address = Board::stop_address(0).into();
    acked(&mut adapter, WorkerCommand::BreakpointClear { address });
    for _ in 0..3 {
        stopped_unanswered(&mut adapter, &bench, 0);
    }
    acked(&mut adapter, WorkerCommand::Run);
    answered_once(&mut adapter, RUNNING);
}

// Run from a PC the client wrote onto the call stops there first, the next
// run or step answers it
#[test]
fn a_run_from_a_pc_written_onto_a_call_stops_at_its_breakpoint() {
    let stepped = (WorkerRunState::Halted, Some(StopReason::Step));
    for (next, ended) in [
        (WorkerCommand::Run, RUNNING),
        (WorkerCommand::Step, stepped),
    ] {
        let (mut adapter, bench) = stopped_at_a_call();
        written(&mut adapter, "PC", Board::stop_address(0));
        acked(&mut adapter, WorkerCommand::Run);
        stopped_unanswered(&mut adapter, &bench, 0);
        acked(&mut adapter, next);
        answered_once(&mut adapter, ended);
    }
}

// A clear the engine refuses keeps the stop, a clear of a unit the firmware
// already turned off ends it
#[test]
fn only_a_successful_clear_ends_the_stop_at_a_call() {
    for (unit, value, cleared) in [(BP_COMP1, BP_UNDECODABLE, false), (BP_COMP0, 0, true)] {
        let (mut adapter, bench) = loaded(|board| board.write0("text"));
        breakpoint(&mut adapter, 0);
        bench.board().poke_words(unit, &[value]);
        let address = Board::stop_address(0).into();
        let reply = adapter.execute(WorkerCommand::BreakpointClear { address });
        assert_eq!(
            matches!(reply, WorkerReply::Ack { .. }),
            cleared,
            "{reply:?}"
        );
        bench.board().poke_words(BP_COMP1, &[0]);
        acked(&mut adapter, WorkerCommand::Run);
        if cleared {
            answered_once(&mut adapter, RUNNING);
        } else {
            stopped_unanswered(&mut adapter, &bench, 0);
        }
    }
}

// Refused set of an address already set: its unit may be off, so the next run
// answers the call and goes on
#[test]
fn a_refused_set_of_a_breakpoint_on_a_call_ends_its_stop() {
    let (mut adapter, bench) = loaded(|board| board.write0("text"));
    breakpoint(&mut adapter, 0);
    // Firmware turned the unit off, and one the engine cannot decode refuses the set
    bench.board().poke_words(BP_COMP0, &[0, BP_UNDECODABLE]);
    let reply = adapter.execute(WorkerCommand::BreakpointSet {
        address: Board::stop_address(0).into(),
        kind: opi_protocol::BreakpointKind::Hardware,
    });
    assert!(!matches!(reply, WorkerReply::Ack { .. }), "{reply:?}");
    bench.board().poke_words(BP_COMP1, &[0]);
    acked(&mut adapter, WorkerCommand::Run);
    answered_once(&mut adapter, RUNNING);
}

// Step or halt that leaves the core on a call with a breakpoint: the next run
// stops there at once, the one after it answers the call
#[test]
fn a_run_from_a_call_a_step_or_halt_ended_on_stops_at_its_breakpoint() {
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    for (command, before, reason) in [
        (WorkerCommand::Step, THUMB_BYTES, StopReason::Step),
        (halt, 0, StopReason::UserHalt),
    ] {
        let (mut adapter, bench) = loaded(|board| board.write0("text"));
        breakpoint(&mut adapter, 0);
        bench.board().registers[PC] = Board::stop_address(0) - before;
        // The halt finds the core running, just before the call runs
        bench.board().halted = before != 0;
        acked(&mut adapter, command);
        let (state, seen, report) = status(&mut adapter);
        assert_eq!((state, seen), (WorkerRunState::Halted, Some(reason)));
        assert!(report.is_none_or(|report| report.calls == 0));
        assert_eq!(bench.board().registers[PC], Board::stop_address(0));
        acked(&mut adapter, WorkerCommand::Run);
        stopped_unanswered(&mut adapter, &bench, 0);
        acked(&mut adapter, WorkerCommand::Run);
        answered_once(&mut adapter, RUNNING);
    }
}

// Breakpoint on an exit call: still the exit with its status
#[test]
fn a_breakpoint_on_an_exit_call_reports_the_exit() {
    let (mut adapter, _bench) = loaded(|board| board.call(SYS_EXIT, RUN_TIME_ERROR));
    breakpoint(&mut adapter, 0);
    acked(&mut adapter, WorkerCommand::Run);
    let (state, reason, told) = drained(&mut adapter);
    assert_eq!(
        (state, reason),
        (WorkerRunState::Halted, Some(StopReason::SemihostingExit))
    );
    let [exit] = told.exits[..] else {
        panic!("{told:?}");
    };
    assert_eq!((exit.success, exit.reason), (false, Some(RUN_TIME_ERROR)));
    acked(&mut adapter, WorkerCommand::Run);
    let (state, reason, _) = drained(&mut adapter);
    assert_eq!((state, reason), RUNNING);
}

// Breakpoint on the call after a full poll: that same poll reports the stop
#[test]
fn a_breakpoint_on_the_call_after_a_full_poll_is_reported_by_it() {
    let (mut adapter, _bench) = loaded(|board| {
        for _ in 0..=CALLS_PER_POLL {
            board.write0("x");
        }
    });
    breakpoint(&mut adapter, usize::try_from(CALLS_PER_POLL).unwrap());
    acked(&mut adapter, WorkerCommand::Run);
    let (state, reason, report) = status(&mut adapter);
    assert_eq!(
        (state, reason),
        (WorkerRunState::Halted, Some(StopReason::Breakpoint))
    );
    assert_eq!(report.expect("a report").calls, CALLS_PER_POLL);
}

// Failed PC read of the check serves the call: with a breakpoint set, one more
// of the PC reads of a status can fail with no error in its reply
#[test]
fn a_call_is_answered_when_the_pc_read_of_the_check_fails() {
    const MOST_READS: u32 = 16;
    let [without, with] = [false, true].map(|set| {
        let served = |failed: Option<u32>| {
            let (mut adapter, bench) = loaded(|board| board.write0("text"));
            if set {
                breakpoint(&mut adapter, 0);
            }
            acked(&mut adapter, WorkerCommand::Run);
            bench.board().pc_reads = 0;
            bench.board().failed_pc_read = failed;
            let reply = adapter.execute(WorkerCommand::Status);
            let answered = matches!(
                reply,
                WorkerReply::Status { semihosting: Some(report), .. } if report.calls == 1
            );
            let reads = bench.board().pc_reads;
            (answered, reads)
        };
        (1..=MOST_READS)
            .filter(|read| {
                let (answered, reads) = served(Some(*read));
                answered && reads >= *read
            })
            .count()
    });
    assert_eq!(with, without + 1);
}

// PC is read for the check once per call, and only while a breakpoint is set
#[test]
fn calls_cost_no_pc_read_without_a_breakpoint() {
    const CALLS: usize = 3;
    let [never, cleared, set] = [(false, false), (true, false), (true, true)].map(|(set, kept)| {
        let (mut adapter, bench) = loaded(|board| {
            for _ in 0..CALLS {
                board.write0("x");
            }
        });
        // Past the last call, where the core never comes
        if set {
            breakpoint(&mut adapter, CALLS);
        }
        if !kept && set {
            let address = Board::stop_address(CALLS).into();
            acked(&mut adapter, WorkerCommand::BreakpointClear { address });
        }
        acked(&mut adapter, WorkerCommand::Run);
        let before = bench.board().pc_reads;
        let (state, reason, told) = drained(&mut adapter);
        assert_eq!((state, reason), RUNNING);
        assert_eq!(told.calls, 3);
        bench.board().pc_reads - before
    });
    assert_eq!(cleared, never);
    assert_eq!(set, never + 3);
}

// Status answers calls only while the last client command ran the core
#[test]
fn a_call_reached_without_a_client_run_stays_halted() {
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let reset_halt = WorkerCommand::ResetHalt { timeout_ms: 100 };
    let path = image_file(&[0; 0x800]);
    let program = WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: path.to_str().unwrap().into(),
        format: ImageFormat::Raw,
        base_address: Some(FLASH),
        verify: false,
        runs: Vec::new(),
        reset: ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    };
    for (command, served) in [
        (halt, false),
        (WorkerCommand::Step, false),
        (reset_halt, false),
        (erase(true), false),
        (program, true),
        (WorkerCommand::Reset, true),
        (WorkerCommand::Run, true),
    ] {
        let name = format!("{command:?}");
        let (mut adapter, bench) = loaded(|_| {});
        // The command under test follows a run, so it has a flag to clear
        if !served {
            acked(&mut adapter, WorkerCommand::Run);
            bench.board().halted = matches!(command, WorkerCommand::Step);
        }
        if matches!(
            command,
            WorkerCommand::FlashErase { .. } | WorkerCommand::FlashProgram { .. }
        ) {
            let reply = adapter.execute(command);
            assert!(
                matches!(reply, WorkerReply::FlashResult { .. }),
                "{reply:?}"
            );
        } else {
            acked(&mut adapter, command);
        }
        {
            let mut board = bench.board();
            board.write0("text");
            board.go();
        }
        let (state, reason, told) = drained(&mut adapter);
        let expected = if served {
            (WorkerRunState::Running, None)
        } else {
            (WorkerRunState::Halted, Some(StopReason::Breakpoint))
        };
        assert_eq!((state, reason), expected, "{name}");
        assert_eq!(told.calls, u32::from(served), "{name}");
    }
    let _ = std::fs::remove_file(&path);
}

// Client halt reaching the core on a call keeps it halted
// Next run delivers the text once and answers the write
#[test]
fn a_call_held_by_a_client_halt_waits_for_the_run_and_is_told_once() {
    let (mut adapter, bench) = loaded(|board| {
        let err = board.open(":tt", MODE_APPEND);
        board.stop(Stop::User);
        board.write(err, b"held\n");
        board.write(err, b"next\n");
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (_, reason, _) = drained(&mut adapter);
    assert_eq!(reason, Some(StopReason::Breakpoint));
    acked(&mut adapter, WorkerCommand::Run);
    halted_on_a_call(&mut adapter, &bench);
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!(state, WorkerRunState::Running);
    assert_eq!(told.text, [stderr(b"held\nnext\n")]);
    assert_eq!((told.calls, told.unsupported), (2, 0));
    assert_eq!(bench.board().answers[2..], [0, 0]);
}

// Client halt of a core on a call: a breakpoint, no halt request (it
// would hide the call), and no status answers the call
fn halted_on_a_call(adapter: &mut ProbeRsAdapter, bench: &Bench) {
    let asked = bench.board().halt_requests;
    let answered = bench.board().answers.len();
    let reply = adapter.execute(WorkerCommand::Halt { timeout_ms: 100 });
    let WorkerReply::Ack { stop_reason, .. } = reply else {
        panic!("{reply:?}");
    };
    assert_eq!(stop_reason, Some(StopReason::Breakpoint));
    assert_eq!(bench.board().halt_requests, asked);
    for _ in 0..3 {
        let (state, reason, report) = status(adapter);
        assert_eq!(
            (state, reason),
            (WorkerRunState::Halted, Some(StopReason::Breakpoint))
        );
        assert!(report.is_none_or(|report| report.pieces.is_empty() && report.calls == 0));
    }
    assert_eq!(bench.board().answers.len(), answered);
}

// Burst over the call bound reads as running, a halt then holds the
// next call, already decoded, for the run
#[test]
fn a_halt_after_a_poll_stopped_at_its_bound_loses_no_call() {
    let (mut adapter, bench) = loaded(|board| {
        let out = board.open(":tt", MODE_WRITE);
        for letter in b'a'..b'a' + 20 {
            board.write(out, &[letter]);
        }
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (state, reason, report) = status(&mut adapter);
    assert_eq!((state, reason), (WorkerRunState::Running, None));
    let mut told = Told::default();
    told.add(report.expect("a report"));
    assert_eq!(told.calls, CALLS_PER_POLL);
    halted_on_a_call(&mut adapter, &bench);
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, rest) = drained(&mut adapter);
    assert_eq!(state, WorkerRunState::Running);
    assert_eq!(told.text, [stdout(b"abcdefghijklmno")]);
    assert_eq!(rest.text, [stdout(b"pqrst")]);
    assert_eq!((rest.calls, rest.unsupported), (5, 0));
    assert_eq!(bench.board().answers[1..], [0; 20]);
}

// Byte bound stops the loop before the next call
#[test]
fn one_status_stops_serving_once_the_byte_bound_is_read() {
    let line = "y".repeat(BYTES_PER_POLL / 2);
    let (mut adapter, _bench) = loaded(|board| {
        for _ in 0..3 {
            board.write0(&line);
        }
    });
    acked(&mut adapter, WorkerCommand::Run);
    for expected in [2, 1] {
        let (state, _, report) = status(&mut adapter);
        assert_eq!(state, WorkerRunState::Running);
        assert_eq!(report.expect("a report").calls, expected);
    }
}

// Write over the library cap says how much was not written
#[test]
fn a_write_over_the_transfer_cap_answers_the_bytes_not_written() {
    const OVER: u32 = 10;
    let length = usize::try_from(TRANSFER_LEN + OVER).unwrap();
    let (mut adapter, bench) = loaded(|board| {
        let out = board.open(":tt", MODE_WRITE);
        board.write(out, &vec![b'z'; length]);
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (_, _, told) = drained(&mut adapter);
    assert_eq!(
        told.text[0].1.len(),
        length - usize::try_from(OVER).unwrap()
    );
    assert_eq!(bench.board().answers[1], OVER);
}

// Call whose text cannot be read is refused, counted and passed
#[test]
fn a_call_with_unreadable_text_is_refused_and_the_next_one_served() {
    let (mut adapter, bench) = loaded(|board| {
        let out = board.open(":tt", MODE_WRITE);
        let broken = board.text(b"broken");
        board.call_on(SYS_WRITE, out, &[broken, 6]);
        board.fails_at = Some(broken);
        board.write(out, b"after\n");
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!(state, WorkerRunState::Running);
    assert_eq!(told.text, [stdout(b"after\n")]);
    assert_eq!((told.calls, told.unsupported), (3, 1));
    assert_eq!(bench.board().answers[1..], [REFUSED, 0]);
}

// Step over a held call answers it and tells its text, no more
#[test]
fn a_step_delivers_a_held_call_once() {
    let (mut adapter, bench) = loaded(|board| {
        let out = board.open(":tt", MODE_WRITE);
        board.stop(Stop::User);
        board.write(out, b"held\n");
    });
    acked(&mut adapter, WorkerCommand::Run);
    drained(&mut adapter);
    acked(&mut adapter, WorkerCommand::Run);
    acked(&mut adapter, WorkerCommand::Halt { timeout_ms: 100 });
    acked(&mut adapter, WorkerCommand::Step);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!(state, WorkerRunState::Halted);
    assert_eq!(told.text, [stdout(b"held\n")]);
    let board = bench.board();
    assert_eq!(board.registers[0], 0);
    assert_eq!(board.registers[PC], Board::stop_address(2) + THUMB_BYTES);
}

// Exit keeps the core halted with its status, a run goes past it
// Success carries no code, as the engine reports none
#[test]
fn an_exit_halts_with_its_status_until_the_next_run() {
    let failed = |reason, exit_status, subcode| SemihostingExit {
        success: false,
        reason: Some(reason),
        exit_status,
        subcode,
    };
    let success = SemihostingExit {
        success: true,
        reason: None,
        exit_status: None,
        subcode: None,
    };
    let extended = |reason, second| (SYS_EXIT_EXTENDED, vec![reason, second]);
    for ((operation, words), expected) in [
        ((SYS_EXIT, vec![APPLICATION_EXIT]), success),
        (extended(APPLICATION_EXIT, 0), success),
        (
            (SYS_EXIT, vec![RUN_TIME_ERROR]),
            failed(RUN_TIME_ERROR, None, None),
        ),
        (
            extended(APPLICATION_EXIT, 7),
            failed(APPLICATION_EXIT, Some(7), None),
        ),
        (
            extended(RUN_TIME_ERROR, 5),
            failed(RUN_TIME_ERROR, None, Some(5)),
        ),
    ] {
        let (mut adapter, bench) = loaded(|board| {
            board.write0("bye");
            match words[..] {
                [reason] => board.call(operation, reason),
                _ => board.call_with(operation, &words),
            }
            board.write0("again");
        });
        acked(&mut adapter, WorkerCommand::Run);
        let (state, reason, told) = drained(&mut adapter);
        let exit_halt = (WorkerRunState::Halted, Some(StopReason::SemihostingExit));
        assert_eq!((state, reason), exit_halt, "{expected:?}");
        assert_eq!(told.exits, [expected]);
        assert_eq!(told.text, [stdout(b"bye")]);
        assert_eq!(told.unsupported, 0, "{expected:?}");
        // Same halt keeps its reason over a client halt and stays
        let reply = adapter.execute(WorkerCommand::Halt { timeout_ms: 100 });
        assert_eq!(
            reply,
            WorkerReply::Ack {
                stop_reason: Some(StopReason::SemihostingExit),
                watchpoints: Vec::new(),
                semihosting: None,
            }
        );
        let (state, reason, _) = status(&mut adapter);
        assert_eq!((state, reason), exit_halt);
        assert_eq!(bench.board().next, 2);
        acked(&mut adapter, WorkerCommand::Run);
        let (state, _, told) = drained(&mut adapter);
        assert_eq!(state, WorkerRunState::Running);
        assert_eq!(told.text, [stdout(b"again")]);
        assert_eq!(told.exits, [], "{expected:?}");
    }
}

// Client halt on an exit call answers the exit once, the next run goes on
#[test]
fn an_exit_held_by_a_client_halt_is_told_by_the_halt() {
    let (mut adapter, bench) = loaded(|board| {
        board.call(SYS_EXIT, RUN_TIME_ERROR);
        board.write0("on");
    });
    acked(&mut adapter, WorkerCommand::Run);
    let asked = bench.board().halt_requests;
    let (reason, report) = halt_answer(&mut adapter);
    assert_eq!(reason, Some(StopReason::SemihostingExit));
    let exit = report.and_then(|report| report.exit).expect("an exit");
    assert_eq!((exit.success, exit.reason), (false, Some(RUN_TIME_ERROR)));
    assert_eq!(bench.board().halt_requests, asked);
    let again = (Some(StopReason::SemihostingExit), None);
    assert_eq!(halt_answer(&mut adapter), again);
    let (state, reason, report) = status(&mut adapter);
    assert_eq!((state, reason), (WorkerRunState::Halted, again.0));
    assert!(report.is_none_or(|report| report.exit.is_none()));
    acked(&mut adapter, WorkerCommand::Run);
    let (state, reason, told) = drained(&mut adapter);
    assert_eq!((state, reason), (WorkerRunState::Running, None));
    assert_eq!(told.exits, []);
    assert_eq!(told.text, [stdout(b"on")]);
}

// Core ran when the halt read it and got to its exit before the request
#[test]
fn an_exit_reached_while_a_halt_is_asked_is_told_by_the_halt() {
    let (mut adapter, bench) = attached(true, true);
    let asked = {
        let mut board = bench.board();
        board.call(SYS_EXIT, RUN_TIME_ERROR);
        board.stops_before_halt = true;
        board.halt_requests
    };
    let (reason, report) = halt_answer(&mut adapter);
    assert_eq!(bench.board().halt_requests, asked + 1);
    assert_eq!(reason, Some(StopReason::SemihostingExit));
    let exit = report.and_then(|report| report.exit).expect("an exit");
    assert_eq!((exit.success, exit.reason), (false, Some(RUN_TIME_ERROR)));
    let (state, reason, report) = status(&mut adapter);
    assert_eq!(
        (state, reason),
        (WorkerRunState::Halted, Some(StopReason::SemihostingExit))
    );
    assert!(report.is_none_or(|report| report.exit.is_none()));
}

// A write call reached that way is a breakpoint halt, the next run
// prints its text once
#[test]
fn a_write_reached_while_a_halt_is_asked_is_printed_by_the_next_run() {
    let (mut adapter, bench) = attached(true, true);
    {
        let mut board = bench.board();
        board.write0("late");
        board.stops_before_halt = true;
    }
    let (reason, report) = halt_answer(&mut adapter);
    assert_eq!(reason, Some(StopReason::Breakpoint));
    assert!(report.is_none(), "{report:?}");
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!(state, WorkerRunState::Running);
    assert_eq!(told.text, [stdout(b"late")]);
}

// Reset button on a told exit, then a halt before any status: the new
// run stands on its text, so neither halt nor status names the exit
#[test]
fn a_halt_after_a_reset_button_names_no_old_exit() {
    let (mut adapter, bench) = loaded(|board| {
        board.write0("boot");
        board.call(SYS_EXIT, RUN_TIME_ERROR);
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (_, reason, _) = drained(&mut adapter);
    assert_eq!(reason, Some(StopReason::SemihostingExit));
    bench.board().reset();
    let (reason, report) = halt_answer(&mut adapter);
    assert_eq!(reason, Some(StopReason::Breakpoint));
    assert!(report.is_none(), "{report:?}");
    let WorkerReply::Status {
        reset_seen,
        stop_reason,
        semihosting,
        ..
    } = adapter.execute(WorkerCommand::Status)
    else {
        panic!("no status");
    };
    assert!(reset_seen);
    assert_eq!(stop_reason, Some(StopReason::Breakpoint));
    assert!(semihosting.is_none_or(|report| report.exit.is_none()));
}

fn halt_answer(adapter: &mut ProbeRsAdapter) -> (Option<StopReason>, Option<SemihostingReport>) {
    match adapter.execute(WorkerCommand::Halt { timeout_ms: 100 }) {
        WorkerReply::Ack {
            stop_reason,
            semihosting,
            ..
        } => (stop_reason, semihosting),
        other => panic!("no ack: {other:?}"),
    }
}

// Client wrote the pc before its halt: the exit call may not run any more
#[test]
fn a_halt_after_a_moved_pc_tells_no_exit() {
    let (mut adapter, _bench) = loaded(|board| board.call(SYS_EXIT, RUN_TIME_ERROR));
    acked(&mut adapter, WorkerCommand::Run);
    written(&mut adapter, "PC", Board::stop_address(0) + THUMB_BYTES);
    assert_eq!(
        halt_answer(&mut adapter),
        (Some(StopReason::Breakpoint), None)
    );
}

// Step off an exit reports the step, not the exit
#[test]
fn a_step_off_an_exit_is_not_an_exit_halt() {
    let (mut adapter, _bench) = loaded(|board| board.call(SYS_EXIT, APPLICATION_EXIT));
    acked(&mut adapter, WorkerCommand::Run);
    let (_, reason, _) = drained(&mut adapter);
    assert_eq!(reason, Some(StopReason::SemihostingExit));
    acked(&mut adapter, WorkerCommand::Step);
    let (state, reason, report) = status(&mut adapter);
    assert_eq!(state, WorkerRunState::Halted);
    assert_ne!(reason, Some(StopReason::SemihostingExit));
    assert!(report.is_none_or(|report| report.exit.is_none()));
}

// Reset button after an exit: the first call of the new run halts as a
// breakpoint with no exit told, the next run serves it and the calls after it
#[test]
fn a_reset_button_after_an_exit_is_not_a_second_exit() {
    let (mut adapter, bench) = loaded(|board| {
        board.write0("one");
        board.write0("two");
        board.call(SYS_EXIT, APPLICATION_EXIT);
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (_, reason, told) = drained(&mut adapter);
    assert_eq!(reason, Some(StopReason::SemihostingExit));
    assert_eq!(told.exits.len(), 1);
    bench.board().reset();
    for _ in 0..3 {
        let (state, reason, told) = drained(&mut adapter);
        assert_eq!(
            (state, reason),
            (WorkerRunState::Halted, Some(StopReason::Breakpoint))
        );
        assert_eq!((told.calls, told.exits.len()), (0, 0));
    }
    acked(&mut adapter, WorkerCommand::Run);
    let (_, reason, told) = drained(&mut adapter);
    assert_eq!(reason, Some(StopReason::SemihostingExit));
    assert_eq!(told.text, [stdout(b"onetwo")]);
    assert_eq!(told.exits.len(), 1);
}

// Reset button while the program runs: its new run is served
#[test]
fn a_reset_button_in_a_run_serves_the_calls_of_the_new_run() {
    let (mut adapter, bench) = loaded(|board| board.write0("boot"));
    acked(&mut adapter, WorkerCommand::Run);
    for _ in 0..2 {
        let (state, _, told) = drained(&mut adapter);
        assert_eq!(state, WorkerRunState::Running);
        assert_eq!(told.text, [stdout(b"boot")]);
        bench.board().reset();
    }
}

// Status that fails after it served a call keeps the text for the next
#[test]
fn text_served_by_a_status_that_fails_is_told_by_the_next() {
    let (mut adapter, bench) = loaded(|board| board.write0("kept"));
    acked(&mut adapter, WorkerCommand::Run);
    let (_, _, told) = drained(&mut adapter);
    assert_eq!(told.text, [stdout(b"kept")]);
    {
        let mut board = bench.board();
        board.reset();
        board.fails_at = Some(DEMCR);
    }
    let reply = adapter.execute(WorkerCommand::Status);
    assert!(matches!(reply, WorkerReply::Error { .. }), "{reply:?}");
    bench.board().fails_at = None;
    let (_, _, told) = drained(&mut adapter);
    assert_eq!(told.text, [stdout(b"kept")]);
}

// Core running at attach is served with no run, a halted one is not
#[test]
fn a_core_running_at_attach_is_served_and_a_halted_one_waits_for_a_run() {
    for running in [true, false] {
        let (mut adapter, bench) = attached(true, running);
        {
            let mut board = bench.board();
            board.write0("text");
            board.go();
        }
        if !running {
            let (state, _, report) = status(&mut adapter);
            assert_eq!(state, WorkerRunState::Halted);
            assert!(report.is_none_or(|report| report.calls == 0));
            acked(&mut adapter, WorkerCommand::Run);
        }
        let (state, _, told) = drained(&mut adapter);
        assert_eq!(state, WorkerRunState::Running, "{running}");
        assert_eq!(told.text, [stdout(b"text")], "{running}");
    }
}

// Run and step on a running core answer as without the option
#[test]
fn a_run_or_step_of_a_running_core_answers_as_without_the_option() {
    for command in [WorkerCommand::Run, WorkerCommand::Step] {
        let [with, without] = [true, false].map(|option| {
            let (mut adapter, _bench) = attached(option, true);
            adapter.execute(command.clone())
        });
        assert_eq!(with, without, "{command:?}");
    }
}

fn written(adapter: &mut ProbeRsAdapter, name: &str, value: u32) {
    let command = WorkerCommand::WriteRegister {
        name: name.to_owned(),
        value: value.into(),
    };
    acked(adapter, command);
}

// Firmware halted by the client on a write of "held", after a user stop
fn held_on_a_write(rest: impl FnOnce(&mut Board, usize)) -> (ProbeRsAdapter, Bench) {
    let (mut adapter, bench) = loaded(|board| {
        let out = board.open(":tt", MODE_WRITE);
        board.stop(Stop::User);
        board.write(out, b"held\n");
        rest(board, out);
    });
    acked(&mut adapter, WorkerCommand::Run);
    drained(&mut adapter);
    acked(&mut adapter, WorkerCommand::Run);
    halted_on_a_call(&mut adapter, &bench);
    (adapter, bench)
}

// Call of the old pc is not answered at the new one, r0 stays the
// client's (a call f(x) of GDB), any other register keeps the call
#[test]
fn a_held_call_is_dropped_once_the_client_moves_the_pc() {
    const ARGUMENT: u32 = 0x1234;
    let away = Board::stop_address(2) + THUMB_BYTES;
    for (name, value, kept) in [
        ("PC", away, false),
        ("pc", away, false),
        ("R15", away, false),
        ("R4", ARGUMENT, true),
    ] {
        let (mut adapter, bench) = held_on_a_write(|_, _| {});
        written(&mut adapter, "R0", ARGUMENT);
        written(&mut adapter, name, value);
        acked(&mut adapter, WorkerCommand::Run);
        let (state, _, told) = drained(&mut adapter);
        assert_eq!(state, WorkerRunState::Running, "{name}");
        let (text, r0) = if kept {
            (vec![stdout(b"held\n")], 0)
        } else {
            (vec![], ARGUMENT)
        };
        assert_eq!(told.text, text, "{name}");
        assert_eq!(told.calls, u32::from(kept), "{name}");
        assert_eq!(bench.board().answers[2], r0, "{name}");
    }
}

// Moved pc drops one call only, the next held one is told by its run
#[test]
fn a_call_held_after_a_moved_pc_is_told_again() {
    let (mut adapter, bench) = held_on_a_write(|board, out| {
        board.stop(Stop::User);
        board.write(out, b"later\n");
    });
    written(&mut adapter, "PC", Board::stop_address(2) + THUMB_BYTES);
    acked(&mut adapter, WorkerCommand::Step);
    acked(&mut adapter, WorkerCommand::Run);
    let (state, reason, told) = drained(&mut adapter);
    assert_eq!(
        (state, reason),
        (WorkerRunState::Halted, Some(StopReason::Breakpoint))
    );
    assert!(told.text.is_empty(), "{told:?}");
    acked(&mut adapter, WorkerCommand::Run);
    halted_on_a_call(&mut adapter, &bench);
    acked(&mut adapter, WorkerCommand::Run);
    let (_, _, told) = drained(&mut adapter);
    assert_eq!(told.text, [stdout(b"later\n")]);
}

// Poll stopped at its bound leaves a call waiting, a moved pc drops it
#[test]
fn a_call_waiting_past_the_poll_bound_is_dropped_by_a_moved_pc() {
    let (mut adapter, bench) = loaded(|board| {
        for _ in 0..=CALLS_PER_POLL {
            board.write0("x");
        }
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, report) = status(&mut adapter);
    assert_eq!(state, WorkerRunState::Running);
    assert_eq!(report.expect("a report").calls, CALLS_PER_POLL);
    let last = usize::try_from(CALLS_PER_POLL).unwrap();
    written(&mut adapter, "PC", Board::stop_address(last) + THUMB_BYTES);
    let (_, _, told) = drained(&mut adapter);
    assert_eq!(told.calls, 0);
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!((state, told.calls), (WorkerRunState::Running, 0));
    assert_eq!(bench.board().answers.len(), last + 1);
}

// Reset after a moved pc starts a run whose calls are served
#[test]
fn a_reset_after_a_moved_pc_serves_the_new_run() {
    let (mut adapter, _bench) = held_on_a_write(|_, _| {});
    written(&mut adapter, "PC", Board::stop_address(2) + THUMB_BYTES);
    acked(&mut adapter, WorkerCommand::Reset);
    let (_, reason, told) = drained(&mut adapter);
    assert_eq!(reason, Some(StopReason::Breakpoint));
    assert_eq!((told.calls, told.unsupported), (1, 0));
}

// Start of the bench's flash, its unwritten bytes read as zero
const FLASH: u64 = 0x0800_0000;

// Verify of these image bytes at base
fn verify_at(
    adapter: &mut ProbeRsAdapter,
    running: &Running<'_>,
    (bytes, format): (&[u8], ImageFormat),
    base: Option<u64>,
) -> WorkerReply {
    let image = crate::test_support::temp_path("opi-verify-bench");
    std::fs::write(&image, bytes).unwrap();
    let command = WorkerCommand::FlashVerify {
        image_path: image.to_str().unwrap().into(),
        format,
        base_address: base,
        skip_sections: Vec::new(),
    };
    let reply = adapter.execute_running(command, running);
    let _ = std::fs::remove_file(&image);
    reply
}

// Read-back verify of four erased-as-zero bytes at the bench's flash
fn verified_on_the_bench(adapter: &mut ProbeRsAdapter) -> Vec<String> {
    let image = (&[0; 4][..], ImageFormat::Raw);
    match verify_at(adapter, &Running::unwatched(), image, Some(FLASH)) {
        WorkerReply::FlashResult {
            outcome: opi_protocol::FlashOutcome::Verified,
            warnings,
            ..
        } => warnings,
        other => panic!("not verified: {other:?}"),
    }
}

// A reset the core saw before a read-back verify is reported by the next
// status, though the verify read the core state around it
#[test]
fn a_reset_seen_before_a_read_back_verify_is_reported_by_the_next_status() {
    let (mut adapter, bench) = attached(false, true);
    bench.board().was_reset = true;
    let warnings = verified_on_the_bench(&mut adapter);
    assert!(warnings.is_empty(), "{warnings:?}");
    match adapter.execute(WorkerCommand::Status) {
        WorkerReply::Status { reset_seen, .. } => assert!(reset_seen),
        other => panic!("no status: {other:?}"),
    }
}

// Verifies that leave the target as it was
#[derive(Debug, Clone, Copy)]
enum Untouched {
    OnlyRead,
    Refused,
    NotLoaded,
    Cancelled,
}

impl Untouched {
    const ALL: [Self; 4] = [
        Self::OnlyRead,
        Self::Refused,
        Self::NotLoaded,
        Self::Cancelled,
    ];

    fn run(self, adapter: &mut ProbeRsAdapter) {
        const RAM: u64 = 0x2000_0000;
        let image = (&[0; 4][..], ImageFormat::Raw);
        match self {
            Self::OnlyRead => {
                let warnings = verified_on_the_bench(adapter);
                assert!(warnings.is_empty(), "{warnings:?}");
            }
            Self::Refused => {
                let reply = verify_at(adapter, &Running::unwatched(), image, Some(RAM));
                assert!(matches!(reply, WorkerReply::Error { .. }), "{reply:?}");
            }
            Self::NotLoaded => {
                let no_elf = (&[0; 4][..], ImageFormat::Elf);
                let reply = verify_at(adapter, &Running::unwatched(), no_elf, None);
                assert!(matches!(reply, WorkerReply::Error { .. }), "{reply:?}");
            }
            Self::Cancelled => {
                let reply = Running::cancelled_flash(1, std::io::sink(), |running| {
                    verify_at(adapter, running, image, Some(FLASH))
                });
                assert!(matches!(reply, WorkerReply::Cancelled { .. }), "{reply:?}");
            }
        }
    }
}

// Control block with one up channel that holds these bytes
fn rtt_block(board: &mut Board, bytes: &[u8]) -> u64 {
    const RTT_BLOCK: u32 = 0x2000_2000;
    const RING_BYTES: u32 = 64;
    let ring = RTT_BLOCK + 0x100;
    let written = u32::try_from(bytes.len()).unwrap();
    board.poke(RTT_BLOCK, &probe_rs::rtt::Rtt::RTT_ID);
    // One up and no down channel, then name, ring, size, write, read, flags
    let header = [1, 0, 0, ring, RING_BYTES, written, 0, 0];
    board.poke_words(RTT_BLOCK + 16, &header);
    board.poke(ring, bytes);
    RTT_BLOCK.into()
}

// A verify that only read, was refused or was cancelled keeps the RTT
// handle, the reset seen before it and the run whose calls are served
#[test]
fn a_verify_that_left_the_target_alone_keeps_rtt_the_console_and_the_reset_seen() {
    for case in Untouched::ALL {
        let (mut adapter, bench) = loaded(|board| board.write0("text"));
        let address = rtt_block(&mut bench.board(), b"rtt");
        acked(&mut adapter, WorkerCommand::Run);
        let (state, _, told) = drained(&mut adapter);
        assert_eq!((state, told.calls), (WorkerRunState::Running, 1));
        let scan = RttScan::Exact { address };
        let attach = adapter.execute(WorkerCommand::RttAttach { scan });
        assert!(
            matches!(attach, WorkerReply::RttAttached { .. }),
            "{attach:?}"
        );
        adapter.reset_latch.note(S_RESET_ST);

        case.run(&mut adapter);

        let read = adapter.execute(WorkerCommand::RttPoll {
            channel: 0,
            max_bytes: RttReadBytes::new(16).unwrap(),
        });
        match read {
            WorkerReply::RttData { data, .. } => assert_eq!(data, b"rtt", "{case:?}"),
            other => panic!("{case:?}: {other:?}"),
        }
        assert!(adapter.reset_latch.is_set(), "{case:?}");
        bench.board().round();
        let (state, _, told) = drained(&mut adapter);
        assert_eq!(state, WorkerRunState::Running, "{case:?}");
        assert_eq!(told.text, [stdout(b"text")], "{case:?}");
    }
}

// A core halted on its program's exit is still told as that after a
// verify that only read, was refused or was cancelled
#[test]
fn a_verify_that_left_the_target_alone_keeps_the_exit_told() {
    for case in Untouched::ALL {
        let (mut adapter, _bench) = loaded(|board| board.call(SYS_EXIT, APPLICATION_EXIT));
        acked(&mut adapter, WorkerCommand::Run);
        let exited = (WorkerRunState::Halted, Some(StopReason::SemihostingExit));
        let (state, reason, _) = status(&mut adapter);
        assert_eq!((state, reason), exited);
        case.run(&mut adapter);
        let (state, reason, _) = status(&mut adapter);
        assert_eq!((state, reason), exited, "{case:?}");
    }
}

// Board with this firmware on a chip that flashes with its own sequence,
// so each verify runs that sequence
fn loaded_with_own_flash(firmware: impl FnOnce(&mut Board)) -> (ProbeRsAdapter, Bench) {
    let mut target = built_in("STM32F072RB");
    target.debug_sequence = DebugSequence::Arm(Arc::new(HostFlash { chip_erase: false }));
    let (adapter, bench) = attached_as(target, true, false);
    firmware(&mut bench.board());
    (adapter, bench)
}

// Verify of the bench's flash that ran the chip's flash sequence
fn verified_by_the_sequence(adapter: &mut ProbeRsAdapter) {
    let image = (&[0; 4][..], ImageFormat::Raw);
    let reply = verify_at(adapter, &Running::unwatched(), image, Some(FLASH));
    let effect = Some(opi_protocol::VerifyEffect::HostSequence);
    assert_eq!(reply.verify_effect(), effect, "{reply:?}");
}

// A verify that ran code on the target ends the RTT handle and the run
// whose calls are served, and forgets the reset seen before it
#[test]
fn a_verify_that_ran_code_ends_rtt_the_console_run_and_the_reset_seen() {
    let (mut adapter, bench) = loaded_with_own_flash(|board| board.write0("text"));
    let address = rtt_block(&mut bench.board(), b"rtt");
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!((state, told.calls), (WorkerRunState::Running, 1));
    let scan = RttScan::Exact { address };
    let attach = adapter.execute(WorkerCommand::RttAttach { scan });
    assert!(
        matches!(attach, WorkerReply::RttAttached { .. }),
        "{attach:?}"
    );
    adapter.reset_latch.note(S_RESET_ST);

    verified_by_the_sequence(&mut adapter);

    assert!(!adapter.reset_latch.is_set());
    let read = adapter.execute(WorkerCommand::RttPoll {
        channel: 0,
        max_bytes: RttReadBytes::new(16).unwrap(),
    });
    assert!(matches!(read, WorkerReply::Error { .. }), "{read:?}");
    bench.board().round();
    let (_, _, told) = drained(&mut adapter);
    assert_eq!(told.calls, 0, "{told:?}");
}

// A core halted on its program's exit is no longer told as that after a
// verify that ran code
#[test]
fn a_verify_that_ran_code_ends_the_exit_told() {
    let (mut adapter, _bench) =
        loaded_with_own_flash(|board| board.call(SYS_EXIT, APPLICATION_EXIT));
    acked(&mut adapter, WorkerCommand::Run);
    let (_, reason, _) = status(&mut adapter);
    assert_eq!(reason, Some(StopReason::SemihostingExit));
    verified_by_the_sequence(&mut adapter);
    let (_, reason, _) = status(&mut adapter);
    assert_ne!(reason, Some(StopReason::SemihostingExit));
}

// PC written, then a verify by the flash algorithm: a reset from outside
// that brings the core onto a call is new, so the next run answers the call
#[test]
fn a_verify_that_ran_code_ends_the_mark_of_a_written_pc() {
    let mut target = built_in("STM32F072RB");
    for algorithm in &mut target.flash_algorithms {
        algorithm.pc_verify = Some(0x20);
    }
    let (mut adapter, bench) = attached_as(target, true, false);
    bench.board().write0("text");
    written(&mut adapter, "PC", RESET_PC);
    let image = (&[0; 4][..], ImageFormat::Raw);
    let reply = verify_at(&mut adapter, &Running::unwatched(), image, Some(FLASH));
    let effect = Some(opi_protocol::VerifyEffect::Algorithm);
    assert_eq!(reply.verify_effect(), effect, "{reply:?}");

    bench.board().reset();
    stopped_unanswered(&mut adapter, &bench, 0);
    acked(&mut adapter, WorkerCommand::Run);
    answered_once(&mut adapter, RUNNING);
}

// An image that holds no bytes is refused, as nothing would be compared
#[test]
fn a_verify_of_an_image_without_bytes_is_refused() {
    use opi_protocol::{TargetStateKnowledge, VerifyEffect, WorkerErrorCode};
    const END_RECORD: &[u8] = b":00000001FF\n";
    for (image, base) in [
        ((&[][..], ImageFormat::Raw), Some(FLASH)),
        ((END_RECORD, ImageFormat::Hex), None),
    ] {
        let (mut adapter, _bench) = attached(false, true);
        let reply = verify_at(&mut adapter, &Running::unwatched(), image, base);
        assert_eq!(reply.verify_effect(), Some(VerifyEffect::None), "{reply:?}");
        match reply {
            WorkerReply::Error {
                code,
                target_state_uncertain,
                ..
            } => {
                assert_eq!(code, WorkerErrorCode::InvalidImageEncoding);
                assert_eq!(target_state_uncertain, TargetStateKnowledge::Known);
            }
            other => panic!("not refused: {other:?}"),
        }
    }
}

// Bytes of a character can come one per call, so none is decoded here
#[test]
fn console_bytes_that_are_not_utf8_are_passed_on_as_they_are() {
    let (mut adapter, _bench) = loaded(|board| {
        for byte in [b"\xc2", b"\xb0"] {
            let letter = board.text(byte);
            board.call(SYS_WRITEC, letter);
        }
        let text = board.text(b"a\xffb");
        board.call(SYS_WRITE0, text);
    });
    acked(&mut adapter, WorkerCommand::Run);
    let (_, _, told) = drained(&mut adapter);
    assert_eq!(told.text, [stdout(b"\xc2\xb0a\xffb")]);
}

fn erase(authorize_destructive: bool) -> WorkerCommand {
    WorkerCommand::FlashErase {
        region: FlashRegion::Main,
        authorize_destructive,
        range: None,
        erase_all: false,
    }
}

// Flash command cancelled before it writes anything
fn cancelled(adapter: &mut ProbeRsAdapter, command: WorkerCommand) -> WorkerReply {
    Running::cancelled_flash(1, std::io::sink(), |running| {
        adapter.execute_running(command, running)
    })
}

// Program with a run reset that never started: a held call stays
// unanswered, an exit keeps its reason and is not told again
#[test]
fn a_program_that_never_started_leaves_a_halted_core_on_its_call() {
    const FLASH: u64 = 0x0800_0000;
    const RAM: u64 = 0x2000_0000;
    type Flash = fn(&mut ProbeRsAdapter) -> WorkerReply;
    let refused_image: Flash = |adapter| flash(adapter, b"no elf", ImageFormat::Elf, None);
    let outside: Flash = |adapter| flash(adapter, &[0; 8], ImageFormat::Raw, Some(RAM));
    let stopped: Flash = |adapter| {
        let path = image_file(&[0; 8]);
        let command = WorkerCommand::FlashProgram {
            chip_erase: false,
            image_path: path.to_str().unwrap().into(),
            format: ImageFormat::Raw,
            base_address: Some(FLASH),
            verify: false,
            runs: Vec::new(),
            reset: ResetAfterProgram::Run,
            skip_erase: false,
            restore_unwritten: false,
            preverify: false,
            disable_double_buffering: false,
            skip_sections: Vec::new(),
        };
        let reply = cancelled(adapter, command);
        let _ = std::fs::remove_file(&path);
        reply
    };
    for (name, program) in [
        ("image", refused_image),
        ("outside", outside),
        ("cancelled", stopped),
    ] {
        for exits in [false, true] {
            let row = format!("{name} {exits}");
            let (mut adapter, bench) = loaded(|board| {
                if exits {
                    board.call(SYS_EXIT, RUN_TIME_ERROR);
                } else {
                    board.write0("held");
                }
            });
            acked(&mut adapter, WorkerCommand::Run);
            let reason = if exits {
                drained(&mut adapter);
                StopReason::SemihostingExit
            } else {
                halted_on_a_call(&mut adapter, &bench);
                StopReason::Breakpoint
            };
            let reply = program(&mut adapter);
            let cancel = matches!(reply, WorkerReply::Cancelled { .. });
            assert_eq!(cancel, name == "cancelled", "{row} {reply:?}");
            assert!(
                cancel || matches!(reply, WorkerReply::Error { .. }),
                "{row}"
            );
            let (state, shown, told) = drained(&mut adapter);
            assert_eq!(
                (state, shown),
                (WorkerRunState::Halted, Some(reason)),
                "{row}"
            );
            assert_eq!((told.calls, told.exits.len()), (0, 0), "{row}");
            assert_eq!(bench.board().answers, Vec::<u32>::new(), "{row}");
        }
    }
}

// Reset button pressed on an exit, then a flash that never started: the
// next status still tells the reset
#[test]
fn a_flash_that_never_started_keeps_the_reset_seen_before_it() {
    const RAM: u64 = 0x2000_0000;
    for started in ["program refused", "erase refused", "erase cancelled"] {
        let (mut adapter, _bench) = loaded(|board| board.call(SYS_EXIT, APPLICATION_EXIT));
        acked(&mut adapter, WorkerCommand::Run);
        drained(&mut adapter);
        adapter.reset_latch.note(S_RESET_ST);
        let reply = match started {
            "program refused" => flash(&mut adapter, &[0; 8], ImageFormat::Raw, Some(RAM)),
            "erase refused" => adapter.execute(erase(false)),
            _ => cancelled(&mut adapter, erase(true)),
        };
        assert!(
            matches!(
                reply,
                WorkerReply::Error { .. } | WorkerReply::Cancelled { .. }
            ),
            "{started}: {reply:?}"
        );
        match adapter.execute(WorkerCommand::Status) {
            WorkerReply::Status { reset_seen, .. } => assert!(reset_seen, "{started}"),
            other => panic!("no status: {other:?}"),
        }
    }
}

// Erase that never started leaves a running core served
#[test]
fn an_erase_that_never_started_leaves_a_running_core_served() {
    let range = WorkerCommand::FlashEraseRange {
        address: 0x0800_0000,
        length: 0x800,
    };
    for (command, stopped) in [(erase(false), false), (erase(true), true), (range, true)] {
        let row = format!("{command:?}");
        let (mut adapter, bench) = loaded(|_| {});
        acked(&mut adapter, WorkerCommand::Run);
        let reply = if stopped {
            cancelled(&mut adapter, command)
        } else {
            adapter.execute(command)
        };
        assert_eq!(
            matches!(reply, WorkerReply::Cancelled { .. }),
            stopped,
            "{row} {reply:?}"
        );
        {
            let mut board = bench.board();
            board.write0("text");
            board.go();
        }
        let (state, _, told) = drained(&mut adapter);
        assert_eq!(state, WorkerRunState::Running, "{row}");
        assert_eq!(told.text, [stdout(b"text")], "{row}");
    }
}

// Core left on an exit the lost worker told: the next run stops on it
// once more, the run after that goes on
#[test]
fn the_run_after_a_rebuild_on_an_exit_stops_on_it_once_more() {
    let (mut lost, bench) = loaded(|board| board.call(SYS_EXIT, RUN_TIME_ERROR));
    acked(&mut lost, WorkerCommand::Run);
    drained(&mut lost);
    let mut adapter = rebuilt(lost, &bench, false);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!((state, told.exits.len()), (WorkerRunState::Halted, 0));
    acked(&mut adapter, WorkerCommand::Run);
    let (_, reason, told) = drained(&mut adapter);
    assert_eq!(reason, Some(StopReason::SemihostingExit));
    assert_eq!(told.exits.len(), 1);
    acked(&mut adapter, WorkerCommand::Run);
    let (state, _, told) = drained(&mut adapter);
    assert_eq!((state, told.exits.len()), (WorkerRunState::Running, 0));
}

// Call the lost worker left is answered once, whether or not that worker
// had read the halt (a read clears its cause)
#[test]
fn a_rebuild_answers_the_call_a_running_client_was_on() {
    for cause in [DFSR_BKPT, 0] {
        let (mut lost, bench) = loaded(|board| {
            board.write0("one");
            board.write0("two");
        });
        acked(&mut lost, WorkerCommand::Run);
        bench.board().dfsr = cause;
        let mut adapter = rebuilt(lost, &bench, true);
        let (state, reason, told) = drained(&mut adapter);
        assert_eq!((state, reason), (WorkerRunState::Running, None), "{cause}");
        assert_eq!(told.text, [stdout(b"onetwo")], "{cause}");
        assert_eq!((told.calls, told.unsupported), (2, 0), "{cause}");
        assert_eq!(bench.board().answers, [SYS_WRITE0; 2], "{cause}");
    }
}

// Any other halt found by a rebuild stays and is told: a stop the client
// does not know, an instruction that cannot be read, a client that halted
#[test]
fn a_rebuild_runs_and_writes_nothing_on_any_other_halt() {
    let call = Stop::Call {
        operation: SYS_EXIT,
        parameter: APPLICATION_EXIT,
        opened_by: None,
    };
    for (name, stop, readable, client_running, cause, expected) in [
        (
            "breakpoint",
            Stop::User,
            true,
            true,
            DFSR_BKPT,
            StopReason::Breakpoint,
        ),
        (
            "watchpoint",
            Stop::User,
            true,
            true,
            DFSR_DWTTRAP,
            StopReason::Watchpoint,
        ),
        ("no cause", Stop::User, true, true, 0, StopReason::Unknown),
        ("unreadable", call, false, true, 0, StopReason::Unknown),
        ("halted client", call, true, false, 0, StopReason::Unknown),
        (
            "halted, not read",
            call,
            true,
            false,
            DFSR_BKPT,
            StopReason::Breakpoint,
        ),
    ] {
        let (mut lost, bench) = loaded(|board| board.stop(stop));
        acked(&mut lost, WorkerCommand::Run);
        let before = {
            let mut board = bench.board();
            board.dfsr = cause;
            board.registers
        };
        let mut adapter = rebuilt(lost, &bench, client_running);
        let counts = {
            let mut board = bench.board();
            board.fails_at = (!readable).then(|| Board::stop_address(0));
            (board.releases, board.register_writes)
        };
        for _ in 0..2 {
            let (state, reason, report) = status(&mut adapter);
            assert_eq!(
                (state, reason),
                (WorkerRunState::Halted, Some(expected)),
                "{name}"
            );
            assert_eq!(report, None, "{name}");
        }
        let board = bench.board();
        assert_eq!((board.releases, board.register_writes), counts, "{name}");
        assert_eq!(board.registers, before, "{name}");
    }
}

// Console opened before the loss is served only when the client ran the core
#[test]
fn a_rebuild_serves_the_open_console_of_a_running_client_only() {
    for (client_running, halted, served) in [
        (true, true, true),
        (true, false, true),
        (false, false, false),
        (false, true, false),
    ] {
        let row = format!("{client_running} {halted}");
        let mut opens = Vec::new();
        let (mut lost, bench) = loaded(|board| {
            opens.push(board.open(":tt", MODE_WRITE));
            opens.push(board.open(":tt", MODE_APPEND));
        });
        acked(&mut lost, WorkerCommand::Run);
        drained(&mut lost);
        let writes = || {
            let mut board = bench.board();
            board.write(opens[0], b"out\n");
            board.write(opens[1], b"err\n");
            board.go();
            board.dfsr = 0;
        };
        if halted {
            writes();
        }
        let mut adapter = rebuilt(lost, &bench, client_running);
        if !halted {
            let (state, _, _) = status(&mut adapter);
            assert_eq!(state, WorkerRunState::Running, "{row}");
            writes();
            bench.board().dfsr = DFSR_BKPT;
        } else if !client_running {
            let (state, _, report) = status(&mut adapter);
            assert_eq!((state, report), (WorkerRunState::Halted, None), "{row}");
            acked(&mut adapter, WorkerCommand::Run);
        }
        let (state, _, told) = drained(&mut adapter);
        assert_eq!(state, WorkerRunState::Running, "{row}");
        let text = if served {
            vec![stdout(b"out\n"), stderr(b"err\n")]
        } else {
            vec![]
        };
        assert_eq!(told.text, text, "{row}");
        assert_eq!(told.unsupported, if served { 0 } else { 2 }, "{row}");
    }
}
