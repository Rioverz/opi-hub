use std::fmt;
use std::time::{Duration, Instant};

use crate::{FlashStage, ProbeProtocol, RttScan, WorkerCommand};

// IPC and scheduling margin over command probe timeout (not measured)
const PROBE_TIMEOUT_MARGIN: Duration = Duration::from_millis(250);

// probe-rs USB timeouts per driver (the worker build checks them)
pub const CMSIS_DAP_USB_TIMEOUT_MS: u64 = 1000;
pub const STLINK_USB_TIMEOUT_MS: u64 = 1000;
pub const JLINK_USB_TIMEOUT_MS: u64 = 500;
// ST-LINK WAIT retry of probe-rs (attempts and first back-off)
pub const STLINK_WAIT_ATTEMPTS: u32 = 13;
pub const STLINK_WAIT_BACKOFF_US: u64 = 100;

// Longest halt or reset halt deadline, any request or class, unmeasured
pub(crate) const HALT_ENVELOPE: Duration = Duration::from_secs(5);

// Margin over the flash step of a target (probe-rs fails the step first)
const FLASH_STEP_MARGIN: Duration = Duration::from_secs(2);

/// Probe halt wait in ms when a client names none (and a GDB load's halt)
pub const DEFAULT_HALT_TIMEOUT_MS: u64 = 1000;

/// Fixed probe-rs verify or read step (with `pc_verify` or `pc_read`)
pub const FLASH_FIXED_STEP: Duration = Duration::from_secs(30);

/// Fixed probe-rs blank check step (with `pc_blank_check`)
pub const FLASH_BLANK_CHECK_STEP: Duration = Duration::from_secs(10);

/// Cost of one byte in kHz ms, 2x largest measured cost, rounded up
///
/// Wire takes 12.25 a byte, a 49-cycle JTAG AP word on a two-TAP chain
/// Measured on a Pi Debug Probe with 16 KiB writes over the clock range
/// The rest is the probe USB and firmware cost
pub(crate) const TRANSFER_COST_KHZ_MS_PER_BYTE: u64 = 29;
/// Bytes one RTT scan step reads at most
///
/// One step is one worker read inside the memory class deadline
/// A found block does not end its region (a second is ambiguous)
pub const RTT_SCAN_STEP_BYTES: u64 = 64 * 1024;
/// RTT ID (16 bytes) less one, read past a step while its region goes on
pub const RTT_ID_TAIL: u64 = 15;
/// Largest memory-class exchange sent (one scan step plus the ID tail)
pub(crate) const MEMORY_EXCHANGE_BYTES: u64 = RTT_SCAN_STEP_BYTES + RTT_ID_TAIL;

/// Wait for `bytes` at `speed_khz`, at least `floor`
///
/// Transfer time is bytes x cost / kHz in ms
/// None or 0 kHz is no clock (the floor)
pub(crate) fn transfer_wait(floor: Duration, bytes: u64, speed_khz: Option<u32>) -> Duration {
    match speed_khz {
        Some(speed) if speed > 0 => {
            let ms = bytes
                .saturating_mul(TRANSFER_COST_KHZ_MS_PER_BYTE)
                .div_ceil(u64::from(speed));
            floor.max(Duration::from_millis(ms))
        }
        Some(_) | None => floor,
    }
}

/// Reply deadline per command class (miss is a worker timeout)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandDeadlines {
    pub core: Duration,
    pub attach: Duration,
    pub memory: Duration,
    pub short: Duration,
    /// Hub-side test override of the flash idle (wins over the step)
    ///
    /// None in [`Self::FROZEN`], no product path sets it
    /// A worker process runs `FROZEN`, so it never sees one
    /// Session idle comes from [`Self::flash_idle_for`]
    pub flash_idle: Option<Duration>,
}

/// Deadline class of a command
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadlineClass {
    Core,
    Attach,
    Memory,
    Release,
    Short,
    Flash,
}

impl DeadlineClass {
    fn name(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Attach => "attach",
            Self::Memory => "memory",
            Self::Release => "release",
            Self::Short => "short",
            Self::Flash => "flash",
        }
    }
}

impl fmt::Display for DeadlineClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

fn class(command: &WorkerCommand) -> DeadlineClass {
    match command {
        WorkerCommand::Halt { .. }
        | WorkerCommand::Run
        | WorkerCommand::Step
        | WorkerCommand::ReadRegister { .. }
        | WorkerCommand::WriteRegister { .. }
        | WorkerCommand::ListRegisters
        | WorkerCommand::DescribeTarget
        | WorkerCommand::BreakpointSet { .. }
        | WorkerCommand::BreakpointClear { .. }
        | WorkerCommand::WatchpointSet { .. }
        | WorkerCommand::WatchpointClear { .. }
        | WorkerCommand::Cancel { .. } => DeadlineClass::Core,
        WorkerCommand::FlashProgram { .. }
        | WorkerCommand::FlashVerify { .. }
        | WorkerCommand::FlashErase { .. }
        | WorkerCommand::FlashEraseRange { .. } => DeadlineClass::Flash,
        WorkerCommand::Attach { .. } | WorkerCommand::Detect { .. } => DeadlineClass::Attach,
        WorkerCommand::ReadMemory { .. }
        | WorkerCommand::WriteMemory { .. }
        | WorkerCommand::LoadDebugInfo { .. }
        | WorkerCommand::StackTrace { .. }
        | WorkerCommand::RttAttach {
            scan: RttScan::Ram | RttScan::Range(_),
        } => DeadlineClass::Memory,
        WorkerCommand::Detach | WorkerCommand::Shutdown => DeadlineClass::Release,
        WorkerCommand::Hello { .. }
        | WorkerCommand::Status
        | WorkerCommand::Reset
        | WorkerCommand::ResetHalt { .. }
        | WorkerCommand::RttAttach {
            scan: RttScan::Exact { .. },
        }
        | WorkerCommand::RttPoll { .. }
        | WorkerCommand::RttWrite { .. } => DeadlineClass::Short,
    }
}

// Cover for 12 WAIT sleeps, exchanges and overshoot in ms
const fn stlink_wait_backoff_ms() -> u64 {
    (STLINK_WAIT_BACKOFF_US * ((1 << STLINK_WAIT_ATTEMPTS) - 1)).div_ceil(1000)
}

// Longest probe-rs USB transfer of a driver in ms (None: no value)
const fn known_transfer_ms(driver: ProbeProtocol) -> Option<u64> {
    match driver {
        ProbeProtocol::CmsisDap => Some(CMSIS_DAP_USB_TIMEOUT_MS),
        ProbeProtocol::Stlink => Some(STLINK_USB_TIMEOUT_MS + stlink_wait_backoff_ms()),
        ProbeProtocol::Jlink => Some(JLINK_USB_TIMEOUT_MS),
        ProbeProtocol::Blackmagic
        | ProbeProtocol::Xds110
        | ProbeProtocol::Ftdi
        | ProbeProtocol::Wlink
        | ProbeProtocol::Ch347
        | ProbeProtocol::TiIcdi => None,
    }
}

// Known transfer of a driver, else the largest known one
const fn transfer_ms(driver: Option<ProbeProtocol>) -> u64 {
    if let Some(driver) = driver
        && let Some(known) = known_transfer_ms(driver)
    {
        return known;
    }
    let mut largest = 0;
    let mut index = 0;
    while index < ProbeProtocol::ALL.len() {
        if let Some(known) = known_transfer_ms(ProbeProtocol::ALL[index])
            && known > largest
        {
            largest = known;
        }
        index += 1;
    }
    largest
}

// Core class of a driver (halt wait, its transfer, then the margin)
const fn core_for(driver: Option<ProbeProtocol>) -> Duration {
    Duration::from_millis(DEFAULT_HALT_TIMEOUT_MS)
        .saturating_add(CommandDeadlines::probe_transfer(driver))
        .saturating_add(PROBE_TIMEOUT_MARGIN)
}

impl CommandDeadlines {
    /// Frozen worker deadlines
    pub const FROZEN: Self = Self {
        // Largest driver core (a session gets its own driver class)
        core: core_for(None),
        // Provisional until the ST-LINK measurement
        attach: Duration::from_secs(16),
        // Provisional, also the release bound
        memory: Duration::from_secs(16),
        short: Duration::from_secs(5),
        flash_idle: None,
    };

    /// Deadlines of a session whose probe runs on `driver`
    ///
    /// A driver OPI has no transfer time for, or none, gets the largest core
    pub const fn for_driver(driver: Option<ProbeProtocol>) -> Self {
        Self {
            core: core_for(driver),
            ..Self::FROZEN
        }
    }

    /// Memory class scaled to the clock (release bound follows)
    #[must_use]
    pub fn at_clock(self, speed_khz: Option<u32>) -> Self {
        Self {
            memory: transfer_wait(self.memory, MEMORY_EXCHANGE_BYTES, speed_khz),
            ..self
        }
    }

    /// Longest USB transfer of `driver` in probe-rs
    pub(crate) const fn probe_transfer(driver: Option<ProbeProtocol>) -> Duration {
        Duration::from_millis(transfer_ms(driver))
    }

    pub const fn uniform(deadline: Duration) -> Self {
        Self {
            core: deadline,
            attach: deadline,
            memory: deadline,
            short: deadline,
            flash_idle: Some(deadline),
        }
    }

    pub fn for_command(&self, command: &WorkerCommand) -> Duration {
        let deadline = match class(command) {
            DeadlineClass::Core => self.core,
            DeadlineClass::Attach => self.attach,
            DeadlineClass::Memory => self.memory,
            DeadlineClass::Release => self.release_bound(),
            DeadlineClass::Short => self.short,
            // Flash is timed by its watch, a plain flash send gets memory
            DeadlineClass::Flash => self.flash_idle.unwrap_or(self.memory),
        };
        // Halt and reset halt carry own probe timeout (reset halt no transfer)
        if let WorkerCommand::Halt { timeout_ms } = command {
            Self::with_probe_timeout(deadline, *timeout_ms, self.core_transfer())
        } else if let WorkerCommand::ResetHalt { timeout_ms } = command {
            Self::with_probe_timeout(deadline, *timeout_ms, Duration::ZERO)
        } else {
            deadline
        }
    }

    /// Worker stop wait from the Shutdown send (reply and exit)
    ///
    /// Time a stopping worker gets to answer and release the probe
    /// Killed only past it
    /// Memory deadline, so a stop outlasts a read in flight
    pub fn release_bound(&self) -> Duration {
        self.memory
    }

    /// Longest exchange a call can queue behind (flash holds the session)
    pub fn longest_exchange(&self) -> Duration {
        self.core
            .max(self.attach)
            .max(self.memory)
            .max(self.release_bound())
            .max(self.short)
    }

    /// Margin added to a reported flash step (budget terms read it)
    pub(crate) fn flash_step_margin() -> Duration {
        FLASH_STEP_MARGIN
    }

    /// Flash idle of a session whose worker reported `step`
    ///
    /// Test override first, else step plus the flash step margin
    /// None when neither is known (such a flash is refused)
    pub fn flash_idle_for(&self, step: Option<Duration>) -> Option<Duration> {
        self.flash_idle
            .or_else(|| step.map(|step| step.saturating_add(FLASH_STEP_MARGIN)))
    }

    // Own probe timeout, transfer and margin may extend the class
    // Capped by the halt envelope
    fn with_probe_timeout(class: Duration, timeout_ms: u64, transfer: Duration) -> Duration {
        let requested = Duration::from_millis(timeout_ms)
            .saturating_add(transfer)
            .saturating_add(PROBE_TIMEOUT_MARGIN);
        class.max(requested).min(HALT_ENVELOPE)
    }

    // Transfer the core covers, derived from it, not stored
    fn core_transfer(&self) -> Duration {
        self.core
            .saturating_sub(Duration::from_millis(DEFAULT_HALT_TIMEOUT_MS))
            .saturating_sub(PROBE_TIMEOUT_MARGIN)
    }

    /// Deadline class of a command
    ///
    /// [`Self::FROZEN`] holds the values
    /// Flash class reads the test override, else memory (watch times it)
    pub fn class_of(command: &WorkerCommand) -> DeadlineClass {
        class(command)
    }
}

/// Largest halt `timeout_ms` a client may ask (envelope less margin)
pub const fn max_halt_timeout_ms() -> u64 {
    let allowed = HALT_ENVELOPE.saturating_sub(PROBE_TIMEOUT_MARGIN);
    allowed.as_secs() * 1000 + allowed.subsec_millis() as u64
}

/// Longest silent flash steps a worker reported at attach
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlashSteps {
    step: Option<Duration>,
    chip_erase: Option<Duration>,
}

impl FlashSteps {
    /// Steps of an attach reply in ms
    pub fn new(flash_step_ms: Option<u32>, chip_erase_step_ms: Option<u32>) -> Self {
        let step = |ms: Option<u32>| ms.map(|ms| Duration::from_millis(ms.into()));
        Self {
            step: step(flash_step_ms),
            chip_erase: step(chip_erase_step_ms),
        }
    }

    /// Step that times `command` (the chip erase step when it asks for one)
    pub fn of(&self, command: &WorkerCommand) -> Option<Duration> {
        if command.erases_chip() {
            self.chip_erase
        } else {
            self.step
        }
    }
}

/// Idle clock of one flash command from its start
///
/// Deadline moves only on forward progress
/// Times flash in opi-hub flash watch, in worker runtime once hub is gone
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleClock {
    idle: Duration,
    idle_until: Instant,
    last: Option<(FlashStage, u64)>,
}

impl IdleClock {
    pub fn new(start: Instant, idle: Duration) -> Self {
        Self {
            idle,
            idle_until: start + idle,
            last: None,
        }
    }

    pub fn deadline(&self) -> Instant {
        self.idle_until
    }

    /// Record report read at `now`
    ///
    ///   return: true on forward progress (restarts idle clock from `now`)
    pub fn report(&mut self, stage: FlashStage, bytes_done: u64, now: Instant) -> bool {
        let forward = forward(self.last, stage, bytes_done);
        if forward {
            self.idle_until = now + self.idle;
        }
        self.last = Some((stage, bytes_done));
        forward
    }
}

// Forward on first report, stage change (fill included) or more bytes
fn forward(last: Option<(FlashStage, u64)>, stage: FlashStage, bytes_done: u64) -> bool {
    match last {
        None => true,
        Some((last_stage, last_bytes)) => last_stage != stage || bytes_done > last_bytes,
    }
}
