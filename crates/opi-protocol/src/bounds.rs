//! opi-hub waits and the client call bounds derived from them

use std::time::Duration;

use crate::deadlines::transfer_wait;
use crate::{
    BreakpointKind, CommandDeadlines, MAX_RTT_WAIT_MS, Method, RttWriteData, WatchAccess,
    WorkerCommand,
};

/// New worker wait (spawn plus Hello exchange)
///
/// Guards attach or rebuild from worker never saying Ready
/// opi-hub value (read by opi-hub main.rs), client bounds follow it
/// Too short for a first start under load
pub const WORKER_START_BOUND: Duration = Duration::from_secs(2);
/// Worker kill and reap wait
///
/// Guards opi-hub from worker ignoring kill
/// Sum of opi-spawn 2 s reap and 1 s stderr drain, not measured
/// Pinned to opi-spawn by a test
pub const WORKER_KILL_BOUND: Duration = Duration::from_secs(3);
/// Handshake wait from TCP accept
///
/// Bounds opi-client and opi-hub alike, both clocks start at accept
/// So the hub ends no handshake the client still awaits
/// Guards caller from a hub never upgrading, hub from a stalled peer
pub const CONNECT_BOUND: Duration = Duration::from_secs(2);
/// Largest request message opi-hub reads and opi-client sends
///
/// Bytes of its JSON text, one frame or several
/// Base64 grows bytes by 4/3, so about 12 MiB of image or ELF fit
/// A larger file goes in pieces (`upload.append`)
pub const MAX_REQUEST_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// GDB reply write wait for client to take a byte (guards control)
///
/// On expiry opi-hub ends client as on disconnect, a byte restarts clock
/// Windows takes writes whole (cuts reader under about 1 reply per bound)
/// Well over the longest `flash.program` progress gap (not GDB data)
pub const GDB_WRITE_STALL_BOUND: Duration = Duration::from_secs(10);
/// New GDB connection first packet wait
///
/// On expiry closed with no lease change (silent one holds a task)
/// 1 s floor, over 10x the slowest real GDB 10.2 first packet
pub const GDB_FIRST_PACKET_BOUND: Duration = Duration::from_secs(1);
/// Refused GDB ack wait (`+` after `E.` reply, then close)
///
/// Guards opi-hub from client never acking (refusal already written)
/// 1 s floor, over 10x the slowest real GDB 10.2 ack
/// Under the GDB own reply wait (about 6 s)
pub const GDB_REFUSAL_ACK_BOUND: Duration = Duration::from_secs(1);

/// Session-log writer flush wait at opi-hub stop or internal-failure exit
///
/// Long enough for a full queue of shortest lines to drain under load
/// Past it the stop goes on and queued lines are lost
pub const SESSION_LOG_EXIT_WAIT: Duration = Duration::from_secs(5);
/// opi-hub stop wait for aborted command and RTT read replies to land
///
/// Covers command end, render, one loopback write per aborted reply
/// No worker I/O, 1 s interim until measured with 4 sessions
/// Past it the stop goes on and that client sees its connection close
pub const STOP_REPLY_WAIT: Duration = Duration::from_secs(1);
/// opi-hub stop wait for every client to take its stop notice and close
///
/// Covers owed events, the notice and one Close frame per connection
/// No worker I/O, 1 s interim until measured
/// Past it the stop goes on and the clients still open are aborted
pub const STOP_NOTICE_WAIT: Duration = Duration::from_secs(1);

/// Wait for a cancelled memory command to reach its next stop point
///
/// Three 1 KiB chunks on a slow probe, or three ST-LINK stalls
/// 2 s interim until measured on hardware
/// Past it the worker is stopped (killed only past its kill bound)
pub(crate) const STOP_CHUNK_WAIT: Duration = Duration::from_secs(2);

/// Worker memory read and write chunk size and alignment
///
/// Matches points where probe-rs rewrites TAR in a block write
pub const WRITE_CHUNK_BYTES: u64 = 1024;

/// Stop stage 1's synced write of the flash-uncertain records
///
/// Host file I/O only, 1 s interim until measured
/// Budget counted in `stop_bound`, the hub does not cut the write at it
pub(crate) const STOP_RECORD_WRITE_WAIT: Duration = Duration::from_secs(1);

/// Longest time a subscribe tries the ELF RTT block before a RAM scan
///
/// Counted from the first try entering the queue, a flash restarts it
/// 1.5x the latest ELF block seen ready after the program reply
pub(crate) const RTT_EXACT_WAIT: Duration = Duration::from_millis(3929);

/// Longest time a subscribe with no known block steps through RAM
///
/// Counted from the first try entering the queue, holds the exact wait
/// (a flash starts that wait again, so its tries can go on past this)
/// No step starts after it (a step started before it runs to its end)
/// Long enough for a one-call RAM scan on a slow probe, x1.5
pub(crate) const RTT_SCAN_BUDGET: Duration = Duration::from_mins(1);

// IPC and scheduling slack in call margin (1 s, not measured)
const CALL_SLACK: Duration = Duration::from_secs(1);

/// Flash idle a client assumes when status names no step (older hub)
pub(crate) const NO_STEP_FLASH_IDLE: Duration = Duration::from_secs(6);

/// Largest call bound a client takes from a hub (49.7 days)
///
/// Flash bound at the largest step a hub can report, at opi-hub values
/// Above every real bound, so it refuses only values no hub can produce
pub fn call_ceiling() -> Duration {
    HubBounds::FROZEN
        .flash_call_bound(Some(Duration::from_millis(u32::MAX.into())))
        .limit
}

/// Whether the hub honours a request start deadline on this method
///
/// True for methods that run a session command on the worker
/// Others ignore it (a late start of one changes no target state)
pub fn honours_start_within(method: Method) -> bool {
    match method {
        Method::SessionDetach
        | Method::DebugHalt
        | Method::DebugRun
        | Method::DebugStep
        | Method::DebugReset
        | Method::DebugResetHalt
        | Method::DebugListRegisters
        | Method::DebugReadRegister
        | Method::DebugWriteRegister
        | Method::DebugReadMemory
        | Method::DebugWriteMemory
        | Method::DebugSetBreakpoint
        | Method::DebugClearBreakpoint
        | Method::DebugSetWatchpoint
        | Method::DebugClearWatchpoint
        | Method::DebugLoadDebugInfo
        | Method::DebugStackTrace
        | Method::FlashProgram
        | Method::FlashVerify
        | Method::FlashErase
        | Method::RttWrite => true,
        Method::HubStatus
        | Method::HubNegotiate
        | Method::HubStop
        | Method::HubDoctor
        | Method::ProbeList
        | Method::ProbeVtref
        | Method::ProbeTemperature
        | Method::TargetList
        | Method::TargetSearch
        | Method::TargetResolve
        | Method::SessionAttach
        | Method::SessionList
        | Method::SessionStatus
        | Method::SessionCapabilities
        | Method::SessionSubscribe
        | Method::SessionAcquireControl
        | Method::SessionReleaseControl
        | Method::SessionForceControl
        | Method::GdbInfo
        | Method::RttSubscribe
        | Method::RttUnsubscribe
        | Method::RttRead
        | Method::UploadCreate
        | Method::UploadAppend
        | Method::UploadDiscard
        | Method::SemihostingRead => false,
    }
}

/// Waits the call bounds derive from
///
/// opi-hub advertises its own at negotiate, client copy is the fallback
/// `FROZEN` holds opi-hub values, tests pass shorter ones to both sides
/// Worker kill excepted (opi-spawn consts), real-hub tests keep it
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HubBounds {
    pub deadlines: CommandDeadlines,
    pub worker_start: Duration,
    pub worker_kill: Duration,
    pub clock: TransferClock,
}

/// Probe clock and scan RAM of a session (its transfer waits follow them)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferClock {
    pub speed_khz: Option<u32>,
    pub scan_bytes: u64,
}

impl TransferClock {
    /// No clock known (every wait at its fixed floor)
    pub const NONE: Self = Self {
        speed_khz: None,
        scan_bytes: 0,
    };
}

/// Client wait for one answer
///
/// From its send plus its start deadline when the hub honours one
/// Else counted while the call is the oldest unanswered
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallBound {
    pub limit: Duration,
    /// A `flash.progress` for the call session restarts the clock
    pub restarts_on_progress: bool,
}

impl HubBounds {
    pub const FROZEN: Self = Self {
        deadlines: CommandDeadlines::FROZEN,
        worker_start: WORKER_START_BOUND,
        worker_kill: WORKER_KILL_BOUND,
        clock: TransferClock::NONE,
    };

    /// Bounds of a session at `clock` (deadlines scaled, clock kept)
    #[must_use]
    pub fn at_clock(self, clock: TransferClock) -> Self {
        Self {
            deadlines: self.deadlines.at_clock(clock.speed_khz),
            clock,
            ..self
        }
    }

    /// Scan budget of `scan_bytes` of RAM at `speed_khz` (60 s floor)
    pub fn rtt_scan_budget_at(speed_khz: Option<u32>, scan_bytes: u64) -> Duration {
        transfer_wait(RTT_SCAN_BUDGET, scan_bytes, speed_khz)
    }

    // Scan budget at session clock
    fn scan_budget(&self) -> Duration {
        Self::rtt_scan_budget_at(self.clock.speed_khz, self.clock.scan_bytes)
    }

    /// Pre-start wait another connection can cause, plus 1 s
    ///
    /// Longest exchange class plus 1 s IPC and scheduling (not measured)
    /// Keeps a call queued behind another connection from timing out
    /// Public so a test against a real hub can read it
    pub fn call_margin(&self) -> Duration {
        self.deadlines.longest_exchange() + CALL_SLACK
    }

    /// Slack a client adds to an advertised budget (IPC and scheduling)
    pub fn transport_slack() -> Duration {
        CALL_SLACK
    }

    /// Time a subscribe tries the ELF RTT block before the RAM scan
    pub const fn rtt_exact_wait() -> Duration {
        RTT_EXACT_WAIT
    }

    /// Time a subscribe steps through RAM, counted from its first try
    pub const fn rtt_scan_budget() -> Duration {
        RTT_SCAN_BUDGET
    }

    /// Lost worker recovery time before opi-hub answers (114.07 s interim)
    ///
    /// Restart W+B+T+S+T plus one rebuild 2S+A+D+3B+4T, from opi-hub code
    /// W cancel wait, B release bound, T kill, S start, A attach, D status
    /// Keeps hub answering first, provisional until ST-LINK measured
    pub(crate) fn recovery(&self) -> Duration {
        self.cancel_wait()
            + self.worker_start * 3
            + self.deadlines.attach
            + self.deadlines.short
            + self.deadlines.release_bound() * 4
            + self.worker_kill * 6
    }

    /// Client wait for `method` answer (see [`CallBound`] for its start)
    ///
    /// Longest opi-hub time to answer it itself, plus call margin
    /// None when opi-hub time grows with a count client cannot see
    /// (sessions, registers or probes), only connection silence bounds it
    pub fn call_bound(&self, method: Method) -> Option<CallBound> {
        let fixed = |hub: Duration| {
            Some(CallBound {
                limit: hub + self.call_margin(),
                restarts_on_progress: false,
            })
        };
        // Worker command answers in its deadline, or opi-hub recovers it first
        let worker =
            |command: WorkerCommand| fixed(self.deadlines.for_command(&command) + self.recovery());
        match method {
            Method::HubStatus
            | Method::HubNegotiate
            | Method::TargetList
            | Method::TargetSearch
            | Method::SessionCapabilities
            | Method::SessionAcquireControl
            | Method::SessionReleaseControl
            | Method::SessionForceControl
            | Method::GdbInfo
            | Method::RttUnsubscribe
            | Method::UploadCreate
            | Method::UploadAppend
            | Method::UploadDiscard => fixed(self.deadlines.short),
            // Stop decision waits a core class per flash cancel answer, and
            // a second caller waits for a running decision first
            Method::HubStop => fixed(self.deadlines.core * 2),
            Method::SessionStatus => worker(WorkerCommand::Status),
            // Scan budget, one late step, a queue wait, the final exact try
            Method::RttSubscribe => fixed(self.rtt_subscribe_time()),
            Method::RttWrite => worker(WorkerCommand::RttWrite {
                channel: 0,
                data: RttWriteData::default(),
            }),
            // Wait cap (not scaled by opi-hub bounds)
            Method::RttRead | Method::SemihostingRead => {
                fixed(Duration::from_millis(MAX_RTT_WAIT_MS.into()))
            }
            // Detach is restart plus shutdown, never rebuild (release bound)
            Method::SessionDetach => worker(WorkerCommand::Detach),
            // Caller probe timeout capped at the halt envelope
            Method::DebugHalt => worker(WorkerCommand::Halt {
                timeout_ms: u64::MAX,
            }),
            Method::DebugResetHalt => worker(WorkerCommand::ResetHalt {
                timeout_ms: u64::MAX,
            }),
            Method::DebugRun => worker(WorkerCommand::Run),
            Method::DebugStep => worker(WorkerCommand::Step),
            Method::DebugReset => worker(WorkerCommand::Reset),
            Method::DebugReadRegister => worker(WorkerCommand::ReadRegister {
                name: String::new(),
            }),
            Method::DebugWriteRegister => worker(WorkerCommand::WriteRegister {
                name: String::new(),
                value: 0,
            }),
            Method::DebugReadMemory => worker(WorkerCommand::ReadMemory {
                address: 0,
                length: 0,
                access_width: None,
            }),
            Method::DebugWriteMemory => worker(WorkerCommand::WriteMemory {
                address: 0,
                data: Vec::new(),
                access_width: None,
            }),
            Method::DebugSetBreakpoint => worker(WorkerCommand::BreakpointSet {
                address: 0,
                kind: BreakpointKind::Hardware,
            }),
            Method::DebugClearBreakpoint => worker(WorkerCommand::BreakpointClear { address: 0 }),
            Method::DebugSetWatchpoint => worker(WorkerCommand::WatchpointSet {
                address: 0,
                length: 0,
                access: WatchAccess::Access,
            }),
            Method::DebugClearWatchpoint => worker(WorkerCommand::WatchpointClear { address: 0 }),
            Method::DebugLoadDebugInfo => worker(WorkerCommand::LoadDebugInfo {
                elf_path: String::new(),
            }),
            Method::DebugStackTrace => worker(WorkerCommand::StackTrace { max_frames: 0 }),
            // No step known from the method alone (session callers pass it)
            Method::FlashProgram | Method::FlashVerify | Method::FlashErase => {
                Some(self.flash_call_bound(None))
            }
            Method::SessionList
            | Method::SessionSubscribe
            | Method::DebugListRegisters
            | Method::ProbeList
            | Method::HubDoctor
            | Method::ProbeVtref
            | Method::ProbeTemperature
            | Method::TargetResolve
            | Method::SessionAttach => None,
        }
    }

    // opi-hub time of a subscribe with no block (exact tries, then steps)
    // Last step starts inside the budget, final exact try may queue
    fn rtt_subscribe_time(&self) -> Duration {
        self.scan_budget()
            + self.deadlines.memory
            + self.deadlines.longest_exchange()
            + self.deadlines.short
            + self.recovery()
    }

    /// Stop time of one worker: cancel wait, release bound, worker kill
    pub fn worker_stop(&self) -> Duration {
        self.cancel_wait() + self.deadlines.release_bound() + self.worker_kill
    }

    /// Wait for a cancelled command to stop before its worker is stopped
    ///
    /// Cancel ack in the core class, then one chunk to the next stop point
    pub fn cancel_wait(&self) -> Duration {
        self.deadlines.core
            + transfer_wait(STOP_CHUNK_WAIT, WRITE_CHUNK_BYTES, self.clock.speed_khz)
    }

    /// Wait for a flash that will stop to reach its safe point check
    ///
    /// Reuses the release bound, the wait a worker has to reach its stop
    pub fn cancel_end(&self) -> Duration {
        self.deadlines.release_bound()
    }

    /// Worst time of a `hub.stop` stop that is not refused
    ///
    /// Decision, flash end, record write, worker stop, replies, notice, drain
    /// Forced or not, sessions stop in parallel
    /// A Ctrl-C stop that waits for a started flash runs outside it
    pub fn stop_bound(&self) -> Duration {
        self.deadlines.core
            + self.cancel_end()
            + STOP_RECORD_WRITE_WAIT
            + self.worker_stop()
            + STOP_REPLY_WAIT
            + STOP_NOTICE_WAIT
            + SESSION_LOG_EXIT_WAIT
    }

    /// Client wait for a flash on a session with `step` (progress restarts)
    ///
    /// Idle as opi-hub times it, then [`Self::flash_added`]
    /// No total (forward report restarts opi-hub idle clock)
    pub fn flash_call_bound(&self, step: Option<Duration>) -> CallBound {
        let idle = self
            .deadlines
            .flash_idle_for(step)
            .unwrap_or(NO_STEP_FLASH_IDLE);
        CallBound {
            limit: idle + self.flash_added(),
            restarts_on_progress: true,
        }
    }

    /// Flash bound past the idle (status exchange, recovery, call margin)
    pub(crate) fn flash_added(&self) -> Duration {
        self.deadlines.short + self.recovery() + self.call_margin()
    }
}
