//! Shared timings, engine and exit code

use std::time::Duration;

pub(crate) const SCRIPTED_PROBE: &str = "scripted-probe";
pub(crate) const SCRIPTED_SERIAL: &str = "SCRIPTED";
// Exit code of an abrupt end with no reply or orderly shutdown
pub(crate) const ABRUPT_EXIT: i32 = 19;
// Rtt scenario up channel 0 text (each byte polled once)
pub(crate) const RTT_SCRIPTED_TEXT: &str = "tick 0\ntick 1\ntick 2\n";
// Rtt scenario buffer sizes (down channel takes at most its size)
pub(crate) const RTT_TERMINAL_SIZE: u32 = 1024;
pub(crate) const RTT_ECHO_SIZE: u32 = 64;
pub(crate) const RTT_DOWN_SIZE: u16 = 16;
// Flood line length (number then filler then newline)
pub(crate) const RTT_FLOOD_LINE: usize = 64;
// Flood up 0 buffer (over 2 s at the base rate)
pub(crate) const RTT_FLOOD_SIZE: u32 = 32_768;
pub(crate) const RTT_FLOOD_BUFFER: usize = RTT_FLOOD_SIZE as usize;
// Flood rate default (3 times 512 B a tick at 10 ticks a second)
pub(crate) const RTT_FLOOD_RATE: u64 = 15_360;
// RTT image control words (rig CONTROL, CONTROL_MAGIC, WORDS)
pub(crate) const IMAGE_CONTROL: u64 = 0x2000_3A00;
pub(crate) const IMAGE_MAGIC: u32 = 0x3154_5452;
// Nine words (magic version rate mode counter written ms echoed last)
pub(crate) const IMAGE_WORDS: u64 = 9;
pub(crate) const IMAGE_COUNTER_WORD: u64 = 4;
pub(crate) const IMAGE_WRITTEN_WORD: u64 = 5;
// Slow-poll answer delay (past the opi-hub poll interval)
pub(crate) const RTT_SLOW_POLL: Duration = Duration::from_millis(600);
// Stall once 4 s after the flood starts (mid 8 s window)
pub(crate) const RTT_STALL_AFTER: Duration = Duration::from_secs(4);
// One stall over the 500 ms tick bound and under the 6 s deadline
pub(crate) const RTT_STALL: Duration = Duration::from_millis(1500);
pub(crate) const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(10);
// Slow-hello startup delay, also the unheld slow-read delay
pub(crate) const SLOW_HELLO: Duration = Duration::from_millis(1500);
// Held start release limit (past 10 s test bound, so test fails)
pub(crate) const HOLD_HELLO_LIMIT: Duration = Duration::from_secs(30);
pub(crate) const HOLD_HELLO_POLL: Duration = Duration::from_millis(10);
// Held read release limit (past the 20 s test read deadline)
pub(crate) const HOLD_READ_LIMIT: Duration = Duration::from_secs(30);
// Flash gate hold limit, as the held read, then the flash fails
// Under the 42 s idle of a 40 s flash step, so opi-hub never times out
pub(crate) const FLASH_GATE_LIMIT: Duration = Duration::from_secs(30);
// Flash gate file and cancel check step
pub(crate) const FLASH_GATE_POLL: Duration = Duration::from_millis(10);
// Idle-exit-once release limit, then success (as held start limit)
pub(crate) const IDLE_EXIT_LIMIT: Duration = Duration::from_secs(30);
// Slow-status answer delay
pub(crate) const SLOW_STATUS: Duration = Duration::from_millis(500);
// Slow-write memory write answer delay
pub(crate) const SLOW_WRITE: Duration = Duration::from_secs(3);
// Ignore-shutdown lifetime after unkilled shutdown
pub(crate) const IGNORED_SHUTDOWN_LIFETIME: Duration = Duration::from_secs(5);
// Delayed scenario delay per command
pub(crate) const DELAYED: Duration = Duration::from_millis(250);
// Slow-core register delay by round (each g or G starts one at R0)
// A g of 17 registers takes about 0 then 2.6 then 6.8 s
pub(crate) const SLOW_REGISTER_ROUNDS: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_millis(150),
    Duration::from_millis(400),
];
// Register whose read or write starts a round (first core register)
pub(crate) const ROUND_REGISTER: &str = "R0";
// Slow-core step delay (under the 1250 ms core deadline)
pub(crate) const SLOW_STEP: Duration = Duration::from_secs(1);
// Timeout scenarios silence (past every test deadline)
pub(crate) const UNANSWERED_FOR: Duration = Duration::from_secs(30);
// Clock report interval and count (total past test idle deadline)
pub(crate) const PROGRESS_STEP: Duration = Duration::from_millis(50);
pub(crate) const PROGRESS_STEPS: u64 = 20;
// Held reattach release limit (past test COMMAND_TIMEOUT 20 s)
pub(crate) const HOLD_REATTACH_LIMIT: Duration = Duration::from_secs(30);
// Hold-progress limit (below 6 s idle deadline, so test fails first)
pub(crate) const HOLD_PROGRESS_LIMIT: Duration = Duration::from_secs(2);
// Slow-detach Detach answer delay (a client can leave meanwhile)
pub(crate) const SLOW_DETACH: Duration = Duration::from_millis(500);
// Slow-shutdown release delay before shutdown answer
pub(crate) const SLOW_SHUTDOWN: Duration = Duration::from_millis(1500);
// Discover-hang run time (past 5 s opi-hub deadline, so a miss fails)
// No test waits it out (adds 1 min per run)
pub(crate) const DISCOVER_HANG_LIMIT: Duration = Duration::from_mins(1);

// Uncertain flash fault page and sector (probe-rs naming)
pub(crate) const FLASH_FAULT_PAGE: u64 = 0x0800_0400;
pub(crate) const FLASH_FAULT_SECTOR: u64 = 0x0800_0000;
pub(crate) const SCRIPTED_ENGINE: (&str, &str) = ("scripted", "1");
// Pinned engine (probe-rs at root Cargo.toml version)
pub(crate) const PINNED_ENGINE: &str = "probe-rs";
// Small-memory-blocks limit (below GDB read max, so reads split)
pub(crate) const SMALL_MEMORY_BLOCK_BYTES: u32 = 256;
// Register unavailable-register cannot read
pub(crate) const UNAVAILABLE_REGISTER: &str = "R7";
