//! Worker fuzz entry (fresh fake session per input)

use std::path::{Path, PathBuf};

use crate::adapter::ProbeRsAdapter;
use crate::rtt::RTT_HEADER_BYTES;
use crate::test_support::{fake_session, temp_path};
use opi_protocol::{
    AccessWidth, CommandEnvelope, MAX_STACK_FRAMES, RttRange, RttReadBytes, RttScan, RttWriteData,
    WorkerCommand, WorkerReply,
};
use opi_worker_runtime::WorkerAdapter;

// The chip the opi-hub fuzz detector reports
const FUZZ_CHIP: &str = "STM32F072RB";
// Wait or timeout of every fuzz command (bounds fuzz inputs only)
const FUZZ_WAIT_MS: u64 = 50;
// Length bound of a fuzz read, write or scan (fake prints each word)
pub(crate) const FUZZ_MAX_BYTES: usize = 1024;
// Start of a line giving the image bytes in hex
const IMAGE_LINE: &str = "image ";

// Command shapes the fake cannot run, true when one applies
// Two hit its todo, one its add (fake_probe.rs:341, :174)
pub(crate) const FAKE_GAPS: [fn(&WorkerCommand) -> bool; 3] = [
    // WriteMemory at any width
    |command| matches!(command, WorkerCommand::WriteMemory { .. }),
    // ReadMemory at 8 or 16 bits
    |command| {
        matches!(
            command,
            WorkerCommand::ReadMemory {
                access_width: Some(AccessWidth::Bits8 | AccessWidth::Bits16),
                ..
            }
        )
    },
    // Exact RTT scan whose header passes the end of the address space
    |command| {
        matches!(
            command,
            WorkerCommand::RttAttach {
                scan: RttScan::Exact { address },
            } if address.checked_add(RTT_HEADER_BYTES).is_none()
        )
    },
];

/// Worker over a probe-rs fake giving one reply per command line
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct FuzzWorker;

impl FuzzWorker {
    // Commands run per input, as the hub entry MAX_REQUESTS
    pub(crate) const MAX_COMMANDS: usize = 16;

    /// Run one input, one command per line
    pub fn run(&self, input: &str) -> Vec<WorkerReply> {
        let mut replies = Vec::new();
        if input.is_empty() {
            return replies;
        }
        let mut adapter = fuzz_adapter();
        let mut image = Vec::new();
        let file = image_file();
        for line in input.split('\n').take(Self::MAX_COMMANDS) {
            if let Some(hex) = line.strip_prefix(IMAGE_LINE) {
                if let Some(mut bytes) = hex_bytes(hex) {
                    bytes.truncate(FUZZ_MAX_BYTES);
                    image = bytes;
                }
                continue;
            }
            let Ok(envelope) = serde_json::from_str::<CommandEnvelope>(line) else {
                continue;
            };
            if !admitted(&envelope.body) {
                continue;
            }
            let command = staged(clamp(envelope.body), &image, &file);
            replies.push(adapter.execute(command));
        }
        // Absent when no flash line ran
        let _ = std::fs::remove_file(&file);
        // The runtime shutdown path, so detach on the fake runs too
        adapter.release();
        replies
    }
}

// Worker holding a fresh fake session of the fuzz chip
pub(crate) fn fuzz_adapter() -> ProbeRsAdapter {
    ProbeRsAdapter {
        session: Some(fake_session(FUZZ_CHIP)),
        ..Default::default()
    }
}

// Image file of one input, unique in this process
pub(crate) fn image_file() -> PathBuf {
    temp_path("opi-worker-fuzz")
}

// False for commands that open USB, read host file or hit fake gap
pub(crate) fn admitted(command: &WorkerCommand) -> bool {
    match command {
        WorkerCommand::Attach { .. }
        | WorkerCommand::Detect { .. }
        | WorkerCommand::LoadDebugInfo { .. } => false,
        // Reads no host file, with nothing loaded it answers no_debug_info
        WorkerCommand::StackTrace { .. }
        | WorkerCommand::Hello { .. }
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
        | WorkerCommand::Status
        | WorkerCommand::RttAttach { .. }
        | WorkerCommand::RttPoll { .. }
        | WorkerCommand::RttWrite { .. } => !FAKE_GAPS.iter().any(|applies| applies(command)),
    }
}

// Command with every wait and length cut to the fuzz bounds
pub(crate) fn clamp(command: WorkerCommand) -> WorkerCommand {
    let max_bytes = FUZZ_MAX_BYTES as u64;
    match command {
        WorkerCommand::Halt { timeout_ms } => WorkerCommand::Halt {
            timeout_ms: timeout_ms.min(FUZZ_WAIT_MS),
        },
        WorkerCommand::ResetHalt { timeout_ms } => WorkerCommand::ResetHalt {
            timeout_ms: timeout_ms.min(FUZZ_WAIT_MS),
        },
        WorkerCommand::StackTrace { max_frames } => WorkerCommand::StackTrace {
            max_frames: max_frames.clamp(1, MAX_STACK_FRAMES),
        },
        WorkerCommand::ReadMemory {
            address,
            length,
            access_width,
        } => WorkerCommand::ReadMemory {
            address,
            length: length.min(FUZZ_MAX_BYTES),
            access_width,
        },
        WorkerCommand::WriteMemory {
            address,
            mut data,
            access_width,
        } => {
            data.truncate(FUZZ_MAX_BYTES);
            WorkerCommand::WriteMemory {
                address,
                data,
                access_width,
            }
        }
        WorkerCommand::FlashEraseRange { address, length } => WorkerCommand::FlashEraseRange {
            address,
            length: length.min(max_bytes),
        },
        WorkerCommand::RttAttach {
            scan: RttScan::Range(range),
        } if range.end() - range.start() > max_bytes => WorkerCommand::RttAttach {
            scan: RttScan::Range(
                RttRange::new(range.start(), range.start() + max_bytes)
                    .expect("fuzz bound is within the scan bound"),
            ),
        },
        WorkerCommand::RttPoll { channel, max_bytes } => WorkerCommand::RttPoll {
            channel,
            max_bytes: RttReadBytes::new(max_bytes.get().min(FUZZ_MAX_BYTES))
                .expect("fuzz bound is within the block bound"),
        },
        WorkerCommand::RttWrite { channel, data } => {
            let kept = data.as_slice().len().min(FUZZ_MAX_BYTES);
            WorkerCommand::RttWrite {
                channel,
                data: RttWriteData::new(data.as_slice()[..kept].to_vec())
                    .expect("fuzz bound is within the block bound"),
            }
        }
        WorkerCommand::Hello { .. }
        | WorkerCommand::Attach { .. }
        | WorkerCommand::Detach
        | WorkerCommand::Run
        | WorkerCommand::Step
        | WorkerCommand::Reset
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
        | WorkerCommand::Cancel { .. }
        | WorkerCommand::Shutdown
        | WorkerCommand::Detect { .. }
        | WorkerCommand::Status
        | WorkerCommand::RttAttach { .. }
        | WorkerCommand::LoadDebugInfo { .. } => command,
    }
}

// A flash command reads the image of this input, never the sent path
fn staged(command: WorkerCommand, image: &[u8], file: &Path) -> WorkerCommand {
    match command {
        WorkerCommand::FlashProgram {
            image_path: _,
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
            // A failed write leaves the path, which answers ImageStagingFailed
            let _ = std::fs::write(file, image);
            WorkerCommand::FlashProgram {
                image_path: file.to_string_lossy().into_owned(),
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
            }
        }
        WorkerCommand::FlashVerify {
            image_path: _,
            format,
            base_address,
            skip_sections,
        } => {
            let _ = std::fs::write(file, image);
            WorkerCommand::FlashVerify {
                image_path: file.to_string_lossy().into_owned(),
                format,
                base_address,
                skip_sections,
            }
        }
        other => other,
    }
}

// Bytes of a hex text, None for an odd length or a non hex digit
pub(crate) fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}
