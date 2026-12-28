//! Fake sessions, temp paths and command lists for tests and fuzz

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(test)]
use opi_protocol::{
    FlashRegion, ImageFormat, ResetAfterProgram, TargetStateKnowledge, TargetTransport,
    WorkerCommand, WorkerErrorCode, WorkerReply,
};
use probe_rs::probe::fake_probe::FakeProbe;
use probe_rs::{Permissions, Session};

// Path in the temp folder, unique per call in this process
pub(crate) fn temp_path(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    std::env::temp_dir().join(format!(
        "{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

// Session on probe-rs fake probe attached to chip
pub(crate) fn fake_session(chip: &str) -> Session {
    attached_on(FakeProbe::with_mocked_core(), chip)
}

// Session on the given fake probe, attached as the chip
pub(crate) fn attached_on(probe: FakeProbe, chip: &str) -> Session {
    probe
        .into_probe()
        .attach(chip, Permissions::default())
        .unwrap()
}

// Code, state knowledge and message of an error reply
#[cfg(test)]
pub(crate) fn refusal(reply: WorkerReply) -> (WorkerErrorCode, TargetStateKnowledge, String) {
    match reply {
        WorkerReply::Error {
            code,
            message,
            target_state_uncertain,
            ..
        } => (code, target_state_uncertain, message),
        other => panic!("not an error reply: {other:?}"),
    }
}

// probe-rs report of a program that may have changed flash (the reply before the report)
#[cfg(test)]
pub(crate) fn flash_touched() -> probe_rs::flashing::TargetEffects {
    let mut core = probe_rs::flashing::CoreEffects::default();
    core.flash_change_possible = true;
    let mut effects = probe_rs::flashing::TargetEffects::default();
    effects.cores.push(core);
    effects
}

// One of each worker command (protocol order, FlashEraseRange last)
#[cfg(test)]
pub(crate) fn every_worker_command() -> Vec<WorkerCommand> {
    vec![
        WorkerCommand::Hello { parent_pid: 1 },
        WorkerCommand::Attach {
            target: Some("STM32F072RB".into()),
            transport: Some(TargetTransport::Swd),
            under_reset: false,
            speed_khz: None,
            semihosting: false,
        },
        WorkerCommand::Detach,
        WorkerCommand::Halt { timeout_ms: 100 },
        WorkerCommand::Run,
        WorkerCommand::Step,
        WorkerCommand::Reset,
        WorkerCommand::ResetHalt { timeout_ms: 100 },
        WorkerCommand::ReadMemory {
            address: 0x2000_0000,
            length: 4,
            access_width: None,
        },
        WorkerCommand::WriteMemory {
            address: 0x2000_0000,
            data: vec![0],
            access_width: None,
        },
        WorkerCommand::ReadRegister { name: "r0".into() },
        WorkerCommand::WriteRegister {
            name: "r0".into(),
            value: 0,
        },
        WorkerCommand::ListRegisters,
        WorkerCommand::DescribeTarget,
        WorkerCommand::BreakpointSet {
            address: 0x10,
            kind: opi_protocol::BreakpointKind::Hardware,
        },
        WorkerCommand::BreakpointClear { address: 0x10 },
        WorkerCommand::WatchpointSet {
            address: 0x2000_0000,
            access: opi_protocol::WatchAccess::Write,
            length: 4,
        },
        WorkerCommand::WatchpointClear {
            address: 0x2000_0000,
        },
        WorkerCommand::FlashProgram {
            chip_erase: false,
            image_path: "no-such-image.bin".into(),
            format: ImageFormat::Raw,
            base_address: Some(0x0800_0000),
            verify: false,
            runs: Vec::new(),
            reset: ResetAfterProgram::Run,
            skip_erase: false,
            restore_unwritten: false,
            preverify: false,
            disable_double_buffering: false,
            skip_sections: Vec::new(),
        },
        WorkerCommand::FlashErase {
            erase_all: false,
            region: FlashRegion::Main,
            authorize_destructive: false,
            range: None,
            restore_unwritten: false,
        },
        WorkerCommand::Cancel {
            target_request_id: 1,
        },
        WorkerCommand::Shutdown,
        WorkerCommand::Detect {
            transport: Some(TargetTransport::Swd),
        },
        WorkerCommand::Status,
        WorkerCommand::RttAttach {
            scan: opi_protocol::RttScan::Ram,
        },
        WorkerCommand::RttPoll {
            channel: 0,
            max_bytes: opi_protocol::RttReadBytes::new(64).unwrap(),
        },
        WorkerCommand::RttWrite {
            channel: 0,
            data: opi_protocol::RttWriteData::new(vec![0]).unwrap(),
        },
        WorkerCommand::FlashEraseRange {
            address: 0x0800_0000,
            length: 0x800,
        },
        WorkerCommand::LoadDebugInfo {
            elf_path: "no-such-file.elf".into(),
        },
        WorkerCommand::StackTrace { max_frames: 1 },
        WorkerCommand::FlashVerify {
            image_path: "no-such-image.bin".into(),
            format: ImageFormat::Raw,
            base_address: Some(0x0800_0000),
            skip_sections: Vec::new(),
        },
    ]
}

// Index of each command in the list above
// Exhaustive match, so a new command must get a place in the list
#[cfg(test)]
pub(crate) fn worker_command_place(command: &WorkerCommand) -> usize {
    match command {
        WorkerCommand::Hello { .. } => 0,
        WorkerCommand::Attach { .. } => 1,
        WorkerCommand::Detach => 2,
        WorkerCommand::Halt { .. } => 3,
        WorkerCommand::Run => 4,
        WorkerCommand::Step => 5,
        WorkerCommand::Reset => 6,
        WorkerCommand::ResetHalt { .. } => 7,
        WorkerCommand::ReadMemory { .. } => 8,
        WorkerCommand::WriteMemory { .. } => 9,
        WorkerCommand::ReadRegister { .. } => 10,
        WorkerCommand::WriteRegister { .. } => 11,
        WorkerCommand::ListRegisters => 12,
        WorkerCommand::DescribeTarget => 13,
        WorkerCommand::BreakpointSet { .. } => 14,
        WorkerCommand::BreakpointClear { .. } => 15,
        WorkerCommand::WatchpointSet { .. } => 16,
        WorkerCommand::WatchpointClear { .. } => 17,
        WorkerCommand::FlashProgram { .. } => 18,
        WorkerCommand::FlashErase { .. } => 19,
        WorkerCommand::Cancel { .. } => 20,
        WorkerCommand::Shutdown => 21,
        WorkerCommand::Detect { .. } => 22,
        WorkerCommand::Status => 23,
        WorkerCommand::RttAttach { .. } => 24,
        WorkerCommand::RttPoll { .. } => 25,
        WorkerCommand::RttWrite { .. } => 26,
        WorkerCommand::FlashEraseRange { .. } => 27,
        WorkerCommand::LoadDebugInfo { .. } => 28,
        WorkerCommand::StackTrace { .. } => 29,
        WorkerCommand::FlashVerify { .. } => 30,
    }
}
