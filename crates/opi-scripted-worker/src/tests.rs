use super::*;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use opi_protocol::{
    BreakpointKind, FlashOutcome, FlashRegion, ImageFormat, ImageRun, Lenient,
    MAX_MEMORY_BLOCK_BYTES, ResetAfterProgram, RttChannelMode, RttReadBytes, RttScan, RttWriteData,
    SemihostingExit, SemihostingReport, SemihostingStream, StopReason, TargetStateKnowledge,
    TargetTransport, WorkerCommand, WorkerErrorCode, WorkerReply, WorkerRunState,
};
use opi_worker_runtime::WorkerAdapter;

use crate::adapter::ScriptedAdapter;
use crate::consts::{
    IMAGE_CONTROL, IMAGE_COUNTER_WORD, IMAGE_MAGIC, IMAGE_WORDS, IMAGE_WRITTEN_WORD,
    RTT_FLOOD_BUFFER, RTT_FLOOD_LINE, RTT_FLOOD_RATE, RTT_SLOW_POLL, RTT_STALL, RTT_STALL_AFTER,
    SCRIPTED_SERIAL,
};
use crate::consts::{RTT_DOWN_SIZE, RTT_ECHO_SIZE, RTT_SCRIPTED_TEXT, RTT_TERMINAL_SIZE};
use crate::fixture::{command_log, probe_index, rtt_lost, rtt_poll_ms, rtt_rate, scripted_probes};
use crate::log::untimed;
use crate::pin::{WORKSPACE_MANIFEST, pinned_version, probe_rs_version};
use crate::replies::{Flood, WRONG_IMAGE_DETAIL, flood_line, scenario_flood};
use crate::startup::{held_start, ready, wait_for};

#[test]
fn the_pinned_engine_is_the_root_manifests_version() {
    let rev = "0123456789abcdef0123456789abcdef01234567";
    let line = |fields: &str| format!("[workspace.dependencies]\nprobe-rs = {{ {fields} }}\n");
    // Version before or after rev (no split takes other quote)
    for fields in [
        format!(
            "git = \"https://github.com/Rioverz/opi-engine\", rev = \"{rev}\", version = \"=1.22.333\""
        ),
        format!(
            "version = \"=1.22.333\", git = \"https://github.com/Rioverz/opi-engine\", rev = \"{rev}\""
        ),
    ] {
        assert_eq!(pinned_version(&line(&fields)).as_deref(), Ok("1.22.333"));
    }
    for bad in [
        "",
        ", version = 32",
        ", version = \"1.22.333\"",
        ", version = \"^1.22\"",
        ", version = \"=1.22\"",
        ", version = \">=1.22, <1.23\"",
        ", version = \"=1.22.333-rc1\"",
        ", version = \"=1..22\"",
    ] {
        let manifest = line(&format!("rev = \"{rev}\"{bad}"));
        assert!(pinned_version(&manifest).is_err(), "{bad}");
    }
    assert_eq!(
        pinned_version(WORKSPACE_MANIFEST).as_deref(),
        Ok(probe_rs_version())
    );
    let WorkerReply::Ready {
        engine,
        engine_version,
        ..
    } = ready(Scenario::Pinned, None, None)
    else {
        panic!("a pinned scenario starts with Ready");
    };
    assert_eq!(engine, "probe-rs");
    assert_eq!(engine_version, probe_rs_version());
}

// Self-halt takes frozen stop reasons only (else ends worker)
#[test]
fn self_halt_accepts_only_the_frozen_stop_reasons() {
    let parse = |args: &[&str]| {
        self_halt(
            &args
                .iter()
                .map(|arg| (*arg).to_string())
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(parse(&["success"]).unwrap(), None);
    let reasons = [
        (StopReason::UserHalt, "user_halt"),
        (StopReason::Breakpoint, "breakpoint"),
        (StopReason::Watchpoint, "watchpoint"),
        (StopReason::Fault, "fault"),
        (StopReason::Reset, "reset"),
        (StopReason::Step, "step"),
        (StopReason::Unknown, "unknown"),
    ];
    for (reason, wire) in reasons {
        assert_eq!(
            parse(&["success", "--self-halt", wire]).unwrap(),
            Some(reason),
            "{wire}"
        );
    }
    for wire in [
        "halted",
        "running",
        "USER_HALT",
        "user-halt",
        "Breakpoint",
        "",
    ] {
        assert!(
            parse(&["success", "--self-halt", wire]).is_err(),
            "{wire:?}"
        );
    }
}

// Unknown name refused with known ones (never runs as success)
#[test]
fn an_unknown_scenario_is_refused_with_the_known_names() {
    assert_eq!(Scenario::parse("success"), Ok(Scenario::Success));
    let refused = Scenario::parse("crash-on-raed").unwrap_err();
    assert!(
        refused.starts_with("unknown scripted scenario `crash-on-raed`; known: "),
        "{refused}"
    );
    assert!(refused.contains("crash-on-read"), "{refused}");
    assert!(Scenario::parse("").is_err());
}

// Every command-line name in ALL order
const TODAYS_NAMES: [&str; 121] = [
    "attach-block-once",
    "block-on-detach",
    "crash",
    "crash-after-progress",
    "crash-on-detach",
    "crash-on-first-flash",
    "crash-on-flash",
    "crash-on-flash-restart-fails",
    "crash-on-read",
    "crash-on-read-reattach-block",
    "crash-on-read-register",
    "crash-on-read-restart-fails",
    "crash-on-running-status",
    "delayed",
    "describe-refused",
    "discover-fail",
    "discover-hang",
    "external-reset-halted",
    "external-reset-running",
    "external-resume",
    "facts-change-on-restart",
    "fill-progress",
    "fpu-registers",
    "h743-silicon",
    "hello-other-version",
    "hold-before-safe-point",
    "hold-progress",
    "detect-block-once",
    "detect-only",
    "idle-exit-once",
    "ignore-shutdown",
    "known-loss-on-read",
    "large-flash",
    "loss-on-detach",
    "lost-on-read",
    "malformed",
    "malformed-on-read",
    "missing-serial",
    "old-version-on-read",
    "other-probe",
    "probe-gone",
    "probe-swapped-on-restart",
    "progress-past-idle",
    "pinned",
    "pinned-breakpoints",
    "pinned-comparators",
    "pinned-no-capabilities",
    "read-fault",
    "read-fault-on-write",
    "read-refused",
    "refused-on-detach",
    "refused-on-halt",
    "refused-on-reset-halt",
    "refused-on-run",
    "register-drift",
    "register-refused",
    "repeated-progress",
    "reset-fails-after-program",
    "rtt",
    "rtt-flood",
    "rtt-flood-slow-poll",
    "rtt-flood-stall-once",
    "rtt-header-changed",
    "rtt-poll-lost-once",
    "slow-core",
    "slow-hello",
    "slow-read",
    "slow-recovery",
    "slow-shutdown",
    "slow-status",
    "slow-write",
    "small-memory-blocks",
    "stale-generation",
    "stall-after-progress",
    "stall-between-chunks",
    "stall-ignoring-cancel",
    "status-hang",
    "status-reason-clears",
    "status-unknown-reason",
    "success",
    "timeout",
    "timeout-on-detach",
    "timeout-on-flash",
    "timeout-on-read",
    "timeout-on-read-register",
    "timeout-on-step-reattach-block",
    "typed-failure",
    "unavailable-register",
    "uncertain-after-progress",
    "uncertain-on-detach",
    "uncertain-on-flash",
    "uncertain-on-read",
    "unknown-code",
    "unknown-silicon",
    "unknown-stop-reason",
    "verify-failed-on-program",
    "wide-registers",
    "write-fault",
    "write-fault-on-read",
    "wrong-image-on-program",
    "zero-memory-blocks",
    "exit-on-cancel",
    "second-flash-region",
    "erase-range-outside-boot",
    "erase-range-known-error",
    "refuses-speed",
    "jtag-only",
    "attach-locked",
    "keep-core-refused",
    "verify-progress-past-idle",
    "stall-in-verify",
    "timeout-on-later-status",
    "slow-exit",
    "crash-on-read-reattach-fails-twice",
    "semihosting-console",
    "semihosting-rdimon",
    "slow-detach",
    "block-on-detach-ignore-shutdown",
    "watchpoint-hit",
    "verify-runs-algorithm",
    "reset-catch",
];

// Names and order unchanged, round trip, exactly four pinned
#[test]
fn every_scenario_keeps_todays_name_and_round_trips() {
    let names: Vec<&str> = Scenario::ALL.into_iter().map(Scenario::as_str).collect();
    assert_eq!(names, TODAYS_NAMES);
    for scenario in Scenario::ALL {
        assert_eq!(Scenario::parse(scenario.as_str()), Ok(scenario));
    }
    let pinned: Vec<Scenario> = Scenario::ALL
        .into_iter()
        .filter(|scenario| scenario.pinned())
        .collect();
    assert_eq!(
        pinned,
        [
            Scenario::Pinned,
            Scenario::PinnedBreakpoints,
            Scenario::PinnedComparators,
            Scenario::PinnedNoCapabilities
        ]
    );
}

// ALL holds every variant once (places 0 to len, no gap or repeat)
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one line per scenario, read as a list"
)]
fn all_lists_every_scenario_exactly_once() {
    // Place per variant (new variant needs one, past end fails)
    let place = |scenario: Scenario| -> usize {
        match scenario {
            Scenario::AttachBlockOnce => 0,
            Scenario::BlockOnDetach => 1,
            Scenario::Crash => 2,
            Scenario::CrashAfterProgress => 3,
            Scenario::CrashOnDetach => 4,
            Scenario::CrashOnFirstFlash => 5,
            Scenario::CrashOnFlash => 6,
            Scenario::CrashOnFlashRestartFails => 7,
            Scenario::CrashOnRead => 8,
            Scenario::CrashOnReadReattachBlock => 9,
            Scenario::CrashOnReadRegister => 10,
            Scenario::CrashOnReadRestartFails => 11,
            Scenario::CrashOnRunningStatus => 12,
            Scenario::Delayed => 13,
            Scenario::DescribeRefused => 14,
            Scenario::DiscoverFail => 15,
            Scenario::DiscoverHang => 16,
            Scenario::ExternalResetHalted => 17,
            Scenario::ExternalResetRunning => 18,
            Scenario::ExternalResume => 19,
            Scenario::FactsChangeOnRestart => 20,
            Scenario::FillProgress => 21,
            Scenario::FpuRegisters => 22,
            Scenario::H743Silicon => 23,
            Scenario::HelloOtherVersion => 24,
            Scenario::HoldBeforeSafePoint => 25,
            Scenario::HoldProgress => 26,
            Scenario::DetectBlockOnce => 27,
            Scenario::DetectOnly => 28,
            Scenario::IdleExitOnce => 29,
            Scenario::IgnoreShutdown => 30,
            Scenario::KnownLossOnRead => 31,
            Scenario::LargeFlash => 32,
            Scenario::LossOnDetach => 33,
            Scenario::LostOnRead => 34,
            Scenario::Malformed => 35,
            Scenario::MalformedOnRead => 36,
            Scenario::MissingSerial => 37,
            Scenario::OldVersionOnRead => 38,
            Scenario::OtherProbe => 39,
            Scenario::ProbeGone => 40,
            Scenario::ProbeSwappedOnRestart => 41,
            Scenario::ProgressPastIdle => 42,
            Scenario::Pinned => 43,
            Scenario::PinnedBreakpoints => 44,
            Scenario::PinnedComparators => 45,
            Scenario::PinnedNoCapabilities => 46,
            Scenario::ReadFault => 47,
            Scenario::ReadFaultOnWrite => 48,
            Scenario::ReadRefused => 49,
            Scenario::RefusedOnDetach => 50,
            Scenario::RefusedOnHalt => 51,
            Scenario::RefusedOnResetHalt => 52,
            Scenario::RefusedOnRun => 53,
            Scenario::RegisterDrift => 54,
            Scenario::RegisterRefused => 55,
            Scenario::RepeatedProgress => 56,
            Scenario::ResetFailsAfterProgram => 57,
            Scenario::Rtt => 58,
            Scenario::RttFlood => 59,
            Scenario::RttFloodSlowPoll => 60,
            Scenario::RttFloodStallOnce => 61,
            Scenario::RttHeaderChanged => 62,
            Scenario::RttPollLostOnce => 63,
            Scenario::SlowCore => 64,
            Scenario::SlowHello => 65,
            Scenario::SlowRead => 66,
            Scenario::SlowRecovery => 67,
            Scenario::SlowShutdown => 68,
            Scenario::SlowStatus => 69,
            Scenario::SlowWrite => 70,
            Scenario::SmallMemoryBlocks => 71,
            Scenario::StaleGeneration => 72,
            Scenario::StallAfterProgress => 73,
            Scenario::StallBetweenChunks => 74,
            Scenario::StallIgnoringCancel => 75,
            Scenario::StatusHang => 76,
            Scenario::StatusReasonClears => 77,
            Scenario::StatusUnknownReason => 78,
            Scenario::Success => 79,
            Scenario::Timeout => 80,
            Scenario::TimeoutOnDetach => 81,
            Scenario::TimeoutOnFlash => 82,
            Scenario::TimeoutOnRead => 83,
            Scenario::TimeoutOnReadRegister => 84,
            Scenario::TimeoutOnStepReattachBlock => 85,
            Scenario::TypedFailure => 86,
            Scenario::UnavailableRegister => 87,
            Scenario::UncertainAfterProgress => 88,
            Scenario::UncertainOnDetach => 89,
            Scenario::UncertainOnFlash => 90,
            Scenario::UncertainOnRead => 91,
            Scenario::UnknownCode => 92,
            Scenario::UnknownSilicon => 93,
            Scenario::UnknownStopReason => 94,
            Scenario::VerifyFailedOnProgram => 95,
            Scenario::WideRegisters => 96,
            Scenario::WriteFault => 97,
            Scenario::WriteFaultOnRead => 98,
            Scenario::WrongImageOnProgram => 99,
            Scenario::ZeroMemoryBlocks => 100,
            Scenario::ExitOnCancel => 101,
            Scenario::SecondFlashRegion => 102,
            Scenario::EraseRangeOutsideBoot => 103,
            Scenario::EraseRangeKnownError => 104,
            Scenario::RefusesSpeed => 105,
            Scenario::JtagOnly => 106,
            Scenario::AttachLocked => 107,
            Scenario::KeepCoreRefused => 108,
            Scenario::VerifyProgressPastIdle => 109,
            Scenario::StallInVerify => 110,
            Scenario::TimeoutOnLaterStatus => 111,
            Scenario::SlowExit => 112,
            Scenario::CrashOnReadReattachFailsTwice => 113,
            Scenario::SemihostingConsole => 114,
            Scenario::SemihostingRdimon => 115,
            Scenario::SlowDetach => 116,
            Scenario::BlockOnDetachIgnoreShutdown => 117,
            Scenario::WatchpointHit => 118,
            Scenario::VerifyRunsAlgorithm => 119,
            Scenario::ResetCatch => 120,
        }
    };
    let mut seen = vec![false; Scenario::ALL.len()];
    for scenario in Scenario::ALL {
        let index = place(scenario);
        assert_eq!(Scenario::ALL[index], scenario);
        assert!(!seen[index], "{scenario:?}");
        seen[index] = true;
    }
}

#[test]
fn the_register_map_returns_what_was_written_and_zero_otherwise() {
    let mut adapter = adapter(Scenario::Success, &[]);
    adapter.attached = true;
    let read = |adapter: &mut ScriptedAdapter, name: &str| match adapter
        .execute(WorkerCommand::ReadRegister { name: name.into() })
    {
        WorkerReply::Register { value, .. } => value,
        reply => panic!("expected a register, got {reply:?}"),
    };
    assert_eq!(read(&mut adapter, "r3"), 0);
    adapter.execute(WorkerCommand::WriteRegister {
        name: "r3".into(),
        value: 0xDEAD_BEEF,
    });
    assert_eq!(read(&mut adapter, "r3"), 0xDEAD_BEEF);
    assert_eq!(read(&mut adapter, "r4"), 0);
}

// Program reports verified or not, erase reports erased
#[test]
fn flash_replies_say_whether_a_program_verified() {
    let mut adapter = adapter(Scenario::Success, &[]);
    adapter.attached = true;
    let program = program_image;
    let erase = WorkerCommand::FlashErase {
        erase_all: false,
        region: FlashRegion::Main,
        authorize_destructive: true,
        range: None,
    };
    for (command, expected) in [
        (program(false), FlashOutcome::Programmed),
        (program(true), FlashOutcome::Verified),
        (erase, FlashOutcome::Erased),
    ] {
        match adapter.execute(command.clone()) {
            WorkerReply::FlashResult { outcome, .. } => {
                assert_eq!(outcome, expected, "{command:?}");
            }
            reply => panic!("expected a flash result for {command:?}, got {reply:?}"),
        }
    }
}

// Wrong image program refused known, every other command as attached
#[test]
fn a_wrong_image_program_is_refused_known_and_the_rest_is_attached() {
    let mut adapter = adapter(Scenario::WrongImageOnProgram, &[]);
    adapter.attached = true;
    match adapter.execute(program_image(false)) {
        WorkerReply::Error {
            code,
            message,
            target_state_uncertain,
            ..
        } => {
            assert_eq!(code, WorkerErrorCode::FlashGateRejected);
            assert_eq!(message, WRONG_IMAGE_DETAIL);
            assert_eq!(target_state_uncertain, TargetStateKnowledge::Known);
        }
        reply => panic!("expected the gate refusal, got {reply:?}"),
    }
    let erase = WorkerCommand::FlashErase {
        erase_all: false,
        region: FlashRegion::Main,
        authorize_destructive: true,
        range: None,
    };
    assert!(
        matches!(
            adapter.execute(erase),
            WorkerReply::FlashResult {
                outcome: FlashOutcome::Erased,
                ..
            }
        ),
        "erase answers as attached"
    );
    assert!(
        matches!(
            adapter.execute(WorkerCommand::ReadRegister { name: "r3".into() }),
            WorkerReply::Register { value: 0, .. }
        ),
        "register read answers as attached"
    );
}

// One-byte image file shared by the flash rows (written once per run)
fn one_byte_image() -> PathBuf {
    static IMAGE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    IMAGE
        .get_or_init(|| {
            let path = std::env::temp_dir().join(format!(
                "opi-scripted-worker-image-{}.bin",
                std::process::id()
            ));
            std::fs::write(&path, [0xA5]).unwrap();
            path
        })
        .clone()
}

// Client flash program of the one-byte image (reset and run)
fn program_image(verify: bool) -> WorkerCommand {
    WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: one_byte_image().to_str().unwrap().into(),
        format: ImageFormat::Raw,
        base_address: Some(0x0800_0000),
        verify,
        runs: Vec::new(),
        reset: ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    }
}

fn gdb_load(image_path: &str, runs: Vec<ImageRun>) -> WorkerCommand {
    WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: image_path.into(),
        format: ImageFormat::Raw,
        base_address: None,
        verify: true,
        runs,
        reset: ResetAfterProgram::Halt,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    }
}

// restore_unwritten with the erase run starts with fill (probe-rs reads the kept bytes first)
// Off, or a skipped erase, no fill and the stages of today
#[test]
fn a_program_that_restores_unwritten_bytes_fills_first() {
    use crate::replies::flash_stages;
    use opi_protocol::FlashStage;
    let asked = |verify: bool, skip: bool, restore: bool| {
        let mut command = program_image(verify);
        if let WorkerCommand::FlashProgram {
            skip_erase,
            restore_unwritten,
            ..
        } = &mut command
        {
            *skip_erase = skip;
            *restore_unwritten = restore;
        }
        flash_stages(&command)
    };
    for verify in [false, true] {
        let plain = asked(verify, false, false);
        assert!(
            !plain.contains(&FlashStage::Fill),
            "verify {verify}: {plain:?}"
        );
        assert_eq!(plain[0], FlashStage::Erase, "verify {verify}");
        let mut filled = vec![FlashStage::Fill];
        filled.extend(plain);
        assert_eq!(asked(verify, false, true), filled, "verify {verify}");
        let skipped = asked(verify, true, true);
        assert!(
            !skipped.contains(&FlashStage::Fill),
            "verify {verify}: {skipped:?}"
        );
        assert_eq!(skipped, asked(verify, true, false), "verify {verify}");
    }
}

// bytes_written: client image file length, or GDB load runs total
// Unread file is image_staging_failed (state known)
#[test]
fn a_program_reports_the_bytes_of_its_file_or_runs() {
    let dir = std::env::temp_dir().join(format!("opi-scripted-bytes-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let image = dir.join("image.bin");
    std::fs::write(&image, [0x5A; 300]).unwrap();
    let image = image.to_str().unwrap();
    let mut adapter = adapter_in(Scenario::Success);
    let client = WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: image.into(),
        format: ImageFormat::Raw,
        base_address: Some(0x0800_0000),
        verify: true,
        runs: Vec::new(),
        reset: ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    };
    let runs = vec![
        ImageRun {
            address: 0x0800_0000,
            length: 200,
        },
        ImageRun {
            address: 0x0801_0000,
            length: 50,
        },
    ];
    for (command, bytes, restarted) in [(client, 300, true), (gdb_load(image, runs), 250, false)] {
        assert_eq!(
            adapter.execute(command),
            WorkerReply::FlashResult {
                bytes_written: bytes,
                outcome: FlashOutcome::Verified,
                restarted,
                rtt_control_block: None,
                lowest_address: Some(0x0800_0000),
                warnings: Vec::new(),
                reset_halted: !restarted,
                verify_effect: None,
            }
        );
    }
    let missing = dir.join("missing.bin");
    let reply = adapter.execute(gdb_load(missing.to_str().unwrap(), Vec::new()));
    assert!(
        matches!(
            reply,
            WorkerReply::Error {
                code: WorkerErrorCode::ImageStagingFailed,
                target_state_uncertain: TargetStateKnowledge::Known,
                ..
            }
        ),
        "{reply:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

// Only a raw image goes to a base address in the second flash region
#[test]
fn an_elf_is_not_told_to_be_in_the_region_of_its_unused_base() {
    let mut adapter = adapter_in(Scenario::SecondFlashRegion);
    for (image, line) in [
        (
            ImageFormat::Elf,
            "base_address 0x08100000 was not used: an elf or hex image has its own addresses \
             (lowest 0x08000000)",
        ),
        (
            ImageFormat::Raw,
            "image bytes 0x08100000-0x08100000 go to DATA",
        ),
    ] {
        let mut command = program_image(true);
        if let WorkerCommand::FlashProgram {
            format,
            base_address,
            ..
        } = &mut command
        {
            (*format, *base_address) = (image, Some(0x0810_0000));
        }
        match adapter.execute(command) {
            WorkerReply::FlashResult { warnings, .. } => {
                assert_eq!(warnings.len(), 1, "{warnings:?}");
                assert!(warnings[0].starts_with(line), "{warnings:?}");
            }
            reply => panic!("expected a flash result, got {reply:?}"),
        }
    }
}

// A GDB load leaves the core halted at reset, a client program runs it
#[test]
fn a_gdb_load_ends_halted_and_a_client_program_runs() {
    let mut adapter = adapter_in(Scenario::Success);
    let image = one_byte_image();
    let load = gdb_load(
        image.to_str().unwrap(),
        vec![ImageRun {
            address: 0x0800_0000,
            length: 1,
        }],
    );
    assert!(matches!(
        adapter.execute(load),
        WorkerReply::FlashResult { .. }
    ));
    assert_eq!(adapter.halted, Some(StopReason::Fault));
    assert!(matches!(
        adapter.execute(program_image(true)),
        WorkerReply::FlashResult { .. }
    ));
    assert_eq!(adapter.halted, None);
}

// Restarted only after a run program whose reset succeeded
// Not after a GDB load, failed reset halt, erase or verify mismatch
#[test]
fn a_flash_reply_says_restarted_only_after_a_run_reset_that_succeeded() {
    let erase = WorkerCommand::FlashErase {
        erase_all: false,
        region: FlashRegion::Main,
        authorize_destructive: true,
        range: None,
    };
    let load = || {
        gdb_load(
            one_byte_image().to_str().unwrap(),
            vec![ImageRun {
                address: 0x0800_0000,
                length: 1,
            }],
        )
    };
    let mut success = adapter_in(Scenario::Success);
    assert!(flash_restarted(&mut success, &program_image(true)));
    assert_eq!(success.halted, None);
    assert!(flash_restarted(&mut success, &program_image(false)));
    assert!(!flash_restarted(&mut success, &load()));
    assert_eq!(success.halted, Some(StopReason::Fault));
    assert!(!flash_restarted(&mut success, &erase));
    let mut halt_fails = adapter_in(Scenario::RefusedOnResetHalt);
    assert!(!flash_restarted(&mut halt_fails, &load()));
    // Failed reset halt: the reply's last warning names it (specified wording)
    match halt_fails.execute(load()) {
        WorkerReply::FlashResult { warnings, .. } => assert_eq!(
            warnings.last().map(String::as_str),
            Some(
                "the flash is written, but the reset halt after it failed, so the core may be \
                 running (monitor reset halt stops it): program-reset-halt-failed"
            )
        ),
        reply => panic!("expected a flash result, got {reply:?}"),
    }
    // Reset halt that worked: no warning line
    match success.execute(load()) {
        WorkerReply::FlashResult { warnings, .. } => assert_eq!(warnings, Vec::<String>::new()),
        reply => panic!("expected a flash result, got {reply:?}"),
    }
    // Run reset program (no halt asked): no warning line either
    match success.execute(program_image(true)) {
        WorkerReply::FlashResult { warnings, .. } => assert_eq!(warnings, Vec::<String>::new()),
        reply => panic!("expected a flash result, got {reply:?}"),
    }
    let mut mismatch = adapter_in(Scenario::VerifyFailedOnProgram);
    match mismatch.execute(program_image(true)) {
        WorkerReply::FlashResult {
            outcome, restarted, ..
        } => assert_eq!((outcome, restarted), (FlashOutcome::VerifyFailed, false)),
        reply => panic!("expected a flash result, got {reply:?}"),
    }
}

// Failed run reset logged once, not restarted, core left running
// A GDB load in reset-fails-after-program still halts at reset
#[test]
fn a_run_reset_that_fails_after_a_program_is_logged_and_not_restarted() {
    let dir = std::env::temp_dir().join(format!("opi-scripted-run-reset-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("commands.log");
    let mut adapter = adapter_in(Scenario::ResetFailsAfterProgram);
    adapter.command_log = Some(log.clone());
    assert_eq!(
        adapter.execute(program_image(true)),
        WorkerReply::FlashResult {
            bytes_written: 1,
            outcome: FlashOutcome::Verified,
            restarted: false,
            rtt_control_block: None,
            lowest_address: Some(0x0800_0000),
            warnings: Vec::new(),
            reset_halted: false,
            verify_effect: None,
        }
    );
    assert_eq!(adapter.halted, None);
    assert!(matches!(
        adapter.execute(WorkerCommand::ReadRegister { name: "pc".into() }),
        WorkerReply::Register { .. }
    ));
    let logged = std::fs::read_to_string(&log).unwrap();
    let failed = logged
        .lines()
        .filter(|line| untimed(line) == "program-reset-run-failed")
        .count();
    assert_eq!(failed, 1, "{logged}");
    let load = gdb_load(
        one_byte_image().to_str().unwrap(),
        vec![ImageRun {
            address: 0x0800_0000,
            length: 1,
        }],
    );
    assert!(!flash_restarted(&mut adapter, &load));
    assert_eq!(adapter.halted, Some(StopReason::Fault));
    std::fs::remove_dir_all(&dir).unwrap();
}

fn flash_restarted(adapter: &mut ScriptedAdapter, command: &WorkerCommand) -> bool {
    match adapter.execute(command.clone()) {
        WorkerReply::FlashResult { restarted, .. } => restarted,
        reply => panic!("expected a flash result for {command:?}, got {reply:?}"),
    }
}

// Log of a flash program: tag, line size of the body, reset, and one
// line per run (bytes in hex only for runs of at most 256 bytes)
#[test]
fn a_flash_program_logs_its_line_size_reset_and_runs() {
    let dir = std::env::temp_dir().join(format!("opi-scripted-flash-log-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("commands.log");
    let image = dir.join("image.bin");
    let mut bytes = vec![0x01, 0xAB];
    bytes.extend([0x5A; 257]);
    std::fs::write(&image, &bytes).unwrap();
    let load = gdb_load(
        image.to_str().unwrap(),
        vec![
            ImageRun {
                address: 0x0800_fffe,
                length: 2,
            },
            ImageRun {
                address: 0x0801_0100,
                length: 257,
            },
        ],
    );
    crate::log::log_command(Some(&log), &load).unwrap();
    crate::log::log_command(Some(&log), &program_image(true)).unwrap();
    let logged = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = logged.lines().map(untimed).collect();
    let line_bytes = |command: &WorkerCommand| {
        format!("line_bytes {}", serde_json::to_vec(command).unwrap().len())
    };
    assert_eq!(
        lines,
        [
            "flash_program",
            line_bytes(&load).as_str(),
            "reset halt",
            "run 134283262 2 01ab",
            "run 134283520 257",
            "flash_program",
            line_bytes(&program_image(true)).as_str(),
            "reset run",
        ]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

// Large-flash maps 2 MiB of flash in 128 KiB blocks
// Other scenarios keep the F072 128 KiB in 2 KiB blocks
#[test]
fn large_flash_describes_two_mib_of_flash_in_128_kib_blocks() {
    let map = |scenario| match adapter_in(scenario).execute(WorkerCommand::DescribeTarget) {
        WorkerReply::TargetDescription { memory_map_xml, .. } => memory_map_xml,
        reply => panic!("{reply:?}"),
    };
    let large = map(Scenario::LargeFlash);
    assert!(
        large.contains(
            "<memory type=\"flash\" start=\"0x8000000\" length=\"0x200000\">\
             <property name=\"blocksize\">0x20000</property>"
        ),
        "{large}"
    );
    let normal = map(Scenario::Success);
    assert!(
        normal.contains(
            "<memory type=\"flash\" start=\"0x8000000\" length=\"0x20000\">\
             <property name=\"blocksize\">0x800</property>"
        ),
        "{normal}"
    );
}

// Scenario h743-silicon maps the H743 2 MiB in 128 KiB blocks too
#[test]
fn h743_silicon_describes_two_mib_of_flash_in_128_kib_blocks() {
    let WorkerReply::TargetDescription { memory_map_xml, .. } =
        adapter_in(Scenario::H743Silicon).execute(WorkerCommand::DescribeTarget)
    else {
        panic!("H743Silicon");
    };
    assert!(
        memory_map_xml.contains(
            "<memory type=\"flash\" start=\"0x8000000\" length=\"0x200000\">\
             <property name=\"blocksize\">0x20000</property>"
        ),
        "{memory_map_xml}"
    );
}

// Hold only numbered start, refuse partial or 0, give up at limit
#[test]
fn a_hold_gates_only_its_numbered_start_and_gives_up_at_its_limit() {
    let dir = std::env::temp_dir().join(format!("opi-hold-hello-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("commands.log");
    let release = dir.join("release");
    let args = |extra: &[&str]| {
        ["success", "--command-log", log.to_str().unwrap()]
            .iter()
            .chain(extra)
            .map(|arg| (*arg).to_string())
            .collect::<Vec<_>>()
    };
    assert!(hold_hello(&args(&[])).unwrap().is_none());
    for bad in [
        &["--hold-hello", "release"][..],
        &["--hold-hello-start", "2"],
        &["--hold-hello", "release", "--hold-hello-start", "0"],
        &["--hold-hello", "release", "--hold-hello-start", "two"],
        &["--hold-hello", "release", "--hold-hello-start"],
    ] {
        assert!(hold_hello(&args(bad)).is_err(), "{bad:?}");
    }
    let no_log = [
        "success",
        "--hold-hello",
        "release",
        "--hold-hello-start",
        "1",
    ]
    .map(String::from);
    assert!(hold_hello(&no_log).is_err());

    let hold = hold_hello(&args(&[
        "--hold-hello",
        release.to_str().unwrap(),
        "--hold-hello-start",
        "2",
    ]))
    .unwrap();
    std::fs::write(&log, "hello\n").unwrap();
    assert_eq!(held_start(hold.as_ref(), Some(&log)), None);
    std::fs::write(&log, "hello\nattach\nshutdown\nhello\n").unwrap();
    assert_eq!(
        held_start(hold.as_ref(), Some(&log)),
        Some(release.as_path())
    );
    std::fs::write(&log, "hello\nhello\nhello\n").unwrap();
    assert_eq!(held_start(hold.as_ref(), Some(&log)), None);
    assert_eq!(held_start(None, Some(&log)), None);

    assert!(!wait_for(&release, Duration::from_millis(50)));
    std::fs::write(&release, "").unwrap();
    assert!(wait_for(&release, Duration::ZERO));
    std::fs::remove_dir_all(&dir).unwrap();
}

// Held slow read answers only once its release file exists
#[test]
fn a_held_slow_read_answers_only_once_its_release_file_exists() {
    const STILL_HELD: Duration = Duration::from_millis(200);
    // Well under the 1500 ms unheld slow read
    const ANSWERED_AFTER_RELEASE: Duration = Duration::from_millis(500);
    let release = std::env::temp_dir().join(format!("opi-hold-read-{}", std::process::id()));
    let _ = std::fs::remove_file(&release);
    assert!(adapter(Scenario::SlowRead, &[]).read_hold.is_none());
    let args = [
        "--hold-read".to_owned(),
        release.to_str().unwrap().to_owned(),
    ];
    let mut held = adapter(Scenario::SlowRead, &args);
    held.attached = true;
    let reading = std::thread::spawn(move || {
        held.execute(WorkerCommand::ReadMemory {
            address: 0x2000_0000,
            length: 4,
            access_width: None,
        })
    });
    std::thread::sleep(STILL_HELD);
    assert!(!reading.is_finished());
    std::fs::write(&release, "").unwrap();
    let released = Instant::now();
    let read = reading.join().unwrap();
    assert!(released.elapsed() < ANSWERED_AFTER_RELEASE, "{read:?}");
    assert!(matches!(read, WorkerReply::Memory { .. }), "{read:?}");
    std::fs::remove_file(&release).unwrap();
}

// Held replacement reattach answers once its release file exists
#[test]
fn a_released_reattach_hold_answers_the_attach() {
    const STILL_HELD: Duration = Duration::from_millis(200);
    // Well under the 30 s hold limit
    const ANSWERED_AFTER_RELEASE: Duration = Duration::from_millis(500);
    let release = std::env::temp_dir().join(format!("opi-hold-reattach-{}", std::process::id()));
    let _ = std::fs::remove_file(&release);
    let args = ["--release".to_owned(), release.to_str().unwrap().to_owned()];
    let mut held = adapter(Scenario::CrashOnReadReattachBlock, &args);
    held.replacement = true;
    let attaching = std::thread::spawn(move || {
        let attach = WorkerCommand::Attach {
            target: Some("STM32F072RB".into()),
            transport: Some(opi_protocol::TargetTransport::Swd),
            under_reset: false,
            speed_khz: None,
            semihosting: false,
            client_running: false,
        };
        let header = opi_protocol::EnvelopeHeader {
            version: opi_protocol::WORKER_IPC_VERSION,
            generation: 1,
            request_id: 1,
        };
        // None is the plain reply (attach answered as in success)
        assert!(held.intercept(header, &attach).is_none());
        held.execute(attach)
    });
    std::thread::sleep(STILL_HELD);
    assert!(!attaching.is_finished());
    std::fs::write(&release, "").unwrap();
    let released = Instant::now();
    let attached = attaching.join().unwrap();
    assert!(released.elapsed() < ANSWERED_AFTER_RELEASE, "{attached:?}");
    assert!(
        matches!(attached, WorkerReply::Attached { .. }),
        "{attached:?}"
    );
    std::fs::remove_file(&release).unwrap();
}

// Run refused only after an acked breakpoint set (with the flag)
#[test]
fn the_refuse_run_flag_refuses_only_runs_after_an_acked_breakpoint_set() {
    let mut adapter = adapter(
        Scenario::PinnedBreakpoints,
        &["--refuse-run-after-breakpoint".into()],
    );
    adapter.attached = true;
    let acked = |reply: &WorkerReply| matches!(reply, WorkerReply::Ack { .. });
    let refused = |reply: &WorkerReply| {
        matches!(
            reply,
            WorkerReply::Error {
                code: WorkerErrorCode::TargetOperationFailed,
                target_state_uncertain: TargetStateKnowledge::Known,
                ..
            }
        )
    };
    for _ in 0..2 {
        let run = adapter.execute(WorkerCommand::Run);
        assert!(acked(&run), "{run:?}");
    }
    let set = adapter.execute(WorkerCommand::BreakpointSet {
        address: 0x0800_0100,
        kind: BreakpointKind::Hardware,
    });
    assert!(acked(&set), "{set:?}");
    for _ in 0..2 {
        let run = adapter.execute(WorkerCommand::Run);
        assert!(refused(&run), "{run:?}");
    }
    let clear = adapter.execute(WorkerCommand::BreakpointClear {
        address: 0x0800_0100,
    });
    assert!(acked(&clear), "{clear:?}");
    let status = adapter.execute(WorkerCommand::Status);
    assert!(matches!(status, WorkerReply::Status { .. }), "{status:?}");
    let run = adapter.execute(WorkerCommand::Run);
    assert!(refused(&run), "a clear does not allow a run again: {run:?}");
}

// Refused breakpoint set leaves run allowed (with the flag)
#[test]
fn the_refuse_run_flag_ignores_a_refused_breakpoint_set() {
    let mut adapter = adapter(
        Scenario::PinnedBreakpoints,
        &["--refuse-run-after-breakpoint".into()],
    );
    let set = adapter.execute(WorkerCommand::BreakpointSet {
        address: 0x0800_0100,
        kind: BreakpointKind::Hardware,
    });
    assert!(!matches!(set, WorkerReply::Ack { .. }), "{set:?}");
    adapter.attached = true;
    let run = adapter.execute(WorkerCommand::Run);
    assert!(matches!(run, WorkerReply::Ack { .. }), "{run:?}");
}

// Run after a breakpoint set acked as before (no flag)
#[test]
fn without_the_refuse_run_flag_a_run_after_a_breakpoint_set_is_acked() {
    let mut adapter = adapter(Scenario::PinnedBreakpoints, &[]);
    adapter.attached = true;
    let set = adapter.execute(WorkerCommand::BreakpointSet {
        address: 0x0800_0100,
        kind: BreakpointKind::Hardware,
    });
    assert!(matches!(set, WorkerReply::Ack { .. }), "{set:?}");
    let run = adapter.execute(WorkerCommand::Run);
    assert!(matches!(run, WorkerReply::Ack { .. }), "{run:?}");
}

// Unauthorised erase refused before attach check (as production)
#[test]
fn an_unauthorised_erase_before_attach_is_refused_as_ungated() {
    let mut adapter = adapter(Scenario::Success, &[]);
    let reply = adapter.execute(WorkerCommand::FlashErase {
        erase_all: false,
        region: FlashRegion::Main,
        authorize_destructive: false,
        range: None,
    });
    assert!(
        matches!(
            reply,
            WorkerReply::Error {
                code: WorkerErrorCode::FlashGateRejected,
                target_state_uncertain: TargetStateKnowledge::Known,
                ..
            }
        ),
        "{reply:?}"
    );
}

// Flash progress captured for test
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Cancelled flash stops at safe point (no progress, else flashes)
#[test]
fn a_flash_cancelled_before_its_safe_point_stops_there() {
    const REQUEST_ID: u64 = 7;
    let flashes = [
        program_image(true),
        WorkerCommand::FlashErase {
            erase_all: false,
            region: FlashRegion::Main,
            authorize_destructive: true,
            range: None,
        },
    ];
    for command in flashes {
        let mut cancelled = adapter(Scenario::Success, &[]);
        cancelled.attached = true;
        let output = Captured::default();
        let reply =
            opi_worker_runtime::Running::cancelled_flash(REQUEST_ID, output.clone(), |running| {
                cancelled.execute_running(command.clone(), running)
            });
        assert!(
            matches!(
                reply,
                WorkerReply::Cancelled {
                    target_request_id: REQUEST_ID,
                    completed_bytes: 0,
                }
            ),
            "{command:?}: {reply:?}"
        );
        assert!(
            output.0.lock().unwrap().is_empty(),
            "{command:?} wrote progress"
        );

        let mut plain = adapter(Scenario::Success, &[]);
        plain.attached = true;
        let answer =
            plain.execute_running(command.clone(), &opi_worker_runtime::Running::unwatched());
        assert!(
            matches!(answer, WorkerReply::FlashResult { .. }),
            "{command:?} without a cancel: {answer:?}"
        );
    }
}

// Command sent as a wire line, reply read back from its wire line
fn over_the_wire(adapter: &mut ScriptedAdapter, command: &WorkerCommand) -> WorkerReply {
    let line = serde_json::to_string(command).unwrap();
    let reply = adapter.execute(serde_json::from_str(&line).unwrap());
    serde_json::from_str(&serde_json::to_string(&reply).unwrap()).unwrap()
}

fn rtt_attach() -> WorkerCommand {
    WorkerCommand::RttAttach { scan: RttScan::Ram }
}

fn rtt_poll(channel: u32, max_bytes: usize) -> WorkerCommand {
    WorkerCommand::RttPoll {
        channel,
        max_bytes: RttReadBytes::new(max_bytes).unwrap(),
    }
}

fn rtt_write(channel: u32, data: &[u8]) -> WorkerCommand {
    WorkerCommand::RttWrite {
        channel,
        data: RttWriteData::new(data.to_vec()).unwrap(),
    }
}

// Bytes and lost count of an RTT data reply on the channel
fn rtt_data(reply: WorkerReply, channel: u32) -> (Vec<u8>, u64) {
    match reply {
        WorkerReply::RttData {
            channel: answered,
            data,
            lost,
        } => {
            assert_eq!(answered, channel);
            (data, lost)
        }
        reply => panic!("expected rtt_data on {channel}, got {reply:?}"),
    }
}

fn assert_known_error(reply: &WorkerReply, expected: WorkerErrorCode) {
    assert!(
        matches!(
            reply,
            WorkerReply::Error {
                code,
                target_state_uncertain: TargetStateKnowledge::Known,
                ..
            } if *code == expected
        ),
        "expected {expected:?}, got {reply:?}"
    );
}

fn rtt_adapter(args: &[String]) -> ScriptedAdapter {
    let mut adapter = adapter(Scenario::Rtt, args);
    adapter.attached = true;
    adapter.rtt_lost = rtt_lost(args).unwrap();
    adapter
}

fn assert_rtt_attached(reply: &WorkerReply) {
    assert!(
        matches!(reply, WorkerReply::RttAttached { .. }),
        "{reply:?}"
    );
}

// Attach lists the scripted channels with their modes
#[test]
fn the_rtt_scenario_attach_lists_its_channels_and_the_block_mode_one() {
    let mut adapter = rtt_adapter(&[]);
    let WorkerReply::RttAttached {
        up_channels,
        down_channels,
        ..
    } = over_the_wire(&mut adapter, &rtt_attach())
    else {
        panic!("no rtt_attached");
    };
    let up: Vec<(u32, u32, Lenient<RttChannelMode>)> = up_channels
        .iter()
        .map(|channel| (channel.number, channel.size, channel.mode.clone()))
        .collect();
    assert_eq!(
        up,
        [
            (0, RTT_TERMINAL_SIZE, Lenient::Known(RttChannelMode::Skip)),
            (1, RTT_ECHO_SIZE, Lenient::Known(RttChannelMode::Block)),
        ]
    );
    let down: Vec<(u32, u32)> = down_channels
        .iter()
        .map(|channel| (channel.number, channel.size))
        .collect();
    assert_eq!(down, [(0, u32::from(RTT_DOWN_SIZE))]);
}

// Up channel 0 text arrives in order and each byte only once
#[test]
fn scripted_rtt_text_arrives_in_order_and_is_consumed_once() {
    const SMALL_READ: usize = 4;
    let mut adapter = rtt_adapter(&[]);
    assert_rtt_attached(&over_the_wire(&mut adapter, &rtt_attach()));
    let mut text = Vec::new();
    loop {
        let (bytes, lost) = rtt_data(over_the_wire(&mut adapter, &rtt_poll(0, SMALL_READ)), 0);
        assert_eq!(lost, 0);
        assert!(bytes.len() <= SMALL_READ, "{bytes:?}");
        if bytes.is_empty() {
            break;
        }
        text.extend(bytes);
        assert!(text.len() <= RTT_SCRIPTED_TEXT.len(), "repeated bytes");
    }
    assert_eq!(text, RTT_SCRIPTED_TEXT.as_bytes());
    assert!(RTT_SCRIPTED_TEXT.starts_with("tick 0\n"));
    let (again, _) = rtt_data(over_the_wire(&mut adapter, &rtt_poll(0, 64)), 0);
    assert!(again.is_empty(), "{again:?}");
}

// Down channel 0 bytes come back once on up channel 1, up to its size
#[test]
fn a_down_channel_write_comes_back_once_on_the_echo_channel() {
    let mut adapter = rtt_adapter(&[]);
    assert_rtt_attached(&over_the_wire(&mut adapter, &rtt_attach()));
    let (empty, _) = rtt_data(over_the_wire(&mut adapter, &rtt_poll(1, 64)), 1);
    assert!(empty.is_empty(), "{empty:?}");
    assert_eq!(
        over_the_wire(&mut adapter, &rtt_write(0, b"hi")),
        WorkerReply::RttWritten {
            channel: 0,
            bytes_written: 2
        }
    );
    let (echo, _) = rtt_data(over_the_wire(&mut adapter, &rtt_poll(1, 64)), 1);
    assert_eq!(echo, b"hi");
    let (gone, _) = rtt_data(over_the_wire(&mut adapter, &rtt_poll(1, 64)), 1);
    assert!(gone.is_empty(), "{gone:?}");
    // One byte over the down buffer: only what fits is taken
    let long: Vec<u8> = (0..=RTT_DOWN_SIZE)
        .map(|byte| u8::try_from(byte).unwrap())
        .collect();
    assert_eq!(
        over_the_wire(&mut adapter, &rtt_write(0, &long)),
        WorkerReply::RttWritten {
            channel: 0,
            bytes_written: u32::from(RTT_DOWN_SIZE)
        }
    );
    let (echo, _) = rtt_data(over_the_wire(&mut adapter, &rtt_poll(1, 64)), 1);
    assert_eq!(echo, long[..RTT_DOWN_SIZE as usize]);
    assert_eq!(
        over_the_wire(&mut adapter, &rtt_write(0, &[])),
        WorkerReply::RttWritten {
            channel: 0,
            bytes_written: 0
        }
    );
}

// The lost knob shows on the next rtt_data only
#[test]
fn the_rtt_lost_flag_is_reported_once_on_the_next_poll() {
    const LOST: u64 = 3;
    let mut adapter = rtt_adapter(&["--rtt-lost".into(), LOST.to_string()]);
    assert_rtt_attached(&over_the_wire(&mut adapter, &rtt_attach()));
    let (_, first) = rtt_data(over_the_wire(&mut adapter, &rtt_poll(0, 4)), 0);
    assert_eq!(first, LOST);
    let (_, second) = rtt_data(over_the_wire(&mut adapter, &rtt_poll(0, 4)), 0);
    assert_eq!(second, 0);
    let mut plain = rtt_adapter(&[]);
    assert_rtt_attached(&over_the_wire(&mut plain, &rtt_attach()));
    let (_, none) = rtt_data(over_the_wire(&mut plain, &rtt_poll(0, 4)), 0);
    assert_eq!(none, 0);
}

// A lost count that does not parse is refused, not read as 0
#[test]
fn an_rtt_lost_value_that_does_not_parse_is_refused() {
    let args = |value: &str| vec!["--rtt-lost".to_string(), value.to_string()];
    for bad in ["x", "-1", "", "5x"] {
        assert!(rtt_lost(&args(bad)).is_err(), "{bad:?}");
    }
    assert_eq!(rtt_lost(&args("5")), Ok(5));
    assert_eq!(rtt_lost(&args("0")), Ok(0));
    assert_eq!(rtt_lost(&[]), Ok(0));
    assert_eq!(rtt_lost(&["--self-halt".into(), "7".into()]), Ok(0));
    assert_eq!(rtt_adapter(&args("5")).rtt_lost, 5);
}

// No handle, unknown channel and no block each answer their own code
#[test]
fn scripted_rtt_lookups_answer_their_typed_codes() {
    let mut adapter = rtt_adapter(&[]);
    assert_known_error(
        &over_the_wire(&mut adapter, &rtt_poll(0, 4)),
        WorkerErrorCode::RttNotAttached,
    );
    assert_known_error(
        &over_the_wire(&mut adapter, &rtt_write(0, b"x")),
        WorkerErrorCode::RttNotAttached,
    );
    assert_rtt_attached(&over_the_wire(&mut adapter, &rtt_attach()));
    assert_known_error(
        &over_the_wire(&mut adapter, &rtt_poll(2, 4)),
        WorkerErrorCode::RttChannelMissing,
    );
    assert_known_error(
        &over_the_wire(&mut adapter, &rtt_write(1, b"x")),
        WorkerErrorCode::RttChannelMissing,
    );
    // Lookup failures keep the handle
    let (bytes, _) = rtt_data(over_the_wire(&mut adapter, &rtt_poll(0, 4)), 0);
    assert!(!bytes.is_empty());
    let mut no_block = adapter_in(Scenario::Success);
    assert_known_error(
        &over_the_wire(&mut no_block, &rtt_attach()),
        WorkerErrorCode::RttNotFound,
    );
    assert_known_error(
        &over_the_wire(&mut no_block, &rtt_poll(0, 4)),
        WorkerErrorCode::RttNotAttached,
    );
}

fn adapter_in(scenario: Scenario) -> ScriptedAdapter {
    attached_with(scenario, &[])
}

fn attached_with(scenario: Scenario, args: &[String]) -> ScriptedAdapter {
    let mut adapter = adapter(scenario, args);
    adapter.attached = true;
    adapter
}

// A command that may restart the target drops the handle, others keep it
// A later attach works
#[test]
fn a_reset_reset_halt_flash_or_erase_drops_the_scripted_rtt_handle() {
    let dropping = [
        WorkerCommand::Reset,
        WorkerCommand::ResetHalt { timeout_ms: 100 },
        program_image(false),
        WorkerCommand::FlashErase {
            erase_all: false,
            region: FlashRegion::Main,
            authorize_destructive: true,
            range: None,
        },
    ];
    for command in dropping {
        let mut adapter = rtt_adapter(&[]);
        assert_rtt_attached(&over_the_wire(&mut adapter, &rtt_attach()));
        over_the_wire(&mut adapter, &command.clone());
        assert_known_error(
            &over_the_wire(&mut adapter, &rtt_poll(0, 4)),
            WorkerErrorCode::RttNotAttached,
        );
        assert_rtt_attached(&over_the_wire(&mut adapter, &rtt_attach()));
        let (bytes, _) = rtt_data(over_the_wire(&mut adapter, &rtt_poll(0, 4)), 0);
        assert!(!bytes.is_empty(), "{command:?}");
    }
    let keeping = [
        WorkerCommand::Halt { timeout_ms: 100 },
        WorkerCommand::Run,
        WorkerCommand::Status,
        WorkerCommand::ReadMemory {
            address: 0x2000_0000,
            length: 4,
            access_width: None,
        },
    ];
    for command in keeping {
        let mut adapter = rtt_adapter(&[]);
        assert_rtt_attached(&over_the_wire(&mut adapter, &rtt_attach()));
        over_the_wire(&mut adapter, &command.clone());
        let (bytes, _) = rtt_data(over_the_wire(&mut adapter, &rtt_poll(0, 4)), 0);
        assert!(!bytes.is_empty(), "{command:?}");
    }
}

// Flash cancelled at its safe point still drops the handle
// (target flash may have started changing)
#[test]
fn a_flash_cancelled_at_its_safe_point_still_drops_the_scripted_rtt_handle() {
    const REQUEST_ID: u64 = 7;
    let flashes = [
        program_image(true),
        WorkerCommand::FlashErase {
            erase_all: false,
            region: FlashRegion::Main,
            authorize_destructive: true,
            range: None,
        },
    ];
    for command in flashes {
        let mut adapter = rtt_adapter(&[]);
        assert_rtt_attached(&over_the_wire(&mut adapter, &rtt_attach()));
        let reply = opi_worker_runtime::Running::cancelled_flash(
            REQUEST_ID,
            Captured::default(),
            |running| adapter.execute_running(command.clone(), running),
        );
        assert!(
            matches!(
                reply,
                WorkerReply::Cancelled {
                    target_request_id: REQUEST_ID,
                    completed_bytes: 0,
                }
            ),
            "{command:?}: {reply:?}"
        );
        assert_known_error(
            &over_the_wire(&mut adapter, &rtt_poll(0, 4)),
            WorkerErrorCode::RttNotAttached,
        );
        assert_rtt_attached(&over_the_wire(&mut adapter, &rtt_attach()));
    }
}

// After detach no session, after the next attach no handle
#[test]
fn after_detach_rtt_is_not_attached_and_a_new_attach_starts_without_a_handle() {
    let mut adapter = rtt_adapter(&[]);
    assert_rtt_attached(&over_the_wire(&mut adapter, &rtt_attach()));
    over_the_wire(&mut adapter, &WorkerCommand::Detach);
    for command in [rtt_poll(0, 4), rtt_attach(), rtt_write(0, b"x")] {
        assert_known_error(
            &over_the_wire(&mut adapter, &command),
            WorkerErrorCode::NotAttached,
        );
    }
    let attach = over_the_wire(
        &mut adapter,
        &WorkerCommand::Attach {
            target: Some("STM32F072RB".into()),
            transport: Some(TargetTransport::Swd),
            under_reset: false,
            speed_khz: None,
            semihosting: false,
            client_running: false,
        },
    );
    assert!(!matches!(attach, WorkerReply::Error { .. }), "{attach:?}");
    assert_known_error(
        &over_the_wire(&mut adapter, &rtt_poll(0, 4)),
        WorkerErrorCode::RttNotAttached,
    );
    assert_rtt_attached(&over_the_wire(&mut adapter, &rtt_attach()));
    let (bytes, _) = rtt_data(over_the_wire(&mut adapter, &rtt_poll(0, 4)), 0);
    assert!(!bytes.is_empty());
}

// A detach drops the debug info load, a new attach starts without one
#[test]
fn after_detach_a_new_attach_starts_without_debug_info() {
    let elf = std::env::temp_dir().join(format!("opi-scripted-worker-{}.elf", std::process::id()));
    std::fs::write(&elf, b"\x7fELF").unwrap();
    let mut adapter = attached_with(Scenario::Success, &[]);
    let loaded = adapter.execute(WorkerCommand::LoadDebugInfo {
        elf_path: elf.display().to_string(),
    });
    assert_eq!(loaded, WorkerReply::DebugInfoLoaded { elf_bytes: 4 });
    adapter.execute(WorkerCommand::Halt { timeout_ms: 100 });
    let walk = WorkerCommand::StackTrace { max_frames: 64 };
    let walked = adapter.execute(walk.clone());
    assert!(
        matches!(walked, WorkerReply::StackTrace { .. }),
        "{walked:?}"
    );
    adapter.execute(WorkerCommand::Detach);
    let attached = adapter.execute(attach_f072());
    assert!(
        matches!(attached, WorkerReply::Attached { .. }),
        "{attached:?}"
    );
    let refused = adapter.execute(walk);
    assert_eq!(error_code(&refused), Some(WorkerErrorCode::NoDebugInfo));
    std::fs::remove_file(elf).unwrap();
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_owned()).collect()
}

// Default discovery is the line every existing test reads
#[test]
fn default_discovery_lists_the_one_scripted_probe_byte_for_byte() {
    assert_eq!(
        discovery_line(None),
        "[{\"selector\":\"scripted-probe\",\"serial\":\"SCRIPTED\",\"firmware\":\"scripted\",\"capabilities\":[\"cmsis-dap\"],\"connection_state\":\"available\"}]"
    );
}

#[test]
fn five_entries_list_five_probes_with_their_own_selector_and_serial() {
    let default: serde_json::Value = serde_json::from_str(&discovery_line(None)).unwrap();
    let listed: serde_json::Value = serde_json::from_str(&discovery_line(Some(5))).unwrap();
    let listed = listed.as_array().unwrap();
    assert_eq!(listed.len(), 5);
    for (index, probe) in listed.iter().enumerate() {
        let mut expected = default[0].clone();
        expected["selector"] = format!("scripted-probe-{index}").into();
        expected["serial"] = format!("{SCRIPTED_SERIAL}-{index}").into();
        assert_eq!(*probe, expected);
    }
}

#[test]
fn a_probe_index_comes_only_from_a_numbered_scripted_selector() {
    assert_eq!(probe_index("scripted-probe-0"), Some(0));
    assert_eq!(probe_index("scripted-probe-4"), Some(4));
    for selector in [
        "scripted-probe",
        "scripted-probe-",
        "scripted-probe-x",
        "other-probe-1",
    ] {
        assert_eq!(probe_index(selector), None, "{selector}");
    }
}

#[test]
fn per_probe_scenarios_parse_every_entry_and_refuse_an_unknown_one() {
    assert_eq!(scripted_probes(&strings(&["rtt-flood"])), Ok(None));
    let parsed = scripted_probes(&strings(&[
        "success",
        "--scripted-probes",
        "rtt-flood,status-hang,rtt-flood-slow-poll",
    ]));
    let expected = ["rtt-flood", "status-hang", "rtt-flood-slow-poll"]
        .map(|name| Scenario::parse(name).unwrap())
        .to_vec();
    assert_eq!(parsed, Ok(Some(expected)));
    let refused = scripted_probes(&strings(&[
        "success",
        "--scripted-probes",
        "rtt-flood,nope",
    ]));
    assert!(refused.is_err(), "{refused:?}");
}

#[test]
fn the_flood_rate_defaults_and_a_bad_rate_is_refused() {
    assert_eq!(rtt_rate(&strings(&["rtt-flood"])), Ok(RTT_FLOOD_RATE));
    assert_eq!(
        rtt_rate(&strings(&["rtt-flood", "--rtt-rate", "100000"])),
        Ok(100_000)
    );
    assert!(rtt_rate(&strings(&["rtt-flood", "--rtt-rate", "fast"])).is_err());
}

#[test]
fn the_rtt_poll_cost_is_none_by_default_and_a_bad_cost_is_refused() {
    assert_eq!(rtt_poll_ms(&strings(&["rtt-flood"])), Ok(None));
    assert_eq!(
        rtt_poll_ms(&strings(&["rtt-flood", "--rtt-poll-ms", "25"])),
        Ok(Some(Duration::from_millis(25)))
    );
    assert!(rtt_poll_ms(&strings(&["rtt-flood", "--rtt-poll-ms", "slow"])).is_err());
}

// Every flood poll pays its cost as probe time, a slow or stalled poll
// on top of its own delay
#[test]
fn every_flood_poll_pays_its_cost_on_top_of_its_own_delay() {
    const COST: Duration = Duration::from_millis(5);
    fn poll_time(adapter: &mut ScriptedAdapter) -> Duration {
        adapter.simulated = Duration::ZERO;
        rtt_data(adapter.execute(rtt_poll(0, 512)), 0);
        adapter.simulated
    }
    for (scenario, own) in [
        (Scenario::RttFlood, Duration::ZERO),
        (Scenario::RttFloodSlowPoll, RTT_SLOW_POLL),
        (Scenario::RttFloodStallOnce, RTT_STALL),
    ] {
        let mut adapter = adapter_in(scenario);
        adapter.flood = Some(Flood::new(RTT_FLOOD_RATE));
        assert_rtt_attached(&adapter.execute(rtt_attach()));
        // Stall not due yet: only the slow poll has a delay of its own
        let uncosted = if own == RTT_SLOW_POLL {
            own
        } else {
            Duration::ZERO
        };
        assert_eq!(poll_time(&mut adapter), uncosted, "{scenario:?} no cost");
        adapter.rtt_poll_cost = Some(COST);
        adapter.flood_started = Instant::now().checked_sub(RTT_STALL_AFTER);
        assert_eq!(poll_time(&mut adapter), own + COST, "{scenario:?}");
    }
}

#[test]
fn each_probe_writes_its_own_command_log() {
    assert_eq!(command_log(&strings(&["success"])), None);
    let plain = strings(&["success", "--command-log", "cmd.log"]);
    assert_eq!(command_log(&plain), Some(PathBuf::from("cmd.log")));
    let probe = strings(&[
        "success",
        "--scripted-probes",
        "rtt-flood,rtt-flood,rtt-flood",
        "--command-log",
        "cmd.log",
        "--probe-selector",
        "scripted-probe-2",
    ]);
    assert_eq!(command_log(&probe), Some(PathBuf::from("cmd.log.2")));
}

#[test]
fn a_stamp_is_cut_and_an_unstamped_line_is_kept() {
    assert_eq!(untimed("rtt_poll @1730000000123"), "rtt_poll");
    assert_eq!(
        untimed("attach STM32F072RB swd false @17"),
        "attach STM32F072RB swd false"
    );
    assert_eq!(untimed("heartbeat"), "heartbeat");
}

#[test]
fn without_times_a_log_line_is_written_as_today() {
    let dir = std::env::temp_dir().join(format!("scripted-log-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cmd.log");
    let _ = std::fs::remove_file(&path);
    log::log(Some(&path), "status").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "status\n");
    let _ = std::fs::remove_dir_all(dir);
}

// Line n of the flood: fixed width, number first
fn flood_lines(buffer: &[u8]) -> Vec<u64> {
    assert_eq!(buffer.len() % RTT_FLOOD_LINE, 0, "whole lines only");
    buffer
        .chunks(RTT_FLOOD_LINE)
        .map(|line| {
            let text = std::str::from_utf8(line).unwrap();
            let number = text[..10].parse().unwrap();
            assert_eq!(line, flood_line(number).as_slice());
            number
        })
        .collect()
}

#[test]
fn a_flood_line_is_its_number_then_filler_to_a_fixed_width() {
    for number in [0, 7, 9_999_999_999] {
        let line = flood_line(number);
        assert_eq!(line.len(), RTT_FLOOD_LINE);
        assert!(line.starts_with(format!("{number:010} ").as_bytes()));
        assert_eq!(line.last(), Some(&b'\n'));
        assert!(!line[..line.len() - 1].contains(&b'\n'));
    }
}

// Only the first poll once the stall time is due sleeps
#[test]
fn the_stall_once_flood_stalls_one_rtt_poll_once_its_time_is_due() {
    fn stalls(adapter: &mut ScriptedAdapter) -> bool {
        adapter.simulated = Duration::ZERO;
        assert!(adapter.scenario_reply(&rtt_poll(0, 4)).is_none());
        adapter.simulated == RTT_STALL
    }
    let mut adapter = adapter_in(Scenario::RttFloodStallOnce);
    adapter.flood_started = Some(Instant::now());
    let early: Vec<bool> = (0..3).map(|_| stalls(&mut adapter)).collect();
    assert_eq!(early, [false; 3]);
    adapter.flood_started = Instant::now().checked_sub(RTT_STALL_AFTER);
    assert!(adapter.flood_started.is_some());
    let due: Vec<bool> = (0..4).map(|_| stalls(&mut adapter)).collect();
    assert_eq!(due, [true, false, false, false]);
}

#[test]
fn two_seconds_of_flood_make_the_rates_lines_numbered_from_0() {
    let rate = RTT_FLOOD_RATE;
    let mut flood = Flood::new(rate);
    let mut buffer = Vec::new();
    flood.fill(&mut buffer, Duration::from_secs(2));
    let made = rate * 2 / RTT_FLOOD_LINE as u64;
    let numbers = flood_lines(&buffer);
    assert!(
        numbers.len().abs_diff(usize::try_from(made).unwrap()) <= 1,
        "{} lines, {made} made",
        numbers.len()
    );
    assert!(numbers.iter().copied().eq(0..numbers.len() as u64));
}

#[test]
fn a_later_fill_numbers_on_from_the_last_line() {
    let rate = 6_400;
    let mut flood = Flood::new(rate);
    let mut buffer = Vec::new();
    flood.fill(&mut buffer, Duration::from_secs(1));
    let first = flood_lines(&buffer).len() as u64;
    // A poll drains what the target held
    buffer.clear();
    flood.fill(&mut buffer, Duration::from_secs(2));
    let numbers = flood_lines(&buffer);
    assert_eq!(numbers.first(), Some(&first));
    assert!(
        numbers
            .iter()
            .copied()
            .eq(first..first + numbers.len() as u64)
    );
    assert_eq!(
        first + numbers.len() as u64,
        rate * 2 / RTT_FLOOD_LINE as u64
    );
}

#[test]
fn a_full_buffer_drops_whole_lines_and_the_numbers_go_on() {
    let rate = 100_000;
    let mut flood = Flood::new(rate);
    let mut buffer = Vec::new();
    flood.fill(&mut buffer, Duration::from_secs(1));
    let kept = flood_lines(&buffer);
    assert!(buffer.len() <= RTT_FLOOD_BUFFER, "{}", buffer.len());
    assert!(
        buffer.len() + RTT_FLOOD_LINE > RTT_FLOOD_BUFFER,
        "{}",
        buffer.len()
    );
    assert!(kept.iter().copied().eq(0..kept.len() as u64));
    buffer.clear();
    flood.fill(&mut buffer, Duration::from_secs(2));
    // Lines made while full are gone (their numbers used)
    assert_eq!(
        flood_lines(&buffer).first(),
        Some(&(rate / RTT_FLOOD_LINE as u64))
    );
}

// A waiting flood fills the buffer to the last whole line, then goes on after each drain
// from the first line it held, so no number is skipped
#[test]
fn a_waiting_flood_fills_the_buffer_exactly_and_skips_no_number_across_drains() {
    let full = (RTT_FLOOD_BUFFER / RTT_FLOOD_LINE) as u64;
    // 1562 lines due a second, three times the buffer by the third
    let mut flood = Flood::waiting(100_000);
    let mut buffer = Vec::new();
    for round in 0..3 {
        buffer.clear();
        flood.fill(&mut buffer, Duration::from_secs(round + 1));
        assert_eq!(buffer.len(), RTT_FLOOD_BUFFER, "round {round}");
        let first = round * full;
        assert!(
            flood_lines(&buffer).into_iter().eq(first..first + full),
            "round {round}"
        );
    }
}

// The scenario's image flood drops while full; its plain flood waits
#[test]
fn the_image_flood_drops_and_the_plain_flood_waits() {
    let rate = 100_000;
    for (image, after_drain) in [
        (true, rate / RTT_FLOOD_LINE as u64),
        (false, (RTT_FLOOD_BUFFER / RTT_FLOOD_LINE) as u64),
    ] {
        let mut flood = scenario_flood(rate, image);
        let mut buffer = Vec::new();
        flood.fill(&mut buffer, Duration::from_secs(1));
        buffer.clear();
        flood.fill(&mut buffer, Duration::from_secs(2));
        assert_eq!(
            flood_lines(&buffer).first(),
            Some(&after_drain),
            "image {image}"
        );
    }
}

// Attached image flood (--rtt-image) with its rate set as main does
fn image_flood(rate: u64) -> ScriptedAdapter {
    let mut adapter = attached_with(Scenario::RttFlood, &strings(&["--rtt-image"]));
    adapter.flood = Some(Flood::new(rate));
    adapter
}

// Line numbers up 0 polls drain (each an rtt data answer)
fn polled(adapter: &mut ScriptedAdapter) -> Vec<u64> {
    let mut lines = Vec::new();
    loop {
        let poll = rtt_poll(0, MAX_MEMORY_BLOCK_BYTES);
        let data = rtt_data(adapter.execute(poll), 0).0;
        if data.is_empty() {
            return lines;
        }
        lines.extend(flood_lines(&data));
    }
}

// The flood clock set back a second (lines due, not waited for)
fn a_second_ago(adapter: &mut ScriptedAdapter) {
    adapter.flood_started = Instant::now().checked_sub(Duration::from_secs(1));
    assert!(adapter.flood_started.is_some());
}

fn acked(reply: &WorkerReply) {
    assert!(matches!(reply, WorkerReply::Ack { .. }), "{reply:?}");
}

// Image flood rate of 1000 lines a second
const IMAGE_RATE: u64 = 64_000;
// Halted time an image test waits
const IMAGE_HALTED: Duration = Duration::from_millis(200);

// After an rtt attach and a run a second of lines starts at 0
fn runs_from_line_0(adapter: &mut ScriptedAdapter) {
    assert_rtt_attached(&adapter.execute(rtt_attach()));
    acked(&adapter.execute(WorkerCommand::Run));
    a_second_ago(adapter);
    assert_eq!(polled(adapter).first(), Some(&0));
}

// A halted wait after a drain makes no line
fn quiet_while_halted(adapter: &mut ScriptedAdapter) {
    polled(adapter);
    std::thread::sleep(IMAGE_HALTED);
    assert_eq!(polled(adapter), [] as [u64; 0]);
}

// A second rtt attach keeps unread lines
// A reset starts again at line 0
#[test]
fn an_image_flood_starts_again_at_line_0_after_a_reset_halt_and_run() {
    let mut adapter = image_flood(IMAGE_RATE);
    assert_rtt_attached(&adapter.execute(rtt_attach()));
    a_second_ago(&mut adapter);
    let two = rtt_data(adapter.execute(rtt_poll(0, 2 * RTT_FLOOD_LINE)), 0).0;
    assert_eq!(flood_lines(&two), [0, 1]);
    assert_rtt_attached(&adapter.execute(rtt_attach()));
    assert_eq!(polled(&mut adapter).first(), Some(&2));
    acked(&adapter.execute(WorkerCommand::ResetHalt { timeout_ms: 100 }));
    runs_from_line_0(&mut adapter);
    // An attach under reset boots the image again
    adapter.execute(WorkerCommand::Detach);
    let WorkerCommand::Attach {
        target, transport, ..
    } = attach_f072()
    else {
        unreachable!()
    };
    let under_reset = WorkerCommand::Attach {
        target,
        transport,
        under_reset: true,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    };
    assert!(matches!(
        adapter.execute(under_reset),
        WorkerReply::Attached { .. }
    ));
    runs_from_line_0(&mut adapter);
}

// The poll right after a halt or step only drains earlier lines
#[test]
fn an_image_flood_makes_no_line_while_the_core_is_halted() {
    let halted_lines = IMAGE_RATE * u64::try_from(IMAGE_HALTED.as_millis()).unwrap()
        / 1000
        / RTT_FLOOD_LINE as u64;
    let mut adapter = image_flood(IMAGE_RATE);
    assert_rtt_attached(&adapter.execute(rtt_attach()));
    acked(&adapter.execute(WorkerCommand::Halt { timeout_ms: 100 }));
    quiet_while_halted(&mut adapter);
    acked(&adapter.execute(WorkerCommand::Run));
    let resumed = polled(&mut adapter).len() as u64;
    assert!(resumed < halted_lines, "{resumed} lines after the run");
    acked(&adapter.execute(WorkerCommand::Halt { timeout_ms: 100 }));
    acked(&adapter.execute(WorkerCommand::Step));
    quiet_while_halted(&mut adapter);
}

// A core that halted on its own steps with no status read first
// A running core is refused and stays running
#[test]
fn a_self_halted_scripted_core_steps_without_a_status_read() {
    let mut adapter = attached_with(Scenario::Success, &[]);
    let refused = adapter.execute(WorkerCommand::Step);
    assert_eq!(error_code(&refused), Some(WorkerErrorCode::CoreNotHalted));
    assert_eq!(adapter.halted, None);
    adapter.self_halt = Some(StopReason::Breakpoint);
    assert_eq!(
        adapter.execute(WorkerCommand::Step),
        WorkerReply::Ack {
            stop_reason: Some(StopReason::Step),
            watchpoints: Vec::new(),
            semihosting: None,
        }
    );
}

// 1024 lines a second for a second over the 512-line buffer
#[test]
fn the_image_words_give_the_lines_made_and_the_lines_kept() {
    fn words(adapter: &mut ScriptedAdapter) -> Vec<u8> {
        let read = WorkerCommand::ReadMemory {
            address: IMAGE_CONTROL,
            length: usize::try_from(4 * IMAGE_WORDS).unwrap(),
            access_width: None,
        };
        match adapter.execute(read) {
            WorkerReply::Memory { data, .. } => data,
            reply => panic!("expected memory, got {reply:?}"),
        }
    }
    const RATE: u64 = 65_536;
    let mut adapter = image_flood(RATE);
    assert_rtt_attached(&adapter.execute(rtt_attach()));
    a_second_ago(&mut adapter);
    acked(&adapter.execute(WorkerCommand::Halt { timeout_ms: 100 }));
    let bytes = words(&mut adapter);
    let read: Vec<u32> = bytes
        .chunks(4)
        .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
        .collect();
    let word = |index: u64| read[usize::try_from(index).unwrap()];
    assert_eq!(read.len(), usize::try_from(IMAGE_WORDS).unwrap());
    assert_eq!(word(0), IMAGE_MAGIC);
    let kept = RTT_FLOOD_BUFFER / RTT_FLOOD_LINE;
    assert_eq!(word(IMAGE_WRITTEN_WORD), u32::try_from(kept).unwrap());
    let made = u32::try_from(RATE / RTT_FLOOD_LINE as u64).unwrap();
    assert!(word(IMAGE_COUNTER_WORD) >= made, "{read:?}");
    for index in (1..IMAGE_WORDS).filter(|i| ![IMAGE_COUNTER_WORD, IMAGE_WRITTEN_WORD].contains(i))
    {
        assert_eq!(word(index), 0, "word {index}");
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(words(&mut adapter), bytes);
    // Without the flag the words are plain session RAM
    let mut plain = adapter_in(Scenario::RttFlood);
    plain.flood = Some(Flood::new(RATE));
    assert_rtt_attached(&plain.execute(rtt_attach()));
    a_second_ago(&mut plain);
    assert_eq!(words(&mut plain), vec![0; bytes.len()]);
}

// A reset halt leaves the restarted clock stopped until a run
#[test]
fn an_image_flood_makes_no_line_after_a_reset_halt() {
    let mut adapter = image_flood(IMAGE_RATE);
    assert_rtt_attached(&adapter.execute(rtt_attach()));
    a_second_ago(&mut adapter);
    assert!(!polled(&mut adapter).is_empty());
    acked(&adapter.execute(WorkerCommand::ResetHalt { timeout_ms: 100 }));
    assert_rtt_attached(&adapter.execute(rtt_attach()));
    assert_eq!(polled(&mut adapter), [] as [u64; 0]);
    quiet_while_halted(&mut adapter);
}

fn attach_f072() -> WorkerCommand {
    WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(TargetTransport::Swd),
        under_reset: false,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    }
}

// One holder at a time: a second attach is refused until the first
// releases, and an attach after a detach of the holder opens again
#[test]
fn the_probe_hold_file_allows_one_holder_until_its_release() {
    let hold = std::env::temp_dir().join(format!("opi-scripted-hold-{}", std::process::id()));
    let _ = std::fs::remove_file(&hold);
    let args = ["--probe-hold".to_owned(), hold.to_str().unwrap().to_owned()];
    let (mut first, mut second) = (
        adapter(Scenario::Success, &args),
        adapter(Scenario::Success, &args),
    );
    assert!(matches!(
        first.execute(attach_f072()),
        WorkerReply::Attached { .. }
    ));
    // Holder detached and attached again keeps its hold
    assert!(!matches!(
        first.execute(WorkerCommand::Detach),
        WorkerReply::Error { .. }
    ));
    assert!(matches!(
        first.execute(attach_f072()),
        WorkerReply::Attached { .. }
    ));
    assert_known_error(
        &second.execute(attach_f072()),
        WorkerErrorCode::ProbeOpenFailed,
    );
    first.release();
    assert!(!hold.exists());
    assert!(matches!(
        second.execute(attach_f072()),
        WorkerReply::Attached { .. }
    ));
    second.release();
}

// Hold file that cannot be made refuses each attach (never held)
#[test]
fn a_probe_hold_path_that_cannot_be_made_refuses_each_attach() {
    let hold = std::env::temp_dir()
        .join(format!("opi-scripted-no-dir-{}", std::process::id()))
        .join("hold");
    let args = ["--probe-hold".to_owned(), hold.to_str().unwrap().to_owned()];
    let mut adapter = adapter(Scenario::Success, &args);
    for _ in 0..2 {
        assert_known_error(
            &adapter.execute(attach_f072()),
            WorkerErrorCode::ProbeOpenFailed,
        );
    }
}

// Clock the refuses-speed tests ask for
const ASKED_KHZ: u32 = 4000;

// Attach asking the probe for a clock
fn asking(mut command: WorkerCommand, khz: u32) -> WorkerCommand {
    let WorkerCommand::Attach { speed_khz, .. } = &mut command else {
        unreachable!("only an attach asks a clock")
    };
    *speed_khz = Some(khz);
    command
}

// Asked clock is refused, none answers as the success scenario does
#[test]
fn refuses_speed_refuses_an_asked_clock_and_answers_none_as_success() {
    let args = strings(&["--probe-selector", "scripted-probe"]);
    let command = attach_f072();
    let refused =
        adapter(Scenario::RefusesSpeed, &args).execute(asking(command.clone(), ASKED_KHZ));
    assert_eq!(
        error_code(&refused),
        Some(WorkerErrorCode::UnsupportedSpeed)
    );
    let plain = adapter(Scenario::RefusesSpeed, &args).execute(command.clone());
    assert!(matches!(plain, WorkerReply::Attached { .. }), "{plain:?}");
    assert_eq!(plain, adapter(Scenario::Success, &args).execute(command));
}

fn error_code(reply: &WorkerReply) -> Option<WorkerErrorCode> {
    match reply {
        WorkerReply::Error { code, .. } => Some(*code),
        _ => None,
    }
}

// Semihosting scenario attached with or without the option, its first
// status read (the hub reads one after each attach)
fn semihosting_adapter(scenario: Scenario, on: bool) -> ScriptedAdapter {
    let mut adapter = adapter(scenario, &[]);
    let mut attach = attach_f072();
    if let WorkerCommand::Attach { semihosting, .. } = &mut attach {
        *semihosting = on;
    }
    let reply = adapter.execute(attach);
    assert!(matches!(reply, WorkerReply::Attached { .. }), "{reply:?}");
    let (_, _, report) = console_status(&mut adapter);
    assert!(report.is_none(), "{report:?}");
    adapter
}

type ConsoleRun = (Vec<(SemihostingStream, Vec<u8>)>, u32, SemihostingExit);

// Status of the scripted core with its console report
fn console_status(
    adapter: &mut ScriptedAdapter,
) -> (
    WorkerRunState,
    Option<StopReason>,
    Option<SemihostingReport>,
) {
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

// Statuses joined until the exit halts the core
fn console_run(adapter: &mut ScriptedAdapter) -> ConsoleRun {
    const STATUSES: usize = 64;
    let mut text: Vec<(SemihostingStream, Vec<u8>)> = Vec::new();
    let mut unsupported = 0;
    for _ in 0..STATUSES {
        let (state, reason, report) = console_status(adapter);
        let Some(report) = report else {
            assert_eq!(state, WorkerRunState::Running);
            continue;
        };
        for piece in report.pieces {
            match text.last_mut() {
                Some((stream, bytes)) if *stream == piece.stream => bytes.extend(piece.bytes),
                _ => text.push((piece.stream, piece.bytes)),
            }
        }
        unsupported += report.unsupported;
        let Some(exit) = report.exit else {
            assert_eq!(state, WorkerRunState::Running);
            continue;
        };
        assert_eq!(
            (state, reason),
            (WorkerRunState::Halted, Some(StopReason::SemihostingExit))
        );
        return (text, unsupported, exit);
    }
    panic!("no exit: {text:?}");
}

// Replays follow the worker: nothing served with the option off, a
// client halt holds the text for the run, a second run exits in error
#[test]
fn the_semihosting_scenarios_replay_a_console_run_to_its_exit() {
    use SemihostingStream::{Stderr, Stdout};
    for (scenario, streams, unserved) in [
        (Scenario::SemihostingConsole, vec![Stdout, Stderr], 3),
        (Scenario::SemihostingRdimon, vec![Stdout], 9),
    ] {
        let mut off = semihosting_adapter(scenario, false);
        acked(&off.execute(WorkerCommand::Run));
        assert_eq!(
            console_status(&mut off),
            (WorkerRunState::Halted, Some(StopReason::Breakpoint), None),
            "{scenario:?}"
        );

        let mut whole = semihosting_adapter(scenario, true);
        acked(&whole.execute(WorkerCommand::Run));
        let (text, unsupported, exit) = console_run(&mut whole);
        for stream in [Stdout, Stderr] {
            let told = text.iter().any(|(told, _)| *told == stream);
            assert_eq!(told, streams.contains(&stream), "{scenario:?} {text:?}");
        }
        assert_eq!(unsupported, unserved, "{scenario:?}");
        assert_eq!((exit.success, exit.reason), (true, None), "{scenario:?}");

        let mut cut = semihosting_adapter(scenario, true);
        acked(&cut.execute(WorkerCommand::Run));
        acked(&cut.execute(WorkerCommand::Halt { timeout_ms: 100 }));
        let (state, _, report) = console_status(&mut cut);
        assert_eq!(state, WorkerRunState::Halted, "{scenario:?}");
        assert!(report.is_none_or(|report| report.calls == 0));
        acked(&cut.execute(WorkerCommand::Run));
        assert_eq!(console_run(&mut cut), (text, unsupported, exit));

        acked(&whole.execute(WorkerCommand::Reset));
        let (_, _, second) = console_run(&mut whole);
        assert!(!second.success && second.reason.is_some(), "{second:?}");
    }
}
