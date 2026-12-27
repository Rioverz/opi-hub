use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};

use opi_protocol::{
    AccessWidth, BreakpointKind, CommandEnvelope, FlashRegion, ImageFormat, ResetAfterProgram,
    RttRange, RttReadBytes, RttScan, RttWriteData, WatchAccess, WorkerCommand, WorkerErrorCode,
    WorkerReply,
};
use opi_worker_runtime::WorkerAdapter;

use crate::fuzz::{
    FAKE_GAPS, FUZZ_MAX_BYTES, FuzzWorker, admitted, clamp, fuzz_adapter, hex_bytes, image_file,
};
use crate::test_support::{every_worker_command, refusal, worker_command_place};

// Raw image this long names range 0x00000000..0x00000010
const SMALL_IMAGE: usize = 16;

fn line(body: WorkerCommand) -> String {
    serde_json::to_string(&CommandEnvelope {
        version: 0,
        generation: 0,
        request_id: 1,
        body,
    })
    .unwrap()
}

fn input(lines: &[String]) -> String {
    lines.join("\n")
}

fn image_line(bytes: &[u8]) -> String {
    let hex = bytes.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").unwrap();
        hex
    });
    format!("image {hex}")
}

fn flash(format: ImageFormat, base_address: Option<u64>, image_path: &str) -> WorkerCommand {
    WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: image_path.to_owned(),
        format,
        base_address,
        verify: false,
        runs: Vec::new(),
        reset: ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    }
}

// Raw image at address 0, which no flash region holds
fn raw_at_zero(image_path: &str) -> WorkerCommand {
    flash(ImageFormat::Raw, Some(0), image_path)
}

// Replies of one input, an image line then a raw flash at address 0
fn flash_at_zero(image: &[u8], image_path: &str) -> Vec<WorkerReply> {
    FuzzWorker.run(&input(&[image_line(image), line(raw_at_zero(image_path))]))
}

// Reply refuses image as outside flash, naming its range
fn assert_refused_naming(reply: &WorkerReply, range: &str) {
    let (code, _, message) = refusal(reply.clone());
    assert_eq!(code, WorkerErrorCode::UnsupportedFlashRegion, "{message}");
    assert!(message.contains(range), "{message}");
}

fn read(width: Option<AccessWidth>) -> WorkerCommand {
    WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 8,
        access_width: width,
    }
}

fn write(width: Option<AccessWidth>) -> WorkerCommand {
    WorkerCommand::WriteMemory {
        address: 0x2000_0000,
        data: vec![0xA5; 8],
        access_width: width,
    }
}

// Admitted shapes with image line: admitted listed commands,
// then the variants the list holds only one of
fn admitted_shapes() -> Vec<(Option<Vec<u8>>, WorkerCommand)> {
    let raw = vec![0x5A; SMALL_IMAGE];
    let mut shapes: Vec<(Option<Vec<u8>>, WorkerCommand)> = every_worker_command()
        .into_iter()
        .filter(admitted)
        .map(|command| {
            let image = matches!(command, WorkerCommand::FlashProgram { .. }).then(|| raw.clone());
            (image, command)
        })
        .collect();
    let scans = [
        RttScan::Range(RttRange::new(0x2000_0000, 0x2000_0400).unwrap()),
        RttScan::Exact {
            address: 0x2000_0000,
        },
    ];
    for scan in scans {
        shapes.push((None, WorkerCommand::RttAttach { scan }));
    }
    shapes.push((None, read(Some(AccessWidth::Bits32))));
    for kind in BreakpointKind::ALL {
        let command = WorkerCommand::BreakpointSet {
            address: 0x0800_0100,
            kind,
        };
        shapes.push((None, command));
    }
    for access in WatchAccess::ALL {
        let command = WorkerCommand::WatchpointSet {
            address: 0x2000_0100,
            access,
            length: 4,
        };
        shapes.push((None, command));
    }
    for region in FlashRegion::ALL {
        let command = WorkerCommand::FlashErase {
            erase_all: false,
            region,
            authorize_destructive: true,
            range: None,
            restore_unwritten: false,
        };
        shapes.push((None, command));
    }
    let hex = b":0400000001020304F2\n:00000001FF\n".to_vec();
    let elf = b"\x7fELF not really".to_vec();
    shapes.push((Some(hex), flash(ImageFormat::Hex, None, "")));
    shapes.push((Some(elf), flash(ImageFormat::Elf, None, "")));
    shapes
}

// Panic here fails test: entry would crash the fuzz job
#[test]
fn every_admitted_variant_runs_on_the_fake_without_a_panic() {
    let worker = FuzzWorker;
    for (image, command) in admitted_shapes() {
        assert!(admitted(&command), "{command:?}");
        let image: Vec<String> = image.iter().map(|bytes| image_line(bytes)).collect();
        let sent = [image.clone(), vec![line(command.clone())]].concat();
        assert_eq!(worker.run(&input(&sent)).len(), 1, "{command:?}");
        let halted = [
            image,
            vec![
                line(WorkerCommand::Halt { timeout_ms: 50 }),
                line(command.clone()),
            ],
        ]
        .concat();
        assert_eq!(worker.run(&input(&halted)).len(), 2, "{command:?}");
    }
}

// Read over the bound through run answers the bound only
#[test]
fn run_clamps_a_command_before_it_runs() {
    let over = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: FUZZ_MAX_BYTES + 4,
        access_width: None,
    };
    let replies = FuzzWorker.run(&line(over));
    match replies.as_slice() {
        [WorkerReply::Memory { address, data }] => {
            assert_eq!((*address, data.len()), (0x2000_0000, FUZZ_MAX_BYTES));
        }
        other => panic!("not one memory reply: {other:?}"),
    }
}

#[test]
fn only_attach_detect_and_the_fake_gaps_are_not_admitted() {
    let listed: Vec<WorkerCommand> = every_worker_command()
        .into_iter()
        .filter(|command| !admitted(command))
        .collect();
    let places: Vec<usize> = listed.iter().map(worker_command_place).collect();
    // Attach, WriteMemory, Detect and LoadDebugInfo (reads a host file),
    // in the list order
    assert_eq!(places, [1, 9, 22, 28]);
    let widths = [
        write(Some(AccessWidth::Bits8)),
        write(Some(AccessWidth::Bits16)),
        write(Some(AccessWidth::Bits32)),
        read(Some(AccessWidth::Bits8)),
        read(Some(AccessWidth::Bits16)),
    ];
    for command in listed.into_iter().chain(widths) {
        assert!(!admitted(&command), "{command:?}");
        assert!(
            FuzzWorker.run(&line(command.clone())).is_empty(),
            "{command:?}"
        );
    }
    for (_, command) in admitted_shapes() {
        assert!(admitted(&command), "{command:?}");
    }
}

// Fails once the fake fills a gap: then drop its row
#[test]
fn every_fake_gap_row_still_panics_in_the_fake() {
    let todo = "not yet implemented";
    let candidates = [
        (write(Some(AccessWidth::Bits32)), todo),
        (read(Some(AccessWidth::Bits8)), todo),
        (rtt_exact(u64::MAX), "attempt to add with overflow"),
    ];
    for (row, applies) in FAKE_GAPS.iter().enumerate() {
        let (command, expected) = candidates
            .iter()
            .find(|(command, _)| applies(command))
            .unwrap_or_else(|| panic!("no command for row {row}"))
            .clone();
        let mut adapter = fuzz_adapter();
        let panicked = catch_unwind(AssertUnwindSafe(|| adapter.execute(command)));
        let payload = panicked.expect_err("the fake answered");
        // Payload only, panic place read from the fuzz backtrace
        assert_eq!(payload.downcast_ref::<&str>(), Some(&expected), "row {row}");
    }
}

fn rtt_exact(address: u64) -> WorkerCommand {
    WorkerCommand::RttAttach {
        scan: RttScan::Exact { address },
    }
}

#[test]
fn an_exact_rtt_attach_whose_header_passes_the_end_is_not_admitted() {
    for (address, expected) in [
        (u64::MAX, false),
        (u64::MAX - 23, false),
        (u64::MAX - 24, true),
    ] {
        assert_eq!(admitted(&rtt_exact(address)), expected, "{address:#x}");
    }
}

#[test]
fn the_raw_image_and_rtt_repro_inputs_run_without_a_panic() {
    let past_the_end = flash(ImageFormat::Raw, Some(u64::MAX - 15), "");
    let replies = FuzzWorker.run(&input(&[
        image_line(&[0x5A; SMALL_IMAGE]),
        line(past_the_end),
    ]));
    assert_eq!(replies.len(), 1, "{replies:?}");
    assert_refused_naming(&replies[0], "pass the end of the address space");
    let rtt = FuzzWorker.run(&line(rtt_exact(u64::MAX)));
    assert!(rtt.is_empty(), "{rtt:?}");
}

#[test]
fn two_equal_inputs_give_equal_replies() {
    let status = line(WorkerCommand::Status);
    let first = FuzzWorker.run(&status);
    let halted = FuzzWorker.run(&input(&[
        line(WorkerCommand::Halt { timeout_ms: 50 }),
        status.clone(),
    ]));
    let again = FuzzWorker.run(&status);
    assert_eq!(first, again);
    assert_ne!(halted[1], again[0]);
}

#[test]
fn at_most_max_commands_lines_run() {
    let lines = vec![line(WorkerCommand::Status); 20];
    assert_eq!(
        FuzzWorker.run(&input(&lines)).len(),
        FuzzWorker::MAX_COMMANDS
    );
}

#[test]
fn an_empty_or_non_json_input_gives_no_reply() {
    for text in ["", "not json", "{}", "image zz"] {
        assert!(FuzzWorker.run(text).is_empty(), "{text}");
    }
}

#[test]
fn clamp_bounds_each_field_and_keeps_what_is_under() {
    let range = |start, end| RttScan::Range(RttRange::new(start, end).unwrap());
    let poll = |bytes| WorkerCommand::RttPoll {
        channel: 0,
        max_bytes: RttReadBytes::new(bytes).unwrap(),
    };
    let rtt_write = |bytes| WorkerCommand::RttWrite {
        channel: 0,
        data: RttWriteData::new(vec![7; bytes]).unwrap(),
    };
    let memory_read = |length| WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length,
        access_width: None,
    };
    let memory_write = |bytes| WorkerCommand::WriteMemory {
        address: 0x2000_0000,
        data: vec![7; bytes],
        access_width: None,
    };
    let erase = |length| WorkerCommand::FlashEraseRange {
        address: 0x0800_0000,
        length,
    };
    let cases = [
        (
            WorkerCommand::Halt { timeout_ms: 51 },
            WorkerCommand::Halt { timeout_ms: 50 },
        ),
        (
            WorkerCommand::Halt { timeout_ms: 50 },
            WorkerCommand::Halt { timeout_ms: 50 },
        ),
        (
            WorkerCommand::ResetHalt { timeout_ms: 9000 },
            WorkerCommand::ResetHalt { timeout_ms: 50 },
        ),
        (
            WorkerCommand::ResetHalt { timeout_ms: 7 },
            WorkerCommand::ResetHalt { timeout_ms: 7 },
        ),
        (memory_read(1025), memory_read(1024)),
        (memory_read(1024), memory_read(1024)),
        (memory_write(2000), memory_write(1024)),
        (memory_write(3), memory_write(3)),
        (erase(4096), erase(1024)),
        (erase(1000), erase(1000)),
        (
            WorkerCommand::RttAttach {
                scan: range(0x2000_0000, 0x2000_4000),
            },
            WorkerCommand::RttAttach {
                scan: range(0x2000_0000, 0x2000_0400),
            },
        ),
        (
            WorkerCommand::RttAttach {
                scan: range(0x2000_0000, 0x2000_0400),
            },
            WorkerCommand::RttAttach {
                scan: range(0x2000_0000, 0x2000_0400),
            },
        ),
        (
            WorkerCommand::RttAttach { scan: RttScan::Ram },
            WorkerCommand::RttAttach { scan: RttScan::Ram },
        ),
        (
            WorkerCommand::RttAttach {
                scan: RttScan::Exact {
                    address: 0x2000_0000,
                },
            },
            WorkerCommand::RttAttach {
                scan: RttScan::Exact {
                    address: 0x2000_0000,
                },
            },
        ),
        (poll(4096), poll(1024)),
        (poll(16), poll(16)),
        (rtt_write(4096), rtt_write(1024)),
        (rtt_write(2), rtt_write(2)),
        (WorkerCommand::Status, WorkerCommand::Status),
    ];
    for (sent, expected) in cases {
        assert_eq!(clamp(sent.clone()), expected, "{sent:?}");
    }
}

#[test]
fn clamp_keeps_a_range_under_the_bound() {
    let under = WorkerCommand::RttAttach {
        scan: RttScan::Range(RttRange::new(0x2000_0000, 0x2000_0100).unwrap()),
    };
    assert_eq!(clamp(under.clone()), under);
}

#[test]
fn the_sent_image_path_is_never_read() {
    let other =
        std::env::temp_dir().join(format!("opi-worker-fuzz-other-{}.bin", std::process::id()));
    std::fs::write(&other, [0x11; 64]).unwrap();
    let replies: Vec<_> = [
        other.to_string_lossy().into_owned(),
        "/nonexistent".to_owned(),
    ]
    .iter()
    .map(|path| flash_at_zero(&[0x5A; SMALL_IMAGE], path))
    .collect();
    std::fs::remove_file(&other).unwrap();
    assert_eq!(replies[0], replies[1]);
    assert_refused_naming(&replies[0][0], "0x00000000..0x00000010");
}

#[test]
fn an_image_line_with_an_odd_length_or_a_non_hex_digit_is_skipped() {
    let cases: [(&str, Option<Vec<u8>>); 7] = [
        ("", Some(vec![])),
        ("5a5A", Some(vec![0x5A, 0x5A])),
        ("00ff", Some(vec![0x00, 0xFF])),
        ("5", None),
        ("5a5", None),
        ("zz", None),
        ("+5", None),
    ];
    for (text, expected) in cases {
        assert_eq!(hex_bytes(text), expected, "{text}");
    }
}

#[test]
fn each_run_gets_its_own_image_file() {
    assert_ne!(image_file(), image_file());
}

#[test]
fn parallel_runs_keep_their_own_image() {
    std::thread::scope(|scope| {
        for (bytes, range) in [
            (16, "0x00000000..0x00000010"),
            (32, "0x00000000..0x00000020"),
        ] {
            scope.spawn(move || {
                for _ in 0..20 {
                    assert_refused_naming(&flash_at_zero(&vec![0x5A; bytes], "")[0], range);
                }
            });
        }
    });
}

#[test]
fn an_image_line_is_cut_to_max_bytes() {
    let replies = flash_at_zero(&[0x5A; FUZZ_MAX_BYTES + SMALL_IMAGE], "");
    assert_refused_naming(&replies[0], "0x00000000..0x00000400");
}
