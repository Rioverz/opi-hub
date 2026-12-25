//! probe-rs download options, skipped ELF sections and range erase

use std::ops::Range;

use opi_protocol::{
    FlashRange, FlashRegion, FlashStage, ImageFormat, ResetAfterProgram, TargetStateKnowledge,
    WorkerCommand, WorkerErrorCode,
};

use opi_worker_runtime::WorkerAdapter;
use probe_rs::config::Registry;

use crate::adapter::ProbeRsAdapter;
use crate::flash::{ProgramFlags, ProgramImage, image_loader, program_options, sectors_of};
use crate::progress::reporting_options;
use crate::test_support::{fake_session, refusal, temp_path};

const MAIN_FLASH: u32 = 0x0800_0000;
// On no memory region of the F072
const EXTERNAL_FLASH: u32 = 0x9000_0000;
const BYTES: [u8; 16] = [0x5A; 16];

// Arm ELF32 with one PROGBITS section in its own load segment per row
fn elf_of(sections: &[(&str, u32, &[u8])]) -> Vec<u8> {
    const HEADER: usize = 52;
    const SEGMENT: usize = 32;
    const SECTION: u16 = 40;
    let len = |bytes: usize| u32::try_from(bytes).unwrap();
    let count = u16::try_from(sections.len()).unwrap();
    let mut names = b"\0.shstrtab\0".to_vec();
    let mut data = Vec::new();
    let mut segments: Vec<u32> = Vec::new();
    // Null section
    let mut table: Vec<u32> = vec![0; 10];
    let data_at = HEADER + SEGMENT * sections.len();
    for (name, address, bytes) in sections {
        let at = len(data_at + data.len());
        let size = len(bytes.len());
        segments.extend([1, at, *address, *address, size, size, 6, 4]);
        table.extend([len(names.len()), 1, 3, *address, at, size, 0, 0, 4, 0]);
        names.extend_from_slice(name.as_bytes());
        names.push(0);
        data.extend_from_slice(bytes);
        data.resize(data.len().next_multiple_of(4), 0);
    }
    let names_at = data_at + data.len();
    let table_at = (names_at + names.len()).next_multiple_of(4);
    table.extend([1, 3, 0, 0, len(names_at), len(names.len()), 0, 0, 1, 0]);

    let mut elf = vec![0x7F, b'E', b'L', b'F', 1, 1, 1];
    elf.resize(16, 0);
    let halves = |elf: &mut Vec<u8>, values: &[u16]| {
        for value in values {
            elf.extend_from_slice(&value.to_le_bytes());
        }
    };
    let words = |elf: &mut Vec<u8>, values: &[u32]| {
        for value in values {
            elf.extend_from_slice(&value.to_le_bytes());
        }
    };
    halves(&mut elf, &[2, 40]);
    words(
        &mut elf,
        &[1, sections[0].1, len(HEADER), len(table_at), 0x0500_0000],
    );
    halves(&mut elf, &[52, 32, count, SECTION, count + 2, count + 1]);
    words(&mut elf, &segments);
    elf.extend_from_slice(&data);
    elf.extend_from_slice(&names);
    elf.resize(table_at, 0);
    words(&mut elf, &table);
    elf
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn f072() -> ProbeRsAdapter {
    ProbeRsAdapter {
        session: Some(fake_session("STM32F072RB")),
        ..Default::default()
    }
}

// Program of an image file on a fake F072
fn program(
    image: &[u8],
    format: ImageFormat,
    base_address: Option<u64>,
    skip_sections: &[&str],
) -> (WorkerErrorCode, TargetStateKnowledge, String) {
    let path = temp_path("opi-probe-rs-worker-options");
    std::fs::write(&path, image).unwrap();
    let reply = f072().execute(WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: path.to_str().unwrap().into(),
        format,
        base_address,
        verify: false,
        runs: Vec::new(),
        reset: ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: names(skip_sections),
    });
    let _ = std::fs::remove_file(&path);
    refusal(reply)
}

fn erase(range: Option<Range<u64>>, authorize_destructive: bool, restore: bool) -> WorkerCommand {
    WorkerCommand::FlashErase {
        erase_all: false,
        region: FlashRegion::Main,
        authorize_destructive,
        range: range.map(|range| FlashRange {
            start: range.start,
            end: range.end,
        }),
        restore_unwritten: restore,
    }
}

// Each flag sets its own probe-rs field and no other
// No flag gives the options of a plain program
#[test]
fn each_program_flag_sets_its_own_probe_rs_option() {
    let rows = [
        (ProgramFlags::default(), [false; 5]),
        (
            ProgramFlags {
                verify: true,
                ..Default::default()
            },
            [true, false, false, false, false],
        ),
        (
            ProgramFlags {
                preverify: true,
                ..Default::default()
            },
            [false, true, false, false, false],
        ),
        (
            ProgramFlags {
                disable_double_buffering: true,
                ..Default::default()
            },
            [false, false, true, false, false],
        ),
        (
            ProgramFlags {
                restore_unwritten: true,
                ..Default::default()
            },
            [false, false, false, true, false],
        ),
        (
            ProgramFlags {
                skip_erase: true,
                ..Default::default()
            },
            [false, false, false, false, true],
        ),
    ];
    for (flags, expected) in rows {
        for options in [program_options(flags), reporting_options(flags, |_| {})] {
            assert_eq!(
                [
                    options.verify,
                    options.preverify,
                    options.disable_double_buffering,
                    options.keep_unwritten_bytes,
                    options.skip_erase,
                ],
                expected,
                "{flags:?}"
            );
            assert!(!options.do_chip_erase, "{flags:?}");
        }
    }
}

// Skipped section is not in the loader, the other one stays whole
// Every name asked for has its line, a name the ELF lacks too
#[test]
fn a_skipped_section_is_not_loaded_and_is_named() {
    let elf = elf_of(&[
        (".text", MAIN_FLASH, &BYTES),
        (".extflash", MAIN_FLASH + 0x1000, &[0xA5; 8]),
    ]);
    let path = temp_path("opi-probe-rs-worker-sections");
    std::fs::write(&path, elf).unwrap();
    let text = (u64::from(MAIN_FLASH), BYTES.to_vec());
    let extra = (u64::from(MAIN_FLASH) + 0x1000, vec![0xA5; 8]);
    for (skip, expected) in [
        (names(&[]), vec![text.clone(), extra.clone()]),
        (names(&[".extflash"]), vec![text.clone()]),
        (names(&[".text"]), vec![extra.clone()]),
        (names(&[".absent"]), vec![text.clone(), extra.clone()]),
        (names(&[".absent", ".extflash"]), vec![text.clone()]),
    ] {
        let mut session = fake_session("STM32F072RB");
        let image = ProgramImage {
            path: &path,
            format: ImageFormat::Elf,
            base_address: None,
            runs: &[],
            skip_sections: &skip,
        };
        let loaded = image_loader(
            &mut session,
            crate::families::TargetRegistry::default().registry(),
            &image,
        )
        .unwrap();
        let mut data: Vec<(u64, Vec<u8>)> = loaded
            .loader
            .data()
            .map(|(address, bytes)| (address, bytes.to_vec()))
            .collect();
        data.sort();
        assert_eq!(data, expected, "{skip:?}");
        assert_eq!(loaded.skipped.len(), skip.len(), "{:?}", loaded.skipped);
        for (line, name) in loaded.skipped.iter().zip(&skip) {
            assert!(line.contains(name.as_str()), "{name}: {line}");
        }
    }
    let _ = std::fs::remove_file(&path);
}

// A section the target has no flash for stops the program until it is
// skipped: then the rest goes to the programmer (fake: flash_failed)
#[test]
fn a_program_that_skips_its_external_section_reaches_the_programmer() {
    let elf = elf_of(&[
        (".text", MAIN_FLASH, &BYTES),
        (".extflash", EXTERNAL_FLASH, &BYTES),
    ]);
    let (code, knowledge, message) = program(&elf, ImageFormat::Elf, None, &[]);
    assert_eq!(code, WorkerErrorCode::UnsupportedFlashRegion, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Known);
    let (code, knowledge, message) = program(&elf, ImageFormat::Elf, None, &[".extflash"]);
    assert_eq!(code, WorkerErrorCode::FlashFailed, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Uncertain);
}

// Hex and raw have no sections: refused with the target untouched
// The same images without names reach the programmer
#[test]
fn skipped_sections_of_a_hex_or_raw_image_are_refused_before_the_erase() {
    let hex = b":0400000001020304F2\n:00000001FF\n";
    let base = Some(u64::from(MAIN_FLASH));
    for (image, format, base) in [
        (&hex[..], ImageFormat::Hex, None),
        (&BYTES[..], ImageFormat::Raw, base),
    ] {
        let (code, knowledge, message) = program(image, format, base, &[".extflash"]);
        assert_eq!(code, WorkerErrorCode::UnsupportedOperation, "{message}");
        assert_eq!(knowledge, TargetStateKnowledge::Known, "{message}");
        assert!(message.contains("skip_sections"), "{message}");
    }
    let (code, knowledge, message) = program(&BYTES, ImageFormat::Raw, base, &[]);
    assert_eq!(code, WorkerErrorCode::FlashFailed, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Uncertain);
}

// Range grows to the whole sectors it touches, an exact one stays
#[test]
fn a_range_grows_to_the_sectors_it_touches() {
    let registry = Registry::from_builtin_families();
    for (chip, asked, sectors) in [
        // 2 KiB sectors
        (
            "STM32F072RB",
            0x0800_0900..0x0800_0A00,
            0x0800_0800..0x0800_1000,
        ),
        (
            "STM32F072RB",
            0x0800_0800..0x0800_1000,
            0x0800_0800..0x0800_1000,
        ),
        (
            "STM32F072RB",
            0x0800_0FFF..0x0800_1001,
            0x0800_0800..0x0800_1800,
        ),
        // 128 KiB sectors, last one and across the banks
        (
            "STM32H743VITx",
            0x081E_0000..0x0820_0000,
            0x081E_0000..0x0820_0000,
        ),
        (
            "STM32H743VITx",
            0x081E_0001..0x081E_0002,
            0x081E_0000..0x0820_0000,
        ),
        (
            "STM32H743VITx",
            0x080F_FFFF..0x0810_0001,
            0x080E_0000..0x0812_0000,
        ),
    ] {
        let target = registry.get_target_by_name(chip).unwrap();
        assert_eq!(sectors_of(&target, &asked), sectors, "{chip} {asked:#x?}");
    }
}

// Range outside main flash refused with nothing erased, one inside goes
// to the erase (fake: flash_erase_failed, state unknown)
#[test]
fn a_range_erase_outside_main_flash_is_refused_before_any_erase() {
    for restore in [false, true] {
        for outside in [
            0x2000_0000..0x2000_0800,
            0x1FFF_F800..0x1FFF_F810,
            0x0801_F800..0x0802_0800,
            0x07FF_F800..0x0800_0800,
        ] {
            let (code, knowledge, message) =
                refusal(f072().execute(erase(Some(outside.clone()), true, restore)));
            assert_eq!(
                code,
                WorkerErrorCode::UnsupportedFlashRegion,
                "{outside:#x?}: {message}"
            );
            assert_eq!(knowledge, TargetStateKnowledge::Known, "{message}");
        }
        let inside = 0x0801_0000..0x0801_0800;
        let (code, knowledge, message) =
            refusal(f072().execute(erase(Some(inside), true, restore)));
        assert_eq!(code, WorkerErrorCode::FlashEraseFailed, "{message}");
        assert_eq!(knowledge, TargetStateKnowledge::Uncertain, "{message}");
    }
}

// Erase of a range without destructive authorization is refused
#[test]
fn a_range_erase_needs_destructive_authorization() {
    let (code, knowledge, message) =
        refusal(f072().execute(erase(Some(0x0801_0000..0x0801_0800), false, false)));
    assert_eq!(code, WorkerErrorCode::FlashGateRejected, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Known);
}

// Failed range erase names the sectors of the range, not the whole bank
#[test]
fn a_failed_range_erase_names_only_its_sectors() {
    let asked = 0x0801_0900..0x0801_0A00;
    let (_, _, message) = refusal(f072().execute(erase(Some(asked), true, false)));
    assert!(message.contains("0x08010800..0x08011000"), "{message}");
    assert!(!message.contains("0x08000000"), "{message}");
}

// Compare pass of preverify is reported as its own stage
#[test]
fn compare_is_a_reported_stage() {
    use probe_rs::flashing::{ProgressEvent, ProgressOperation};
    let mut sent = Vec::new();
    {
        let mut options = reporting_options(ProgramFlags::default(), |report| sent.push(report));
        options.progress.emit(ProgressEvent::AddProgressBar {
            operation: ProgressOperation::Compare,
            total: Some(2048),
        });
        options.progress.emit(ProgressEvent::Progress {
            operation: ProgressOperation::Compare,
            size: 1024,
            time: std::time::Duration::ZERO,
        });
    }
    let last = sent.last().expect("a report of the compare");
    assert_eq!(last.stage, FlashStage::Compare);
    assert_eq!((last.bytes_done, last.total_bytes), (1024, 2048));
}

// The image's chip is checked in the registry the session was attached with:
// an image for another chip is refused, a user chip included, which only
// that registry knows; an image for the attached chip is not refused
#[test]
fn a_program_checks_the_images_chip_in_the_registry_the_session_uses() {
    const USER_CHIP: &str = "OPI-USER-DEBUG";
    const BUILT_IN_CHIP: &str = "STM32F072RBTx";
    let program_for = |target: &str, image_chip: &str| {
        let registry = crate::tests::families_registry();
        let session = crate::adapter::open_session(
            probe_rs::probe::fake_probe::FakeProbe::with_mocked_core().into_probe(),
            target,
            false,
            registry.registry(),
        )
        .unwrap();
        let mut adapter = ProbeRsAdapter {
            session: Some(session),
            registry,
            ..Default::default()
        };
        let path = temp_path("opi-probe-rs-worker-image-chip");
        let elf = elf_of(&[
            (".text", MAIN_FLASH, &BYTES),
            (".probe-rs.chip", EXTERNAL_FLASH, image_chip.as_bytes()),
        ]);
        std::fs::write(&path, elf).unwrap();
        let reply = adapter.execute(WorkerCommand::FlashProgram {
            chip_erase: false,
            image_path: path.to_str().unwrap().into(),
            format: ImageFormat::Elf,
            base_address: None,
            verify: false,
            runs: Vec::new(),
            reset: ResetAfterProgram::Run,
            skip_erase: false,
            restore_unwritten: false,
            preverify: false,
            disable_double_buffering: false,
            skip_sections: Vec::new(),
        });
        let _ = std::fs::remove_file(&path);
        refusal(reply)
    };
    let refused = |target: &str, image_chip: &str| {
        format!("the image is built for {image_chip}, but the target is {target}")
    };
    for (target, image_chip) in [(USER_CHIP, BUILT_IN_CHIP), (BUILT_IN_CHIP, USER_CHIP)] {
        let (code, knowledge, message) = program_for(target, image_chip);
        assert_eq!(
            (code, knowledge, message),
            (
                WorkerErrorCode::FlashFailed,
                TargetStateKnowledge::Known,
                refused(target, image_chip)
            ),
            "target {target}, image for {image_chip}"
        );
    }
    // Past the check the fake programmer fails with other words
    for chip in [USER_CHIP, BUILT_IN_CHIP] {
        let (_, _, message) = program_for(chip, chip);
        assert!(
            !message.contains("the image is built for"),
            "{chip}: {message}"
        );
    }
}
