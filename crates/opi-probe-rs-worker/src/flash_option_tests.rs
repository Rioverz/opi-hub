//! probe-rs download options, skipped ELF sections and range erase

use std::ops::Range;
use std::sync::Arc;

use opi_protocol::{
    CHIP_ERASE_BY_SECTOR_WARNING, FlashOutcome, FlashRange, FlashRegion, FlashStage, ImageFormat,
    ResetAfterProgram, TargetStateKnowledge, WorkerCommand, WorkerErrorCode, WorkerReply,
};

use opi_worker_runtime::WorkerAdapter;
use probe_rs::architecture::arm::sequences::{
    ArmDebugSequence, DebugEraseSequence, DefaultArmSequence,
};
use probe_rs::architecture::arm::{ArmDebugInterface, ArmError};
use probe_rs::config::{DebugSequence, MemoryAccess, MemoryRegion, Registry};
use probe_rs::flashing::DebugFlashSequence;
use probe_rs::probe::fake_probe::FakeProbe;
use probe_rs::{Permissions, Session};

use crate::adapter::ProbeRsAdapter;
use crate::flash::{
    ProgramFlags, ProgramImage, SkipContext, SkipOutcome, SkippedSection, image_loader,
    image_loader_for, program_options, sectors_of, skip_line,
};
use crate::progress::reporting_options;
use crate::test_support::{attached_on, fake_session, refusal, temp_path};

const MAIN_FLASH: u32 = 0x0800_0000;
// On no memory region of the F072
const EXTERNAL_FLASH: u32 = 0x9000_0000;
const RAM_START: u64 = 0x2000_0000;
const DHCSR_RESET: u32 = 1 << 25;
const BYTES: [u8; 16] = [0x5A; 16];

// Name, address and bytes of one ELF section
type Section<'a> = (&'a str, u32, &'a [u8]);

// Arm ELF32 with one PROGBITS section in its own load segment per row
fn elf_of(sections: &[Section<'_>]) -> Vec<u8> {
    let own: Vec<_> = sections.iter().map(std::slice::from_ref).collect();
    elf_in_segments(&own)
}

// Arm ELF32 with one load segment per row, its PROGBITS sections back to back
fn elf_in_segments(rows: &[&[Section<'_>]]) -> Vec<u8> {
    const HEADER: usize = 52;
    const SEGMENT: usize = 32;
    const SECTION: u16 = 40;
    let len = |bytes: usize| u32::try_from(bytes).unwrap();
    let segment_count = u16::try_from(rows.len()).unwrap();
    let count = u16::try_from(rows.concat().len()).unwrap();
    let mut names = b"\0.shstrtab\0".to_vec();
    let mut data = Vec::new();
    let mut segments: Vec<u32> = Vec::new();
    // Null section
    let mut table: Vec<u32> = vec![0; 10];
    let data_at = HEADER + SEGMENT * rows.len();
    for sections in rows {
        let start = len(data_at + data.len());
        let mut end = start;
        for (name, address, bytes) in *sections {
            let at = len(data_at + data.len());
            let size = len(bytes.len());
            end = at + size;
            table.extend([len(names.len()), 1, 3, *address, at, size, 0, 0, 4, 0]);
            names.extend_from_slice(name.as_bytes());
            names.push(0);
            data.extend_from_slice(bytes);
            data.resize(data.len().next_multiple_of(4), 0);
        }
        let (address, size) = (sections[0].1, end - start);
        segments.extend([1, start, address, address, size, size, 6, 4]);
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
        &[1, rows[0][0].1, len(HEADER), len(table_at), 0x0500_0000],
    );
    halves(
        &mut elf,
        &[52, 32, segment_count, SECTION, count + 2, count + 1],
    );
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

fn erase(range: Option<Range<u64>>, authorize_destructive: bool) -> WorkerCommand {
    WorkerCommand::FlashErase {
        erase_all: false,
        region: FlashRegion::Main,
        authorize_destructive,
        range: range.map(|range| FlashRange {
            start: range.start,
            end: range.end,
        }),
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
        for (section, name) in loaded.skipped.iter().zip(&skip) {
            assert_eq!(&section.name, name);
        }
    }
    let _ = std::fs::remove_file(&path);
}

// .text and .config share a load segment, .table and .crc too, .own is alone
const SHARED_ROWS: [&[Section<'static>]; 3] = [
    &[
        (".text", MAIN_FLASH, &BYTES),
        (".config", MAIN_FLASH + 0x10, &[0xC5; 8]),
    ],
    &[
        (".table", MAIN_FLASH + 0x1000, &[0x7A; 8]),
        (".crc", MAIN_FLASH + 0x1008, &[0xCC; 4]),
    ],
    &[(".own", MAIN_FLASH + 0x2000, &[0x33; 8])],
];

// A skipped section is loaded with its segment while a section there is kept
// Program and verify load the same bytes and tell the same outcome
#[test]
fn a_skipped_section_is_told_written_only_when_its_segment_is_still_loaded() {
    use SkipOutcome::{Missing, Skipped, Written};
    let path = temp_path("opi-probe-rs-worker-segments");
    std::fs::write(&path, elf_in_segments(&SHARED_ROWS)).unwrap();
    let main = u64::from(MAIN_FLASH);
    let (first, second, own) = (main, main + 0x1000, main + 0x2000);
    let rows: [(&[&str], &[u64], &[SkipOutcome]); 6] = [
        (&[".config"], &[first, second, own], &[Written]),
        (&[".own"], &[first, second], &[Skipped]),
        (&[".table", ".crc"], &[first, own], &[Skipped, Skipped]),
        (
            &[".crc", ".text"],
            &[first, second, own],
            &[Written, Written],
        ),
        (
            &[".text", ".config", ".crc"],
            &[second, own],
            &[Skipped, Skipped, Written],
        ),
        (
            &[".own", ".absent", ".config"],
            &[first, second],
            &[Skipped, Missing, Written],
        ),
    ];
    for (skip, loaded_at, outcomes) in rows {
        let skip = names(skip);
        let expected: Vec<_> = skip
            .iter()
            .zip(outcomes)
            .map(|(name, outcome)| SkippedSection {
                name: name.clone(),
                outcome: *outcome,
            })
            .collect();
        for verify in [false, true] {
            let image = ProgramImage {
                path: &path,
                format: ImageFormat::Elf,
                base_address: None,
                runs: &[],
                skip_sections: &skip,
            };
            let loaded = image_loader_for(
                &mut fake_session("STM32F072RB"),
                crate::families::TargetRegistry::default().registry(),
                &image,
                verify,
            )
            .unwrap();
            let mut at: Vec<u64> = loaded.loader.data().map(|(address, _)| address).collect();
            at.sort_unstable();
            assert_eq!(at, loaded_at, "{skip:?}, verify {verify}");
            assert_eq!(loaded.skipped, expected, "verify {verify}");
        }
    }
    let _ = std::fs::remove_file(&path);
}

const SHARED: &str =
    "section .config not skipped: it shares a load segment with a section that is not skipped";
const NOT_WRITTEN: &str = "section .own skipped, not written";
const SECTOR_CAVEAT: &str = "section .own skipped, not written; if a sector it shares is erased, \
                             its old bytes there are lost unless restore_unwritten is true";
const CHIP_ERASED: &str = "section .own skipped, not written; its old bytes are lost if \
                           the chip erase or a sector erase covered them";

// One line per outcome; only a skipped section tells about an erase
#[test]
fn a_skip_line_says_what_became_of_the_section() {
    let program = |restore_unwritten, chip_erased| SkipContext::Program {
        restore_unwritten,
        chip_erased,
    };
    let line = |name: &str, outcome, context| {
        let name = name.to_owned();
        skip_line(&SkippedSection { name, outcome }, context)
    };
    for (context, expected) in [
        (program(false, false), SECTOR_CAVEAT),
        (program(true, false), NOT_WRITTEN),
        (program(false, true), CHIP_ERASED),
        (SkipContext::Verify, "section .own skipped, not compared"),
    ] {
        assert_eq!(line(".own", SkipOutcome::Skipped, context), expected);
        assert_eq!(
            line(".absent", SkipOutcome::Missing, context),
            "section .absent is not in the image, nothing skipped for it"
        );
        assert_eq!(line(".config", SkipOutcome::Written, context), SHARED);
    }
}

// Target code that flashes from the host, all of it or up to one address
#[derive(Debug, Clone, Copy)]
struct HostFlash {
    chip_erase: bool,
    sector_erase: bool,
    fails_at: Option<u64>,
}

impl ArmDebugSequence for HostFlash {
    fn debug_flash_sequence(&self) -> Option<Arc<dyn DebugFlashSequence>> {
        Some(Arc::new(*self))
    }
}

impl DebugFlashSequence for HostFlash {
    fn erase_all(&self, _: &mut Session) -> Result<(), probe_rs::Error> {
        Ok(())
    }

    fn erase_sector(&self, _: &mut Session, _: u64) -> Result<(), probe_rs::Error> {
        Ok(())
    }

    fn program(&self, _: &mut Session, at: u64, _: &[u8]) -> Result<(), probe_rs::Error> {
        if self.fails_at == Some(at) {
            return Err(probe_rs::Error::Other("no write here".to_owned()));
        }
        Ok(())
    }

    fn supports_chip_erase(&self) -> bool {
        self.chip_erase
    }

    fn supports_sector_erase(&self) -> bool {
        self.sector_erase
    }
}

const EITHER_ERASE: HostFlash = HostFlash {
    chip_erase: true,
    sector_erase: true,
    fails_at: None,
};
const SECTORS_ONLY: HostFlash = HostFlash {
    chip_erase: false,
    ..EITHER_ERASE
};
const WHOLE_CHIP_ONLY: HostFlash = HostFlash {
    sector_erase: false,
    ..EITHER_ERASE
};

// Chip that erases itself whole and is written by its flash algorithm
#[derive(Debug)]
struct ErasesItself;

impl DebugEraseSequence for ErasesItself {
    fn erase_all(&self, _: &mut dyn ArmDebugInterface) -> Result<(), ArmError> {
        Ok(())
    }
}

impl ArmDebugSequence for ErasesItself {
    fn debug_erase_sequence(&self) -> Option<Arc<dyn DebugEraseSequence>> {
        Some(Arc::new(Self))
    }
}

// Reply to a command on an F072 with this debug sequence
fn flashed_by(
    probe: FakeProbe,
    sequence: Arc<dyn ArmDebugSequence>,
    command: WorkerCommand,
) -> WorkerReply {
    let mut target = Registry::from_builtin_families()
        .get_target_by_name("STM32F072RB")
        .unwrap();
    target.debug_sequence = DebugSequence::Arm(sequence);
    let session = probe
        .into_probe()
        .attach(target, Permissions::default())
        .unwrap();
    let mut adapter = ProbeRsAdapter {
        session: Some(session),
        ..Default::default()
    };
    adapter.execute(command)
}

// Reply of a chip that is flashed from the host and reads as empty
fn host_flashed(flash: HostFlash, command: WorkerCommand) -> WorkerReply {
    flashed_by(FakeProbe::with_mocked_core(), Arc::new(flash), command)
}

// Outcome of a flash result, with its skip and chip erase lines
fn section_lines(reply: WorkerReply) -> (FlashOutcome, Vec<String>) {
    let WorkerReply::FlashResult {
        outcome,
        mut warnings,
        ..
    } = reply
    else {
        panic!("not a flash result: {reply:?}");
    };
    warnings.retain(|line| line.starts_with("section ") || line == CHIP_ERASE_BY_SECTOR_WARNING);
    (outcome, warnings)
}

// Program of the shared rows and a section in external flash
fn skipping_program(image_path: &str, skip_sections: &[String]) -> WorkerCommand {
    WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: image_path.to_owned(),
        format: ImageFormat::Elf,
        base_address: None,
        verify: false,
        runs: Vec::new(),
        reset: ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: skip_sections.to_vec(),
    }
}

// A chip erase line follows what probe-rs did, not the option asked for
// The external section gets no other line: nobody knows what reached it
#[test]
fn a_program_and_a_verify_tell_what_became_of_each_skipped_section() {
    let path = temp_path("opi-probe-rs-worker-skip-lines");
    let mut rows = SHARED_ROWS.to_vec();
    rows.push(&[(".extflash", EXTERNAL_FLASH, &BYTES)]);
    std::fs::write(&path, elf_in_segments(&rows)).unwrap();
    let image_path = path.to_str().unwrap();
    let skipped = names(&[".config", ".own", ".extflash"]);
    // The fake flash holds nothing, so a program that verifies finds that
    for (option, flash, ending) in [
        ("none", EITHER_ERASE, SECTOR_CAVEAT),
        ("none", WHOLE_CHIP_ONLY, CHIP_ERASED),
        ("verify", EITHER_ERASE, SECTOR_CAVEAT),
        ("preverify", EITHER_ERASE, SECTOR_CAVEAT),
        ("restore_unwritten", EITHER_ERASE, NOT_WRITTEN),
        ("chip_erase", EITHER_ERASE, CHIP_ERASED),
        ("chip_erase", SECTORS_ONLY, SECTOR_CAVEAT),
    ] {
        let mut command = skipping_program(image_path, &skipped);
        let WorkerCommand::FlashProgram {
            chip_erase,
            verify,
            restore_unwritten,
            preverify,
            ..
        } = &mut command
        else {
            unreachable!()
        };
        *chip_erase = option == "chip_erase";
        *verify = option == "verify";
        *restore_unwritten = option == "restore_unwritten";
        *preverify = option == "preverify";
        let external = ending.replace(".own", ".extflash");
        let mut expected = vec![SHARED, ending, &external];
        if *chip_erase && !flash.chip_erase {
            expected.push(CHIP_ERASE_BY_SECTOR_WARNING);
        }
        let outcome = if *verify {
            FlashOutcome::VerifyFailed
        } else {
            FlashOutcome::Programmed
        };
        let (done, lines) = section_lines(host_flashed(flash, command));
        assert_eq!(done, outcome, "{option} on {flash:?}");
        assert_eq!(lines, expected, "{option} on {flash:?}");
    }
    let verify = WorkerCommand::FlashVerify {
        image_path: image_path.to_owned(),
        format: ImageFormat::Elf,
        base_address: None,
        skip_sections: skipped,
    };
    assert_eq!(
        section_lines(host_flashed(EITHER_ERASE, verify)).1,
        [
            SHARED,
            "section .own skipped, not compared",
            "section .extflash skipped, not compared"
        ]
    );
    let _ = std::fs::remove_file(&path);
}

// Lines of a program with nothing to write, and of a chip erase that no
// flash algorithm ran
#[test]
fn a_program_that_changes_nothing_and_a_chip_that_erases_itself_name_the_skipped_section() {
    // The fake flash reads as zero, so it holds this sector already
    const SECTOR: [u8; 0x800] = [0; 0x800];
    let path = temp_path("opi-probe-rs-worker-skip-unusual");
    let elf = elf_of(&[
        (".text", MAIN_FLASH, &SECTOR),
        (".own", MAIN_FLASH + 0x1000, &BYTES),
    ]);
    std::fs::write(&path, elf).unwrap();
    let program = || skipping_program(path.to_str().unwrap(), &names(&[".own"]));
    // Nothing to write, as a write would fail
    let mut same = program();
    if let WorkerCommand::FlashProgram { preverify, .. } = &mut same {
        *preverify = true;
    }
    let no_write = HostFlash {
        fails_at: Some(MAIN_FLASH.into()),
        ..EITHER_ERASE
    };
    let (outcome, lines) = section_lines(host_flashed(no_write, same));
    assert_eq!(outcome, FlashOutcome::Programmed);
    assert_eq!(lines, [SECTOR_CAVEAT]);
    let by_itself: Arc<dyn ArmDebugSequence> = Arc::new(ErasesItself);
    for chip in [by_itself, DefaultArmSequence::create()] {
        let mut whole = program();
        if let WorkerCommand::FlashProgram { chip_erase, .. } = &mut whole {
            *chip_erase = true;
        }
        let (runs_code, ..) = FakeProbe::with_mocked_core_running_routines();
        let (outcome, lines) = section_lines(flashed_by(runs_code, chip.clone(), whole));
        assert_eq!(outcome, FlashOutcome::Programmed);
        assert_eq!(lines, [CHIP_ERASED], "{chip:?}");
    }
    let _ = std::fs::remove_file(&path);
}

// The first segment is written, the second fails: an error has no lines
#[test]
fn a_program_that_fails_after_a_write_says_nothing_of_its_skipped_sections() {
    let path = temp_path("opi-probe-rs-worker-skip-failed");
    std::fs::write(&path, elf_in_segments(&SHARED_ROWS)).unwrap();
    let flash = HostFlash {
        fails_at: Some(u64::from(MAIN_FLASH) + 0x1000),
        ..EITHER_ERASE
    };
    let mut command = skipping_program(path.to_str().unwrap(), &names(&[".config", ".own"]));
    if let WorkerCommand::FlashProgram { base_address, .. } = &mut command {
        *base_address = Some(u64::from(MAIN_FLASH) + 0x2000);
    }
    let (code, knowledge, message) = refusal(host_flashed(flash, command));
    assert_eq!(code, WorkerErrorCode::FlashFailed, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Uncertain, "{message}");
    assert!(message.contains("no write here"), "{message}");
    assert!(!message.contains("section ."), "{message}");
    assert!(!message.contains("base_address"), "{message}");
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
    for outside in [
        0x2000_0000..0x2000_0800,
        0x1FFF_F800..0x1FFF_F810,
        0x0801_F800..0x0802_0800,
        0x07FF_F800..0x0800_0800,
    ] {
        let (code, knowledge, message) =
            refusal(f072().execute(erase(Some(outside.clone()), true)));
        assert_eq!(
            code,
            WorkerErrorCode::UnsupportedFlashRegion,
            "{outside:#x?}: {message}"
        );
        assert_eq!(knowledge, TargetStateKnowledge::Known, "{message}");
    }
    let inside = 0x0801_0000..0x0801_0800;
    let (code, knowledge, message) = refusal(f072().execute(erase(Some(inside), true)));
    assert_eq!(code, WorkerErrorCode::FlashEraseFailed, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Uncertain, "{message}");
}

// Erase of a range without destructive authorization is refused
#[test]
fn a_range_erase_needs_destructive_authorization() {
    let (code, knowledge, message) =
        refusal(f072().execute(erase(Some(0x0801_0000..0x0801_0800), false)));
    assert_eq!(code, WorkerErrorCode::FlashGateRejected, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Known);
}

// Failed range erase names the sectors of the range, not the whole bank
#[test]
fn a_failed_range_erase_names_only_its_sectors() {
    let asked = 0x0801_0900..0x0801_0A00;
    let (_, _, message) = refusal(f072().execute(erase(Some(asked), true)));
    assert!(message.contains("0x08010800..0x08011000"), "{message}");
    assert!(!message.contains("0x08000000"), "{message}");
}

// Reply to an erase on a fake F072 whose routines finish but one, and
// the entry points that ran: init first, then the sector erase
fn erase_runs(failing: Option<u64>, range: Option<Range<u64>>) -> (WorkerReply, Vec<u64>) {
    let (probe, _, runs) = match failing {
        Some(pc) => FakeProbe::with_mocked_core_failing_routine_at(pc),
        None => FakeProbe::with_mocked_core_running_routines(),
    };
    let mut adapter = ProbeRsAdapter {
        session: Some(attached_on(probe, "STM32F072RB")),
        ..Default::default()
    };
    adapter.reset_latch.note(DHCSR_RESET);
    let reply = adapter.execute(erase(range, true));
    // The erase reset the core itself, also when it failed later
    assert!(!adapter.reset_latch.is_set(), "{reply:?}");
    // Routines run in RAM, the attach also starts the core once at 0
    let runs = runs.lock().unwrap();
    let starts = runs.iter().map(|run| run.pc).filter(|pc| *pc >= RAM_START);
    (reply, starts.collect())
}

// Only a sector routine that ran can have erased a part, for an erase
// of a range and of all main flash
#[test]
fn a_failed_erase_says_partly_erased_only_after_its_routine_started() {
    let sectors = 0x0801_0800..0x0801_1000;
    for (range, place) in [
        (Some(sectors), "0x08010800..0x08011000"),
        (None, "0x08000000..0x08020000"),
    ] {
        let (reply, starts) = erase_runs(None, range.clone());
        assert!(
            matches!(reply, WorkerReply::FlashResult { .. }),
            "{reply:?}"
        );
        let [init, sector, ..] = starts[..] else {
            panic!("no sector routine ran: {starts:x?}");
        };
        let partly = "which may be partly erased";
        let not_started = "before any erase step started";
        for (what, reply, text) in [
            (
                "load fails",
                f072().execute(erase(range.clone(), true)),
                format!("{place} {not_started}: "),
            ),
            (
                "init fails",
                erase_runs(Some(init), range.clone()).0,
                format!("{place} {not_started}: "),
            ),
            (
                "sector fails",
                erase_runs(Some(sector), range.clone()).0,
                format!("{place}, {partly}: "),
            ),
        ] {
            let (code, knowledge, message) = refusal(reply);
            assert_eq!(code, WorkerErrorCode::FlashEraseFailed, "{what}: {message}");
            assert_eq!(knowledge, TargetStateKnowledge::Uncertain, "{what}");
            assert!(
                message.starts_with(&format!("erase failed in {text}")),
                "{what}: {message}"
            );
        }
    }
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

// Intel hex of one data record per row at main flash
fn hex_of(rows: &[(u16, &[u8])]) -> Vec<u8> {
    let record = |offset: u16, kind: u8, bytes: &[u8]| {
        let mut all = vec![u8::try_from(bytes.len()).unwrap()];
        all.extend(offset.to_be_bytes());
        all.push(kind);
        all.extend(bytes);
        let sum = all.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
        all.push(sum.wrapping_neg());
        let digits: Vec<_> = all.iter().map(|byte| format!("{byte:02X}")).collect();
        format!(":{}\n", digits.concat())
    };
    let mut text = record(0, 4, &[0x08, 0x00]);
    for (offset, bytes) in rows {
        text += &record(*offset, 0, bytes);
    }
    text += &record(0, 1, &[]);
    text.into_bytes()
}

// Outcome, lowest address and base address lines of a plain program, one with
// restore_unwritten, one with preverify, one with verify, then of a verify
fn flash_addresses(
    image: &[u8],
    format: ImageFormat,
    base_address: Option<u64>,
    skip: &[&str],
) -> [(FlashOutcome, Option<u64>, Vec<String>); 5] {
    let path = temp_path("opi-probe-rs-worker-lowest");
    std::fs::write(&path, image).unwrap();
    let image_path = path.to_str().unwrap();
    let program = |option: &str| {
        let mut command = skipping_program(image_path, &names(skip));
        if let WorkerCommand::FlashProgram {
            format: asked,
            base_address: base,
            restore_unwritten,
            preverify,
            verify,
            ..
        } = &mut command
        {
            (*asked, *base) = (format, base_address);
            *restore_unwritten = option == "restore_unwritten";
            *preverify = option == "preverify";
            *verify = option == "verify";
        }
        command
    };
    let verify = WorkerCommand::FlashVerify {
        image_path: image_path.to_owned(),
        format,
        base_address,
        skip_sections: names(skip),
    };
    let told = [
        program("none"),
        program("restore_unwritten"),
        program("preverify"),
        program("verify"),
        verify,
    ]
    .map(|command| {
        let WorkerReply::FlashResult {
            outcome,
            lowest_address,
            mut warnings,
            ..
        } = host_flashed(EITHER_ERASE, command)
        else {
            panic!("not a flash result");
        };
        warnings.retain(|line| line.contains("base_address"));
        (outcome, lowest_address, warnings)
    });
    let _ = std::fs::remove_file(&path);
    told
}

// The answer is not the first segment of the file, not the start of its sector,
// which restore_unwritten writes too, and not the first segment that differs,
// the only one preverify has to write
// A base address no elf or hex image uses is told once, also after a mismatch
#[test]
fn a_program_and_a_verify_name_the_lowest_address_and_an_unused_base() {
    const SECTOR: u64 = MAIN_FLASH as u64 + 0x800;
    const LOW: u64 = SECTOR + 0x110;
    const HIGH: u64 = MAIN_FLASH as u64 + 0x1000;
    let two = |low_at: u64, low: &[u8], high: &[u8]| {
        elf_of(&[
            (".high", u32::try_from(HIGH).unwrap(), high),
            (".low", u32::try_from(low_at).unwrap(), low),
        ])
    };
    // The fake flash reads as zero, so it holds a sector of zeros already
    let held = [0; 0x800];
    let same = two(SECTOR, &held, &held);
    let low_same = two(SECTOR, &held, &BYTES);
    let other = two(LOW, &BYTES, &BYTES);
    let hex = hex_of(&[(0x1000, &BYTES), (0x910, &BYTES)]);
    // A skipped .text is still written with its segment, unless all of it is skipped
    let shared = elf_in_segments(&SHARED_ROWS);
    let start = u64::from(MAIN_FLASH);
    let below = Some(start);
    let base = Some(u64::from(MAIN_FLASH) + 0x4000);
    let rows: [(&[u8], _, _, &[&str], _, _); 13] = [
        (&same, ImageFormat::Elf, base, &[], SECTOR, true),
        (&low_same, ImageFormat::Elf, base, &[], SECTOR, true),
        (&other, ImageFormat::Elf, base, &[], LOW, true),
        (&other, ImageFormat::Elf, None, &[], LOW, false),
        (&other, ImageFormat::Elf, Some(LOW), &[], LOW, true),
        (&other, ImageFormat::Elf, below, &[], LOW, true),
        (&shared, ImageFormat::Elf, base, &[".text"], start, true),
        (
            &shared,
            ImageFormat::Elf,
            base,
            &[".text", ".config"],
            HIGH,
            true,
        ),
        (&other, ImageFormat::Elf, base, &[".low"], HIGH, true),
        (&other, ImageFormat::Elf, None, &[".high"], LOW, false),
        (&hex, ImageFormat::Hex, base, &[], LOW, true),
        (&hex, ImageFormat::Hex, None, &[], LOW, false),
        (&BYTES, ImageFormat::Raw, Some(HIGH), &[], HIGH, false),
    ];
    for (image, format, base, skip, lowest, unused) in rows {
        let line: Vec<String> = base
            .filter(|_| unused)
            .map(|base| {
                format!(
                    "base_address {base:#010x} was not used: an elf or hex image has its own \
                     addresses (lowest {lowest:#010x})"
                )
            })
            .into_iter()
            .collect();
        let verified = if image == same {
            FlashOutcome::Verified
        } else {
            FlashOutcome::VerifyFailed
        };
        let programmed = (FlashOutcome::Programmed, Some(lowest), line.clone());
        assert_eq!(
            flash_addresses(image, format, base, skip),
            [
                programmed.clone(),
                programmed.clone(),
                programmed,
                (verified, Some(lowest), line.clone()),
                (verified, Some(lowest), line),
            ],
            "{format:?}, base {base:x?}, skip {skip:?}"
        );
    }
}

// Code in ITCM at 0x0 would be the lowest address: the whole image is refused
// before a write, though its other segment is in flash
#[test]
fn an_elf_with_an_itcm_segment_is_refused_before_a_write() {
    let elf = elf_of(&[(".text", MAIN_FLASH, &BYTES), (".itcm", 0, &BYTES)]);
    let path = temp_path("opi-probe-rs-worker-itcm");
    std::fs::write(&path, elf).unwrap();
    let mut target = Registry::from_builtin_families()
        .get_target_by_name("STM32H743VITx")
        .unwrap();
    // A write would work, so only the refusal keeps the flash as it is
    target.debug_sequence = DebugSequence::Arm(Arc::new(EITHER_ERASE));
    let session = FakeProbe::with_mocked_core()
        .into_probe()
        .attach(target, Permissions::default())
        .unwrap();
    let mut adapter = ProbeRsAdapter {
        session: Some(session),
        ..Default::default()
    };
    let reply = adapter.execute(skipping_program(path.to_str().unwrap(), &[]));
    let _ = std::fs::remove_file(&path);
    let (code, knowledge, message) = refusal(reply);
    assert_eq!(code, WorkerErrorCode::UnsupportedFlashRegion, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Known, "{message}");
    assert!(message.contains("0x00000000..0x00000010"), "{message}");
}

// Lines of a program: the base address, the region outside boot flash, the
// skipped section, and a failed reset halt last
#[test]
fn an_unused_base_goes_before_the_other_lines_of_a_program() {
    const DATA_START: u64 = 0x0801_0000;
    let mut target = Registry::from_builtin_families()
        .get_target_by_name("STM32F072RB")
        .unwrap();
    // The upper half of main flash becomes a region the chip does not boot from
    let main = target
        .memory_map
        .iter_mut()
        .find_map(|region| match region {
            MemoryRegion::Nvm(nvm) if nvm.range.contains(&DATA_START) => Some(nvm),
            _ => None,
        });
    let main = main.unwrap();
    let mut data = main.clone();
    main.range.end = DATA_START;
    data.range.start = DATA_START;
    data.name = Some("DATA".to_owned());
    data.access = Some(MemoryAccess {
        boot: false,
        ..data.access.unwrap_or_default()
    });
    target.memory_map.push(MemoryRegion::Nvm(data));
    target.debug_sequence = DebugSequence::Arm(Arc::new(EITHER_ERASE));
    let session = FakeProbe::with_mocked_core()
        .into_probe()
        .attach(target, Permissions::default())
        .unwrap();
    let mut adapter = ProbeRsAdapter {
        session: Some(session),
        ..Default::default()
    };
    let elf = elf_of(&[
        (".text", MAIN_FLASH, &BYTES),
        (".data", MAIN_FLASH + 0x1_0000, &BYTES),
        (".own", MAIN_FLASH + 0x1000, &BYTES),
    ]);
    let path = temp_path("opi-probe-rs-worker-base-first");
    std::fs::write(&path, elf).unwrap();
    let mut command = skipping_program(path.to_str().unwrap(), &names(&[".own"]));
    if let WorkerCommand::FlashProgram {
        base_address,
        reset,
        ..
    } = &mut command
    {
        *base_address = Some(0x0800_4000);
        *reset = ResetAfterProgram::Halt;
    }
    let reply = adapter.execute(command);
    let _ = std::fs::remove_file(&path);
    let WorkerReply::FlashResult { warnings, .. } = reply else {
        panic!("not a flash result: {reply:?}");
    };
    assert_eq!(warnings.len(), 4, "{warnings:?}");
    for (line, start) in warnings.iter().zip([
        "base_address 0x08004000 was not used",
        "image bytes 0x08010000-0x0801000f go to DATA",
        SECTOR_CAVEAT,
        opi_protocol::RESET_HALT_FAILED_WARNING,
    ]) {
        assert!(line.starts_with(start), "{start}: {warnings:?}");
    }
}

// An image without data is at no address, so no line can name one
#[test]
fn a_program_without_data_has_no_lowest_address() {
    let path = temp_path("opi-probe-rs-worker-empty");
    for (image, format) in [
        (hex_of(&[]), ImageFormat::Hex),
        (Vec::new(), ImageFormat::Raw),
    ] {
        std::fs::write(&path, image).unwrap();
        let mut command = skipping_program(path.to_str().unwrap(), &[]);
        if let WorkerCommand::FlashProgram {
            format: asked,
            base_address,
            ..
        } = &mut command
        {
            (*asked, *base_address) = (format, Some(0x0800_4000));
        }
        let reply = host_flashed(EITHER_ERASE, command);
        let WorkerReply::FlashResult {
            bytes_written,
            lowest_address,
            warnings,
            ..
        } = reply
        else {
            panic!("{format:?}: {reply:?}");
        };
        assert_eq!((bytes_written, lowest_address), (0, None), "{format:?}");
        assert!(warnings.is_empty(), "{format:?}: {warnings:?}");
    }
    let _ = std::fs::remove_file(&path);
}

// The lowest chunk is the answer in any order of the chunks
#[test]
fn the_lowest_address_does_not_depend_on_the_chunk_order() {
    let chunks = [0x0800_4000..0x0800_4010, 0x0800_0100..0x0800_0110];
    let mut reply = WorkerReply::erased(Vec::new());
    crate::attached::attach_lowest_address(&mut reply, &chunks);
    assert!(
        matches!(
            reply,
            WorkerReply::FlashResult {
                lowest_address: Some(0x0800_0100),
                ..
            }
        ),
        "{reply:?}"
    );
}
