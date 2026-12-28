//! Full erase regions and the time a chip erase may take

use std::sync::Arc;
use std::time::Duration;

use opi_protocol::{
    CHIP_ERASE_BY_SECTOR_WARNING, ERASE_ALL_BY_SECTOR_WARNING, ERASE_ALL_SEQUENCE_WARNING,
    EraseRegion, FALLBACK_ERASE_WARNING, FlashRegion, ImageFormat, ResetAfterProgram,
    WorkerCommand, WorkerErrorCode, WorkerReply,
};
use opi_worker_runtime::WorkerAdapter;
use probe_rs::architecture::arm::sequences::ArmDebugSequence;
use probe_rs::config::{DebugSequence, Registry, Target};
use probe_rs::flashing::{
    CoreEffects, DebugFlashSequence, FlashError, ProgressEvent, ProgressOperation, TargetEffects,
};
use probe_rs::probe::fake_probe::FakeProbe;
use probe_rs::{Permissions, Session};

use crate::adapter::ProbeRsAdapter;
use crate::algorithm_choice_tests::{OwnErase, attached, built_in, two_banks, with_algorithms};
use crate::families::TargetRegistry;
use crate::flash::{
    FullErase, ProgramFlags, chip_erase_bound, chip_erase_lines, chip_erase_step, erase_all_kept,
    erase_all_regions, erase_sequence, longest_flash_step, program_options,
};
use crate::progress::reporting_options;
use crate::test_support::{fake_session, refusal, temp_path};

fn region(start: u64, end: u64, name: &str, erasable: bool) -> EraseRegion {
    EraseRegion {
        start,
        end,
        name: Some(name.into()),
        erasable,
    }
}

// Every flash region in address order, no alias, OTP not erasable
// F072: the option byte region probe-rs adds is an alias
#[test]
fn a_full_erase_lists_every_region_that_is_no_alias() {
    let registry = Registry::from_builtin_families();
    for (chip, expected) in [
        (
            "STM32F072RB",
            vec![region(0x0800_0000, 0x0802_0000, "BANK_1", true)],
        ),
        (
            "STM32H743VITx",
            vec![
                region(0x0800_0000, 0x0810_0000, "BANK_1", true),
                region(0x0810_0000, 0x0820_0000, "BANK_2", true),
            ],
        ),
        (
            "STM32F407VGTx",
            vec![
                region(0x0800_0000, 0x0810_0000, "BANK_1", true),
                region(0x1FFF_7800, 0x1FFF_7A10, "OTP", false),
            ],
        ),
    ] {
        let target = registry.get_target_by_name(chip).unwrap();
        assert_eq!(erase_all_regions(&target), expected, "{chip}");
    }
}

// probe-rs's own limit per algorithm, summed over those a full erase uses
//   F072: 128 sectors of its algorithm x 6 s, H743: 16 x 6 s is under the
//   300 s floor, F407: the floor for main flash and again for OTP
#[test]
fn the_chip_erase_step_is_the_time_probe_rs_allows() {
    let registry = Registry::from_builtin_families();
    for (chip, expected) in [
        ("STM32F072RB", 768_000),
        ("STM32H743VITx", 300_000),
        ("STM32F407VGTx", 600_000),
    ] {
        let target = registry.get_target_by_name(chip).unwrap();
        assert_eq!(chip_erase_step(&target), Some(expected), "{chip}");
        let step = longest_flash_step(&target).unwrap();
        assert!(step < 300_000, "{chip}: plain step {step} grew");
    }
}

// max(sector timeout x sectors, 300 s), both sides of the floor
#[test]
fn the_chip_erase_bound_is_the_sector_time_with_a_floor() {
    let registry = Registry::from_builtin_families();
    let target = registry.get_target_by_name("STM32F072RB").unwrap();
    let main = target
        .flash_algorithms
        .iter()
        .find(|algorithm| algorithm.flash_properties.address_range.start == 0x0800_0000)
        .unwrap();
    // 128 sectors of 2 KiB
    for (sector_timeout_ms, seconds) in [(0, 300), (2000, 300), (2500, 320), (6000, 768)] {
        let mut properties = main.flash_properties.clone();
        properties.erase_sector_timeout = sector_timeout_ms;
        assert_eq!(
            chip_erase_bound(&properties),
            Duration::from_secs(seconds),
            "{sector_timeout_ms} ms"
        );
    }
}

#[test]
fn chip_erase_sets_only_its_own_probe_rs_option() {
    let asked = ProgramFlags {
        chip_erase: true,
        ..Default::default()
    };
    for (flags, expected) in [(ProgramFlags::default(), false), (asked, true)] {
        for options in [program_options(flags), reporting_options(flags, |_| {})] {
            assert_eq!(options.do_chip_erase, expected);
            assert!(!options.skip_erase);
            assert!(!options.preverify);
            assert!(!options.keep_unwritten_bytes);
        }
    }
}

// Full erase without authorization refused, no erase starts
// Authorized it fails on the fake probe before its first erase and says so
#[test]
fn a_full_erase_needs_authorization_and_says_when_it_failed_before_its_first_erase() {
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session("STM32F072RB")),
        ..Default::default()
    };
    let erase = |authorize_destructive| WorkerCommand::FlashErase {
        region: FlashRegion::Main,
        authorize_destructive,
        range: None,
        restore_unwritten: false,
        erase_all: true,
    };
    let (code, _, message) = refusal(adapter.execute(erase(false)));
    assert_ne!(code, WorkerErrorCode::FlashEraseFailed, "{message}");
    let (code, _, message) = refusal(adapter.execute(erase(true)));
    assert_eq!(code, WorkerErrorCode::FlashEraseFailed, "{message}");
    assert!(
        message.contains("full erase failed before its first erase; nothing was erased"),
        "{message}"
    );
    assert!(!message.contains("whole chip erased"), "{message}");
}

/// Flash algorithm name prefix of the `STM32G47x` targets
const G47X_ALGORITHM: &str = "stm32g47x-8x_";

/// Main flash of a 256 KB `STM32G47x`: bank 1 only
const G47X_256KB_BANK_1: std::ops::Range<u64> = 0x0800_0000..0x0804_0000;

/// Every 256 KB `STM32G47x` variant of the registry
const G47X_256KB_VARIANTS: [&str; 17] = [
    "STM32G471CC",
    "STM32G471MC",
    "STM32G471QC",
    "STM32G471RC",
    "STM32G471VC",
    "STM32G473CC",
    "STM32G473MC",
    "STM32G473PC",
    "STM32G473QC",
    "STM32G473RC",
    "STM32G473VC",
    "STM32G474CC",
    "STM32G474MC",
    "STM32G474PC",
    "STM32G474QC",
    "STM32G474RC",
    "STM32G474VC",
];

/// `STM32G47x` variants with 256 KB main flash, each with its flash algorithms
fn g47x_256kb_variants(
    families: &[probe_rs::config::ChipFamily],
) -> std::collections::BTreeMap<String, Vec<String>> {
    families
        .iter()
        .flat_map(|family| &family.variants)
        .filter(|chip| {
            let g47x = chip.name.starts_with("STM32G47");
            let bank_1_is_256kb = chip.memory_map.iter().any(|region| {
                matches!(region, probe_rs::config::MemoryRegion::Nvm(nvm)
                    if !nvm.is_alias
                        && nvm.name.as_deref() == Some("BANK_1")
                        && nvm.range == G47X_256KB_BANK_1)
            });
            g47x && bank_1_is_256kb
        })
        .map(|chip| (chip.name.clone(), chip.flash_algorithms.clone()))
        .collect()
}

/// Variants whose `STM32G47x` algorithm is not the size-aware `_512` one
fn without_the_size_aware_algorithm(
    variants: &std::collections::BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let size_aware = format!("{G47X_ALGORITHM}512");
    let fixed_256 = format!("{G47X_ALGORITHM}256");
    variants
        .iter()
        .filter(|(_, algorithms)| {
            !algorithms.contains(&size_aware) || algorithms.contains(&fixed_256)
        })
        .map(|(name, _)| name.clone())
        .collect()
}

// Every 256 KB STM32G47x names the size-aware algorithm, not the `_256` one
#[test]
fn every_256kb_stm32g47x_uses_the_size_aware_flash_algorithm() {
    let registry = Registry::from_builtin_families();
    let variants = g47x_256kb_variants(registry.families());
    let names: Vec<&str> = variants.keys().map(String::as_str).collect();
    assert_eq!(names, G47X_256KB_VARIANTS);
    assert_eq!(
        without_the_size_aware_algorithm(&variants),
        Vec::<String>::new(),
        "{variants:?}"
    );
}

// The check names a variant whose target data still uses the 256 KB-only algorithm
#[test]
fn a_256kb_stm32g47x_on_the_256kb_only_algorithm_is_named() {
    let mut families = Registry::from_builtin_families().families().to_vec();
    let size_aware = format!("{G47X_ALGORITHM}512");
    let chip = families
        .iter_mut()
        .flat_map(|family| family.variants.iter_mut())
        .find(|chip| chip.name == "STM32G474RC")
        .unwrap();
    for name in &mut chip.flash_algorithms {
        if *name == size_aware {
            *name = format!("{G47X_ALGORITHM}256");
        }
    }
    let variants = g47x_256kb_variants(&families);
    assert_eq!(variants.len(), G47X_256KB_VARIANTS.len());
    assert_eq!(without_the_size_aware_algorithm(&variants), ["STM32G474RC"]);
}

const BANK_1: &str = "0x08000000..0x08020000 (BANK_1)";
const BANK_2: &str = "0x08100000..0x08120000 (BANK_2)";

// Two banks, each with its own algorithm, and the names of the two
fn two_algorithms() -> (Target, [String; 2]) {
    let target = with_algorithms(two_banks(), &[&[false], &[false]]);
    let names = [0x0800_0000, 0x0810_0000].map(|start| algorithm_at(&target, start));
    (target, names)
}

fn builtin(chip: &str) -> Target {
    Registry::from_builtin_families()
        .get_target_by_name(chip)
        .unwrap()
}

// Name of the target's flash algorithm for this address
pub(crate) fn algorithm_at(target: &Target, address: u64) -> String {
    target
        .flash_algorithms
        .iter()
        .find(|algorithm| algorithm.flash_properties.address_range.contains(&address))
        .unwrap()
        .name
        .clone()
}

// probe-rs report of an erase that started a step on a core
fn erase_started() -> TargetEffects {
    let mut core = CoreEffects::default();
    core.flash_change_possible = true;
    let mut effects = TargetEffects::default();
    effects.cores.push(core);
    effects
}

// probe-rs report of what the chip's own code and each algorithm erased
pub(crate) fn erase_report(sequence_ran: bool, chip_erased: &[String]) -> TargetEffects {
    let mut effects = erase_started();
    effects.erase_sequence_ran = sequence_ran;
    effects.chip_erased_algorithms = chip_erased.to_vec();
    effects
}

// F407: BANK_1 and OTP, each served by its own algorithm
fn f407_algorithms(target: &Target) -> (String, String) {
    (
        algorithm_at(target, 0x0800_0000),
        algorithm_at(target, 0x1FFF_7800),
    )
}

// Full erase over a stub that answers each call in turn
//   calls: result and report of the keep-core call, then of the plain one
fn full_erase_with(
    target: &Target,
    mut calls: Vec<(Result<(), FlashError>, TargetEffects)>,
) -> WorkerReply {
    calls.reverse();
    erase_all_kept(
        &FullErase::of(target),
        |_| {},
        |_, _| calls.pop().expect("one call more than scripted"),
    )
}

fn warnings_of(reply: WorkerReply) -> Vec<String> {
    let WorkerReply::FlashResult { warnings, .. } = reply else {
        panic!("not a flash result: {reply:?}");
    };
    warnings
}

fn keep_core_refused() -> FlashError {
    FlashError::KeepCoreRefused {
        reason: "test target".to_owned(),
    }
}

// Two algorithms, one chip erased: each half of the line names its regions
#[test]
fn a_chip_erase_names_the_regions_of_the_algorithm_that_chip_erased() {
    let (target, names) = two_algorithms();
    for (name, covered, other) in [(0, BANK_1, BANK_2), (1, BANK_2, BANK_1)] {
        assert_eq!(
            chip_erase_lines(true, &erase_report(false, &names[name..=name]), &target),
            [format!(
                "chip erase ran with the flash algorithm of {covered}; the flash algorithms of \
                 {other} erased only the sectors the image writes"
            )]
        );
    }
}

// A program into bank 1 tells what its chip erase did, one without tells nothing
#[test]
fn a_program_tells_what_its_chip_erase_did() {
    let line = format!(
        "chip erase ran with the flash algorithm of {BANK_1}; the flash algorithms of \
         {BANK_2} erased only the sectors the image writes"
    );
    let path = temp_path("opi-probe-rs-worker-chip-erase");
    std::fs::write(&path, [1, 2, 3, 4]).unwrap();
    for (chip_erase, expected) in [(true, vec![line]), (false, Vec::new())] {
        let (probe, _, _) = FakeProbe::with_mocked_core_running_routines();
        let (target, _) = two_algorithms();
        let mut adapter = ProbeRsAdapter {
            session: Some(
                probe
                    .into_probe()
                    .attach(target, Permissions::default())
                    .unwrap(),
            ),
            ..Default::default()
        };
        let reply = adapter.execute(WorkerCommand::FlashProgram {
            chip_erase,
            image_path: path.to_str().unwrap().into(),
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
        });
        assert_eq!(warnings_of(reply), expected, "{chip_erase}");
    }
    std::fs::remove_file(&path).unwrap();
}

// The chip's own sequence ran: its line only, no region named
#[test]
fn a_chip_erase_by_the_chips_own_sequence_gives_the_sequence_line_only() {
    let target = builtin("STM32F407VGTx");
    let (bank, _) = f407_algorithms(&target);
    for chip_erased in [Vec::new(), vec![bank]] {
        assert_eq!(
            chip_erase_lines(true, &erase_report(true, &chip_erased), &target),
            [ERASE_ALL_SEQUENCE_WARNING],
            "{chip_erased:?}"
        );
    }
}

// probe-rs reports no chip erase: it erased by sector
#[test]
fn a_chip_erase_that_ran_no_chip_erase_says_it_erased_by_sector() {
    for chip in ["STM32F407VGTx", "STM32F072RB"] {
        assert_eq!(
            chip_erase_lines(true, &TargetEffects::default(), &builtin(chip)),
            [CHIP_ERASE_BY_SECTOR_WARNING],
            "{chip}"
        );
    }
}

// Every algorithm chip erased, the target has one, or only OTP is left,
// which no erase reaches: no covered line
#[test]
fn a_chip_erase_of_every_algorithm_or_of_the_only_one_names_no_regions() {
    let f407 = builtin("STM32F407VGTx");
    let (bank, otp) = f407_algorithms(&f407);
    for chip_erased in [vec![bank.clone()], vec![bank, otp]] {
        let effects = erase_report(false, &chip_erased);
        assert!(
            chip_erase_lines(true, &effects, &f407).is_empty(),
            "{chip_erased:?}"
        );
    }
    let f072 = builtin("STM32F072RB");
    let only = algorithm_at(&f072, 0x0800_0000);
    assert!(chip_erase_lines(true, &erase_report(false, &[only]), &f072).is_empty());
}

// No chip erase asked: no chip erase line, whatever probe-rs reports
#[test]
fn a_program_without_chip_erase_gets_no_chip_erase_line() {
    let target = builtin("STM32F407VGTx");
    let (bank, _) = f407_algorithms(&target);
    for effects in [
        TargetEffects::default(),
        erase_report(true, &[]),
        erase_report(false, &[bank]),
    ] {
        assert!(
            chip_erase_lines(false, &effects, &target).is_empty(),
            "{effects:?}"
        );
    }
}

/// Target code that flashes from the host, with or without a chip erase
#[derive(Debug, Clone, Copy)]
pub(crate) struct HostFlash {
    pub(crate) chip_erase: bool,
}

impl ArmDebugSequence for HostFlash {
    fn debug_flash_sequence(&self) -> Option<Arc<dyn DebugFlashSequence>> {
        Some(Arc::new(*self))
    }
}

impl DebugFlashSequence for HostFlash {
    fn erase_all(&self, _: &mut Session) -> Result<(), probe_rs::Error> {
        unreachable!()
    }

    fn program(&self, _: &mut Session, _: u64, _: &[u8]) -> Result<(), probe_rs::Error> {
        unreachable!()
    }

    fn supports_chip_erase(&self) -> bool {
        self.chip_erase
    }
}

// As probe-rs `erase_all`: only the debug erase sequence counts, a host
// flash sequence does not, with a chip erase of its own or without
#[test]
fn a_host_flash_sequence_is_no_erase_sequence() {
    let host = |chip_erase| DebugSequence::Arm(Arc::new(HostFlash { chip_erase }));
    for (sequence, expected) in [
        (None, false),
        (Some(host(false)), false),
        (Some(host(true)), false),
        (Some(DebugSequence::Arm(Arc::new(OwnErase))), true),
    ] {
        let row = format!("{sequence:?}");
        let mut target = built_in("STM32F072RB");
        if let Some(sequence) = sequence {
            target.debug_sequence = sequence;
        }
        let adapter = attached(target, TargetRegistry::default());
        let session = adapter.session.as_ref().unwrap();
        assert_eq!(erase_sequence(session), expected, "{row}");
    }
}

// The lines follow what probe-rs reports ran: by sector are the regions of
// each algorithm that ran no chip erase, none when the chip's own code ran
#[test]
fn a_full_erase_names_what_probe_rs_reports_it_ran() {
    let (target, names) = two_algorithms();
    let both = format!("{BANK_1}, {BANK_2}");
    for (sequence_ran, chip_erased, by_sector) in [
        (false, &names[..], None),
        (false, &names[..1], Some(BANK_2)),
        (false, &names[1..], Some(BANK_1)),
        (false, &[], Some(&*both)),
        (true, &[], None),
        (true, &names[..1], None),
    ] {
        let row = format!("{sequence_ran} {chip_erased:?}");
        let effects = erase_report(sequence_ran, chip_erased);
        let warnings = warnings_of(full_erase_with(&target, vec![(Ok(()), effects)]));
        let told = warnings
            .iter()
            .find_map(|line| line.strip_prefix(ERASE_ALL_BY_SECTOR_WARNING));
        let expected = by_sector.map(|regions| format!(": {regions}"));
        assert_eq!(told, expected.as_deref(), "{row}: {warnings:?}");
        assert_eq!(
            warnings
                .iter()
                .any(|line| line == ERASE_ALL_SEQUENCE_WARNING),
            sequence_ran,
            "{row}: {warnings:?}"
        );
    }
}

// Keep-core refused, then the plain erase: either call's sequence counts
#[test]
fn a_full_erase_retry_joins_the_sequence_report_of_both_calls() {
    let target = builtin("STM32F407VGTx");
    for (first, second) in [(true, false), (false, true)] {
        let warnings = warnings_of(full_erase_with(
            &target,
            vec![
                (Err(keep_core_refused()), erase_report(first, &[])),
                (Ok(()), erase_report(second, &[])),
            ],
        ));
        assert!(
            warnings.iter().any(|line| line == FALLBACK_ERASE_WARNING),
            "{warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|line| line == ERASE_ALL_SEQUENCE_WARNING),
            "first {first}, second {second}: {warnings:?}"
        );
    }
}

// Keep-core refused, then a failed plain erase: a step either call started
// counts, so the failure names the regions, never "nothing was erased"
#[test]
fn a_full_erase_retry_joins_the_erase_steps_of_both_calls() {
    let target = builtin("STM32F407VGTx");
    let (bank, _) = f407_algorithms(&target);
    let chip_erased = erase_report(false, &[bank]);
    for (first, second) in [
        (chip_erased.clone(), TargetEffects::default()),
        (TargetEffects::default(), chip_erased),
        (erase_started(), TargetEffects::default()),
        (TargetEffects::default(), erase_started()),
    ] {
        let row = format!("{first:?} {second:?}");
        let (code, _, message) = refusal(full_erase_with(
            &target,
            vec![
                (Err(keep_core_refused()), first),
                (Err(FlashError::Verify), second),
            ],
        ));
        assert_eq!(code, WorkerErrorCode::FlashEraseFailed, "{message}");
        assert!(
            message.contains("full erase: done nothing; failed in 0x08000000..0x08100000 (BANK_1)"),
            "{row}: {message}"
        );
    }
}

// A failure tells what probe-rs reports: its own sequence first, then
// whether a step started, then the algorithms that finished
#[test]
fn a_failed_full_erase_names_the_regions_done_and_the_one_that_failed() {
    let (target, names) = two_algorithms();
    let sequence = "the target's own erase sequence failed, any flash may be erased".to_owned();
    let mut only_the_sequence = TargetEffects::default();
    only_the_sequence.erase_sequence_ran = true;
    let nothing = format!("full erase: done nothing; failed in {BANK_1}");
    let second = format!("full erase: done {BANK_1}; failed in {BANK_2}");
    for (ended, effects, expected) in [
        (0, erase_report(true, &names[..1]), sequence.clone()),
        (1, only_the_sequence, sequence),
        (
            0,
            TargetEffects::default(),
            "full erase failed before its first erase; nothing was erased".to_owned(),
        ),
        (0, erase_started(), nothing.clone()),
        (0, erase_report(false, &names[..1]), nothing),
        (1, erase_started(), second.clone()),
        (1, erase_report(false, &names), second),
    ] {
        let row = format!("{ended} {effects:?}");
        let (code, _, message) = refusal(failed_erase(&target, ended, effects, FlashError::Verify));
        assert_eq!(code, WorkerErrorCode::FlashEraseFailed, "{message}");
        assert!(message.starts_with(&expected), "{row}: {message}");
    }
}

// Every algorithm finished, only the core was not restored: no region failed
#[test]
fn a_full_erase_whose_restore_alone_failed_names_no_failed_region() {
    let (target, names) = two_algorithms();
    let failure = FlashError::KeepCoreRestoreFailed {
        run_error: None,
        source: Box::new(FlashError::Verify),
    };
    let reply = failed_erase(&target, 2, erase_report(false, &names), failure);
    let (_, _, message) = refusal(reply);
    let expected =
        format!("full erase: done {BANK_1}, {BANK_2}; the core was not restored, reset the target");
    assert!(message.starts_with(&expected), "{message}");
}

// Full erase that fails after some algorithms finished
fn failed_erase(
    target: &Target,
    ended: usize,
    effects: TargetEffects,
    failure: FlashError,
) -> WorkerReply {
    let mut answer = Some((Err(failure), effects));
    erase_all_kept(
        &FullErase::of(target),
        |_| {},
        |progress, _| {
            for _ in 0..ended {
                progress.emit(ProgressEvent::Finished(ProgressOperation::Erase));
            }
            answer.take().expect("one call")
        },
    )
}
