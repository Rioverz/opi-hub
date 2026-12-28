//! Flash algorithm of a region: probe-rs chooses it, or none is used

use std::sync::Arc;
use std::sync::atomic::Ordering;

use opi_protocol::TargetStateKnowledge::{Known, Uncertain};
use opi_protocol::{ERASE_ALL_SKIPPED_WARNING, ERASE_ALL_WARNING, WorkerCapabilities};
use opi_protocol::{
    FlashRange, FlashRegion, ImageFormat, WorkerCommand, WorkerErrorCode, WorkerReply,
};
use opi_worker_runtime::WorkerAdapter;
use probe_rs::architecture::arm::sequences::{ArmDebugSequence, DebugEraseSequence};
use probe_rs::config::{
    DebugSequence, MemoryRegion, NvmRegion, RawFlashAlgorithm, SectorDescription,
};
use probe_rs::flashing::FlashLoader;
use probe_rs::probe::WireProtocol;
use probe_rs::probe::fake_probe::FakeProbe;
use probe_rs::{Permissions, Target};

use crate::adapter::{Opened, ProbeRsAdapter};
use crate::chip_erase_tests::{algorithm_at, erase_report};
use crate::families::TargetRegistry;
use crate::flash::{FullErase, erase_all_kept, host_algorithm_refusal, no_algorithm_refusal};
use crate::flash::{chip_erase_step, erase_all_regions, has_flash_algorithm, sectors_of};
use crate::test_support::refusal;

const F072: &str = "STM32F072RB";
const H743: &str = "STM32H743VITx";
const RT1040: &str = "MIMXRT1040";
const G553: &str = "STM32G553PBI3";
const WLE4: &str = "STM32WLE4C8";
const BANK_1: &str = "0x08000000..0x08020000 (BANK_1)";
const ADVICE: &str = " Mark one of them `default: true` in your target file.";

// Debug sequence of a target that erases its whole chip by itself
#[derive(Debug)]
pub(crate) struct OwnErase;

impl DebugEraseSequence for OwnErase {}

impl ArmDebugSequence for OwnErase {
    fn debug_erase_sequence(&self) -> Option<Arc<dyn DebugEraseSequence>> {
        Some(Arc::new(Self))
    }
}

pub(crate) fn built_in(chip: &str) -> Target {
    TargetRegistry::default().get(chip).unwrap()
}

// Boot flash regions of the target that are no alias
fn boot_flash(target: &Target) -> Vec<NvmRegion> {
    let regions = target.memory_map.iter();
    regions
        .filter_map(MemoryRegion::as_nvm_region)
        .filter(|region| region.is_boot_memory() && !region.is_alias)
        .cloned()
        .collect()
}

// F072 with a second boot bank (the fake probe cannot attach an H743)
pub(crate) fn two_banks() -> Target {
    let mut target = built_in(F072);
    let mut second = boot_flash(&target).remove(0);
    second.name = Some("BANK_2".into());
    second.range = 0x0810_0000..0x0812_0000;
    target.memory_map.push(MemoryRegion::Nvm(second));
    target
}

// Target with its own main flash algorithm once per entry over each boot
// region in turn, the entry says whether it is marked default
pub(crate) fn with_algorithms(mut target: Target, regions: &[&[bool]]) -> Target {
    let boot = boot_flash(&target);
    assert_eq!(boot.len(), regions.len());
    let covers = |algorithm: &RawFlashAlgorithm| {
        let range = &algorithm.flash_properties.address_range;
        range.start <= boot[0].range.start && boot[0].range.end <= range.end
    };
    let own = target.flash_algorithms.iter().find(|a| covers(a));
    let own = own.unwrap().clone();
    target.flash_algorithms.retain(|a| !covers(a));
    for (region, defaults) in boot.iter().zip(regions) {
        for (index, default) in defaults.iter().enumerate() {
            let mut algorithm = own.clone();
            algorithm.name = format!("{:#x}-{index}", region.range.start);
            algorithm.default = *default;
            algorithm.flash_properties.address_range = region.range.clone();
            target.flash_algorithms.push(algorithm);
        }
    }
    target
}

pub(crate) fn attached(target: Target, registry: TargetRegistry) -> ProbeRsAdapter {
    let probe = FakeProbe::with_mocked_core().into_probe();
    ProbeRsAdapter {
        session: Some(probe.attach(target, Permissions::default()).unwrap()),
        registry,
        ..Default::default()
    }
}

fn erase(erase_all: bool, range: Option<FlashRange>) -> WorkerCommand {
    WorkerCommand::FlashErase {
        region: FlashRegion::Main,
        authorize_destructive: true,
        range,
        erase_all,
    }
}

fn erasable(target: &Target) -> Vec<bool> {
    let regions = erase_all_regions(target);
    regions.iter().map(|region| region.erasable).collect()
}

// Main, range and GDB erase answer the reason and no sectors
#[test]
fn an_erase_with_no_single_algorithm_is_refused_saying_why() {
    let rows: [(&[bool], String); 3] = [
        (
            &[],
            format!("probe-rs has no flash algorithm for {BANK_1}."),
        ),
        (
            &[false, false],
            format!(
                "probe-rs has several flash algorithms for {BANK_1} and none is the default, so it uses none."
            ),
        ),
        (
            &[true, true],
            format!(
                "probe-rs has several flash algorithms for {BANK_1} marked default, so it uses none."
            ),
        ),
    ];
    let range = FlashRange {
        start: 0x0800_0900,
        end: 0x0800_0A00,
    };
    for (defaults, text) in rows {
        let target = with_algorithms(built_in(F072), &[defaults]);
        let mut adapter = attached(target, TargetRegistry::default());
        let gdb = WorkerCommand::FlashEraseRange {
            address: range.start,
            length: range.end - range.start,
        };
        for command in [erase(false, None), erase(false, Some(range)), gdb] {
            let sent = format!("{command:?}");
            assert_eq!(
                refusal(adapter.execute(command)),
                (WorkerErrorCode::FlashEraseFailed, Known, text.clone()),
                "{sent}"
            );
        }
    }
}

// Several algorithms refuse the full erase, an own chip erase too, none
// leaves the region out. The list shows either region as not erasable
#[test]
fn a_full_erase_is_refused_whole_only_for_several_algorithms() {
    let bank = "0x08100000..0x08120000 (BANK_2)";
    for (second, why) in [
        ([false, false], "and none is the default"),
        ([true, true], "marked default"),
    ] {
        let target = with_algorithms(two_banks(), &[&[false], &second]);
        assert_eq!(erasable(&target), [true, false], "{why}");
        let text = format!(
            "probe-rs has several flash algorithms for {bank} {why}, so it uses none. The erase-all erases nothing."
        );
        let mut own_erase = target.clone();
        own_erase.debug_sequence = DebugSequence::Arm(Arc::new(OwnErase));
        for (target, has) in [(target, false), (own_erase, true)] {
            let mut adapter = attached(target, TargetRegistry::default());
            let session = adapter.session.as_ref().unwrap();
            assert_eq!(session.has_sequence_erase_all(), has);
            assert_eq!(
                refusal(adapter.execute(erase(true, None))),
                (WorkerErrorCode::FlashEraseFailed, Known, text.clone()),
                "{has}"
            );
        }
    }
    let target = with_algorithms(two_banks(), &[&[false], &[]]);
    assert_eq!(erasable(&target), [true, false]);
    // Not refused: the fake probe fails to load the algorithm of the first bank
    let (code, _, message) =
        refusal(attached(target, TargetRegistry::default()).execute(erase(true, None)));
    assert_eq!(code, WorkerErrorCode::FlashEraseFailed, "{message}");
    let tried = "full erase failed before its first erase; nothing was erased";
    assert!(message.contains(tried), "{message}");
}

// The last algorithm of the target runs on the host: no code for the core
fn on_the_host(mut target: Target) -> Target {
    target
        .flash_algorithms
        .last_mut()
        .unwrap()
        .instructions
        .clear();
    target
}

fn host_text(place: &str) -> String {
    format!(
        "Erase is not supported for {place}: its flash algorithm runs on the host and has no erase routine to load. Nothing was erased."
    )
}

// Main, range, GDB and full erase by a host algorithm: refused before the core
// is read. The full erase is not, where the chip erases by its own sequence
#[test]
fn an_erase_by_a_host_algorithm_is_refused_before_the_core_is_read() {
    let range = FlashRange {
        start: 0x0800_0900,
        end: 0x0800_0A00,
    };
    let gdb = WorkerCommand::FlashEraseRange {
        address: range.start,
        length: range.end - range.start,
    };
    let host = on_the_host(with_algorithms(built_in(F072), &[&[false]]));
    let mut own_erase = host.clone();
    own_erase.debug_sequence = DebugSequence::Arm(Arc::new(OwnErase));
    let refused = (
        WorkerErrorCode::UnsupportedOperation,
        Known,
        host_text(BANK_1),
    );
    for (target, has) in [(host, false), (own_erase, true)] {
        assert_eq!(erasable(&target), [has]);
        let (probe, core) = FakeProbe::with_mocked_core_observable();
        let session = probe.into_probe().attach(target, Permissions::default());
        let mut adapter = ProbeRsAdapter {
            session: Some(session.unwrap()),
            ..Default::default()
        };
        // Stays set until the first read of the core's status
        core.fail_status_read.store(true, Ordering::Relaxed);
        for command in [erase(false, None), erase(false, Some(range)), gdb.clone()] {
            let sent = format!("{command:?}");
            assert_eq!(refusal(adapter.execute(command)), refused, "{sent}");
        }
        let full = refusal(adapter.execute(erase(true, None)));
        assert_eq!(full == refused, !has, "{full:?}");
        // The own sequence was called: its error, it erases nothing
        assert_eq!(full.2.contains("erase_all"), has, "{full:?}");
        assert!(core.fail_status_read.load(Ordering::Relaxed), "{has}");
    }
}

// Only the second bank has a host algorithm: an erase is refused when it meets
// that bank, and names it
#[test]
fn only_an_erase_that_meets_the_region_of_a_host_algorithm_is_refused() {
    let target = on_the_host(with_algorithms(two_banks(), &[&[false], &[false]]));
    assert_eq!(erasable(&target), [true, false]);
    let mut adapter = attached(target, TargetRegistry::default());
    let first = FlashRange {
        start: 0x0800_0000,
        end: 0x0800_0800,
    };
    for (command, met) in [
        (erase(false, None), true),
        (erase(true, None), true),
        (erase(false, Some(first)), false),
    ] {
        let sent = format!("{command:?}");
        let (code, _, message) = refusal(adapter.execute(command));
        let expected = host_text("0x08100000..0x08120000 (BANK_2)");
        assert_eq!(message == expected, met, "{sent}: {message}");
        let unsupported = code == WorkerErrorCode::UnsupportedOperation;
        assert_eq!(unsupported, met, "{sent}: {message}");
    }
}

// Built-in chips with a host algorithm: the second erases its whole chip by its
// own sequence, so only its main and range erases are refused
#[test]
fn the_built_in_chips_with_a_host_algorithm_refuse_its_erase() {
    for (chip, main, place, sequence) in [
        (
            "GD32H737VG",
            0x0800_0000..0x0810_0000,
            "0x08000000..0x08100000 (IROM1)",
            false,
        ),
        ("CC2340R5", 0..0x8_0000, "0x00000000..0x00080000", true),
    ] {
        let target = built_in(chip);
        let listed = erasable(&target);
        assert!(!listed.is_empty(), "{chip}");
        assert!(listed.iter().all(|shown| *shown == sequence), "{chip}");
        let refused = (
            WorkerErrorCode::UnsupportedOperation,
            Known,
            host_text(place),
        );
        for range in [main.clone(), main.start + 0x900..main.start + 0xA00] {
            let reply = host_algorithm_refusal(&target, &[range]);
            assert_eq!(refusal(reply.unwrap()), refused, "{chip}");
        }
        let full = FullErase::of(&target).refusal(false).map(refusal);
        assert_eq!(full, (!sequence).then_some(refused), "{chip}");
    }
    // The main flash has an algorithm for the core, the region behind it a host
    // one: neither its main nor its range erase is refused
    let target = built_in("CC2745R10Q1");
    let code = WorkerErrorCode::FlashEraseFailed;
    for range in [0..0xE_8000, 0x900..0xA00] {
        let ranges = [range];
        assert_eq!(host_algorithm_refusal(&target, &ranges), None);
        assert_eq!(no_algorithm_refusal(&target, &ranges, code, false), None);
    }
}

// A range that starts where a region with no algorithm ends is past it:
// not refused for it. One byte earlier it is
#[test]
fn a_range_starting_at_the_end_of_a_region_is_not_in_that_region() {
    let target = with_algorithms(built_in(F072), &[&[]]);
    let code = WorkerErrorCode::FlashEraseFailed;
    let refused = |start: u64| {
        let range = start..0x0802_0100;
        no_algorithm_refusal(&target, &[range], code, false)
    };
    assert_eq!(refused(0x0802_0000), None);
    assert_eq!(
        refusal(refused(0x0801_FFFF).unwrap()),
        (
            code,
            Known,
            format!("probe-rs has no flash algorithm for {BANK_1}.")
        ),
    );
}

// A full erase that ends names the region it left out, no algorithm for it,
// and reports the size of the other alone
#[test]
fn a_full_erase_names_the_region_it_did_not_hand_to_the_erase() {
    let target = with_algorithms(two_banks(), &[&[false], &[]]);
    let full = FullErase::of(&target);
    let effects = erase_report(false, &[algorithm_at(&target, 0x0800_0000)]);
    let mut sizes = Vec::new();
    let reply = erase_all_kept(
        &full,
        |report| sizes.push((report.bytes_done, report.total_bytes)),
        |_, _| (Ok(()), effects.clone()),
    );
    assert_eq!(sizes, [(0, 0x2_0000), (0x2_0000, 0x2_0000)]);
    assert_eq!(
        reply,
        WorkerReply::erased(vec![
            format!("{ERASE_ALL_WARNING}: {BANK_1}"),
            format!("{ERASE_ALL_SKIPPED_WARNING}: 0x08100000..0x08120000 (BANK_2)"),
        ])
    );
}

// Only a chip of the user's own file, by chip or package name, gets the
// advice, and only where marking one default helps
#[test]
fn only_a_chip_from_a_user_file_is_told_to_mark_a_default() {
    let message = |chip: &str, user: bool, defaults: &[bool], erase_all: bool| {
        let registry = if user {
            crate::tests::families_registry()
        } else {
            TargetRegistry::default()
        };
        let target = with_algorithms(registry.get(chip).unwrap(), &[defaults]);
        refusal(attached(target, registry).execute(erase(erase_all, None))).2
    };
    for chip in ["STM32F030C6", "STM32F030C6Tx"] {
        for erase_all in [false, true] {
            let advised = message(chip, true, &[false, false], erase_all);
            assert!(advised.ends_with(ADVICE), "{chip}: {advised}");
            let plain = message(chip, false, &[false, false], erase_all);
            assert_eq!(format!("{plain}{ADVICE}"), advised, "{chip}");
        }
        for defaults in [&[][..], &[true, true]] {
            let text = message(chip, true, defaults, false);
            assert!(!text.contains("default: true"), "{chip}: {text}");
        }
    }
}

// Sectors come from the algorithm probe-rs uses, on the floor chips too
#[test]
fn an_erase_grows_to_the_sectors_of_the_algorithm_probe_rs_uses() {
    for chip in [H743, "STM32L432KCUx"] {
        let target = built_in(chip);
        assert!(!boot_flash(&target).is_empty(), "{chip}");
        for region in boot_flash(&target) {
            let used = FlashLoader::get_flash_algorithm_for_region(
                &region,
                &target,
                &region.cores[0],
                &[],
            );
            let start = region.range.start;
            let sector = used.unwrap().flash_properties.sector_info(start).unwrap();
            assert_eq!(
                sectors_of(&target, &(start + 1..start + 2)),
                start..start + sector.size,
                "{chip}"
            );
        }
    }
    // Second of two algorithms has 4 KiB sectors in place of 2 KiB
    let asked = 0x0800_0900..0x0800_0A00;
    for (defaults, sectors) in [
        ([true, false], 0x0800_0800..0x0800_1000),
        ([false, true], 0x0800_0000..0x0800_1000),
        ([false, false], asked.clone()),
    ] {
        let mut target = with_algorithms(built_in(F072), &[&defaults]);
        let second = target.flash_algorithms.last_mut().unwrap();
        second.flash_properties.sectors = vec![SectorDescription {
            size: 0x1000,
            address: 0,
        }];
        assert_eq!(sectors_of(&target, &asked), sectors, "{defaults:?}");
    }
}

// Slowest algorithm of each refused region, whatever its place in the
// list, plus the others: 8 sectors of 128 KiB a bank, at least 300 s
#[test]
fn the_chip_erase_time_counts_the_slowest_algorithm_of_a_refused_region() {
    const TWO: &[bool] = &[false, false];
    const ONE: &[bool] = &[false];
    for (regions, timeouts, expected) in [
        ([TWO, ONE], &[100_000, 50_000, 0][..], 1_100_000),
        ([TWO, ONE], &[50_000, 100_000, 0], 1_100_000),
        ([TWO, TWO], &[50_000, 100_000, 100_000, 0], 1_600_000),
        ([ONE, &[]], &[100_000], 800_000),
    ] {
        let mut target = with_algorithms(built_in(H743), &regions);
        let first = target.flash_algorithms.len() - timeouts.len();
        for (algorithm, timeout) in target.flash_algorithms[first..].iter_mut().zip(timeouts) {
            algorithm.flash_properties.erase_sector_timeout = *timeout;
        }
        assert_eq!(chip_erase_step(&target), Some(expected), "{timeouts:?}");
    }
}

// True once probe-rs uses one algorithm for any region that is no alias
#[test]
fn flash_is_a_capability_with_one_algorithm_for_any_flash_region() {
    for (chip, expected) in [
        (H743, true),
        ("STM32L432KCUx", true),
        (F072, true),
        // No region marked boot
        (RT1040, true),
        // Second boot region with no algorithm
        (G553, true),
        (WLE4, false),
    ] {
        assert_eq!(has_flash_algorithm(&built_in(chip)), expected, "{chip}");
    }
    for (regions, expected) in [
        ([&[false][..], &[]], true),
        ([&[], &[false]], true),
        ([&[false, false], &[false]], true),
        ([&[], &[]], false),
        ([&[false, false], &[true, true]], false),
    ] {
        let target = with_algorithms(two_banks(), &regions);
        assert_eq!(has_flash_algorithm(&target), expected, "{regions:?}");
    }
    let mut target = with_algorithms(two_banks(), &[&[false], &[]]);
    for region in &mut target.memory_map {
        if let MemoryRegion::Nvm(region) = region
            && region.range.start == 0x0800_0000
        {
            region.is_alias = true;
        }
    }
    assert!(!has_flash_algorithm(&target), "only an alias");
}

// Attach reply carries the capability, and no flash step without it
// (opi-hub then refuses a flash before it asks the worker)
#[test]
fn an_attach_reply_carries_whether_the_chip_can_be_flashed() {
    for (chip, flash) in [(RT1040, true), (G553, true), (WLE4, false)] {
        let opened = Opened {
            probe: FakeProbe::with_mocked_core().into_probe(),
            serial: None,
            before: Some(WireProtocol::Swd),
        };
        let reply = ProbeRsAdapter::default().attach_opened(Some(chip), opened, None, false, None);
        let WorkerReply::Attached {
            capabilities,
            flash_step_ms,
            ..
        } = reply
        else {
            panic!("{chip}: {reply:?}")
        };
        let told = capabilities.unwrap();
        assert!(told.debug && !told.trace, "{chip}: {told:?}");
        assert_eq!(told.flash, flash, "{chip}");
        assert_eq!(flash_step_ms.is_some(), flash, "{chip}");
    }
}

// Attach reply says whether a full erase runs the chip's own erase sequence:
// two chips of one vendor, only the first has one
#[test]
fn an_attach_reply_carries_whether_the_chip_erases_by_its_own_sequence() {
    for (chip, own) in [
        ("EFR32MG24A010F768IM40", true),
        ("EFR32MG22C224F512IM40", false),
    ] {
        let opened = Opened {
            probe: FakeProbe::with_mocked_core().into_probe(),
            serial: None,
            before: Some(WireProtocol::Swd),
        };
        let reply = ProbeRsAdapter::default().attach_opened(Some(chip), opened, None, false, None);
        let WorkerReply::Attached { erase_sequence, .. } = reply else {
            panic!("{chip}: {reply:?}")
        };
        assert_eq!(erase_sequence, own, "{chip}");
    }
}

// A core that reports no breakpoint unit has no hardware breakpoints
#[test]
fn zero_breakpoint_units_are_no_hardware_breakpoints_capability() {
    assert_eq!(
        ProbeRsAdapter::default().capabilities(Some(0), Some(4)),
        WorkerCapabilities {
            debug: true,
            flash: false,
            hardware_breakpoints: false,
            watchpoints: true,
            trace: false,
        }
    );
}

// A core that reports no watchpoint unit has no watchpoints
#[test]
fn zero_watchpoint_units_are_no_watchpoints_capability() {
    assert_eq!(
        ProbeRsAdapter::default().capabilities(Some(6), Some(0)),
        WorkerCapabilities {
            debug: true,
            flash: false,
            hardware_breakpoints: true,
            watchpoints: false,
            trace: false,
        }
    );
}

// Image in a region with no single algorithm is refused as an erase is
// Refused before the programmer, which the fake probe fails
#[test]
fn a_program_with_no_single_algorithm_is_refused_before_it_starts() {
    let program = |target: Target, registry: TargetRegistry, base| {
        refusal(crate::tests::flash(
            &mut attached(target, registry),
            &[0x5A; 16],
            ImageFormat::Raw,
            Some(base),
        ))
    };
    let refused = |text: String| (WorkerErrorCode::FlashFailed, Known, text);
    let none = |region: &str| refused(format!("probe-rs has no flash algorithm for {region}."));
    for (chip, base, region) in [
        (WLE4, 0x0800_0000, "0x08000000..0x08010000 (BANK_1)"),
        (G553, 0x0C00_0000, "0x0c000000..0x0c020000 (FLASH_S)"),
    ] {
        let told = program(built_in(chip), TargetRegistry::default(), base);
        assert_eq!(told, none(region), "{chip}");
    }
    let (code, knowledge, message) =
        program(built_in(G553), TargetRegistry::default(), 0x0800_0000);
    assert_eq!(code, WorkerErrorCode::FlashFailed, "{message}");
    assert_eq!(knowledge, Uncertain);
    // Several and no default, the advice only for a chip of the user's file
    let several = format!(
        "probe-rs has several flash algorithms for {BANK_1} and none is the default, so it uses none."
    );
    let target = with_algorithms(built_in(F072), &[&[false, false]]);
    let told = program(target, TargetRegistry::default(), 0x0800_0000);
    assert_eq!(told, refused(several));
    let registry = crate::tests::families_registry();
    let target = with_algorithms(registry.get("STM32F030C6").unwrap(), &[&[false, false]]);
    let (_, _, advised) = program(target, registry, 0x0800_0000);
    assert!(advised.ends_with(ADVICE), "{advised}");
}
