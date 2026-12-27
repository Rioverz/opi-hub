//! Full erase regions and the time a chip erase may take

use std::time::Duration;

use opi_protocol::{EraseRegion, FlashRegion, WorkerCommand, WorkerErrorCode};
use opi_worker_runtime::WorkerAdapter;
use probe_rs::config::Registry;

use crate::adapter::ProbeRsAdapter;
use crate::flash::{
    ProgramFlags, chip_erase_bound, chip_erase_step, erase_all_regions, longest_flash_step,
    program_options,
};
use crate::progress::reporting_options;
use crate::test_support::{fake_session, refusal};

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
// Authorized it runs, fails on the fake probe and names main flash
#[test]
fn a_full_erase_needs_authorization_and_names_the_regions_it_failed_on() {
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
    assert!(message.contains("0x08000000..0x08020000"), "{message}");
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
