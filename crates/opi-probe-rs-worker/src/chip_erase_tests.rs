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
