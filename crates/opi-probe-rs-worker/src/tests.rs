use std::ops::Range;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use opi_worker_runtime::{OpenTime, WorkerAdapter};
use probe_rs::config::{
    FlashProperties, GenericRegion, MemoryAccess, MemoryRegion, NvmRegion, RamRegion,
    RawFlashAlgorithm, Registry,
};
use probe_rs::probe::fake_probe::{FakeProbe, MockCoreHandles};
use probe_rs::{MemoryInterface, Permissions, Session};

use opi_protocol::{
    DetachState, FlashOutcome, FlashRegion, HostOs, ImageFormat, ImageRun, ProbeProtocol,
    ResetAfterProgram, TargetStateKnowledge, TargetTransport, WorkerCommand, WorkerDetachReason,
    WorkerErrorCode, WorkerReply,
};

use crate::adapter::open_session;
use crate::core_state::{
    DEMCR, DHCSR, FP_CTRL, ResetLatch, find_register, note_reset, note_reset_if, reset_catch_set,
    restore_after_reset,
};
use crate::families::TargetRegistry;
use crate::semihosting::Console;
use crate::test_support::{
    attached_on, every_worker_command, fake_session, refusal, temp_path, worker_command_place,
};
use sha2::{Digest, Sha256};

use super::{
    MESSAGE_CUT_MARK, MESSAGE_MAX_CHARS, NO_MAIN_FLASH, OPEN_TIME, OutsideMain, ProbeRsAdapter,
    WORKSPACE_MANIFEST, attached_reply, classify, clear_left_watchpoints, detach, erase_range_of,
    erase_ranges, error_text, fork_revision, listed_state, listing_has_no_bus, main_ranges,
    open_failure, outside_main, pinned_revision, pinned_version, probe_rs_version, probe_selector,
    probed, program_options, select_one, stable_selector, usb_listing, watch_access,
};
use crate::discovery::usb_probe;
use crate::failure::{on_other_driver, open_refused};

fn listed_probe(serial: Option<&str>, interface: Option<u8>) -> probe_rs::probe::DebugProbeInfo {
    probe_rs::probe::DebugProbeInfo::new(
        "CMSIS-DAP",
        0x0d28,
        0x0204,
        serial.map(str::to_owned),
        &probe_rs::probe::cmsisdap::CmsisDapFactory,
        interface,
        false,
    )
}

fn selection_error(reply: WorkerReply) -> String {
    match reply {
        WorkerReply::Error { code, message, .. } => {
            assert_eq!(code, WorkerErrorCode::ProbeSelectionRequired);
            message
        }
        other => panic!("expected a selection error, got {other:?}"),
    }
}

#[test]
fn a_failed_open_names_the_os_cause() {
    use probe_rs::probe::{DebugProbeError, ProbeCreationError};
    let failure = DebugProbeError::ProbeCouldNotBeCreated(ProbeCreationError::Usb(
        std::io::Error::other("failed to open device (error 5)"),
    ));
    let WorkerReply::Error {
        code,
        message,
        target_state_uncertain,
        ..
    } = open_failure(&failure, None, HostOs::Windows)
    else {
        panic!("expected an error reply");
    };
    assert_eq!(code, WorkerErrorCode::ProbeOpenFailed);
    assert_eq!(target_state_uncertain, TargetStateKnowledge::Known);
    // OS text differs by host (check only its start and cause)
    assert!(
        message.starts_with("The debug probe could not be created."),
        "{message}"
    );
    assert!(message.contains("error 5"), "{message}");
}

// Failed open whose USB claim ended with this error
fn claim_failure(error: std::io::Error) -> probe_rs::probe::DebugProbeError {
    use probe_rs::probe::{DebugProbeError, ProbeCreationError};
    DebugProbeError::ProbeCouldNotBeCreated(ProbeCreationError::Usb(error))
}

fn refused_open(reply: WorkerReply) -> (WorkerErrorCode, String) {
    let WorkerReply::Error { code, message, .. } = reply else {
        panic!("expected an error reply");
    };
    (code, message)
}

// Only the engine's word makes a probe busy, not the io error's kind
#[test]
fn a_probe_held_by_another_program_fails_the_open_as_busy() {
    let failure = claim_failure(std::io::Error::new(
        std::io::ErrorKind::ResourceBusy,
        "interface is held",
    ));
    let (code, message) = refused_open(open_refused(&failure, true, false));
    assert_eq!(code, WorkerErrorCode::ProbeBusy);
    assert!(message.ends_with("interface is held"), "{message}");
    let dap = Some(ProbeProtocol::CmsisDap);
    assert_eq!(
        refused_open(open_failure(&failure, dap, HostOs::Windows)),
        (WorkerErrorCode::ProbeOpenFailed, message)
    );
}

const DRIVER_ADVICE: &str = ": A probe is connected but its USB interface is probably not on the WinUSB driver: \
                             bind it with Zadig (https://zadig.akeo.ie): Options, List All Devices, pick the \
                             probe's debug interface, choose WinUSB, Install Driver. Rebinding can stop other \
                             debug tools that use the vendor's driver. Then reconnect the probe and attach again.";

// nusb has one error kind for these texts, only some name the driver
#[test]
fn only_a_windows_cmsis_dap_open_on_another_driver_gets_the_driver_advice() {
    let dap = Some(ProbeProtocol::CmsisDap);
    for (text, wrong_driver) in [
        ("could not determine driver for interface", true),
        ("incompatible driver is installed for this interface", true),
        ("incompatible driver is installed for this device", true),
        ("Could not find DeviceInterfaceGUIDs in registry", false),
        ("failed to find device path for WinUSB interface", false),
        ("set_configuration not supported by WinUSB", false),
        ("reset not supported by WinUSB", false),
    ] {
        for (protocol, host, asked) in [
            (dap, HostOs::Windows, true),
            (dap, HostOs::Linux, false),
            (dap, HostOs::Unsupported, false),
            (Some(ProbeProtocol::Jlink), HostOs::Windows, false),
            (None, HostOs::Windows, false),
        ] {
            assert_eq!(
                on_other_driver(text, protocol, host),
                wrong_driver && asked,
                "{text} {protocol:?} {host:?}"
            );
        }
    }
    let failure = claim_failure(std::io::Error::other("wrong driver"));
    let (code, refusal) = refused_open(open_refused(&failure, false, false));
    assert_eq!(code, WorkerErrorCode::ProbeOpenFailed);
    assert!(refusal.ends_with("wrong driver"), "{refusal}");
    assert_eq!(
        refused_open(open_refused(&failure, false, true)),
        (code, format!("{refusal}{DRIVER_ADVICE}"))
    );
}

#[test]
fn a_long_open_refusal_is_cut_and_keeps_the_whole_driver_advice() {
    let failure = claim_failure(std::io::Error::other("x".repeat(MESSAGE_MAX_CHARS)));
    let (_, message) = refused_open(open_refused(&failure, false, true));
    assert_eq!(message.chars().count(), MESSAGE_MAX_CHARS);
    let refusal = message.strip_suffix(DRIVER_ADVICE).expect("whole advice");
    assert!(refusal.ends_with(MESSAGE_CUT_MARK), "{refusal}");
}

// /dev/null is no USB device, so nusb refuses it with an error of its own
#[cfg(target_os = "linux")]
#[test]
fn the_text_of_a_nusb_error_is_read_through_the_io_error() {
    use crate::failure::nusb_text;
    use nusb::MaybeFuture;
    let null = std::fs::File::open("/dev/null").unwrap();
    let refused = nusb::Device::from_fd(null.into()).wait().unwrap_err();
    let text = refused.to_string();
    assert_eq!(nusb_text(&claim_failure(refused.into())), Some(text));
    let other = claim_failure(std::io::Error::other("incompatible driver"));
    assert_eq!(nusb_text(&other), None);
}

#[test]
fn the_worker_opens_only_the_probe_its_selector_names() {
    let wanted = listed_probe(Some("B"), Some(1));
    let selector = stable_selector(&wanted).unwrap();
    let chosen = select_one(
        vec![listed_probe(Some("A"), Some(1)), wanted],
        Some(&selector),
    )
    .unwrap();
    assert_eq!(
        usb_probe(&chosen).unwrap().serial_number.as_deref(),
        Some("B")
    );
}

#[test]
fn zero_or_two_matching_probes_need_a_selection_and_one_is_opened() {
    let two = || vec![listed_probe(Some("A"), None), listed_probe(Some("B"), None)];
    let message = selection_error(*select_one(two(), None).unwrap_err());
    assert!(message.ends_with("found 2"), "{message}");
    let message = selection_error(*select_one(two(), Some("usb:0000:0000:-:-")).unwrap_err());
    assert!(message.ends_with("found 0"), "{message}");
    let only = select_one(vec![listed_probe(Some("A"), None)], None).unwrap();
    assert_eq!(
        usb_probe(&only).unwrap().serial_number.as_deref(),
        Some("A")
    );
}

#[test]
fn the_fork_revision_is_the_root_manifests_probe_rs_rev() {
    let rev = "0123456789abcdef0123456789abcdef01234567";
    let pinned = |rev: &str| {
        format!(
            "[workspace.dependencies]\nprobe-rs = {{ git = \"https://github.com/Rioverz/opi-engine\", rev = \"{rev}\" }}\n"
        )
    };
    assert_eq!(pinned_revision(&pinned(rev)).as_deref(), Ok(rev));
    for manifest in [
        "",
        "[workspace.dependencies]\nserde = \"1\"\n",
        "[workspace.dependencies]\nprobe-rs = { git = \"https://github.com/Rioverz/opi-engine\" }\n",
        // Table form refused here (Python reader accepts it)
        "[workspace.dependencies.probe-rs]\ngit = \"https://github.com/Rioverz/opi-engine\"\nrev = \"0123456789abcdef0123456789abcdef01234567\"\n",
    ] {
        assert!(pinned_revision(manifest).is_err(), "{manifest:?}");
    }
    for bad in [
        &rev[..12],
        &rev.to_uppercase(),
        &"g".repeat(40),
        &format!("{rev}0"),
    ] {
        assert!(pinned_revision(&pinned(bad)).is_err(), "{bad}");
    }
    assert_eq!(
        pinned_revision(WORKSPACE_MANIFEST).as_deref(),
        Ok(fork_revision())
    );
}

#[test]
fn the_probe_rs_version_is_the_root_manifests() {
    let rev = "0123456789abcdef0123456789abcdef01234567";
    let line = |fields: &str| format!("[workspace.dependencies]\nprobe-rs = {{ {fields} }}\n");
    // Version before or after rev (no split takes other field quote)
    for fields in [
        format!(
            "git = \"https://github.com/Rioverz/opi-engine\", rev = \"{rev}\", version = \"=1.22.333\""
        ),
        format!(
            "version = \"=1.22.333\", git = \"https://github.com/Rioverz/opi-engine\", rev = \"{rev}\""
        ),
    ] {
        assert_eq!(pinned_version(&line(&fields)).as_deref(), Ok("1.22.333"));
        assert_eq!(pinned_revision(&line(&fields)).as_deref(), Ok(rev));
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
}

#[test]
fn the_stable_selector_is_vendor_product_serial_and_interface() {
    assert_eq!(
        stable_selector(&listed_probe(Some("ABC"), Some(1))).as_deref(),
        Some("usb:0d28:0204:ABC:1")
    );
    assert_eq!(
        stable_selector(&listed_probe(None, None)).as_deref(),
        Some("usb:0d28:0204:-:-")
    );
}

#[test]
fn listed_states_are_the_contract_words() {
    use probe_rs::probe::list::Accessibility;
    assert_eq!(listed_state(Accessibility::Accessible), "available");
    assert_eq!(
        listed_state(Accessibility::PermissionDenied),
        "permission_denied"
    );
}

// Listing error is no bus only for Linux Other ENOENT, else driver fault
// nusb shape for missing /sys/bus/usb/devices
#[test]
fn a_listing_error_is_no_bus_only_for_linux_enoent() {
    use nusb::ErrorKind;
    assert_eq!(usb_listing(HostOs::Linux, Ok(())), Ok(()));
    for (host, kind, os_error, no_bus) in [
        (HostOs::Linux, ErrorKind::Other, Some(2), true),
        (HostOs::Linux, ErrorKind::Other, Some(13), false),
        (HostOs::Linux, ErrorKind::Other, None, false),
        (HostOs::Linux, ErrorKind::PermissionDenied, Some(13), false),
        (HostOs::Linux, ErrorKind::PermissionDenied, Some(2), false),
        (HostOs::Windows, ErrorKind::Other, Some(2), false),
        (HostOs::Windows, ErrorKind::Other, Some(5), false),
        (HostOs::Unsupported, ErrorKind::Other, Some(2), false),
    ] {
        assert_eq!(
            listing_has_no_bus(host, kind, os_error),
            no_bus,
            "{host:?} {kind:?} {os_error:?}"
        );
        let failed = format!(
            "USB device listing failed (os error {})",
            os_error.unwrap_or_default()
        );
        let listing = if no_bus { Ok(()) } else { Err(failed) };
        assert_eq!(usb_listing(host, Err((kind, os_error))), listing);
    }
}

// Capability word follows probe-rs probe type, none for other types
#[test]
fn the_capability_names_the_probe_protocol_probe_rs_reports() {
    let probe = |factory: &'static dyn probe_rs::probe::ProbeFactory| {
        probe_rs::probe::DebugProbeInfo::new("probe", 0x0483, 0x374b, None, factory, None, false)
    };
    let capability = |info| crate::discovery::probe_protocol(&info).map(ProbeProtocol::capability);
    assert_eq!(
        capability(probe(&probe_rs::probe::cmsisdap::CmsisDapFactory)),
        Some("cmsis-dap")
    );
    assert_eq!(
        capability(probe(&probe_rs::probe::stlink::StLinkFactory)),
        Some("stlink")
    );
    assert_eq!(
        capability(probe(&probe_rs::probe::jlink::JLinkFactory)),
        Some("jlink")
    );
    assert_eq!(
        capability(probe(&probe_rs::probe::blackmagic::BlackMagicProbeFactory)),
        Some("blackmagic")
    );
    assert_eq!(
        capability(probe(&probe_rs::probe::xds110::Xds110Factory)),
        Some("xds110")
    );
    assert_eq!(
        capability(probe(&probe_rs::probe::ftdi::FtdiProbeFactory)),
        Some("ftdi")
    );
    assert_eq!(
        capability(probe(&probe_rs::probe::wlink::WchLinkFactory)),
        Some("wlink")
    );
    assert_eq!(
        capability(probe(&probe_rs::probe::ch347::Ch347Factory)),
        Some("ch347")
    );
    assert_eq!(
        capability(probe(&probe_rs::probe::ti_icdi::IcdiFactory)),
        Some("ti-icdi")
    );
    assert_eq!(
        capability(probe(&probe_rs::probe::glasgow::GlasgowFactory)),
        None
    );
    assert_eq!(
        crate::discovery::probe_protocol(&probe(&probe_rs::probe::jlink::JLinkFactory)),
        Some(ProbeProtocol::Jlink)
    );
}

// Session worker opens probe named after first --probe-selector
// Flag without following value names none
#[test]
fn the_probe_selector_is_the_value_after_the_first_flag() {
    let args = |list: &[&str]| list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
    assert_eq!(probe_selector(&args(&["--target-info", "usb:x"])), None);
    assert_eq!(
        probe_selector(&args(&["--probe-selector", "usb:a"])),
        Some("usb:a".to_owned())
    );
    assert_eq!(
        probe_selector(&args(&["--other", "usb:x", "--probe-selector", "usb:a"])),
        Some("usb:a".to_owned())
    );
    assert_eq!(probe_selector(&args(&["--probe-selector"])), None);
    assert_eq!(
        probe_selector(&args(&[
            "--probe-selector",
            "usb:a",
            "--probe-selector",
            "usb:b"
        ])),
        Some("usb:a".to_owned())
    );
}

// Runtime takes open time after every command
// Take clears it (else last open prints again on every later line)
#[test]
fn an_open_time_is_taken_once() {
    let open = OpenTime {
        total: Duration::from_micros(300),
    };
    let mut adapter = ProbeRsAdapter::default();
    assert_eq!(adapter.take_open_time(), None);
    OPEN_TIME.set(Some(open));
    assert_eq!(adapter.take_open_time(), Some(open));
    assert_eq!(adapter.take_open_time(), None);
}

fn erase(region: FlashRegion, authorize_destructive: bool) -> WorkerReply {
    ProbeRsAdapter::default().execute(WorkerCommand::FlashErase {
        erase_all: false,
        region,
        authorize_destructive,
        range: None,
    })
}

fn error_code(reply: &WorkerReply) -> (&str, bool) {
    match reply {
        WorkerReply::Error {
            code,
            target_state_uncertain,
            ..
        } => (code.as_str(), target_state_uncertain.is_uncertain()),
        other => panic!("expected an error, got {other:?}"),
    }
}

// Erase gate answers before worker needs probe (no session open here)
// Only authorized main-region erase reaches session check
#[test]
fn an_erase_is_refused_before_the_probe_unless_authorized_for_main() {
    assert_eq!(
        error_code(&erase(FlashRegion::Main, false)),
        ("flash_gate_rejected", false)
    );
    // Gate first (unauthorized other-region erase refused as unauthorized)
    // Authorized other-region erase refusal names region
    for other in [FlashRegion::Option, FlashRegion::Otp, FlashRegion::External] {
        assert_eq!(
            error_code(&erase(other, false)),
            ("flash_gate_rejected", false),
            "{other:?}"
        );
        assert_eq!(
            error_code(&erase(other, true)),
            ("unsupported_flash_region", false),
            "{other:?}"
        );
    }
    assert_eq!(
        error_code(&erase(FlashRegion::Main, true)).0,
        "not_attached"
    );
}

// Attached reply passes serial, comparator counts and flash step through
#[test]
fn the_attached_reply_carries_the_serial_counts_and_flash_step() {
    let given = attached_reply(
        "STM32F072RB",
        TargetTransport::Swd,
        Some("SERIAL".into()),
        Some(4),
        Some(2),
        Some(32_000),
        None,
        Vec::new(),
        None,
        Vec::new(),
        None,
        None,
    );
    let WorkerReply::Attached {
        probe_serial,
        hardware_breakpoint_count,
        watchpoint_count,
        flash_step_ms,
        ..
    } = given
    else {
        panic!("expected Attached, got {given:?}");
    };
    assert_eq!(probe_serial.as_deref(), Some("SERIAL"));
    assert_eq!(hardware_breakpoint_count, Some(4));
    assert_eq!(watchpoint_count, Some(2));
    assert_eq!(flash_step_ms, Some(32_000));
    let absent = attached_reply(
        "STM32F072RB",
        TargetTransport::Swd,
        None,
        None,
        None,
        None,
        None,
        Vec::new(),
        None,
        Vec::new(),
        None,
        None,
    );
    let WorkerReply::Attached {
        probe_serial,
        hardware_breakpoint_count,
        watchpoint_count,
        flash_step_ms,
        ..
    } = absent
    else {
        panic!("expected Attached, got {absent:?}");
    };
    assert_eq!(probe_serial, None);
    assert_eq!(hardware_breakpoint_count, None);
    assert_eq!(watchpoint_count, None);
    assert_eq!(flash_step_ms, None);
}

// Cortex-M true for the four M profiles only
// Other Arm profiles, RISC-V, Xtensa and unknown core say false
#[test]
fn the_attached_reply_says_cortex_m_only_for_an_m_profile_core() {
    use probe_rs::CoreType;
    for (core_type, expected) in [
        (Some(CoreType::Armv6m), true),
        (Some(CoreType::Armv7m), true),
        (Some(CoreType::Armv7em), true),
        (Some(CoreType::Armv8m), true),
        (Some(CoreType::Armv7a), false),
        (Some(CoreType::Armv7r), false),
        (Some(CoreType::Armv8a), false),
        (Some(CoreType::Riscv), false),
        (Some(CoreType::Riscv64), false),
        (Some(CoreType::Xtensa), false),
        (None, false),
    ] {
        let reply = attached_reply(
            "STM32F072RB",
            TargetTransport::Swd,
            None,
            None,
            Some(0),
            None,
            None,
            Vec::new(),
            core_type,
            Vec::new(),
            None,
            None,
        );
        let WorkerReply::Attached { cortex_m, .. } = reply else {
            panic!("expected Attached, got {reply:?}");
        };
        assert_eq!(cortex_m, expected, "{core_type:?}");
    }
}

#[test]
fn probe_time_accumulates_only_inside_probed_calls() {
    const CALL: Duration = Duration::from_millis(20);
    let mut adapter = ProbeRsAdapter::default();
    let _ = adapter.take_probe_time();
    probed(|| std::thread::sleep(CALL));
    std::thread::sleep(CALL * 10);
    probed(|| std::thread::sleep(CALL));
    let probe = adapter.take_probe_time().unwrap();
    assert!(probe >= CALL * 2 && probe < CALL * 10, "{probe:?}");
    assert_eq!(adapter.take_probe_time(), Some(Duration::ZERO));
}

// Three probed scopes count 3, the next take starts at 0
#[test]
fn probe_scopes_count_each_probed_call_and_reset_on_take() {
    let mut adapter = ProbeRsAdapter::default();
    let _ = adapter.take_probe_scopes();
    for _ in 0..3 {
        probed(|| ());
    }
    assert_eq!(adapter.take_probe_scopes(), Some(3));
    assert_eq!(adapter.take_probe_scopes(), Some(0));
}

fn nvm(name: &str, boot: bool, alias: bool) -> MemoryRegion {
    MemoryRegion::Nvm(NvmRegion {
        name: Some(name.into()),
        range: 0x0800_0000..0x0802_0000,
        cores: vec!["main".into()],
        memory_ports: Vec::new(),
        is_alias: alias,
        access: Some(MemoryAccess {
            boot,
            ..MemoryAccess::default()
        }),
    })
}

// H743 boot banks as the probe-rs map names them
const H743_BANK_1: std::ops::Range<u64> = 0x0800_0000..0x0810_0000;
const H743_BANK_2: std::ops::Range<u64> = 0x0810_0000..0x0820_0000;

fn h743_map() -> [MemoryRegion; 2] {
    [
        nvm_at("BANK_1", H743_BANK_1, true, false),
        nvm_at("BANK_2", H743_BANK_2, true, false),
    ]
}

// Every non-alias boot bank is main flash, by address in any map order
#[test]
fn main_flash_is_every_non_alias_boot_bank_by_address() {
    let [bank_1, bank_2] = h743_map();
    assert_eq!(
        main_ranges(&[bank_1.clone(), bank_2.clone()]),
        [&H743_BANK_1, &H743_BANK_2]
    );
    assert_eq!(main_ranges(&[bank_2, bank_1]), [&H743_BANK_1, &H743_BANK_2]);
}

// Non-boot NVM and alias beside one bank are not main flash
#[test]
fn main_flash_of_one_bank_skips_non_boot_and_alias_regions() {
    let eeprom = nvm_at("eeprom", 0x0808_0000..0x0808_1000, false, false);
    let regions = [
        eeprom,
        nvm("main", true, false),
        nvm("main-alias", true, true),
    ];
    assert_eq!(main_ranges(&regions), [&(0x0800_0000..0x0802_0000)]);
}

// No boot bank refuses the erase naming why there is no main flash
#[test]
fn main_flash_absent_refuses_the_erase_naming_the_cause() {
    let alias_only = [nvm("main-alias", true, true), nvm("eeprom", false, false)];
    assert!(main_ranges(&alias_only).is_empty());
    assert_eq!(
        erase_ranges(&alias_only),
        Err(Box::new(error_text(
            WorkerErrorCode::AmbiguousMainFlash,
            NO_MAIN_FLASH,
            TargetStateKnowledge::Known,
        )))
    );
    assert_eq!(
        NO_MAIN_FLASH,
        "probe-rs marks no non-alias flash region of this chip as boot memory"
    );
}

// Erase plans the banks program accepts (chunk across the seam too)
#[test]
fn main_flash_erase_plans_the_banks_program_accepts() {
    let h743 = h743_map();
    assert_eq!(erase_ranges(&h743), Ok(vec![H743_BANK_1, H743_BANK_2]));
    assert_eq!(answer(0x080F_FFF8..0x0810_0008, &h743), None);
}

// A range erase inside boot flash is exactly its range (across the
// bank seam too) and any other range is refused before a write
#[test]
fn a_range_erase_outside_boot_or_empty_or_overflowing_is_refused() {
    let [bank_1, bank_2] = h743_map();
    let data = nvm_at("data", 0x0900_0000..0x0900_2000, false, false);
    let map = [bank_1, bank_2, data];
    assert_eq!(
        erase_range_of(&map, 0x0801_F000, 0x800),
        Ok(0x0801_F000..0x0801_F800)
    );
    assert_eq!(
        erase_range_of(&map, 0x080F_F000, 0x2000),
        Ok(0x080F_F000..0x0810_1000)
    );
    assert_eq!(
        erase_range_of(&map, 0x0800_0000, 0x20_0000),
        Ok(0x0800_0000..0x0820_0000)
    );
    let refused = |address, length| match erase_range_of(&map, address, length) {
        Err(reply) => refusal(*reply),
        Ok(range) => panic!("{range:?}"),
    };
    for (address, length, end) in [
        (0x0801_F000, 0, 0x0801_F000),
        (u64::MAX - 1, 4, u64::MAX),
        (0x0900_0000, 0x800, 0x0900_0800),
        (0x081F_F800, 0x1000, 0x0820_0800),
        (0x07FF_F800, 0x1000, 0x0800_0800),
    ] {
        assert_eq!(
            refused(address, length),
            (
                WorkerErrorCode::UnsupportedFlashRegion,
                TargetStateKnowledge::Known,
                format!("erase range {address:#010x}..{end:#010x} is not inside boot flash")
            )
        );
    }
    let no_main = [nvm("main-alias", true, true)];
    assert_eq!(
        erase_range_of(&no_main, 0x0800_0000, 0x800).map_err(|reply| refusal(*reply)),
        Err((
            WorkerErrorCode::UnsupportedFlashRegion,
            TargetStateKnowledge::Known,
            "erase range 0x08000000..0x08000800 is not inside boot flash".into()
        ))
    );
}

// A GDB load over ranges it erased erases nothing and keeps no bytes
#[test]
fn skip_erase_options_erase_nothing_and_keep_no_bytes() {
    for verify in [false, true] {
        let options = program_options(crate::flash::ProgramFlags {
            verify,
            skip_erase: true,
            ..Default::default()
        });
        assert!(options.skip_erase, "verify {verify}");
        assert!(!options.keep_unwritten_bytes, "verify {verify}");
        assert_eq!(options.verify, verify);
        assert!(
            !program_options(crate::flash::ProgramFlags {
                verify,
                ..Default::default()
            })
            .skip_erase,
            "verify {verify}"
        );
    }
}

// NVM region over range (main flash when boot and not alias)
fn nvm_at(name: &str, range: std::ops::Range<u64>, boot: bool, alias: bool) -> MemoryRegion {
    MemoryRegion::Nvm(NvmRegion {
        name: Some(name.into()),
        range,
        cores: vec!["main".into()],
        memory_ports: Vec::new(),
        is_alias: alias,
        access: Some(MemoryAccess {
            boot,
            ..MemoryAccess::default()
        }),
    })
}

fn ram_at(name: &str, range: std::ops::Range<u64>) -> MemoryRegion {
    MemoryRegion::Ram(RamRegion {
        name: Some(name.into()),
        range,
        cores: vec!["main".into()],
        memory_ports: Vec::new(),
        is_alias: false,
        access: None,
    })
}

fn generic_at(name: &str, range: std::ops::Range<u64>) -> MemoryRegion {
    MemoryRegion::Generic(GenericRegion {
        name: Some(name.into()),
        range,
        cores: vec!["main".into()],
        memory_ports: Vec::new(),
        access: None,
    })
}

fn outside(range: std::ops::Range<u64>, place: &str) -> OutsideMain {
    OutsideMain::Outside {
        range,
        place: place.into(),
    }
}

// Answer for one chunk
fn answer(chunk: std::ops::Range<u64>, map: &[MemoryRegion]) -> Option<OutsideMain> {
    outside_main(std::iter::once(chunk), map, &[])
}

// F072 map (boot bank is main flash, RAM is not and answer names it)
// Chunk from bank into mapped non-main neighbour is outside (names it)
#[test]
fn main_flash_holds_a_chunk_only_where_a_boot_region_covers_every_byte() {
    let f072 = [
        nvm_at("BANK_1", 0x0800_0000..0x0802_0000, true, false),
        ram_at("SRAM", 0x2000_0000..0x2000_4000),
    ];
    assert_eq!(answer(0x0800_0000..0x0800_0010, &f072), None);
    // Chunk ending exactly at bank end is inside (one byte more is not)
    assert_eq!(answer(0x0801_FFF0..0x0802_0000, &f072), None);
    assert_eq!(
        answer(0x0801_FFF0..0x0802_0001, &f072),
        Some(outside(0x0801_FFF0..0x0802_0001, "unmapped"))
    );
    assert_eq!(
        answer(0x2000_0000..0x2000_0010, &f072),
        Some(outside(0x2000_0000..0x2000_0010, "RAM region SRAM"))
    );
    let with_opt = [
        nvm_at("BANK_1", 0x0800_0000..0x0802_0000, true, false),
        nvm_at("OPT", 0x0802_0000..0x0802_0010, false, false),
    ];
    // Non-alias OPT no algorithm covers: refused naming it
    assert_eq!(
        answer(0x0801_FFF8..0x0802_0008, &with_opt),
        Some(OutsideMain::NoAlgorithm {
            range: 0x0801_FFF8..0x0802_0008,
            place: "NVM region OPT".into(),
        })
    );
}

// H743 map (chunk may cross boot banks, not past last into unmapped)
#[test]
fn a_chunk_may_cross_from_one_boot_bank_into_the_next_and_nowhere_else() {
    let h743 = [
        nvm_at("BANK_1", 0x0800_0000..0x0810_0000, true, false),
        nvm_at("BANK_2", 0x0810_0000..0x0820_0000, true, false),
    ];
    assert_eq!(answer(0x080F_FFF8..0x0810_0008, &h743), None);
    assert_eq!(answer(0x081F_FFF0..0x0820_0000, &h743), None);
    assert_eq!(
        answer(0x081F_FFF0..0x0820_0001, &h743),
        Some(outside(0x081F_FFF0..0x0820_0001, "unmapped"))
    );
    assert_eq!(
        answer(0x081F_FFF8..0x0820_0008, &h743),
        Some(outside(0x081F_FFF8..0x0820_0008, "unmapped"))
    );
}

// Map with no non-alias boot region: chunk is outside, naming place
// Alias of boot region never main (even beside real one)
#[test]
fn an_alias_or_a_map_without_a_boot_region_is_not_main_flash() {
    let ram_only = [ram_at("SRAM", 0x2000_0000..0x2000_4000)];
    assert_eq!(
        answer(0x2000_0000..0x2000_0010, &ram_only),
        Some(outside(0x2000_0000..0x2000_0010, "RAM region SRAM"))
    );
    let alias_only = [nvm_at("BANK_1", 0x0800_0000..0x0802_0000, true, true)];
    assert_eq!(
        answer(0x0800_0000..0x0800_0010, &alias_only),
        Some(outside(0x0800_0000..0x0800_0010, "NVM region BANK_1"))
    );
    let aliased = [
        nvm_at("ALIAS", 0x0000_0000..0x0002_0000, true, true),
        nvm_at("BANK_1", 0x0800_0000..0x0802_0000, true, false),
    ];
    assert_eq!(
        answer(0x0000_0000..0x0000_0010, &aliased),
        Some(outside(0x0000_0000..0x0000_0010, "NVM region ALIAS"))
    );
}

// No boot region (as MIMXRT1040): covered NVM passes with one warning
// line, RAM, generic, unmapped and uncovered NVM bytes are refused
#[test]
fn a_map_with_no_main_flash_follows_the_rule_outside_boot_flash() {
    use super::flash::chunk_warnings;
    let flexspi = 0x6000_0000..0x6080_0000;
    let map = [
        ram_at("OCRAM", 0x2020_0000..0x2028_0000),
        generic_at("PERIPH", 0x4000_0000..0x4010_0000),
        nvm_at("FlexSPI", flexspi.clone(), false, false),
        nvm_at("DATA", DATA, false, false),
    ];
    let over = [algorithm_over(flexspi, &[])];
    let covered_range = 0x6000_0000..0x6000_0010;
    let covered = [covered_range];
    assert_eq!(answer_with(&covered, &map, &over), None);
    assert_eq!(
        chunk_warnings(&covered, &map),
        [warning_line(0x6000_0000, 0x6000_000F, "FlexSPI")]
    );
    for (chunk, place) in [
        (0x2020_0000..0x2020_0010, "RAM region OCRAM"),
        (0x4000_0000..0x4000_0010, "generic region PERIPH"),
        (0x7000_0000..0x7000_0010, "unmapped"),
    ] {
        assert_eq!(
            answer_with(std::slice::from_ref(&chunk), &map, &over),
            Some(outside(chunk, place))
        );
    }
    let uncovered = 0x0810_0000..0x0810_0010;
    assert_eq!(
        answer_with(std::slice::from_ref(&uncovered), &map, &over),
        Some(OutsideMain::NoAlgorithm {
            range: uncovered,
            place: "NVM region DATA".into(),
        })
    );
}

// Second flash region of the outside-boot tests (as the scripted DATA)
const DATA: std::ops::Range<u64> = 0x0810_0000..0x0811_0000;
const DATA_2: std::ops::Range<u64> = 0x0812_0000..0x0812_1000;
const LONG_STEP_MS: u32 = 9_000;
// Longest step of the F072 and H743 main flash algorithms
const MAIN_STEP_MS: u32 = 6_000;

// Real F072 plus the DATA NVM region on its core, no algorithm over it
fn f072_with_data() -> probe_rs::Target {
    let mut target = Registry::from_builtin_families()
        .get_target_by_name("STM32F072RB")
        .unwrap();
    assert_eq!(
        target.cores[0].name, "main",
        "nvm_at puts DATA on core main"
    );
    target.memory_map.push(nvm_at("DATA", DATA, false, false));
    target
}

// Algorithm over range for the given cores (empty: every core)
fn algorithm_over(range: std::ops::Range<u64>, cores: &[&str]) -> RawFlashAlgorithm {
    RawFlashAlgorithm {
        name: "over".into(),
        cores: cores.iter().map(|&core| core.to_owned()).collect(),
        flash_properties: FlashProperties {
            address_range: range,
            ..FlashProperties::default()
        },
        ..RawFlashAlgorithm::default()
    }
}

// Answer for these chunks with these algorithms
fn answer_with(
    chunks: &[std::ops::Range<u64>],
    map: &[MemoryRegion],
    algorithms: &[RawFlashAlgorithm],
) -> Option<OutsideMain> {
    outside_main(chunks.iter().cloned(), map, algorithms)
}

fn warning_line(first: u64, last: u64, name: &str) -> String {
    format!(
        "image bytes {first:#010x}-{last:#010x} go to {name}, outside boot flash; OPI cannot tell \
         from probe-rs data whether this region is one-time-programmable or protection"
    )
}

fn unnamed_nvm(range: std::ops::Range<u64>) -> MemoryRegion {
    let MemoryRegion::Nvm(mut region) = nvm_at("unnamed", range, false, false) else {
        unreachable!()
    };
    region.name = None;
    MemoryRegion::Nvm(region)
}

// Boot-only image passes with no warning lines (F072 and H743 maps)
#[test]
fn a_boot_only_image_passes_with_no_warning_lines() {
    use super::flash::chunk_warnings;
    let f072 = [
        nvm_at("BANK_1", 0x0800_0000..0x0802_0000, true, false),
        ram_at("SRAM", 0x2000_0000..0x2000_4000),
    ];
    let h743 = [
        nvm_at("BANK_1", 0x0800_0000..0x0810_0000, true, false),
        nvm_at("BANK_2", 0x0810_0000..0x0820_0000, true, false),
    ];
    let over = [algorithm_over(0x0800_0000..0x0820_0000, &[])];
    let f072_start = 0x0800_0000..0x0800_0400;
    let h743_bank_edge = 0x080F_FFF8..0x0810_0008;
    for (chunks, map) in [
        (vec![f072_start], &f072[..]),
        (
            vec![0x0800_0000..0x0800_0010, 0x0801_FF00..0x0802_0000],
            &f072[..],
        ),
        (vec![h743_bank_edge], &h743[..]),
    ] {
        assert_eq!(answer_with(&chunks, map, &over), None, "{chunks:x?}");
        assert!(chunk_warnings(&chunks, map).is_empty(), "{chunks:x?}");
    }
}

// Bytes in a covered non-boot region pass with one line per region
// Line range clipped to region (first to last image byte inside)
#[test]
fn bytes_in_a_covered_second_region_pass_with_one_clipped_line_per_region() {
    use super::flash::chunk_warnings;
    let map = [
        nvm_at("BANK_1", 0x0800_0000..0x0810_0000, true, false),
        nvm_at("DATA", DATA, false, false),
        nvm_at("DATA_2", DATA_2, false, false),
    ];
    let over = [algorithm_over(DATA, &["main"]), algorithm_over(DATA_2, &[])];
    let crossing_range = 0x080F_FFF8..0x0810_0008;
    let crossing = [crossing_range];
    assert_eq!(answer_with(&crossing, &map, &over), None);
    let lines = chunk_warnings(&crossing, &map);
    assert_eq!(lines, [warning_line(0x0810_0000, 0x0810_0007, "DATA")]);
    assert_eq!(
        lines,
        opi_protocol::outside_boot_warnings(&crossing, &[(DATA, Some("DATA"))])
    );

    let one_region = [0x0810_0100..0x0810_0104, 0x0810_0010..0x0810_0020];
    assert_eq!(answer_with(&one_region, &map, &over), None);
    assert_eq!(
        chunk_warnings(&one_region, &map),
        [warning_line(0x0810_0010, 0x0810_0103, "DATA")]
    );

    let two_regions = [0x0812_0000..0x0812_0004, 0x0810_FFFC..0x0811_0000];
    assert_eq!(answer_with(&two_regions, &map, &over), None);
    assert_eq!(
        chunk_warnings(&two_regions, &map),
        [
            warning_line(0x0810_FFFC, 0x0810_FFFF, "DATA"),
            warning_line(0x0812_0000, 0x0812_0003, "DATA_2"),
        ]
    );
}

// Unnamed covered region: line names it by its range
#[test]
fn an_unnamed_second_region_is_named_by_its_range() {
    use super::flash::chunk_warnings;
    let map = [
        nvm_at("BANK_1", 0x0800_0000..0x0810_0000, true, false),
        unnamed_nvm(DATA),
    ];
    let chunk = 0x0810_0000..0x0810_0010;
    let chunks = [chunk];
    assert_eq!(
        answer_with(&chunks, &map, &[algorithm_over(DATA, &[])]),
        None
    );
    assert_eq!(
        chunk_warnings(&chunks, &map),
        [warning_line(
            0x0810_0000,
            0x0810_000F,
            "region 0x08100000..0x08110000"
        )]
    );
}

// BANK_1 into OPT restated: alias refused naming it, covered non-alias
// one line with its range, uncovered non-alias refused naming it
#[test]
fn a_chunk_into_opt_follows_the_alias_and_algorithm_rule() {
    use super::flash::chunk_warnings;
    const OPT: std::ops::Range<u64> = 0x0802_0000..0x0802_0010;
    let chunk = 0x0801_FFF8..0x0802_0008;
    let chunks = [chunk];
    let over_opt = [algorithm_over(OPT, &[])];
    let opt_map = |alias| {
        [
            nvm_at("BANK_1", 0x0800_0000..0x0802_0000, true, false),
            nvm_at("OPT", OPT, false, alias),
        ]
    };
    assert_eq!(
        answer_with(&chunks, &opt_map(true), &over_opt),
        Some(outside(0x0801_FFF8..0x0802_0008, "NVM region OPT"))
    );
    assert_eq!(answer_with(&chunks, &opt_map(false), &over_opt), None);
    assert_eq!(
        chunk_warnings(&chunks, &opt_map(false)),
        [warning_line(0x0802_0000, 0x0802_0007, "OPT")]
    );
    assert_eq!(
        answer_with(&chunks, &opt_map(false), &[]),
        Some(OutsideMain::NoAlgorithm {
            range: 0x0801_FFF8..0x0802_0008,
            place: "NVM region OPT".into(),
        })
    );
}

// Algorithm only for another core or region with no core: not covered
// Algorithm with no cores covers every core
#[test]
fn an_algorithm_for_another_core_does_not_cover_a_region() {
    let mut map = vec![
        nvm_at("BANK_1", 0x0800_0000..0x0810_0000, true, false),
        nvm_at("DATA", DATA, false, false),
    ];
    let chunk = 0x0810_0000..0x0810_0010;
    let chunks = [chunk];
    let refused = Some(OutsideMain::NoAlgorithm {
        range: 0x0810_0000..0x0810_0010,
        place: "NVM region DATA".into(),
    });
    assert_eq!(
        answer_with(&chunks, &map, &[algorithm_over(DATA, &["other"])]),
        refused
    );
    assert_eq!(
        answer_with(&chunks, &map, &[algorithm_over(DATA, &[])]),
        None
    );
    // Right core, range one byte short of the region
    assert_eq!(
        answer_with(
            &chunks,
            &map,
            &[algorithm_over(DATA.start..DATA.end - 1, &["main"])]
        ),
        refused
    );
    if let MemoryRegion::Nvm(region) = &mut map[1] {
        region.cores.clear();
    }
    assert_eq!(
        answer_with(&chunks, &map, &[algorithm_over(DATA, &[])]),
        refused
    );
}

// Covered region does not pass bytes past it into RAM or unmapped space
#[test]
fn a_chunk_from_a_covered_region_into_ram_or_unmapped_is_outside() {
    let map = [
        nvm_at("BANK_1", 0x0800_0000..0x0810_0000, true, false),
        nvm_at("DATA", DATA, false, false),
        ram_at("SRAM", 0x0811_0000..0x0811_4000),
    ];
    let over = [algorithm_over(DATA, &[])];
    let into_ram = 0x0810_FFF8..0x0811_0008;
    let unmapped = 0x0812_0000..0x0812_0004;
    assert_eq!(
        answer_with(&[into_ram], &map, &over),
        Some(outside(0x0810_FFF8..0x0811_0008, "RAM region SRAM"))
    );
    assert_eq!(
        answer_with(&[unmapped], &map, &over),
        Some(outside(0x0812_0000..0x0812_0004, "unmapped"))
    );
}

// Fake F072 with an uncovered second NVM region refuses the image before
// any write (state known), naming the region
#[test]
fn an_image_in_a_region_no_algorithm_covers_is_refused_naming_it() {
    let target = f072_with_data();
    let session = FakeProbe::with_mocked_core()
        .into_probe()
        .attach(target, Permissions::default())
        .unwrap();
    let mut adapter = ProbeRsAdapter {
        session: Some(session),
        ..Default::default()
    };
    let reply = flash(
        &mut adapter,
        &[0x5A; 16],
        ImageFormat::Raw,
        Some(DATA.start),
    );
    let (error_code, knowledge, message) = refusal(reply);
    assert_eq!(
        error_code,
        WorkerErrorCode::UnsupportedFlashRegion,
        "{message}"
    );
    assert_eq!(knowledge, TargetStateKnowledge::Known, "{message}");
    assert_eq!(
        message,
        "image bytes 0x08100000..0x08100010 are in NVM region DATA, which no flash algorithm covers"
    );
}

// Step counts algorithm over covered non-alias NVM region on its core
// On another core the boot flash step stays
#[test]
fn the_flash_step_counts_a_longer_algorithm_over_a_second_region() {
    use super::flash::longest_flash_step;
    let f072 = Registry::from_builtin_families()
        .get_target_by_name("STM32F072RB")
        .unwrap();
    let core = f072.cores[0].name.clone();
    assert_eq!(longest_flash_step(&f072), Some(MAIN_STEP_MS));
    let with_data = |cores: &[&str]| {
        let mut target = f072_with_data();
        let mut slow = algorithm_over(DATA, cores);
        slow.flash_properties.program_page_timeout = LONG_STEP_MS;
        target.flash_algorithms.push(slow);
        longest_flash_step(&target)
    };
    assert_eq!(with_data(&[core.as_str()]), Some(LONG_STEP_MS));
    assert_eq!(with_data(&["other"]), Some(MAIN_STEP_MS));
}

// ELF identification and machine of test image
#[derive(Clone, Copy)]
struct Header {
    class: u8,
    encoding: u8,
    machine: u16,
}

// 32-bit little-endian Arm
const ARM: Header = Header {
    class: 1,
    encoding: 1,
    machine: 40,
};

// Minimal ARM ELF32 placing data at address
// (one loadable segment and .data section)
pub(crate) fn elf_at(address: u32, data: &[u8]) -> Vec<u8> {
    elf_with(address, data, ARM, None)
}

// Minimal ELF32 with given header and optional .ARM.attributes
fn elf_with(address: u32, data: &[u8], header: Header, attributes: Option<&[u8]>) -> Vec<u8> {
    const HEADER: u16 = 52;
    const SEGMENT: u16 = 32;
    const SECTION: u16 = 40;
    const NAMES: &[u8] = b"\0.data\0.shstrtab\0.ARM.attributes\0";
    const ATTRIBUTES_NAME: u32 = 17;
    const SHT_ARM_ATTRIBUTES: u32 = 0x7000_0003;
    let size = u32::try_from(data.len()).unwrap();
    let names_size = u32::try_from(NAMES.len()).unwrap();
    let attributes_size = u32::try_from(attributes.map_or(0, <[u8]>::len)).unwrap();
    let data_at = u32::from(HEADER + SEGMENT);
    let names_at = data_at + size;
    let attributes_at = names_at + names_size;
    let sections_at = (attributes_at + attributes_size).next_multiple_of(4);
    let count = if attributes.is_some() { 4 } else { 3 };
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
    let mut elf = vec![0x7F, b'E', b'L', b'F', header.class, header.encoding, 1];
    elf.resize(16, 0);
    halves(&mut elf, &[2, header.machine]);
    words(
        &mut elf,
        &[1, address, u32::from(HEADER), sections_at, 0x0500_0000],
    );
    halves(&mut elf, &[HEADER, SEGMENT, 1, SECTION, count, 2]);
    words(&mut elf, &[1, data_at, address, address, size, size, 6, 4]);
    elf.extend_from_slice(data);
    elf.extend_from_slice(NAMES);
    elf.extend_from_slice(attributes.unwrap_or_default());
    elf.resize(sections_at as usize, 0);
    words(&mut elf, &[0; 10]);
    words(&mut elf, &[1, 1, 3, address, data_at, size, 0, 0, 4, 0]);
    words(&mut elf, &[7, 3, 0, 0, names_at, names_size, 0, 0, 1, 0]);
    if attributes.is_some() {
        words(
            &mut elf,
            &[
                ATTRIBUTES_NAME,
                SHT_ARM_ATTRIBUTES,
                0,
                0,
                attributes_at,
                attributes_size,
                0,
                0,
                1,
                0,
            ],
        );
    }
    elf
}

// .ARM.attributes as GCC lays out: CPU name, arch, profile, tags 34, 65
// Odd tag 65 is a string hiding arch 17 a ULEB128 read would take
fn aeabi(arch: u8, profile: Option<u8>) -> Vec<u8> {
    let mut tags = vec![5];
    tags.extend_from_slice(b"TEST\0");
    tags.extend_from_slice(&[6, arch]);
    if let Some(profile) = profile {
        tags.extend_from_slice(&[7, profile]);
    }
    tags.extend_from_slice(&[34, 1, 65, b'x', 6, 17, 0, 9, 2]);
    aeabi_section(&tags)
}

// .ARM.attributes section holding tags in file scope of aeabi
fn aeabi_section(tags: &[u8]) -> Vec<u8> {
    let scope = u32::try_from(1 + 4 + tags.len()).unwrap();
    let vendor = b"aeabi\0";
    let subsection = u32::try_from(4 + vendor.len()).unwrap() + scope;
    let mut section = vec![b'A'];
    section.extend_from_slice(&subsection.to_le_bytes());
    section.extend_from_slice(vendor);
    section.push(1);
    section.extend_from_slice(&scope.to_le_bytes());
    section.extend_from_slice(tags);
    section
}

// Arm ELF in main flash of fake F072 and F411 with given attributes
fn main_flash_elf(attributes: Option<&[u8]>) -> Vec<u8> {
    main_flash_header_elf(ARM, attributes)
}

// ELF in main flash of fake F072 and F411 with given header
fn main_flash_header_elf(header: Header, attributes: Option<&[u8]>) -> Vec<u8> {
    elf_with(0x0800_0000, &[0x5A; 16], header, attributes)
}

// Image file of bytes in the temp folder (unique per test call)
pub(crate) fn image_file(bytes: &[u8]) -> PathBuf {
    let path = temp_path("opi-probe-rs-worker-image");
    std::fs::write(&path, bytes).unwrap();
    path
}

pub(crate) fn flash(
    adapter: &mut ProbeRsAdapter,
    image: &[u8],
    format: ImageFormat,
    base: Option<u64>,
) -> WorkerReply {
    let path = image_file(image);
    let reply = adapter.execute(WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: path.to_str().unwrap().into(),
        format,
        base_address: base,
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
    reply
}

// Loader of an image file on fake F072 (bytes by address or refusal)
fn loaded(
    bytes: Option<&[u8]>,
    format: ImageFormat,
    base_address: Option<u64>,
    runs: &[ImageRun],
) -> Result<Vec<(u64, Vec<u8>)>, Box<WorkerReply>> {
    use crate::flash::{ProgramImage, image_loader};
    let path = bytes.map_or_else(
        || std::env::temp_dir().join("opi-probe-rs-worker-no-such-image"),
        image_file,
    );
    let mut session = fake_session("STM32F072RB");
    let image = ProgramImage {
        path: &path,
        format,
        base_address,
        runs,
        skip_sections: &[],
    };
    let loader = image_loader(&mut session, TargetRegistry::default().registry(), &image);
    let _ = std::fs::remove_file(&path);
    let mut data: Vec<(u64, Vec<u8>)> = loader?
        .loader
        .data()
        .map(|(address, bytes)| (address, bytes.to_vec()))
        .collect();
    data.sort();
    Ok(data)
}

fn run(address: u64, length: u64) -> ImageRun {
    ImageRun { address, length }
}

// GDB load runs go to the loader at their addresses, in file order
// (across a 64 KiB boundary and with a gap)
#[test]
fn a_gdb_load_adds_each_run_at_its_own_address() {
    let runs = [run(0x0800_fffc, 8), run(0x0801_0100, 4)];
    assert_eq!(
        loaded(Some(b"01234567abcd"), ImageFormat::Raw, None, &runs).unwrap(),
        [
            (0x0800_fffc, b"01234567".to_vec()),
            (0x0801_0100, b"abcd".to_vec()),
        ]
    );
}

// Runs not adding up to the file, or with a base address or another
// format, are an invalid image (nothing written, state known)
#[test]
fn runs_that_do_not_match_the_file_are_an_invalid_image() {
    let bytes: &[u8] = b"01234567";
    for (format, base, runs) in [
        (ImageFormat::Raw, None, vec![run(0x0800_0000, 4)]),
        (ImageFormat::Raw, None, vec![run(0x0800_0000, 9)]),
        (
            ImageFormat::Raw,
            None,
            vec![run(0x0800_0000, 4), run(0x0800_0100, u64::MAX)],
        ),
        (
            ImageFormat::Raw,
            Some(0x0800_0000),
            vec![run(0x0800_0000, 8)],
        ),
        (ImageFormat::Hex, None, vec![run(0x0800_0000, 8)]),
        (ImageFormat::Elf, None, vec![run(0x0800_0000, 8)]),
    ] {
        let (code, knowledge, message) =
            refusal(*loaded(Some(bytes), format, base, &runs).unwrap_err());
        assert_eq!(
            code,
            WorkerErrorCode::InvalidImageEncoding,
            "{runs:?}: {message}"
        );
        assert_eq!(knowledge, TargetStateKnowledge::Known);
    }
}

// Image file missing is image staging failed (client image or GDB load)
#[test]
fn a_missing_image_file_is_an_image_staging_failure() {
    for runs in [Vec::new(), vec![run(0x0800_0000, 4)]] {
        let (code, knowledge, message) =
            refusal(*loaded(None, ImageFormat::Raw, None, &runs).unwrap_err());
        assert_eq!(code, WorkerErrorCode::ImageStagingFailed, "{message}");
        assert_eq!(knowledge, TargetStateKnowledge::Known);
    }
    let (code, _, message) = refusal(*loaded(None, ImageFormat::Elf, None, &[]).unwrap_err());
    assert_eq!(code, WorkerErrorCode::ImageStagingFailed, "{message}");
}

// Loader holds ELF loadable bytes, not file length
// bytes_written is their sum
#[test]
fn an_elf_loads_its_segment_bytes_not_its_file_length() {
    let image = [0x5A_u8; 16];
    let elf = elf_at(0x0800_0000, &image);
    assert!(elf.len() > image.len());
    let data = loaded(Some(&elf), ImageFormat::Elf, None, &[]).unwrap();
    assert_eq!(data, [(0x0800_0000, image.to_vec())]);
    let raw = loaded(Some(&image), ImageFormat::Raw, Some(0x0800_0000), &[]).unwrap();
    assert_eq!(raw, data);
}

// Fake F072 refuses image outside main before any write, state known
// Names place: raw in RAM, option bytes or unmapped, ELF in RAM
#[test]
fn a_flash_image_outside_main_flash_is_refused_naming_where_it_falls() {
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session("STM32F072RB")),
        ..Default::default()
    };
    let image = [0x5A_u8; 16];
    let rows = [
        (
            flash(&mut adapter, &image, ImageFormat::Raw, Some(0x2000_0000)),
            ["0x20000000..0x20000010", "RAM region SRAM"],
        ),
        (
            flash(&mut adapter, &image, ImageFormat::Raw, Some(0x1FFF_F800)),
            ["0x1ffff800..0x1ffff810", "synthesized for stm32f0xx_opt"],
        ),
        (
            flash(&mut adapter, &image, ImageFormat::Raw, Some(0x0801_FFF8)),
            ["0x0801fff8..0x08020008", "unmapped"],
        ),
        (
            flash(
                &mut adapter,
                &elf_at(0x2000_0000, &image),
                ImageFormat::Elf,
                None,
            ),
            ["0x20000000..0x20000010", "RAM region SRAM"],
        ),
    ];
    for (reply, named) in rows {
        let (code, knowledge, message) = refusal(reply);
        assert_eq!(code, WorkerErrorCode::UnsupportedFlashRegion, "{message}");
        assert_eq!(knowledge, TargetStateKnowledge::Known, "{message}");
        for part in named {
            assert!(message.contains(part), "{part}: {message}");
        }
    }
}

// flash.verify of image bytes through the adapter
fn verify(
    adapter: &mut ProbeRsAdapter,
    image: &[u8],
    format: ImageFormat,
    base: Option<u64>,
) -> WorkerReply {
    let path = image_file(image);
    let reply = adapter.execute(WorkerCommand::FlashVerify {
        image_path: path.to_str().unwrap().into(),
        format,
        base_address: base,
        skip_sections: Vec::new(),
    });
    let _ = std::fs::remove_file(&path);
    reply
}

// Verify refuses an image outside main flash with program's refusal,
// before any probe access (the fake probe would panic at one)
#[test]
fn a_verify_of_an_image_outside_main_flash_is_refused_as_a_program_is() {
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session("STM32F072RB")),
        ..Default::default()
    };
    let image = [0x5A_u8; 16];
    let elf = elf_at(0x2000_0000, &image);
    for (bytes, format, base) in [
        (&image[..], ImageFormat::Raw, Some(0x2000_0000)),
        (&image[..], ImageFormat::Raw, Some(0x1FFF_F800)),
        (&image[..], ImageFormat::Raw, Some(0x0801_FFF8)),
        (&elf[..], ImageFormat::Elf, None),
    ] {
        let program = refusal(flash(&mut adapter, bytes, format, base));
        let verified = refusal(verify(&mut adapter, bytes, format, base));
        assert_eq!(
            verified.0,
            WorkerErrorCode::UnsupportedFlashRegion,
            "{base:?}"
        );
        assert_eq!(verified.1, TargetStateKnowledge::Known, "{base:?}");
        assert_eq!(verified, program, "{base:?}");
    }
}

// A verify mismatch is a verify_failed result, writing nothing; another
// loader failure stays a flash_failed error, known only if the verify only read
#[test]
fn a_verify_mismatch_is_a_verify_failed_result_and_another_failure_an_error() {
    use crate::flash::verify_reply;
    use opi_protocol::{VERIFY_SEQUENCE_WARNING, VerifyEffect};
    use probe_rs::flashing::{CoreEffects, FlashError, TargetEffects};
    let only_read = TargetEffects::default();
    let result = |outcome| WorkerReply::FlashResult {
        bytes_written: 0,
        outcome,
        restarted: false,
        rtt_control_block: None,
        lowest_address: None,
        warnings: Vec::new(),
        verify_effect: Some(VerifyEffect::None),
        reset_halted: false,
    };
    assert_eq!(
        verify_reply(Ok(()), &only_read),
        result(FlashOutcome::Verified)
    );
    assert_eq!(
        verify_reply(Err(FlashError::Verify), &only_read),
        result(FlashOutcome::VerifyFailed)
    );
    let failure = || FlashError::ResetAndHalt(probe_rs::Error::Other("no halt".into()));
    // A verify that only read flash left the target as it was
    let reply = verify_reply(Err(failure()), &only_read);
    assert_eq!(reply.verify_effect(), Some(VerifyEffect::None));
    let (code, knowledge, _) = refusal(reply);
    assert_eq!(code, WorkerErrorCode::FlashFailed);
    assert_eq!(knowledge, TargetStateKnowledge::Known);
    // A reset and halt that failed before the algorithm loaded may have
    // reset a core: no effect is named and the state is uncertain
    let mut maybe_reset = CoreEffects::default();
    maybe_reset.unrecorded_reset_possible = true;
    let mut reset_failed = TargetEffects::default();
    reset_failed.cores.push(maybe_reset);
    let reply = verify_reply(Err(failure()), &reset_failed);
    assert_eq!(reply.verify_effect(), None);
    let (code, knowledge, _) = refusal(reply);
    assert_eq!(code, WorkerErrorCode::FlashFailed);
    assert_eq!(knowledge, TargetStateKnowledge::Uncertain);
    // A host flash sequence still names itself and its line when a
    // reset may also have gone unrecorded
    let mut sequence = reset_failed.clone();
    sequence.host_sequence_ran = true;
    let reply = verify_reply(Err(failure()), &sequence);
    assert_eq!(reply.verify_effect(), Some(VerifyEffect::HostSequence));
    let (code, knowledge, message) = refusal(reply);
    assert_eq!(code, WorkerErrorCode::FlashFailed);
    assert_eq!(knowledge, TargetStateKnowledge::Uncertain);
    assert!(message.contains(VERIFY_SEQUENCE_WARNING), "{message}");
}

// A verify that loaded the algorithm and reset the core says both, on a
// result as a warning and on an error in its message
#[test]
fn a_verify_that_loaded_the_algorithm_and_reset_the_core_says_so() {
    use crate::flash::verify_reply;
    use opi_protocol::{VERIFY_RAN_WARNING, VerifyEffect};
    use probe_rs::flashing::{CoreEffects, FlashError, TargetEffects};
    let mut loaded = CoreEffects::default();
    loaded.algorithm_loaded = true;
    loaded.reset = true;
    let mut ran = TargetEffects::default();
    ran.cores.push(loaded);
    for (ended, expected) in [
        (Ok(()), FlashOutcome::Verified),
        (Err(FlashError::Verify), FlashOutcome::VerifyFailed),
    ] {
        let reply = verify_reply(ended, &ran);
        assert_eq!(reply.verify_effect(), Some(VerifyEffect::Algorithm));
        let WorkerReply::FlashResult {
            outcome, warnings, ..
        } = reply
        else {
            panic!("not a flash result: {reply:?}");
        };
        assert_eq!(outcome, expected);
        assert_eq!(warnings, [VERIFY_RAN_WARNING]);
    }
    let failure = FlashError::ResetAndHalt(probe_rs::Error::Other("no halt".into()));
    let reply = verify_reply(Err(failure), &ran);
    assert_eq!(reply.verify_effect(), Some(VerifyEffect::Algorithm));
    let (code, knowledge, message) = refusal(reply);
    assert_eq!(code, WorkerErrorCode::FlashFailed);
    assert_eq!(knowledge, TargetStateKnowledge::Uncertain);
    assert!(message.contains(VERIFY_RAN_WARNING), "{message}");
}

/// Target code whose read of the device's memory map fails
#[derive(Debug)]
struct NoMemoryMap;

impl probe_rs::architecture::arm::sequences::ArmDebugSequence for NoMemoryMap {
    fn detect_memory_map(
        &self,
        _: &mut Session,
        _: &mut Vec<MemoryRegion>,
    ) -> Result<(), probe_rs::flashing::FlashError> {
        let failure = probe_rs::Error::Other("no memory map".into());
        Err(probe_rs::flashing::FlashError::Core(failure))
    }
}

// A load that failed on the target may have changed it, so the refusal
// of its verify does not say that nothing ran
#[test]
fn a_verify_whose_image_load_failed_on_the_target_names_no_effect() {
    let mut target = crate::algorithm_choice_tests::built_in("STM32F072RB");
    target.debug_sequence = probe_rs::config::DebugSequence::Arm(std::sync::Arc::new(NoMemoryMap));
    let mut adapter = crate::algorithm_choice_tests::attached(target, TargetRegistry::default());
    let reply = verify(&mut adapter, &[0; 4], ImageFormat::Raw, Some(0x0800_0000));
    let effect = reply.verify_effect();
    let (code, knowledge, message) = refusal(reply);
    assert_eq!(code, WorkerErrorCode::FlashFailed, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Uncertain, "{message}");
    assert!(message.contains("no memory map"), "{message}");
    assert_eq!(effect, None, "{message}");
}

// Refusal of 16 image bytes at u64::MAX - 15 (their end wraps)
const PAST_THE_END: &str =
    "image bytes 0xfffffffffffffff0..0xffffffffffffffff pass the end of the address space";

// The reply refuses the bytes past the end as PAST_THE_END (known)
fn assert_past_the_end(reply: WorkerReply) {
    let (code, knowledge, message) = refusal(reply);
    assert_eq!(code, WorkerErrorCode::UnsupportedFlashRegion, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Known, "{message}");
    assert_eq!(message, PAST_THE_END);
}

// A raw image whose end passes u64::MAX is refused before probe-rs adds
// One ending at u64::MAX still gets the probe-rs unmapped refusal
#[test]
fn a_raw_image_past_the_end_of_the_address_space_is_refused_before_the_loader() {
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session("STM32F072RB")),
        ..Default::default()
    };
    let image = [0x5A_u8; 16];
    assert_past_the_end(flash(
        &mut adapter,
        &image,
        ImageFormat::Raw,
        Some(u64::MAX - 15),
    ));
    let (code, _, message) = refusal(flash(
        &mut adapter,
        &image,
        ImageFormat::Raw,
        Some(u64::MAX - 16),
    ));
    assert_eq!(code, WorkerErrorCode::UnsupportedFlashRegion, "{message}");
    assert!(message.contains("unmapped"), "{message}");
    let missing = loaded(None, ImageFormat::Raw, Some(0x0800_0000), &[]).unwrap_err();
    let (code, knowledge, message) = refusal(*missing);
    assert_eq!(code, WorkerErrorCode::ImageStagingFailed, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Known, "{message}");
}

// A GDB load run ending past u64::MAX is refused before probe-rs adds,
// also when an earlier run of the same load was added
#[test]
fn a_gdb_run_past_the_end_of_the_address_space_is_refused_before_the_loader() {
    let image = [0x5A_u8; 16];
    let past = loaded(
        Some(&image),
        ImageFormat::Raw,
        None,
        &[run(u64::MAX - 15, 16)],
    );
    assert_past_the_end(*past.unwrap_err());
    let (_, _, message) = refusal(
        *loaded(
            Some(&image),
            ImageFormat::Raw,
            None,
            &[run(u64::MAX - 16, 16)],
        )
        .unwrap_err(),
    );
    assert!(!message.contains("pass the end"), "{message}");
    let runs = [run(0x0800_0000, 16), run(u64::MAX - 15, 16)];
    let second = loaded(Some(&[0x5A_u8; 32]), ImageFormat::Raw, None, &runs);
    assert_past_the_end(*second.unwrap_err());
}

// Bytes not parsing as claimed ELF are invalid image (state known)
#[test]
fn a_malformed_elf_is_refused_as_an_invalid_image() {
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session("STM32F072RB")),
        ..Default::default()
    };
    let (code, knowledge, message) =
        refusal(flash(&mut adapter, &[0xA5; 64], ImageFormat::Elf, None));
    assert_eq!(code, WorkerErrorCode::InvalidImageEncoding, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Known);
}

// Tag_CPU_arch_profile values
const PROFILE_A: u8 = b'A';
const PROFILE_R: u8 = b'R';
const PROFILE_S: u8 = b'S';
const PROFILE_M: u8 = b'M';

// .ARM.attributes of GCC 10.3 -mcpu=cortex-m4 linked ELF
const GCC_CORTEX_M4_ATTRIBUTES: [u8; 42] = [
    0x41, 0x29, 0x00, 0x00, 0x00, 0x61, 0x65, 0x61, 0x62, 0x69, 0x00, 0x01, 0x1f, 0x00, 0x00, 0x00,
    0x05, 0x37, 0x45, 0x2d, 0x4d, 0x00, 0x06, 0x0d, 0x07, 0x4d, 0x09, 0x02, 0x12, 0x04, 0x14, 0x01,
    0x15, 0x01, 0x17, 0x03, 0x18, 0x01, 0x1a, 0x01, 0x22, 0x01,
];

// Flash reply of ELF with attributes on fake chip
fn flash_attributed(chip: &str, arch: u8, profile: Option<u8>) -> WorkerReply {
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session(chip)),
        ..Default::default()
    };
    let image = main_flash_elf(Some(&aeabi(arch, profile)));
    flash(&mut adapter, &image, ImageFormat::Elf, None)
}

// Image for another architecture refused before commit (state known)
// Detail names image architecture and core type
#[test]
fn an_image_for_another_architecture_is_refused_before_the_programmer() {
    let rows = [
        ("STM32F072RB", 13, Some(PROFILE_M), "v7E-M", "Armv6m"),
        ("STM32F072RB", 17, Some(PROFILE_M), "v8-M.main", "Armv6m"),
        ("STM32F072RB", 14, Some(0), "v8-A", "Armv6m"),
        ("STM32F411RETx", 17, Some(PROFILE_M), "v8-M.main", "Armv7em"),
    ];
    for (chip, arch, profile, name, core) in rows {
        let (code, knowledge, message) = refusal(flash_attributed(chip, arch, profile));
        assert_eq!(
            code,
            WorkerErrorCode::FlashGateRejected,
            "{chip} {arch}: {message}"
        );
        assert_eq!(knowledge, TargetStateKnowledge::Known, "{chip} {arch}");
        assert_eq!(
            message,
            format!("image built for {name} cannot run on this target's {core} core")
        );
    }
}

// Fake F411 runs v7 only with profile M, and no image with profile A
#[test]
fn a_v7_image_needs_the_m_profile() {
    let rows = [
        (10, Some(PROFILE_A), "v7 profile A"),
        (10, Some(PROFILE_R), "v7 profile R"),
        (10, Some(PROFILE_S), "v7 profile S"),
        (10, Some(0), "v7 profile 0"),
        (13, Some(PROFILE_A), "v7E-M profile A"),
    ];
    for (arch, profile, built) in rows {
        let (code, knowledge, message) = refusal(flash_attributed("STM32F411RETx", arch, profile));
        assert_eq!(
            code,
            WorkerErrorCode::FlashGateRejected,
            "{built}: {message}"
        );
        assert_eq!(knowledge, TargetStateKnowledge::Known, "{built}");
        assert_eq!(
            message,
            format!("image built for {built} cannot run on this target's Armv7em core")
        );
    }
}

// Every core type against Tag_CPU_arch 0-22 and every profile
#[test]
fn every_core_type_accepts_only_the_architectures_it_runs() {
    use crate::flash::{arch_refusal, core_runs};
    use probe_rs::CoreType;
    let table: [(CoreType, &[u64]); 10] = [
        (CoreType::Armv6m, &[11, 12]),
        (CoreType::Armv7m, &[10, 11, 12]),
        (CoreType::Armv7em, &[10, 11, 12, 13]),
        (CoreType::Armv8m, &[10, 11, 12, 13, 16, 17, 21]),
        (CoreType::Armv7a, &[]),
        (CoreType::Armv7r, &[]),
        (CoreType::Armv8a, &[]),
        (CoreType::Riscv, &[]),
        (CoreType::Riscv64, &[]),
        (CoreType::Xtensa, &[]),
    ];
    let m = u64::from(PROFILE_M);
    let unknown = 0x58;
    let profiles = [
        Some(m),
        Some(0),
        None,
        Some(u64::from(PROFILE_A)),
        Some(u64::from(PROFILE_R)),
        Some(u64::from(PROFILE_S)),
        Some(unknown),
    ];
    for (core, runs) in table {
        for arch in 0..=22 {
            for profile in profiles {
                let profile_ok =
                    profile == Some(m) || (profile.is_none_or(|p| p == 0) && arch != 10);
                let expected = runs.contains(&arch) && profile_ok;
                assert_eq!(
                    core_runs(core, arch, profile),
                    expected,
                    "{core:?} {arch} {profile:?}"
                );
            }
        }
    }
    for core in [
        CoreType::Armv7a,
        CoreType::Armv7r,
        CoreType::Armv8a,
        CoreType::Riscv,
        CoreType::Riscv64,
        CoreType::Xtensa,
    ] {
        assert_eq!(
            arch_refusal(&[core], 11, Some(m)),
            Some(format!(
                "image built for v6-M cannot run on this target's {core:?} core"
            ))
        );
    }
    assert_eq!(
        arch_refusal(&[CoreType::Armv8m], 13, Some(unknown)),
        Some("image built for v7E-M profile 88 cannot run on this target's Armv8m core".to_owned())
    );
}

// Mixed target runs image any core runs, refusal names types once
#[test]
fn a_mixed_target_accepts_an_image_any_core_runs_and_names_every_core_it_refuses() {
    use crate::flash::arch_refusal;
    use probe_rs::CoreType::{Armv6m, Armv7em};
    let m = Some(u64::from(PROFILE_M));
    assert_eq!(arch_refusal(&[Armv6m, Armv7em], 13, m), None);
    assert_eq!(
        arch_refusal(&[Armv6m, Armv7em], 17, m),
        Some(
            "image built for v8-M.main cannot run on this target's Armv6m or Armv7em core"
                .to_owned()
        )
    );
    assert_eq!(
        arch_refusal(&[Armv6m, Armv6m], 13, m),
        Some("image built for v7E-M cannot run on this target's Armv6m core".to_owned())
    );
    assert_eq!(
        arch_refusal(&[], 11, m),
        Some("target names no core".to_owned())
    );
}

// GCC section reads as v7E-M profile M (string tag before arch)
#[test]
fn the_build_attributes_of_a_gcc_cortex_m4_image_read_as_v7e_m_profile_m() {
    use crate::flash::{CpuArch, cpu_arch};
    assert_eq!(
        cpu_arch(&GCC_CORTEX_M4_ATTRIBUTES),
        Ok(Some(CpuArch {
            arch: 13,
            profile: Some(u64::from(PROFILE_M)),
        }))
    );
}

// One-character CPU name (tag 4 or 5) is read past to arch and profile
#[test]
fn a_one_character_cpu_name_is_read_past_to_the_arch_and_profile() {
    use crate::flash::{CpuArch, cpu_arch};
    for name_tag in [4, 5] {
        assert_eq!(
            cpu_arch(&aeabi_section(&[name_tag, b'A', 0, 6, 13, 7, PROFILE_M])),
            Ok(Some(CpuArch {
                arch: 13,
                profile: Some(u64::from(PROFILE_M)),
            })),
            "name tag {name_tag}"
        );
    }
}

// Compatibility tag (flag then name) is read past to arch
#[test]
fn a_compatibility_tag_is_read_past_to_the_arch() {
    use crate::flash::{CpuArch, cpu_arch};
    assert_eq!(
        cpu_arch(&aeabi_section(&[32, 1, 0, 6, 13])),
        Ok(Some(CpuArch {
            arch: 13,
            profile: None,
        }))
    );
}

// ELF header no core type runs refused naming field (state known)
#[test]
fn an_elf_header_no_core_type_runs_is_refused_naming_the_field() {
    let rows = [
        (
            Header {
                machine: 243,
                ..ARM
            },
            "ELF e_machine 243 class 1 cannot run on this target's Armv6m core",
        ),
        (
            Header { class: 2, ..ARM },
            "ELF e_machine 40 class 2 cannot run on this target's Armv6m core",
        ),
        (
            Header { encoding: 2, ..ARM },
            "ELF data encoding 2 is not little-endian",
        ),
        (
            Header {
                class: 2,
                encoding: 2,
                ..ARM
            },
            "ELF data encoding 2 is not little-endian",
        ),
    ];
    for (header, detail) in rows {
        let mut adapter = ProbeRsAdapter {
            session: Some(fake_session("STM32F072RB")),
            ..Default::default()
        };
        let image = main_flash_header_elf(header, None);
        let (code, knowledge, message) =
            refusal(flash(&mut adapter, &image, ImageFormat::Elf, None));
        assert_eq!(code, WorkerErrorCode::FlashGateRejected, "{message}");
        assert_eq!(knowledge, TargetStateKnowledge::Known);
        assert_eq!(message, detail);
    }
}

// Header gate on a core list (image without build attributes)
fn header_gate(
    cores: &[probe_rs::CoreType],
    class: u8,
    machine: u16,
) -> Result<(), Box<WorkerReply>> {
    let header = Header {
        class,
        machine,
        ..ARM
    };
    crate::flash::check_elf(&main_flash_header_elf(header, None), cores)
}

// Header some core type runs passes, rv64 not parsed as ELF32
#[test]
fn an_elf_header_some_core_type_runs_passes_the_gate() {
    use probe_rs::CoreType::{Armv7em, Riscv, Riscv64, Xtensa};
    let rows: [(&[probe_rs::CoreType], u8, u16); 4] = [
        (&[Riscv], 1, 243),
        (&[Riscv64], 2, 243),
        (&[Xtensa], 1, 94),
        (&[Armv7em, Riscv], 1, 243),
    ];
    for (cores, class, machine) in rows {
        let passed = header_gate(cores, class, machine).map_err(|reply| refusal(*reply));
        assert_eq!(passed, Ok(()), "{cores:?} class {class} machine {machine}");
    }
}

// Core types refuse headers they do not run, naming cores (state known)
#[test]
fn each_core_type_refuses_an_elf_header_it_does_not_run_naming_every_core() {
    use probe_rs::CoreType::{Armv6m, Armv7em, Riscv, Riscv64, Xtensa};
    let rows: [(&[probe_rs::CoreType], u8, u16, &str); 9] = [
        (
            &[Riscv],
            2,
            243,
            "ELF e_machine 243 class 2 cannot run on this target's Riscv core",
        ),
        (
            &[Riscv64],
            1,
            243,
            "ELF e_machine 243 class 1 cannot run on this target's Riscv64 core",
        ),
        (
            &[Riscv],
            1,
            40,
            "ELF e_machine 40 class 1 cannot run on this target's Riscv core",
        ),
        (
            &[Armv7em],
            1,
            243,
            "ELF e_machine 243 class 1 cannot run on this target's Armv7em core",
        ),
        (
            &[Riscv],
            1,
            94,
            "ELF e_machine 94 class 1 cannot run on this target's Riscv core",
        ),
        (
            &[Xtensa],
            2,
            94,
            "ELF e_machine 94 class 2 cannot run on this target's Xtensa core",
        ),
        (
            &[Armv6m],
            1,
            0x0128,
            "ELF e_machine 296 class 1 cannot run on this target's Armv6m core",
        ),
        (
            &[Armv6m, Riscv, Armv6m],
            1,
            94,
            "ELF e_machine 94 class 1 cannot run on this target's Armv6m or Riscv core",
        ),
        (&[], 1, 40, "target names no core"),
    ];
    for (cores, class, machine, detail) in rows {
        let reply = header_gate(cores, class, machine).expect_err(detail);
        let (code, knowledge, message) = refusal(*reply);
        assert_eq!(code, WorkerErrorCode::FlashGateRejected, "{message}");
        assert_eq!(knowledge, TargetStateKnowledge::Known, "{message}");
        assert_eq!(message, detail);
    }
}

// One Cortex-A or Cortex-R core leaves only machine and class to check,
// read in the byte order of the file
#[test]
fn a_target_with_a_cortex_a_or_r_core_checks_only_machine_and_class() {
    use probe_rs::CoreType::{Armv7a, Armv7em, Armv7r, Armv8a};
    const AARCH64: u16 = 183;
    const RISCV: u16 = 243;
    let header = |class, encoding, machine: u16| Header {
        class,
        encoding,
        machine: if encoding == 2 {
            machine.swap_bytes()
        } else {
            machine
        },
    };
    let plain =
        |class, encoding, machine| main_flash_header_elf(header(class, encoding, machine), None);
    let mut damaged = aeabi(10, Some(PROFILE_R));
    damaged.truncate(damaged.len() - 4);
    let passes: [(&str, &[probe_rs::CoreType], Vec<u8>); 8] = [
        (
            "v7-R",
            &[Armv7r],
            main_flash_elf(Some(&aeabi(10, Some(PROFILE_R)))),
        ),
        (
            "v8-M.main",
            &[Armv7a],
            main_flash_elf(Some(&aeabi(17, Some(PROFILE_M)))),
        ),
        ("damaged", &[Armv7r], main_flash_elf(Some(&damaged))),
        ("big-endian", &[Armv7r], plain(1, 2, ARM.machine)),
        ("big-endian", &[Armv8a], plain(1, 2, ARM.machine)),
        ("big-endian", &[Armv7em, Armv7a], plain(1, 2, ARM.machine)),
        ("Arm", &[Armv8a], plain(1, 1, ARM.machine)),
        ("AArch64", &[Armv8a], plain(2, 1, AARCH64)),
    ];
    for (image, cores, elf) in passes {
        let answer = crate::flash::check_elf(&elf, cores).map_err(|reply| refusal(*reply));
        assert_eq!(answer, Ok(()), "{image} on {cores:?}");
    }
    for (core, class, encoding, machine, detail) in [
        (Armv7a, 2, 1, AARCH64, "ELF e_machine 183 class 2"),
        (Armv7r, 2, 1, AARCH64, "ELF e_machine 183 class 2"),
        (Armv8a, 1, 1, AARCH64, "ELF e_machine 183 class 1"),
        (Armv7a, 1, 1, RISCV, "ELF e_machine 243 class 1"),
        (Armv7a, 1, 2, RISCV, "ELF e_machine 243 class 1"),
    ] {
        let refused = crate::flash::check_elf(&plain(class, encoding, machine), &[core]);
        assert_eq!(
            refusal(*refused.expect_err(detail)),
            (
                WorkerErrorCode::FlashGateRejected,
                TargetStateKnowledge::Known,
                format!("{detail} cannot run on this target's {core:?} core")
            )
        );
    }
    let unknown = crate::flash::check_elf(&plain(1, 3, ARM.machine), &[Armv7r]);
    let (_, _, message) = refusal(*unknown.expect_err("data encoding 3"));
    assert_eq!(message, "ELF data encoding 3 is not little-endian");
}

// Cut attributes or section table invalid, naming step (state known)
#[test]
fn cut_build_attributes_are_an_invalid_image() {
    let mut cut = aeabi(13, Some(PROFILE_M));
    cut.truncate(cut.len() - 4);
    let attributes_cut = main_flash_elf(Some(&cut));
    let mut table_cut = main_flash_elf(Some(&aeabi(11, Some(PROFILE_M))));
    table_cut.truncate(table_cut.len() - 40);
    for (image, step) in [
        (attributes_cut, "ELF build attributes: "),
        (table_cut, "ELF section table: "),
    ] {
        let mut adapter = ProbeRsAdapter {
            session: Some(fake_session("STM32F072RB")),
            ..Default::default()
        };
        let (code, knowledge, message) =
            refusal(flash(&mut adapter, &image, ImageFormat::Elf, None));
        assert_eq!(code, WorkerErrorCode::InvalidImageEncoding, "{message}");
        assert_eq!(knowledge, TargetStateKnowledge::Known);
        assert!(message.starts_with(step), "{step}: {message}");
    }
}

// Image for this core, older M or no attributes passes both gates
// Fake probe fails commit, so pass answers flash_failed (uncertain)
#[test]
fn an_image_built_for_this_core_or_an_older_m_profile_goes_to_the_programmer() {
    let rows = [
        ("STM32F072RB", Some(aeabi(11, Some(PROFILE_M)))),
        ("STM32F072RB", Some(aeabi(12, Some(PROFILE_M)))),
        ("STM32F072RB", Some(aeabi(11, None))),
        ("STM32F072RB", None),
        ("STM32F411RETx", Some(aeabi(13, Some(PROFILE_M)))),
        ("STM32F411RETx", Some(aeabi(10, Some(PROFILE_M)))),
    ];
    for (chip, attributes) in rows {
        let mut adapter = ProbeRsAdapter {
            session: Some(fake_session(chip)),
            ..Default::default()
        };
        let image = main_flash_elf(attributes.as_deref());
        let (code, knowledge, message) =
            refusal(flash(&mut adapter, &image, ImageFormat::Elf, None));
        assert_eq!(code, WorkerErrorCode::FlashFailed, "{chip}: {message}");
        assert_eq!(knowledge, TargetStateKnowledge::Uncertain, "{chip}");
    }
}

// Program erases whole sectors and keeps no byte of them unless
// restore_unwritten
#[test]
fn every_program_erases_its_sectors_whole_and_keeps_no_bytes_unless_restore_unwritten() {
    for verify in [false, true] {
        let options = program_options(crate::flash::ProgramFlags {
            verify,
            ..Default::default()
        });
        assert!(!options.keep_unwritten_bytes, "verify {verify}");
        assert!(!options.skip_erase, "verify {verify}");
        assert_eq!(options.verify, verify);
    }
}

// restore_unwritten keeps the unwritten bytes when the erase runs
// A skipped erase keeps none, whatever was asked
#[test]
fn restore_unwritten_keeps_the_bytes_only_when_the_erase_runs() {
    for verify in [false, true] {
        let options = program_options(crate::flash::ProgramFlags {
            verify,
            restore_unwritten: true,
            ..Default::default()
        });
        assert!(options.keep_unwritten_bytes, "verify {verify}");
        assert!(!options.skip_erase, "verify {verify}");
        assert_eq!(options.verify, verify);
        let skipped = program_options(crate::flash::ProgramFlags {
            verify,
            skip_erase: true,
            restore_unwritten: true,
            ..Default::default()
        });
        assert!(!skipped.keep_unwritten_bytes, "verify {verify}");
        assert!(skipped.skip_erase, "verify {verify}");
    }
}

// restore_unwritten on a flash that erases only the whole chip
// (CC2340R5) is refused before the commit, so nothing is erased.
// Without it, or with the erase skipped, the program goes past the
// refusal into the chip's own flash sequence, which refuses a
// download without all configuration sectors before any probe
// access: the fake probe expects none and would panic at one.
// On a sector-erase flash the program reaches the programmer
// (fake core: flash_failed)
#[test]
fn restore_unwritten_is_refused_before_any_erase_where_the_flash_erases_only_the_whole_chip() {
    const WHOLE_CHIP: &str = "CC2340R5";
    const SACI_REFUSAL: &str = "Something during the interaction with the core went wrong: \
        CC23xx/CC27xx: flashing through SACI starts with a chip erase, which erases the \
        configuration sectors, but the download doesn't hold them all; \
        nothing was written to flash";
    let path = image_file(&[0x5A; 16]);
    let program = |chip: &str, base: u64, skip_erase: bool, restore_unwritten: bool| {
        let mut adapter = ProbeRsAdapter {
            session: Some(fake_session(chip)),
            ..Default::default()
        };
        refusal(adapter.execute(WorkerCommand::FlashProgram {
            chip_erase: false,
            image_path: path.to_str().unwrap().into(),
            format: ImageFormat::Raw,
            base_address: Some(base),
            verify: false,
            runs: Vec::new(),
            reset: ResetAfterProgram::Run,
            skip_erase,
            restore_unwritten,
            preverify: false,
            disable_double_buffering: false,
            skip_sections: Vec::new(),
        }))
    };
    assert_eq!(
        program(WHOLE_CHIP, 0, false, true),
        (
            WorkerErrorCode::UnsupportedOperation,
            TargetStateKnowledge::Known,
            crate::flash::RESTORE_NEEDS_SECTOR_ERASE.to_owned(),
        )
    );
    for (skip_erase, restore) in [(false, false), (true, true)] {
        let row = format!("{WHOLE_CHIP} skip_erase {skip_erase} restore {restore}");
        assert_eq!(
            program(WHOLE_CHIP, 0, skip_erase, restore),
            (
                WorkerErrorCode::FlashFailed,
                TargetStateKnowledge::Uncertain,
                SACI_REFUSAL.to_owned(),
            ),
            "{row}"
        );
    }
    let (code, knowledge, message) = program("STM32F072RB", 0x0800_0000, false, true);
    assert_eq!(code, WorkerErrorCode::FlashFailed, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Uncertain, "{message}");
    let _ = std::fs::remove_file(&path);
}

// Image in main flash passes check and reaches programmer
// Fake core fails as flash failure (never as placement refusal)
#[test]
fn a_flash_image_in_main_flash_goes_to_the_programmer() {
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session("STM32F072RB")),
        ..Default::default()
    };
    let (code, knowledge, message) = refusal(flash(
        &mut adapter,
        &[0x5A; 16],
        ImageFormat::Raw,
        Some(0x0800_0000),
    ));
    assert_eq!(code, WorkerErrorCode::FlashFailed, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Uncertain);
}

// Code, state knowledge and message of a 16-byte raw image at base on
// a fake session of chip
fn flashed_on(chip: &str, base: u64) -> (WorkerErrorCode, TargetStateKnowledge, String) {
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session(chip)),
        ..Default::default()
    };
    refusal(flash(
        &mut adapter,
        &[0x5A; 16],
        ImageFormat::Raw,
        Some(base),
    ))
}

// MIMXRT1040 marks no region as boot: an image in FlexSPI reaches the
// programmer, RAM and unmapped bytes are refused naming the place
#[test]
fn a_program_on_a_chip_with_no_main_flash_goes_to_the_programmer() {
    let (code, knowledge, message) = flashed_on("MIMXRT1040", 0x6000_0000);
    assert_eq!(code, WorkerErrorCode::FlashFailed, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Uncertain);
    for (base, place) in [(0x2020_0000, "RAM region OCRAM"), (0x7000_0000, "unmapped")] {
        assert_eq!(
            flashed_on("MIMXRT1040", base),
            (
                WorkerErrorCode::UnsupportedFlashRegion,
                TargetStateKnowledge::Known,
                format!(
                    "image bytes {base:#010x}..{:#010x} are outside main flash ({place})",
                    base + 16
                )
            )
        );
    }
}

// MIMXRT1040 erase of main or of a FlexSPI range is refused known,
// as an erase call on the fake would answer flash_failed
#[test]
fn an_erase_on_a_chip_with_no_main_flash_is_refused_before_any_erase() {
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session("MIMXRT1040")),
        ..Default::default()
    };
    assert_eq!(
        refusal(adapter.execute(WorkerCommand::FlashErase {
            erase_all: false,
            region: FlashRegion::Main,
            authorize_destructive: true,
            range: None,
        })),
        (
            WorkerErrorCode::AmbiguousMainFlash,
            TargetStateKnowledge::Known,
            NO_MAIN_FLASH.into()
        )
    );
    assert_eq!(
        refusal(adapter.execute(WorkerCommand::FlashEraseRange {
            address: 0x6000_0000,
            length: 0x1000,
        })),
        (
            WorkerErrorCode::UnsupportedFlashRegion,
            TargetStateKnowledge::Known,
            "erase range 0x60000000..0x60001000 is not inside boot flash".into()
        )
    );
}

// Fake F072 core never halted: reset_and_halt core wait times out
// core_not_halted, not target_lost, state unknown: reset was sent
#[test]
fn a_reset_halt_whose_core_wait_times_out_answers_core_not_halted() {
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session("STM32F072RB")),
        ..Default::default()
    };
    let (code, knowledge, message) =
        refusal(adapter.execute(WorkerCommand::ResetHalt { timeout_ms: 100 }));
    assert_eq!(code, WorkerErrorCode::CoreNotHalted, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Uncertain, "{message}");
}

// Run and reset read status first, the read times out after attach
// Core not settling is target_operation_failed, never target_lost
#[test]
fn a_run_or_reset_that_times_out_answers_target_operation_failed() {
    for (name, command) in [("run", WorkerCommand::Run), ("reset", WorkerCommand::Reset)] {
        let (_, reply) = with_failed_note(false, command);
        let (code, knowledge, message) = refusal(reply);
        assert_eq!(
            code,
            WorkerErrorCode::TargetOperationFailed,
            "{name}: {message}"
        );
        assert_eq!(
            knowledge,
            TargetStateKnowledge::Uncertain,
            "{name}: {message}"
        );
    }
}

#[test]
fn detach_outcome_follows_clear_then_resume_then_read() {
    use opi_protocol::DetachState::{Halted, LockedUp, Running, Unknown};
    use opi_protocol::WorkerDetachReason::{ReleaseStepFailed, ResumeFailed, StateReadFailed};
    let ok: &Result<(), ()> = &Ok(());
    let no: &Result<(), ()> = &Err(());
    // Row: clear, resume, read after, then state, reason, uncertain
    let rows = [
        (ok, None, Some(Running), (Running, None, false)),
        (ok, Some(ok), Some(Running), (Running, None, false)),
        (
            no,
            Some(ok),
            Some(Running),
            (Running, Some(ReleaseStepFailed), true),
        ),
        (no, None, None, (Unknown, Some(ReleaseStepFailed), true)),
        (
            no,
            Some(no),
            Some(Halted),
            (Halted, Some(ReleaseStepFailed), true),
        ),
        (
            ok,
            Some(no),
            Some(Halted),
            (Halted, Some(ResumeFailed), false),
        ),
        (ok, Some(no), None, (Unknown, Some(ResumeFailed), true)),
        (
            ok,
            Some(ok),
            Some(Halted),
            (Halted, Some(ResumeFailed), false),
        ),
        (
            ok,
            Some(ok),
            Some(LockedUp),
            (LockedUp, Some(ResumeFailed), false),
        ),
        (ok, Some(ok), None, (Unknown, Some(StateReadFailed), true)),
        (ok, None, None, (Unknown, Some(StateReadFailed), true)),
        // Not left running, not resumed
        (ok, None, Some(Halted), (Halted, Some(ResumeFailed), false)),
    ];
    for (clear, resume, read, (state, reason, uncertain)) in rows {
        assert_eq!(
            super::detach_outcome(clear, resume, read),
            (state, reason, TargetStateKnowledge::from(uncertain)),
            "{clear:?} {resume:?} {read:?}"
        );
    }
}

// Caught cores double (scripted core per index)
#[derive(Default)]
struct RecordingCores {
    cores: Vec<ScriptedCore>,
    asked: Vec<usize>,
    refusals: Vec<(usize, fn() -> probe_rs::Error)>,
}

impl super::CaughtCores for RecordingCores {
    fn core_count(&self) -> usize {
        self.cores.len()
    }

    fn with_core(
        &mut self,
        index: usize,
        step: &mut dyn FnMut(&mut dyn crate::adapter::RunCore) -> Result<(), probe_rs::Error>,
    ) -> Result<(), probe_rs::Error> {
        self.asked.push(index);
        if let Some((_, refusal)) = self.refusals.iter().find(|(at, _)| *at == index) {
            return Err(refusal());
        }
        step(&mut self.cores[index])
    }
}

fn caught(statuses: &[probe_rs::CoreStatus]) -> RecordingCores {
    RecordingCores {
        cores: statuses
            .iter()
            .map(|status| ScriptedCore {
                statuses: [*status].into(),
                ..ScriptedCore::default()
            })
            .collect(),
        ..RecordingCores::default()
    }
}

fn assert_core_zero_untouched(cores: &RecordingCores) {
    assert!(!cores.asked.contains(&0), "asked {:?}", cores.asked);
    assert!(
        cores.cores[0].calls.is_empty(),
        "{:?}",
        cores.cores[0].calls
    );
}

const HALTED: probe_rs::CoreStatus = probe_rs::CoreStatus::Halted(probe_rs::HaltReason::Request);

// A hot attach asks no core, so nothing is released
#[test]
fn a_hot_attach_asks_no_core_and_releases_none() {
    let mut cores = caught(&[HALTED, HALTED, HALTED]);
    let lines = super::release_caught_cores(&mut cores, false);
    assert!(lines.is_empty(), "{lines:?}");
    assert!(cores.asked.is_empty(), "asked {:?}", cores.asked);
    for core in &cores.cores {
        assert!(core.calls.is_empty(), "{:?}", core.calls);
    }
}

// Under reset a one-core target has no other core to ask
#[test]
fn an_under_reset_attach_on_one_core_asks_no_core() {
    let mut cores = caught(&[HALTED]);
    let lines = super::release_caught_cores(&mut cores, true);
    assert!(lines.is_empty(), "{lines:?}");
    assert!(cores.asked.is_empty(), "asked {:?}", cores.asked);
    assert_core_zero_untouched(&cores);
}

// Under reset another core runs only when it reads halted
#[test]
fn an_under_reset_attach_runs_only_a_halted_other_core() {
    use probe_rs::CoreStatus;
    for (status, calls) in [
        (HALTED, &[CoreStep::Status, CoreStep::Resume][..]),
        (CoreStatus::Running, &[CoreStep::Status][..]),
        (CoreStatus::Sleeping, &[CoreStep::Status][..]),
        (CoreStatus::LockedUp, &[CoreStep::Status][..]),
        (CoreStatus::Unknown, &[CoreStep::Status][..]),
    ] {
        let mut cores = caught(&[HALTED, status]);
        let lines = super::release_caught_cores(&mut cores, true);
        assert!(lines.is_empty(), "{status:?}: {lines:?}");
        assert_eq!(cores.asked, [1], "{status:?}");
        assert_eq!(cores.cores[1].calls, calls, "{status:?}");
        assert_core_zero_untouched(&cores);
    }
}

// A disabled core is passed over with no line, the next still runs
#[test]
fn a_disabled_core_is_skipped_with_no_line() {
    let mut cores = caught(&[HALTED, HALTED, HALTED]);
    cores.refusals = vec![(1, || probe_rs::Error::CoreDisabled(1))];
    let lines = super::release_caught_cores(&mut cores, true);
    assert!(lines.is_empty(), "{lines:?}");
    assert_eq!(cores.asked, [1, 2]);
    assert!(
        cores.cores[1].calls.is_empty(),
        "{:?}",
        cores.cores[1].calls
    );
    assert_eq!(cores.cores[2].calls, [CoreStep::Status, CoreStep::Resume]);
    assert_core_zero_untouched(&cores);
}

// Failed release names its core and next core still runs
#[test]
fn a_failed_release_names_its_core_and_the_next_core_still_runs() {
    use probe_rs::architecture::arm::ArmError;
    let mut cores = caught(&[HALTED, HALTED, HALTED]);
    cores.refusals = vec![(1, || probe_rs::Error::Arm(ArmError::Timeout))];
    let lines = super::release_caught_cores(&mut cores, true);
    assert_eq!(
        lines,
        [
            "opi-probe-rs-worker: attach: releasing core 1 failed: An ARM specific error occurred.: A timeout occurred during an operation."
        ]
    );
    assert_eq!(cores.asked, [1, 2]);
    assert_eq!(cores.cores[2].calls, [CoreStep::Status, CoreStep::Resume]);
    assert_core_zero_untouched(&cores);

    let mut cores = caught(&[HALTED, HALTED, HALTED]);
    cores.cores[1].refuse_status = true;
    let lines = super::release_caught_cores(&mut cores, true);
    assert_eq!(
        lines,
        ["opi-probe-rs-worker: attach: releasing core 1 failed: scripted status refusal"]
    );
    assert_eq!(cores.asked, [1, 2]);
    assert_eq!(cores.cores[1].calls, [CoreStep::Status]);
    assert_eq!(cores.cores[2].calls, [CoreStep::Status, CoreStep::Resume]);
    assert_core_zero_untouched(&cores);
}

// Session counts the cores its chip lists
#[test]
fn a_fake_session_counts_the_cores_of_its_chip() {
    use super::CaughtCores;
    assert_eq!(fake_session("STM32F072RB").core_count(), 1);
    assert_eq!(fake_session("RP2040").core_count(), 2);
}

// Record detach steps (each read answers next scripted state)
struct RecordingSteps {
    calls: Vec<&'static str>,
    reads: Vec<opi_protocol::DetachState>,
    watchpoint_clear_fails: bool,
}

impl super::DetachSteps for RecordingSteps {
    fn read_state(&mut self) -> Option<opi_protocol::DetachState> {
        self.calls.push("read");
        Some(self.reads.remove(0))
    }

    fn clear_breakpoints(&mut self) -> Result<(), probe_rs::Error> {
        self.calls.push("clear");
        Ok(())
    }

    fn clear_watchpoints(&mut self) -> Result<(), probe_rs::Error> {
        self.calls.push("clear watchpoints");
        if self.watchpoint_clear_fails {
            return Err(probe_rs::Error::Timeout);
        }
        Ok(())
    }

    fn resume(&mut self) -> Result<(), probe_rs::Error> {
        self.calls.push("resume");
        Ok(())
    }
}

fn detached(reads: [opi_protocol::DetachState; 3]) -> (Vec<&'static str>, WorkerReply) {
    let mut steps = RecordingSteps {
        calls: Vec::new(),
        reads: reads.to_vec(),
        watchpoint_clear_fails: false,
    };
    let reply = super::detach(&mut steps, false);
    (steps.calls, reply)
}

// Detach of session whose core reported watchpoint units
fn detached_with_watchpoints(
    reads: [opi_protocol::DetachState; 3],
    watchpoint_clear_fails: bool,
) -> (Vec<&'static str>, WorkerReply) {
    let mut steps = RecordingSteps {
        calls: Vec::new(),
        reads: reads.to_vec(),
        watchpoint_clear_fails,
    };
    let reply = super::detach(&mut steps, true);
    (steps.calls, reply)
}

// Armed watchpoint would halt core right after release
#[test]
fn detach_clears_the_watchpoints_before_it_resumes() {
    use opi_protocol::DetachState::{Halted, Running};
    let (calls, reply) = detached_with_watchpoints([Halted, Halted, Running], false);
    assert_eq!(
        calls,
        [
            "read",
            "clear",
            "clear watchpoints",
            "read",
            "resume",
            "read"
        ]
    );
    assert!(matches!(reply, WorkerReply::Detached { reason: None, .. }));
}

#[test]
fn a_failed_watchpoint_clear_fails_the_release_step() {
    use opi_protocol::DetachState::Running;
    let (_, reply) = detached_with_watchpoints([Running, Running, Running], true);
    assert!(matches!(
        reply,
        WorkerReply::Detached {
            reason: Some(WorkerDetachReason::ReleaseStepFailed),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
            ..
        }
    ));
}

#[test]
fn a_core_without_watchpoint_units_clears_none_at_detach() {
    use opi_protocol::DetachState::{Halted, Running};
    let (calls, _) = detached([Halted, Halted, Running]);
    assert!(!calls.contains(&"clear watchpoints"), "{calls:?}");
}

#[test]
fn each_watch_condition_maps_to_its_comparator_function() {
    use opi_protocol::WatchAccess;
    use probe_rs::WatchpointAccess;
    assert_eq!(watch_access(WatchAccess::Read), WatchpointAccess::Read);
    assert_eq!(watch_access(WatchAccess::Write), WatchpointAccess::Write);
    assert_eq!(
        watch_access(WatchAccess::Access),
        WatchpointAccess::ReadWrite
    );
}

// Clear at attach is skipped only on a read 0
// Failed clear never refuses the attach, it is logged with its reason
#[test]
fn watchpoints_left_before_an_attach_are_cleared_unless_the_count_read_0() {
    let lines = [
        "opi-probe-rs-worker: attach: probe-rs could not read the watchpoint count or clear the watchpoints, so watchpoints set before this attach may still be set.",
        "opi-probe-rs-worker: attach: clearing hardware watchpoints failed: no answer",
    ];
    for (units, fails, clears, expected) in [
        (Some(0), true, 0, None),
        (Some(4), false, 1, None),
        (Some(4), true, 1, Some(lines)),
        (None, false, 1, None),
        (None, true, 1, Some(lines)),
    ] {
        let mut calls = 0;
        let logged = clear_left_watchpoints(units, || {
            calls += 1;
            if fails {
                return Err(std::io::Error::other("no answer"));
            }
            Ok(())
        });
        let expected = expected.map(|lines| lines.map(str::to_owned));
        assert_eq!((logged, calls), (expected, clears), "{units:?} {fails}");
    }
}

// Attach reply says watchpoints may stay only after a failed clear
#[test]
fn the_attached_reply_says_watchpoints_may_stay_after_a_failed_clear() {
    for (units, fails, stay) in [
        (Some(4), true, true),
        (None, true, true),
        (Some(4), false, false),
        (Some(0), true, false),
    ] {
        let clear_failed = clear_left_watchpoints(units, || {
            if fails {
                return Err(std::io::Error::other("no answer"));
            }
            Ok(())
        });
        let reply = attached_reply(
            "STM32F072RB",
            TargetTransport::Swd,
            None,
            None,
            units,
            None,
            None,
            Vec::new(),
            None,
            Vec::new(),
            None,
            clear_failed.as_ref(),
        );
        let WorkerReply::Attached {
            watchpoints_may_stay,
            ..
        } = reply
        else {
            panic!("expected Attached, got {reply:?}");
        };
        assert_eq!(watchpoints_may_stay, stay, "{units:?} {fails}");
    }
}

// Release skips the watchpoint clear only when attach read 0 units
// A tried clear is one more probe-rs call
#[test]
fn a_release_clears_watchpoints_unless_attach_read_0_units() {
    let release = |watchpoint_units| {
        let mut adapter = ProbeRsAdapter {
            session: Some(fake_session("STM32F072RB")),
            watchpoint_units,
            ..Default::default()
        };
        adapter.take_probe_scopes();
        adapter.execute(WorkerCommand::Detach);
        assert_eq!(adapter.watchpoint_units, Some(0));
        adapter.take_probe_scopes().unwrap()
    };
    let [none, some, unread] = [Some(0), Some(2), None].map(release);
    assert_eq!((some, unread), (none + 1, none + 1));
}

// Worker flag of a count: true only for a read count above 0
#[test]
fn a_count_gives_its_capability_only_when_read_above_0() {
    let adapter = ProbeRsAdapter::default();
    for (count, flag) in [(None, false), (Some(0), false), (Some(1), true)] {
        let told = adapter.capabilities(count, count);
        assert_eq!(told.hardware_breakpoints, flag, "{count:?}");
        assert_eq!(told.watchpoints, flag, "{count:?}");
    }
}

// probe-rs fork refuses before writing comparator (state known)
#[test]
fn watchpoint_refusals_keep_their_code_and_a_known_state() {
    use crate::failure::CoreCall;
    use probe_rs::WatchpointError;
    let known = TargetStateKnowledge::Known;
    assert_eq!(
        classify(&WatchpointError::NoFreeUnit.into(), CoreCall::Mutation),
        (WorkerErrorCode::WatchpointUnitsExhausted, known)
    );
    assert_eq!(
        classify(
            &WatchpointError::NotFound(0x2000_0000).into(),
            CoreCall::Mutation
        ),
        (WorkerErrorCode::TargetOperationFailed, known)
    );
}

// Refusal of a length past one word while the largest is unread
const LENGTH_UNREAD_WORDS: &str = "the largest watchpoint length could not be read at attach, so length must be 1, 2 or 4, and the address a multiple of the length";

// The user reads the approved words bare, with no comparator written
#[test]
fn an_unread_largest_length_is_refused_in_the_users_words_with_a_known_state() {
    use crate::failure::{CoreCall, watchpoint_refusal};
    use probe_rs::WatchpointError;
    let unread: probe_rs::Error = WatchpointError::WatchpointLengthUnread { len: 8 }.into();
    let known = TargetStateKnowledge::Known;
    assert_eq!(
        classify(&unread, CoreCall::Mutation),
        (WorkerErrorCode::WatchpointRefused, known)
    );
    let reply = watchpoint_refusal(&unread).expect("a refusal in the user's words");
    assert_eq!(
        refusal(reply),
        (
            WorkerErrorCode::WatchpointRefused,
            known,
            LENGTH_UNREAD_WORDS.to_owned()
        )
    );
}

// The fake core has no comparators, so no wipe reads the largest length:
// 8 is refused by the length rule, 4 passes it and meets the unit count
#[test]
fn with_the_largest_length_unread_8_is_refused_and_4_passes_the_length_rule() {
    let (mut adapter, _) = observed_adapter(true);
    let set = |length| WorkerCommand::WatchpointSet {
        address: 0x2000_0000,
        length,
        access: opi_protocol::WatchAccess::Write,
    };
    assert_eq!(
        refusal(adapter.execute(set(8))),
        (
            WorkerErrorCode::WatchpointRefused,
            TargetStateKnowledge::Known,
            LENGTH_UNREAD_WORDS.to_owned()
        )
    );
    let (code, ..) = refusal(adapter.execute(set(4)));
    assert_eq!(code, WorkerErrorCode::WatchpointUnitsExhausted);
}

#[test]
fn detach_clears_the_breakpoints_before_it_releases() {
    use opi_protocol::DetachState::Running;
    let (calls, reply) = detached([Running, Running, Running]);
    assert_eq!(calls[..2], ["read", "clear"]);
    assert!(matches!(reply, WorkerReply::Detached { reason: None, .. }));
}

#[test]
fn detach_resumes_only_a_core_that_was_not_running() {
    use opi_protocol::DetachState::{Halted, Running};
    let (calls, reply) = detached([Halted, Halted, Running]);
    assert_eq!(calls, ["read", "clear", "read", "resume", "read"]);
    assert_eq!(
        reply,
        WorkerReply::Detached {
            initial_state: Halted,
            resulting_state: Running,
            reason: None,
            target_state_uncertain: TargetStateKnowledge::Known,
        }
    );
    let (calls, _) = detached([Running, Running, Running]);
    assert_eq!(calls, ["read", "clear", "read", "read"]);
}

// Core halted during the clears is resumed, reply says running
#[test]
fn detach_resumes_a_core_that_halted_during_the_clears() {
    use opi_protocol::DetachState::{Halted, Running};
    let (calls, reply) = detached([Running, Halted, Running]);
    assert_eq!(calls, ["read", "clear", "read", "resume", "read"]);
    assert_eq!(
        reply,
        WorkerReply::Detached {
            initial_state: Running,
            resulting_state: Running,
            reason: None,
            target_state_uncertain: TargetStateKnowledge::Known,
        }
    );
}

// Initial state, resulting state and reason of detach reply
fn detach_fields(reply: WorkerReply) -> (DetachState, DetachState, Option<WorkerDetachReason>) {
    match reply {
        WorkerReply::Detached {
            initial_state,
            resulting_state,
            reason,
            ..
        } => (initial_state, resulting_state, reason),
        other => panic!("not a detach reply: {other:?}"),
    }
}

#[test]
fn detach_on_a_running_fake_core_reports_it_running() {
    let mut session = fake_session("STM32F072RB");
    {
        let mut core = session.core(0).unwrap();
        core.halt(Duration::from_millis(100)).unwrap();
        core.run().unwrap();
    }
    assert_eq!(
        detach_fields(detach(&mut session, false)),
        (DetachState::Running, DetachState::Running, None)
    );
}

#[test]
fn detach_on_a_halted_fake_core_resumes_it() {
    let mut session = fake_session("STM32F072RB");
    session
        .core(0)
        .unwrap()
        .halt(Duration::from_millis(100))
        .unwrap();
    assert_eq!(
        detach_fields(detach(&mut session, false)),
        (DetachState::Halted, DetachState::Running, None)
    );
}

// Nothing left to detach after release
#[test]
fn a_released_adapter_holds_no_session() {
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session("STM32F072RB")),
        ..Default::default()
    };
    adapter.release();
    assert_eq!(
        detach_fields(adapter.execute(WorkerCommand::Detach)),
        (
            DetachState::Unknown,
            DetachState::Unknown,
            Some(WorkerDetachReason::ReleaseNotObserved)
        )
    );
}

// Write to missing register refused (state known, session kept)
// Core still halts and its PC still reads and writes
#[test]
fn a_write_to_an_unknown_register_is_refused_and_keeps_the_session() {
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session("STM32F072RB")),
        ..Default::default()
    };
    match adapter.execute(WorkerCommand::WriteRegister {
        name: "NOT_A_REG".into(),
        value: 1,
    }) {
        WorkerReply::Error {
            code,
            message,
            target_state_uncertain,
            ..
        } => {
            assert_eq!(code, WorkerErrorCode::UnsupportedOperation);
            assert_eq!(target_state_uncertain, TargetStateKnowledge::Known);
            assert!(message.contains("NOT_A_REG"), "{message}");
        }
        other => panic!("not a refusal: {other:?}"),
    }
    let halted = adapter.execute(WorkerCommand::Halt { timeout_ms: 100 });
    assert!(matches!(halted, WorkerReply::Ack { .. }), "{halted:?}");
    let read = adapter.execute(WorkerCommand::ReadRegister { name: "PC".into() });
    assert!(
        matches!(
            read,
            WorkerReply::Register {
                available: true,
                ..
            }
        ),
        "{read:?}"
    );
    let written = adapter.execute(WorkerCommand::WriteRegister {
        name: "PC".into(),
        value: 0x0800_0100,
    });
    assert!(matches!(written, WorkerReply::Ack { .. }), "{written:?}");
}

// Attach asks probe-rs for no erase-all (as probe-rs without its flag)
#[test]
fn an_attach_takes_no_erase_permission() {
    assert_eq!(
        format!("{:?}", crate::adapter::attach_permissions()),
        format!("{:?}", Permissions::default())
    );
}

// Run resumes only a halted core, refused status read answers its error
#[test]
fn a_run_resumes_only_a_halted_core() {
    use probe_rs::{CoreStatus, HaltReason};
    for (status, resumes) in [
        (CoreStatus::Running, 0),
        (CoreStatus::Sleeping, 0),
        (CoreStatus::LockedUp, 0),
        (CoreStatus::Unknown, 0),
        (CoreStatus::Halted(HaltReason::Request), 1),
    ] {
        let mut core = ScriptedCore {
            statuses: [status].into(),
            ..ScriptedCore::default()
        };
        let reply = crate::adapter::run(&mut core).unwrap();
        assert_eq!(
            reply,
            WorkerReply::Ack {
                stop_reason: None,
                watchpoints: Vec::new(),
                semihosting: None
            },
            "{status:?}"
        );
        assert_eq!(core.resumes, resumes, "{status:?}");
        if resumes == 0 {
            assert_eq!(core.calls, [CoreStep::Status], "{status:?}");
        }
    }

    let mut core = ScriptedCore {
        refuse_status: true,
        ..ScriptedCore::default()
    };
    let failure = crate::adapter::run(&mut core).unwrap_err();
    assert!(
        matches!(&failure, probe_rs::Error::Other(message) if message == "scripted status refusal"),
        "{failure:?}"
    );
    assert_eq!(core.calls, [CoreStep::Status]);
    assert_eq!(core.resumes, 0);
}

// Halt asks only a core that does not read halted, else answers its reason
#[test]
fn a_halt_asks_only_a_core_that_is_not_halted() {
    use opi_protocol::StopReason;
    use probe_rs::{BreakpointCause, CoreStatus, HaltReason};
    const ASKED: Duration = Duration::from_millis(100);
    let held = [
        (
            HaltReason::Breakpoint(BreakpointCause::Hardware),
            StopReason::Breakpoint,
        ),
        (HaltReason::Watchpoint, StopReason::Watchpoint),
        (HaltReason::Step, StopReason::Step),
        (HaltReason::Exception, StopReason::Fault),
        (HaltReason::Request, StopReason::UserHalt),
        (HaltReason::Unknown, StopReason::Unknown),
    ];
    for (cause, stop_reason) in held {
        let status = CoreStatus::Halted(cause);
        let mut core = ScriptedCore {
            statuses: [status, status].into(),
            ..ScriptedCore::default()
        };
        let reply = crate::adapter::halt(&mut core, ASKED).unwrap();
        let stop_reason = Some(stop_reason);
        let watchpoints = Vec::new();
        let ack = WorkerReply::Ack {
            stop_reason,
            watchpoints,
            semihosting: None,
        };
        assert_eq!(reply, ack, "{status:?}");
        assert_eq!(core.calls, [CoreStep::Status; 2], "{status:?}");
    }
    for status in [
        CoreStatus::Running,
        CoreStatus::LockedUp,
        CoreStatus::Sleeping,
        CoreStatus::Unknown,
    ] {
        let mut core = ScriptedCore {
            statuses: [status, CoreStatus::Halted(HaltReason::Request)].into(),
            ..ScriptedCore::default()
        };
        let reply = crate::adapter::halt(&mut core, ASKED).unwrap();
        let stop_reason = Some(StopReason::UserHalt);
        let watchpoints = Vec::new();
        let ack = WorkerReply::Ack {
            stop_reason,
            watchpoints,
            semihosting: None,
        };
        assert_eq!(reply, ack, "{status:?}");
        assert_eq!(
            core.calls,
            [CoreStep::Status, CoreStep::Halt(ASKED), CoreStep::Status],
            "{status:?}"
        );
    }
}

#[test]
fn a_run_on_a_running_fake_core_acks_and_leaves_it_running() {
    let mut session = fake_session("STM32F072RB");
    let mut core = session.core(0).unwrap();
    core.halt(Duration::from_millis(100)).unwrap();
    core.run().unwrap();
    let reply = crate::adapter::run(&mut core).unwrap();
    assert!(
        matches!(
            reply,
            WorkerReply::Ack {
                stop_reason: None,
                ..
            }
        ),
        "{reply:?}"
    );
    let status = core.status().unwrap();
    assert!(
        matches!(status, probe_rs::CoreStatus::Running),
        "{status:?}"
    );
}

// Core double: ordered status answers then running, counted resumes
// Logs calls, refuses status, halt or RTT clear on request, late image
#[derive(Default)]
struct ScriptedCore {
    statuses: std::collections::VecDeque<probe_rs::CoreStatus>,
    status_reads: usize,
    resumes: usize,
    calls: Vec<CoreStep>,
    refuse_clear: bool,
    refuse_halt: bool,
    refuse_status: bool,
    // Reset catch the core answers (None refuses the read)
    reset_catch: Option<bool>,
    image: Option<LateImage>,
}

// Image whose RTT block survives a reset and is set up late
#[derive(Debug, Clone, Copy)]
struct LateImage {
    // Block still holds text written before the reset
    old_text: bool,
    // Core runs the image
    running: bool,
    // Re-creates block with buffered text once ID cleared (SEGGER RTT init)
    recreates: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoreStep {
    Status,
    Resume,
    Reset,
    ResetAndHalt(Duration),
    Halt(Duration),
    ClearRtt(u64),
    ReadCatch,
}

impl ScriptedCore {
    fn set_running(&mut self, running: bool) {
        if let Some(image) = &mut self.image {
            image.running = running;
        }
    }
}

impl crate::adapter::RunCore for ScriptedCore {
    fn status(&mut self) -> Result<probe_rs::CoreStatus, probe_rs::Error> {
        self.status_reads += 1;
        self.calls.push(CoreStep::Status);
        if self.refuse_status {
            return Err(probe_rs::Error::Other("scripted status refusal".into()));
        }
        Ok(self
            .statuses
            .pop_front()
            .unwrap_or(probe_rs::CoreStatus::Running))
    }

    fn resume(&mut self) -> Result<(), probe_rs::Error> {
        self.resumes += 1;
        self.calls.push(CoreStep::Resume);
        self.set_running(true);
        Ok(())
    }
}

impl crate::adapter::ResetCore for ScriptedCore {
    fn reset(&mut self) -> Result<(), probe_rs::Error> {
        self.calls.push(CoreStep::Reset);
        self.set_running(true);
        Ok(())
    }

    fn reset_and_halt(&mut self, timeout: Duration) -> Result<(), probe_rs::Error> {
        self.calls.push(CoreStep::ResetAndHalt(timeout));
        self.set_running(false);
        Ok(())
    }

    fn halt(&mut self, timeout: Duration) -> Result<(), probe_rs::Error> {
        self.calls.push(CoreStep::Halt(timeout));
        if self.refuse_halt {
            return Err(probe_rs::Error::Other("scripted halt refusal".into()));
        }
        self.set_running(false);
        Ok(())
    }

    fn clear_rtt_block(&mut self, block: u64) -> Result<(), probe_rs::Error> {
        self.calls.push(CoreStep::ClearRtt(block));
        if self.refuse_clear {
            return Err(probe_rs::Error::Other("scripted clear refusal".into()));
        }
        if let Some(image) = &mut self.image {
            image.old_text = image.running && image.recreates;
        }
        Ok(())
    }

    fn catches_reset(&mut self) -> Result<bool, probe_rs::Error> {
        self.calls.push(CoreStep::ReadCatch);
        self.reset_catch
            .ok_or_else(|| probe_rs::Error::Other("scripted catch refusal".into()))
    }
}

// Held RTT control block address in the reset tests
const HELD_BLOCK: u64 = 0x2400_0000;
// Last attached RTT block, not the image block, in the reset tests
const LAST_BLOCK: u64 = 0x2400_1000;
// Reset halt wait a client asks for
const ASKED_HALT: Duration = Duration::from_millis(250);
// Halt wait for reset calls the worker makes itself
const DEFAULT_HALT: Duration = Duration::from_millis(opi_protocol::DEFAULT_HALT_TIMEOUT_MS);

// Reset halts and clears held block, then one plain reset, else plain
#[test]
fn a_reset_with_a_held_rtt_block_halts_clears_it_then_resets() {
    let mut core = ScriptedCore::default();
    let reply = crate::adapter::reset(&mut core, None).unwrap();
    assert_eq!(
        reply,
        WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None
        }
    );
    assert_eq!(core.calls, [CoreStep::Reset]);

    let mut core = ScriptedCore::default();
    let reply = crate::adapter::reset(&mut core, Some(HELD_BLOCK)).unwrap();
    assert_eq!(
        reply,
        WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None
        }
    );
    assert_eq!(
        core.calls,
        [
            CoreStep::Halt(DEFAULT_HALT),
            CoreStep::ClearRtt(HELD_BLOCK),
            CoreStep::Reset,
        ]
    );
    assert_eq!(core.resumes, 0);
}

// Refused halt fails the reset before the clear or the reset
#[test]
fn a_refused_halt_fails_the_reset_before_any_write() {
    let mut core = ScriptedCore {
        refuse_halt: true,
        ..ScriptedCore::default()
    };
    let failure = crate::adapter::reset(&mut core, Some(HELD_BLOCK)).unwrap_err();
    assert!(
        matches!(&failure, probe_rs::Error::Other(message) if message == "scripted halt refusal"),
        "{failure:?}"
    );
    assert_eq!(core.calls, [CoreStep::Halt(DEFAULT_HALT)]);
}

// A post-program reset with a held block keeps reset-halt, clear and run
#[test]
fn a_reset_after_program_with_a_held_block_keeps_reset_halt_clear_run() {
    use crate::adapter::{ProgramReset, program_reset_on};
    let mut core = halted_core(false);
    program_reset_on(&mut core, ProgramReset::Block(HELD_BLOCK)).unwrap();
    assert_eq!(
        core.calls,
        [
            CoreStep::ResetAndHalt(DEFAULT_HALT),
            CoreStep::ClearRtt(HELD_BLOCK),
            CoreStep::Status,
            CoreStep::Resume,
        ]
    );

    let mut core = ScriptedCore::default();
    program_reset_on(&mut core, ProgramReset::Plain).unwrap();
    assert_eq!(core.calls, [CoreStep::Reset]);

    let mut core = ScriptedCore::default();
    program_reset_on(&mut core, ProgramReset::Halt).unwrap();
    assert_eq!(core.calls, [CoreStep::ResetAndHalt(DEFAULT_HALT)]);
}

// Core halted after its reset-halt, so the run resumes it
fn halted_core(refuse_clear: bool) -> ScriptedCore {
    use probe_rs::{CoreStatus, HaltReason};
    ScriptedCore {
        statuses: [CoreStatus::Halted(HaltReason::Request)].into(),
        refuse_clear,
        ..ScriptedCore::default()
    }
}

// Run after a program clears the image block, then the last, then runs
#[test]
fn a_reset_after_program_clears_the_image_block_then_the_last_one_then_runs() {
    use crate::adapter::{ProgramReset, program_reset_on};
    let mut core = halted_core(false);
    let choice = ProgramReset::Clear {
        image: Some(HELD_BLOCK),
        last: LAST_BLOCK,
    };
    assert!(program_reset_on(&mut core, choice).unwrap().is_none());
    assert_eq!(
        core.calls,
        [
            CoreStep::ResetAndHalt(DEFAULT_HALT),
            CoreStep::ClearRtt(HELD_BLOCK),
            CoreStep::ClearRtt(LAST_BLOCK),
            CoreStep::Status,
            CoreStep::Resume,
        ]
    );
}

// Run after a program with no image block clears the last one and runs
#[test]
fn a_reset_after_program_with_only_the_last_block_clears_it_and_runs() {
    use crate::adapter::{ProgramReset, program_reset_on};
    let mut core = halted_core(false);
    let choice = ProgramReset::Clear {
        image: None,
        last: LAST_BLOCK,
    };
    assert!(program_reset_on(&mut core, choice).unwrap().is_none());
    assert_eq!(
        core.calls,
        [
            CoreStep::ResetAndHalt(DEFAULT_HALT),
            CoreStep::ClearRtt(LAST_BLOCK),
            CoreStep::Status,
            CoreStep::Resume,
        ]
    );
}

// Refused image block clear ends the reset: no last clear, no resume
#[test]
fn a_refused_image_clear_ends_the_reset_after_program() {
    use crate::adapter::{ProgramReset, program_reset_on};
    let mut core = halted_core(true);
    let choice = ProgramReset::Clear {
        image: Some(HELD_BLOCK),
        last: LAST_BLOCK,
    };
    assert!(program_reset_on(&mut core, choice).is_err());
    assert_eq!(
        core.calls,
        [
            CoreStep::ResetAndHalt(DEFAULT_HALT),
            CoreStep::ClearRtt(HELD_BLOCK),
        ]
    );
}

// Refused last block clear is skipped and returned, the run goes on
#[test]
fn a_refused_last_clear_is_skipped_and_the_run_goes_on() {
    use crate::adapter::{ProgramReset, program_reset_on};
    let mut core = halted_core(true);
    let choice = ProgramReset::Clear {
        image: None,
        last: LAST_BLOCK,
    };
    let skipped = program_reset_on(&mut core, choice).unwrap();
    assert!(
        matches!(&skipped, Some(probe_rs::Error::Other(message)) if message == "scripted clear refusal"),
        "{skipped:?}"
    );
    assert_eq!(
        core.calls,
        [
            CoreStep::ResetAndHalt(DEFAULT_HALT),
            CoreStep::ClearRtt(LAST_BLOCK),
            CoreStep::Status,
            CoreStep::Resume,
        ]
    );
}

// GDB load with a last block resets, halts, clears it and never resumes
#[test]
fn a_gdb_load_with_a_last_block_halts_clears_it_and_stays_halted() {
    use crate::adapter::{ProgramReset, program_reset_on};
    let mut core = halted_core(false);
    assert!(
        program_reset_on(&mut core, ProgramReset::HaltClear(LAST_BLOCK))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        core.calls,
        [
            CoreStep::ResetAndHalt(DEFAULT_HALT),
            CoreStep::ClearRtt(LAST_BLOCK),
        ]
    );
    assert_eq!(core.resumes, 0);
}

// Reset and halt worked, only the last block could not be cleared: the
// core is at its reset and the reply says so, with no warning
#[test]
fn a_refused_last_clear_of_a_gdb_load_keeps_its_reset_halt() {
    use crate::adapter::{ProgramReset, after_program_reset, program_reset_on};
    let mut core = halted_core(true);
    let reset = program_reset_on(&mut core, ProgramReset::HaltClear(LAST_BLOCK));
    let loaded = flash_result(FlashOutcome::Programmed, None);
    let (reply, line) = after_program_reset(opi_protocol::ResetAfterProgram::Halt, loaded, reset);
    assert!(reset_halted_of(&reply), "{reply:?}");
    assert_eq!(flash_warnings(reply), Vec::<String>::new());
    let line = line.expect("a line on the skipped clear");
    assert!(line.contains("skipped: scripted clear refusal"), "{line}");
    assert_eq!(
        core.calls,
        [
            CoreStep::ResetAndHalt(DEFAULT_HALT),
            CoreStep::ClearRtt(LAST_BLOCK),
        ]
    );
}

// The reset and halt itself failed: a warning, and no clear is tried
#[test]
fn a_gdb_load_whose_reset_halt_fails_warns_and_clears_nothing() {
    use crate::adapter::{ProgramReset, after_program_reset, program_reset_on};
    let mut core = PreviousCore::refusing(true, &[]);
    let reset = program_reset_on(&mut core, ProgramReset::HaltClear(LAST_BLOCK));
    let loaded = flash_result(FlashOutcome::Programmed, None);
    let (reply, _) = after_program_reset(opi_protocol::ResetAfterProgram::Halt, loaded, reset);
    assert!(!reset_halted_of(&reply), "{reply:?}");
    let warning = format!(
        "{}{REFUSED_RESET_HALT}",
        opi_protocol::RESET_HALT_FAILED_WARNING
    );
    assert_eq!(flash_warnings(reply), [warning]);
    assert_eq!(core.calls, [CoreStep::ResetAndHalt(DEFAULT_HALT)]);
}

// Last block after a command: an attach or detach forgets it, a held
// handle names it, otherwise it is kept
#[test]
fn the_last_rtt_block_is_kept_until_an_attach_or_detach() {
    use crate::adapter::last_rtt_block;
    for (forgets, held, last, kept) in [
        (true, Some(HELD_BLOCK), Some(LAST_BLOCK), None),
        (true, None, Some(LAST_BLOCK), None),
        (true, None, None, None),
        (false, Some(HELD_BLOCK), Some(LAST_BLOCK), Some(HELD_BLOCK)),
        (false, Some(HELD_BLOCK), None, Some(HELD_BLOCK)),
        (false, None, Some(LAST_BLOCK), Some(LAST_BLOCK)),
        (false, None, None, None),
    ] {
        assert_eq!(
            last_rtt_block(forgets, held, last),
            kept,
            "{forgets} {held:?} {last:?}"
        );
    }
}

// Flash and reset with no session answer errors and keep the last
// block, a detach forgets it
#[test]
fn a_flash_or_reset_without_a_session_keeps_the_last_rtt_block_and_detach_forgets_it() {
    let mut adapter = ProbeRsAdapter {
        rtt_last: Some(LAST_BLOCK),
        ..ProbeRsAdapter::default()
    };
    let kept: Vec<WorkerCommand> = every_worker_command()
        .into_iter()
        .filter(|command| {
            matches!(
                command,
                WorkerCommand::FlashErase { .. }
                    | WorkerCommand::FlashEraseRange { .. }
                    | WorkerCommand::FlashProgram { .. }
                    | WorkerCommand::Reset
            )
        })
        .collect();
    assert_eq!(kept.len(), 4);
    for command in kept {
        let name = format!("{command:?}");
        let reply = adapter.execute(command);
        assert!(
            matches!(reply, WorkerReply::Error { .. }),
            "{name} {reply:?}"
        );
        assert_eq!(adapter.rtt_last, Some(LAST_BLOCK), "{name}");
    }
    adapter.execute(WorkerCommand::Detach);
    assert_eq!(adapter.rtt_last, None);
}

// Late image keeps no pre-reset text after reset, next attach reads none
#[test]
fn a_late_image_keeps_no_pre_reset_text_after_a_reset() {
    let mut core = ScriptedCore {
        image: Some(LateImage {
            old_text: true,
            running: true,
            recreates: false,
        }),
        ..ScriptedCore::default()
    };
    crate::adapter::reset(&mut core, Some(HELD_BLOCK)).unwrap();
    let image = core.image.unwrap();
    assert!(!image.old_text, "{image:?} {:?}", core.calls);
}

// Halt before the clear stops running image re-creating old text
#[test]
fn a_running_image_that_re_creates_its_block_keeps_no_pre_reset_text_after_a_reset() {
    let mut core = ScriptedCore {
        image: Some(LateImage {
            old_text: true,
            running: true,
            recreates: true,
        }),
        ..ScriptedCore::default()
    };
    crate::adapter::reset(&mut core, Some(HELD_BLOCK)).unwrap();
    let image = core.image.unwrap();
    assert!(!image.old_text, "{image:?} {:?}", core.calls);
}

// Reset halt keeps the asked wait, clears a held block, never resumes
#[test]
fn a_reset_halt_with_a_held_rtt_block_clears_it_and_stays_halted() {
    let halted = WorkerReply::Ack {
        stop_reason: Some(opi_protocol::StopReason::Reset),
        watchpoints: Vec::new(),
        semihosting: None,
    };
    let mut core = ScriptedCore::default();
    let reply = crate::adapter::reset_halt(&mut core, ASKED_HALT, None).unwrap();
    assert_eq!(reply, halted);
    assert_eq!(core.calls, [CoreStep::ResetAndHalt(ASKED_HALT)]);

    let mut core = ScriptedCore::default();
    let reply = crate::adapter::reset_halt(&mut core, ASKED_HALT, Some(HELD_BLOCK)).unwrap();
    assert_eq!(reply, halted);
    assert_eq!(
        core.calls,
        [
            CoreStep::ResetAndHalt(ASKED_HALT),
            CoreStep::ClearRtt(HELD_BLOCK),
        ]
    );
}

// Refused clear fails reset before any resume
// Either reset call answers target_operation_failed, state unknown
#[test]
fn a_refused_rtt_block_clear_fails_the_reset_without_a_resume() {
    use crate::failure::{CoreCall, classify_call};
    let mut core = ScriptedCore {
        refuse_clear: true,
        ..ScriptedCore::default()
    };
    let failure = crate::adapter::reset(&mut core, Some(HELD_BLOCK)).unwrap_err();
    assert_eq!(
        core.calls,
        [CoreStep::Halt(DEFAULT_HALT), CoreStep::ClearRtt(HELD_BLOCK)]
    );
    assert_eq!(
        classify_call(&failure, CoreCall::Settle),
        (
            WorkerErrorCode::TargetOperationFailed,
            TargetStateKnowledge::Uncertain
        )
    );

    let mut core = ScriptedCore {
        refuse_clear: true,
        ..ScriptedCore::default()
    };
    let failure = crate::adapter::reset_halt(&mut core, ASKED_HALT, Some(HELD_BLOCK)).unwrap_err();
    assert_eq!(
        core.calls,
        [
            CoreStep::ResetAndHalt(ASKED_HALT),
            CoreStep::ClearRtt(HELD_BLOCK),
        ]
    );
    assert_eq!(
        classify_call(&failure, CoreCall::ResetHalt),
        (
            WorkerErrorCode::TargetOperationFailed,
            TargetStateKnowledge::Uncertain
        )
    );
}

// Only reset and reset halt take the held RTT block
// No held block: no command takes one
#[test]
fn only_a_reset_or_reset_halt_clears_the_held_rtt_block() {
    let commands = every_worker_command();
    let places: Vec<usize> = commands.iter().map(worker_command_place).collect();
    assert_eq!(places, (0..commands.len()).collect::<Vec<_>>());
    for command in &commands {
        let takes = matches!(
            command,
            WorkerCommand::Reset | WorkerCommand::ResetHalt { .. }
        );
        assert_eq!(
            crate::adapter::reset_block(command, Some(HELD_BLOCK)),
            takes.then_some(HELD_BLOCK),
            "{command:?}"
        );
        assert_eq!(
            crate::adapter::reset_block(command, None),
            None,
            "{command:?}"
        );
    }
}

// Only an attach or detach forgets the last attached RTT block (the
// reset block test pins that every command is listed)
#[test]
fn only_an_attach_or_detach_forgets_the_last_rtt_block() {
    for command in &every_worker_command() {
        let forgets = matches!(
            command,
            WorkerCommand::Attach { .. } | WorkerCommand::Detach
        );
        assert_eq!(
            crate::adapter::forgets_last_rtt_block(command),
            forgets,
            "{command:?}"
        );
    }
}

// Only reads and status keep the erase mark (a new command must be
// classified before it compiles)
#[test]
fn only_reads_and_status_keep_the_erase_mark() {
    for command in &every_worker_command() {
        let keeps = matches!(
            command,
            WorkerCommand::Hello { .. }
                | WorkerCommand::Cancel { .. }
                | WorkerCommand::Status
                | WorkerCommand::ReadMemory { .. }
                | WorkerCommand::ReadRegister { .. }
                | WorkerCommand::ListRegisters
                | WorkerCommand::DescribeTarget
                | WorkerCommand::LoadDebugInfo { .. }
                | WorkerCommand::StackTrace { .. }
        );
        assert_eq!(
            crate::adapter::keeps_erase_mark(command),
            keeps,
            "{command:?}"
        );
    }
}

// Skip only with verify on and every chunk in the joined erased ranges;
// a skip the command asked for stays
#[test]
fn a_program_skips_the_erase_only_with_verify_on_and_every_chunk_erased() {
    use crate::flash::skips_erase;
    // Chunks, verify, erased ranges, skips
    type Row<'a> = (&'a [Range<u64>], bool, Option<&'a [Range<u64>]>, bool);
    let banks = [0x0800_0000..0x0810_0000, 0x0810_0000..0x0820_0000];
    let inside = [0x0800_0000..0x0800_0400, 0x0800_0800..0x0800_0C00];
    let crossing = [0x0800_0000..0x0800_0400, 0x080F_F000..0x0810_1000];
    let outside = [0x0800_0000..0x0800_0400, 0x1FF0_0000..0x1FF0_0020];
    let last = [0x0800_0000..0x0800_0400, 0x081F_FC00..0x0820_0000];
    let rows: [Row<'_>; 7] = [
        (&inside, true, Some(&banks), true),
        (&crossing, true, Some(&banks), true),
        (&last, true, Some(&banks), true),
        (&inside, false, Some(&banks), false),
        (&inside, true, None, false),
        (&outside, true, Some(&banks), false),
        (&inside, true, Some(&[]), false),
    ];
    for (chunks, verify, erased, skips) in rows {
        assert_eq!(
            skips_erase(false, verify, chunks, erased),
            skips,
            "{chunks:x?} verify {verify} erased {erased:x?}"
        );
        assert!(skips_erase(true, verify, chunks, erased));
    }
}

// Only a finished whole-main erase marks the main ranges
#[test]
fn only_a_finished_erase_sets_the_mark() {
    use crate::flash::erase_mark;
    let session = fake_session("STM32F072RB");
    let map = &session.target().memory_map;
    let main = erase_ranges(map).unwrap();
    assert_eq!(
        erase_mark(&WorkerReply::erased(Vec::new()), map),
        Some(main)
    );
    assert_eq!(erase_mark(&WorkerReply::erased(Vec::new()), &[]), None);
    let refused = error_text(
        WorkerErrorCode::FlashEraseFailed,
        "x",
        TargetStateKnowledge::Known,
    );
    assert_eq!(erase_mark(&refused, map), None);
    for outcome in [
        FlashOutcome::Programmed,
        FlashOutcome::Verified,
        FlashOutcome::VerifyFailed,
    ] {
        let result = WorkerReply::FlashResult {
            bytes_written: 0,
            outcome,
            restarted: false,
            rtt_control_block: None,
            lowest_address: None,
            warnings: Vec::new(),
            reset_halted: false,
            verify_effect: None,
        };
        assert_eq!(erase_mark(&result, map), None, "{outcome:?}");
    }
}

// Every command but the kept ones ends the mark, a program uses it once,
// and a stopping worker drops it (attach and detect open a probe: the
// keep test covers them)
#[test]
fn the_mark_is_kept_by_a_read_and_used_once() {
    let marked = || ProbeRsAdapter {
        erased: Some(vec![0x0800_0000..0x0801_0000, 0x0801_0000..0x0802_0000]),
        ..ProbeRsAdapter::default()
    };
    for command in every_worker_command() {
        if matches!(
            command,
            WorkerCommand::Attach { .. } | WorkerCommand::Detect { .. }
        ) {
            continue;
        }
        let keeps = crate::adapter::keeps_erase_mark(&command);
        let mut adapter = marked();
        let name = format!("{command:?}");
        adapter.execute(command);
        assert_eq!(adapter.erased.is_some(), keeps, "{name}");
    }
    let mut adapter = marked();
    adapter.release();
    assert_eq!(adapter.erased, None);
}

// Run on halted core reads status once, resumes once, acks right after
#[test]
fn a_run_acks_right_after_resuming_a_halted_core() {
    use probe_rs::{CoreStatus, HaltReason};
    let halted = CoreStatus::Halted(HaltReason::Request);
    let mut core = ScriptedCore {
        statuses: [halted, halted, CoreStatus::Running].into(),
        ..ScriptedCore::default()
    };
    let reply = crate::adapter::run(&mut core).unwrap();
    assert!(
        matches!(
            reply,
            WorkerReply::Ack {
                stop_reason: None,
                ..
            }
        ),
        "{reply:?}"
    );
    assert_eq!(core.resumes, 1);
    assert_eq!(core.status_reads, 1);
}

#[test]
fn a_run_on_a_halted_fake_core_still_runs_it() {
    let mut session = fake_session("STM32F072RB");
    let mut core = session.core(0).unwrap();
    core.halt(Duration::from_millis(100)).unwrap();
    let reply = crate::adapter::run(&mut core).unwrap();
    assert!(
        matches!(
            reply,
            WorkerReply::Ack {
                stop_reason: None,
                ..
            }
        ),
        "{reply:?}"
    );
    let status = core.status().unwrap();
    assert!(
        matches!(status, probe_rs::CoreStatus::Running),
        "{status:?}"
    );
}

// Fork targets, main flash algorithms only: F072 6 s sector erase
// H743 main flash 6 s, not FMC NOR 10 s page, own verify or read: fixed
#[test]
fn the_flash_step_is_the_longest_step_of_the_main_flash_algorithms() {
    use super::flash::longest_flash_step;
    // Main flash algorithm of the F072 and its option-byte one
    const F072_MAIN: &str = "stm32f0xx_256_2k";
    const F072_OPTION: &str = "stm32f0xx_opt";
    let registry = Registry::from_builtin_families();
    let target = |name| registry.get_target_by_name(name).unwrap();
    let fixed = u32::try_from(opi_protocol::FLASH_FIXED_STEP.as_millis()).unwrap();
    let f072 = target("STM32F072RB");
    assert_eq!(longest_flash_step(&f072), Some(MAIN_STEP_MS));
    let h743 = target("STM32H743VI");
    assert!(
        h743.flash_algorithms
            .iter()
            .any(|algorithm| algorithm.flash_properties.program_page_timeout > MAIN_STEP_MS),
        "the H743 lost its external flash algorithm"
    );
    assert_eq!(longest_flash_step(&h743), Some(MAIN_STEP_MS));

    let with_own = |name: &str, verify: bool| {
        let mut changed = f072.clone();
        for algorithm in &mut changed.flash_algorithms {
            if algorithm.name == name {
                if verify {
                    algorithm.pc_verify = Some(0x20);
                } else {
                    algorithm.pc_read = Some(0x20);
                }
            }
        }
        longest_flash_step(&changed)
    };
    assert_eq!(with_own(F072_MAIN, true), Some(fixed));
    assert_eq!(with_own(F072_MAIN, false), Some(fixed));
    assert_eq!(with_own(F072_OPTION, true), Some(MAIN_STEP_MS));

    let mut no_main = f072;
    no_main
        .memory_map
        .retain(|region| region.as_nvm_region().is_none());
    assert_eq!(longest_flash_step(&no_main), None);
}

// Own blank check on main flash algorithm: fixed probe-rs blank check
// step, over its 6 s steps, on the option-byte one it does not count
#[test]
fn an_own_blank_check_on_a_main_flash_algorithm_sets_its_step() {
    use super::flash::longest_flash_step;
    const F072_MAIN: &str = "stm32f0xx_256_2k";
    const F072_OPTION: &str = "stm32f0xx_opt";
    let registry = Registry::from_builtin_families();
    let f072 = registry.get_target_by_name("STM32F072RB").unwrap();
    let blank = u32::try_from(opi_protocol::FLASH_BLANK_CHECK_STEP.as_millis()).unwrap();
    let main_step = longest_flash_step(&f072).unwrap();
    assert!(blank > main_step, "{main_step}");
    let with_blank_check = |name: &str| {
        let mut changed = f072.clone();
        for algorithm in &mut changed.flash_algorithms {
            if algorithm.name == name {
                algorithm.pc_blank_check = Some(0x20);
            }
        }
        longest_flash_step(&changed)
    };
    assert_eq!(with_blank_check(F072_MAIN), Some(blank));
    assert_eq!(with_blank_check(F072_OPTION), Some(main_step));
}

// Bench lag hook (cargo test --features lag-hook)
#[cfg(feature = "lag-hook")]
mod lag_hook {
    use std::time::{Duration, Instant};

    use opi_protocol::WorkerCommand;
    use opi_worker_runtime::WorkerAdapter;

    use super::super::{LAG_ENV, ProbeRsAdapter, lag_from_env};

    const LAG_TEST: &str = "tests::lag_hook::a_lag_value_reads_as_the_command_and_its_milliseconds";
    // Child prints what lag_from_env makes of its environment
    const LAG_CHILD: &str = "OPI_PROBE_RS_WORKER_LAG_CHILD";
    const LAG_CHILD_PREFIX: &str = "LAG-CHILD ";
    // Hang stop only
    const LAG_CHILD_BOUND: Duration = Duration::from_secs(30);
    const LAG: Duration = Duration::from_millis(300);

    // lag_from_env in child test run, variable unset or set to value
    fn lag_in_child(value: Option<&str>) -> String {
        let mut environment = vec![(LAG_CHILD, std::ffi::OsStr::new("1"))];
        if let Some(value) = value {
            environment.push((LAG_ENV, std::ffi::OsStr::new(value)));
        }
        let child = opi_spawn::rerun_test(LAG_TEST, &environment).unwrap();
        let output =
            opi_spawn::wait_rerun(child, LAG_CHILD_BOUND).expect("the lag child did not finish");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        stdout
            .lines()
            .find_map(|line| line.split_once(LAG_CHILD_PREFIX).map(|(_, read)| read))
            .unwrap_or_else(|| panic!("no {LAG_CHILD_PREFIX}line: {stdout}"))
            .to_owned()
    }

    // Unset is no lag, <command>:<ms> names command and lag
    // Empty command or bad number stops the worker
    #[test]
    fn a_lag_value_reads_as_the_command_and_its_milliseconds() {
        if std::env::var_os(LAG_CHILD).is_some() {
            println!("{LAG_CHILD_PREFIX}{:?}", lag_from_env());
            return;
        }
        assert!(
            std::env::var_os(LAG_ENV).is_none(),
            "{LAG_ENV} is set; the unset case cannot run"
        );
        assert_eq!(lag_in_child(None), "Ok(None)");
        assert_eq!(
            lag_in_child(Some("ReadMemory:5")),
            format!(
                "{:?}",
                Ok::<_, String>(Some(("ReadMemory".to_owned(), Duration::from_millis(5))))
            )
        );
        for bad in [":5", "x:y", "ReadMemory"] {
            let read = lag_in_child(Some(bad));
            assert!(
                read.starts_with("Err(") && read.contains(LAG_ENV) && read.contains(bad),
                "{bad}: {read}"
            );
        }
    }

    fn timed(adapter: &mut ProbeRsAdapter, command: WorkerCommand) -> Duration {
        let started = Instant::now();
        adapter.execute(command);
        started.elapsed()
    }

    // The lag delays the named command only
    #[test]
    fn the_lag_delays_the_named_command_and_no_other() {
        let mut adapter = ProbeRsAdapter {
            lag: Some(("Status".to_owned(), LAG)),
            ..ProbeRsAdapter::default()
        };
        let named = timed(&mut adapter, WorkerCommand::Status);
        let other = timed(&mut adapter, WorkerCommand::Halt { timeout_ms: 100 });
        assert!(named >= LAG, "Status took {named:?}, under the {LAG:?} lag");
        assert!(
            other < LAG,
            "Halt took {other:?}; the lag is on Status only"
        );
    }
}

// DHCSR with only the sticky reset bit (S_RESET_ST, bit 25)
const DHCSR_RESET: u32 = 1 << 25;
// DEMCR with a vector catch bit set (kept by the read-modify-write)
const DEMCR_VECTOR_CATCH: u32 = 1;
// DEMCR TRCENA or DWTENA (bit 24)
const DEMCR_DWT: u32 = 1 << 24;

// One bus access (read or write, address, value)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BusAccess {
    Read(u64, u32),
    Write(u64, u32),
    ReadBytes(u64, usize),
    // 8-bit write (address, byte count)
    Write8(u64, usize),
}

// Target words for the debug unit and RTT id seams, every access kept
// DHCSR read clears its reset bit as silicon does
#[derive(Debug, Default)]
pub(crate) struct DebugBus {
    pub(crate) words: std::collections::BTreeMap<u64, u32>,
    pub(crate) bytes: std::collections::BTreeMap<u64, u8>,
    pub(crate) accesses: Vec<BusAccess>,
    // Address whose write is refused
    pub(crate) refuse_write: Option<u64>,
}

fn not_on_bus() -> probe_rs::Error {
    probe_rs::Error::NotImplemented("access width the seam never uses")
}

impl MemoryInterface for DebugBus {
    fn supports_native_64bit_access(&mut self) -> bool {
        false
    }
    fn read_64(&mut self, _: u64, _: &mut [u64]) -> Result<(), probe_rs::Error> {
        Err(not_on_bus())
    }
    fn read_32(&mut self, address: u64, data: &mut [u32]) -> Result<(), probe_rs::Error> {
        for (index, word) in data.iter_mut().enumerate() {
            let at = address + 4 * index as u64;
            *word = self.words.get(&at).copied().unwrap_or(0);
            self.accesses.push(BusAccess::Read(at, *word));
            if at == DHCSR {
                self.words.insert(at, *word & !DHCSR_RESET);
            }
        }
        Ok(())
    }
    fn read_16(&mut self, _: u64, _: &mut [u16]) -> Result<(), probe_rs::Error> {
        Err(not_on_bus())
    }
    fn read_8(&mut self, _: u64, _: &mut [u8]) -> Result<(), probe_rs::Error> {
        Err(not_on_bus())
    }
    fn read(&mut self, address: u64, data: &mut [u8]) -> Result<(), probe_rs::Error> {
        self.accesses
            .push(BusAccess::ReadBytes(address, data.len()));
        for (at, byte) in (address..).zip(data.iter_mut()) {
            *byte = self.bytes.get(&at).copied().unwrap_or(0);
        }
        Ok(())
    }
    fn write_64(&mut self, _: u64, _: &[u64]) -> Result<(), probe_rs::Error> {
        Err(not_on_bus())
    }
    fn write_32(&mut self, address: u64, data: &[u32]) -> Result<(), probe_rs::Error> {
        if self.refuse_write == Some(address) {
            return Err(probe_rs::Error::Other("scripted write refusal".into()));
        }
        for (index, word) in data.iter().enumerate() {
            let at = address + 4 * index as u64;
            self.words.insert(at, *word);
            self.accesses.push(BusAccess::Write(at, *word));
        }
        Ok(())
    }
    fn write_16(&mut self, _: u64, _: &[u16]) -> Result<(), probe_rs::Error> {
        Err(not_on_bus())
    }
    fn write_8(&mut self, address: u64, data: &[u8]) -> Result<(), probe_rs::Error> {
        if self.refuse_write == Some(address) {
            return Err(probe_rs::Error::Other("scripted write refusal".into()));
        }
        self.accesses.push(BusAccess::Write8(address, data.len()));
        for (at, byte) in (address..).zip(data) {
            self.bytes.insert(at, *byte);
        }
        Ok(())
    }
    fn write(&mut self, _: u64, _: &[u8]) -> Result<(), probe_rs::Error> {
        Err(not_on_bus())
    }
    fn supports_8bit_transfers(&self) -> Result<bool, probe_rs::Error> {
        Ok(true)
    }
    fn flush(&mut self) -> Result<(), probe_rs::Error> {
        Ok(())
    }
}

// Bit 0 of DEMCR alone is the reset catch, and it is only read
#[test]
fn the_reset_catch_is_one_read_of_demcr_on_a_cortex_m() {
    const HARD_FAULT_CATCH: u32 = 1 << 10;
    for (demcr, on) in [
        (1, true),
        (DEMCR_DWT | HARD_FAULT_CATCH | 1, true),
        (DEMCR_DWT | HARD_FAULT_CATCH, false),
        (0, false),
    ] {
        let mut bus = DebugBus::default();
        bus.words.insert(DEMCR, demcr);
        assert_eq!(reset_catch_set(&mut bus, true).unwrap(), on, "{demcr:#x}");
        assert_eq!(bus.accesses, [BusAccess::Read(DEMCR, demcr)]);
        bus.accesses.clear();
        assert!(!reset_catch_set(&mut bus, false).unwrap(), "{demcr:#x}");
        assert_eq!(bus.accesses, [], "{demcr:#x}");
    }
}

fn reset_bus(dhcsr: u32) -> DebugBus {
    let mut bus = DebugBus::default();
    bus.words.insert(DHCSR, dhcsr);
    bus.words.insert(DEMCR, DEMCR_VECTOR_CATCH);
    bus
}

// Reset bit latches, reported once, later status without it is false
// Commanded reset clear drops a latched reset
#[test]
fn a_dhcsr_with_the_reset_bit_latches_once_and_a_commanded_reset_clears_it() {
    let mut latch = ResetLatch::default();
    latch.note(0);
    assert!(!latch.is_set());
    latch.note(DHCSR_RESET | 0x3);
    assert!(latch.is_set());
    // Read without the bit keeps it (sticky until reported)
    latch.note(0);
    assert!(latch.take());
    assert!(!latch.take());
    latch.note(DHCSR_RESET);
    latch.clear();
    assert!(!latch.is_set());
    assert!(!latch.take());
}

// FP_CTRL KEY and ENABLE, then DEMCR bit 24 kept with its other bits
// Next status (DHCSR read cleared the bit) reports false, writes nothing
#[test]
fn a_status_after_a_reset_turns_both_debug_units_on_before_it_replies() {
    let mut bus = reset_bus(DHCSR_RESET);
    let mut latch = ResetLatch::default();
    note_reset(&mut bus, &mut latch).unwrap();
    assert!(restore_after_reset(&mut bus, &mut latch).unwrap());
    assert_eq!(
        bus.accesses,
        [
            BusAccess::Read(DHCSR, DHCSR_RESET),
            BusAccess::Write(FP_CTRL, 0b11),
            BusAccess::Read(DEMCR, DEMCR_VECTOR_CATCH),
            BusAccess::Write(DEMCR, DEMCR_VECTOR_CATCH | DEMCR_DWT),
        ]
    );
    bus.accesses.clear();
    note_reset(&mut bus, &mut latch).unwrap();
    assert!(!restore_after_reset(&mut bus, &mut latch).unwrap());
    assert_eq!(bus.accesses, [BusAccess::Read(DHCSR, 0)]);
}

// No reset bit, one DHCSR read and no write, reports false
#[test]
fn a_status_with_no_reset_writes_nothing() {
    let mut bus = reset_bus(0x0003_0003);
    let mut latch = ResetLatch::default();
    note_reset(&mut bus, &mut latch).unwrap();
    assert!(!restore_after_reset(&mut bus, &mut latch).unwrap());
    assert_eq!(bus.accesses, [BusAccess::Read(DHCSR, 0x0003_0003)]);
}

// Attached session status reports a latched reset once and clears it
// probe-rs mock never sets the reset bit, so the latch is preset
#[test]
fn a_status_of_an_attached_session_reports_a_latched_reset_once() {
    let mut session = fake_session("STM32F072RB");
    let mut latch = ResetLatch::default();
    latch.note(DHCSR_RESET);
    let first = crate::attached::target_status(&mut session, &mut latch, &mut Console::default());
    assert!(
        matches!(
            first,
            WorkerReply::Status {
                reset_seen: true,
                ..
            }
        ),
        "{first:?}"
    );
    assert!(!latch.is_set());
    let next = crate::attached::target_status(&mut session, &mut latch, &mut Console::default());
    assert!(
        matches!(
            next,
            WorkerReply::Status {
                reset_seen: false,
                ..
            }
        ),
        "{next:?}"
    );
}

// Failed status read after latched reset answers error, writes nothing
// Latch kept, so the next good status still reports the reset
#[test]
fn a_failed_status_read_keeps_a_latched_reset_for_the_next_status() {
    let (probe, handles) = FakeProbe::with_mocked_core_observable();
    let mut session = probe
        .into_probe()
        .attach("STM32F072RB", Permissions::default())
        .unwrap();
    let mut latch = ResetLatch::default();
    latch.note(DHCSR_RESET);
    handles.fail_status_read.store(true, Ordering::Relaxed);
    let failed = crate::attached::target_status(&mut session, &mut latch, &mut Console::default());
    assert!(!matches!(failed, WorkerReply::Status { .. }), "{failed:?}");
    assert!(
        !handles.fail_status_read.load(Ordering::Relaxed),
        "not read"
    );
    assert!(latch.is_set());
    let next = crate::attached::target_status(&mut session, &mut latch, &mut Console::default());
    assert!(
        matches!(
            next,
            WorkerReply::Status {
                reset_seen: true,
                ..
            }
        ),
        "{next:?}"
    );
}

// Outside reset with one watchpoint set: the status that reports the
// reset first writes its comparator back (before the hub's re-arm)
#[test]
fn an_outside_reset_writes_the_set_watchpoint_back_to_its_comparator() {
    const DWT_CTRL: u64 = 0xE000_1000;
    const COMPARATOR_0: std::ops::Range<u64> = 0xE000_1020..0xE000_1030;
    const TWO_COMPARATORS: u32 = 2 << 28;
    const ADDRESS: u32 = 0x2000_0010;
    let (probe, handles) = FakeProbe::with_mocked_core_observable();
    {
        let mut words = handles.words.lock().unwrap();
        words.insert(DEMCR, DEMCR_DWT);
        words.insert(DWT_CTRL, TWO_COMPARATORS);
        for unit in 0..2 {
            for register in [0x20, 0x24, 0x28] {
                words.insert(DWT_CTRL + register + 16 * unit, 0);
            }
        }
    }
    let mut session = probe
        .into_probe()
        .attach("STM32F072RB", Permissions::default())
        .unwrap();
    session
        .core(0)
        .unwrap()
        .set_hw_watchpoint(u64::from(ADDRESS), 4, probe_rs::WatchpointAccess::Write)
        .unwrap();
    let comparator_0 = |writes: &[(u64, u32)]| -> Vec<(u64, u32)> {
        writes
            .iter()
            .filter(|(address, _)| COMPARATOR_0.contains(address))
            .copied()
            .collect()
    };
    // FUNCTION off, COMP, MASK of a word, then FUNCTION as a write watch
    let written = vec![
        (0xE000_1028, 0),
        (0xE000_1020, ADDRESS),
        (0xE000_1024, 2),
        (0xE000_1028, 6),
    ];
    let set = comparator_0(&handles.writes.lock().unwrap());
    assert!(set.ends_with(&written), "{set:x?}");
    handles.writes.lock().unwrap().clear();
    let mut latch = ResetLatch::default();
    latch.note(DHCSR_RESET);
    let reply = crate::attached::target_status(&mut session, &mut latch, &mut Console::default());
    assert!(
        matches!(
            reply,
            WorkerReply::Status {
                reset_seen: true,
                ..
            }
        ),
        "{reply:?}"
    );
    let after_reset = comparator_0(&handles.writes.lock().unwrap());
    assert_eq!(after_reset, written);
}

// Adapter on a fake core with two free comparators; `owed` as an attach
// whose watchpoint clear failed leaves it
fn adapter_with_wipe_owed(owed: bool) -> (ProbeRsAdapter, MockCoreHandles) {
    const DWT_CTRL: u64 = 0xE000_1000;
    const TWO_COMPARATORS: u32 = 2 << 28;
    let (probe, handles) = FakeProbe::with_mocked_core_observable();
    {
        let mut words = handles.words.lock().unwrap();
        words.insert(DEMCR, DEMCR_DWT);
        words.insert(DWT_CTRL, TWO_COMPARATORS);
        for unit in 0..2 {
            for register in [0x20, 0x24, 0x28] {
                words.insert(DWT_CTRL + register + 16 * unit, 0);
            }
        }
    }
    let session = probe
        .into_probe()
        .attach("STM32F072RB", Permissions::default())
        .unwrap();
    handles.writes.lock().unwrap().clear();
    let adapter = ProbeRsAdapter {
        session: Some(session),
        wipe_owed: owed,
        ..Default::default()
    };
    (adapter, handles)
}

// FUNCTION of comparator 1: only a wipe writes it, a set takes comparator 0
const COMPARATOR_1_OFF: (u64, u32) = (0xE000_1038, 0);
// COMP of comparator 0: written by the set itself
const COMPARATOR_0_COMP: u64 = 0xE000_1020;

fn watch_write_at(address: u64) -> WorkerCommand {
    WorkerCommand::WatchpointSet {
        address,
        length: 4,
        access: opi_protocol::WatchAccess::Write,
    }
}

// A watchpoint count the attach cannot read is not a count of 0: it tries
// the clear, whose failure is told and leaves the wipe owed
#[test]
fn an_attach_that_cannot_read_the_watchpoint_count_owes_the_wipe() {
    const DWT_CTRL: u64 = 0xE000_1000;
    let (probe, handles) = FakeProbe::with_mocked_core_observable();
    handles.failing_reads.lock().unwrap().insert(DWT_CTRL);
    let opened = crate::adapter::Opened {
        probe: probe.into_probe(),
        serial: None,
        before: Some(probe_rs::probe::WireProtocol::Swd),
    };
    let mut adapter = ProbeRsAdapter::default();
    let reply = adapter.attach_opened(Some("STM32F072RB"), opened, None, false, None);
    let WorkerReply::Attached {
        watchpoints_may_stay,
        ..
    } = reply
    else {
        panic!("expected Attached, got {reply:?}");
    };
    assert!(watchpoints_may_stay);
    assert_eq!(adapter.watchpoint_units, None);
    assert!(adapter.wipe_owed);
}

// While the attach wipe is owed, a set wipes first and answers only after
// it; the wipe that works clears the debt, so the next set wipes nothing
#[test]
fn an_owed_wipe_runs_before_the_next_watchpoint_set_and_only_once() {
    let (mut adapter, handles) = adapter_with_wipe_owed(true);
    let reply = adapter.execute(watch_write_at(0x2000_0010));
    assert_eq!(reply, WorkerReply::ack(None));
    let writes = handles.writes.lock().unwrap().clone();
    let wiped = writes.iter().position(|write| *write == COMPARATOR_1_OFF);
    let set = writes
        .iter()
        .position(|(address, _)| *address == COMPARATOR_0_COMP);
    assert!(wiped.is_some() && set.is_some(), "{writes:x?}");
    assert!(wiped < set, "{writes:x?}");
    assert!(!adapter.wipe_owed);
    handles.writes.lock().unwrap().clear();
    let clear = adapter.execute(WorkerCommand::WatchpointClear {
        address: 0x2000_0010,
    });
    assert_eq!(clear, WorkerReply::ack(None));
    let writes = handles.writes.lock().unwrap().clone();
    assert!(!writes.contains(&COMPARATOR_1_OFF), "{writes:x?}");
}

// An owed wipe that fails answers the set with its error, writes no
// comparator and stays owed; the clear after it wipes first
#[test]
fn a_failed_owed_wipe_answers_the_command_and_stays_owed() {
    let (mut adapter, handles) = adapter_with_wipe_owed(true);
    handles.failing_reads.lock().unwrap().insert(DEMCR);
    let reply = adapter.execute(watch_write_at(0x2000_0010));
    assert!(!matches!(reply, WorkerReply::Ack { .. }), "{reply:?}");
    let writes = handles.writes.lock().unwrap().clone();
    assert!(
        !writes
            .iter()
            .any(|(address, _)| *address == COMPARATOR_0_COMP),
        "{writes:x?}"
    );
    assert!(adapter.wipe_owed);
    handles.failing_reads.lock().unwrap().clear();
    handles.writes.lock().unwrap().clear();
    let clear = adapter.execute(WorkerCommand::WatchpointClear {
        address: 0x2000_0010,
    });
    let writes = handles.writes.lock().unwrap().clone();
    assert!(writes.contains(&COMPARATOR_1_OFF), "{clear:?} {writes:x?}");
    assert!(!adapter.wipe_owed);
}

// With no wipe owed, a set writes only its own comparator
#[test]
fn a_watchpoint_set_with_no_wipe_owed_wipes_nothing() {
    let (mut adapter, handles) = adapter_with_wipe_owed(false);
    let reply = adapter.execute(watch_write_at(0x2000_0010));
    assert_eq!(reply, WorkerReply::ack(None));
    let writes = handles.writes.lock().unwrap().clone();
    assert!(!writes.contains(&COMPARATOR_1_OFF), "{writes:x?}");
    assert!(
        writes
            .iter()
            .any(|(address, _)| *address == COMPARATOR_0_COMP),
        "{writes:x?}"
    );
}

// Refused FP_CTRL write is an error (Status arm sends it uncertain)
// Latch not taken, so no reset is reported by this status
#[test]
fn a_failed_debug_unit_write_is_an_error_and_reports_no_reset() {
    let mut bus = reset_bus(DHCSR_RESET);
    bus.refuse_write = Some(FP_CTRL);
    let mut latch = ResetLatch::default();
    note_reset(&mut bus, &mut latch).unwrap();
    assert!(restore_after_reset(&mut bus, &mut latch).is_err());
    assert!(latch.is_set());
    assert!(
        !bus.accesses
            .contains(&BusAccess::Read(DEMCR, DEMCR_VECTOR_CATCH))
    );
}

// Each command that resets on purpose clears latch, even refused
// (a flash that never started reset nothing, so it keeps it)
// No session, each answers before any probe opens, others keep it
#[test]
fn every_commanded_reset_clears_a_latched_reset_even_when_refused() {
    let commands = [
        WorkerCommand::Attach {
            target: Some("STM32F072RB".into()),
            transport: Some(TargetTransport::Swd),
            under_reset: false,
            speed_khz: None,
            semihosting: false,
            client_running: false,
        },
        WorkerCommand::Reset,
        WorkerCommand::ResetHalt { timeout_ms: 10 },
    ];
    for command in commands {
        let name = format!("{command:?}");
        let mut adapter = ProbeRsAdapter {
            selector: Some("no-such-probe".into()),
            ..ProbeRsAdapter::default()
        };
        adapter.reset_latch.note(DHCSR_RESET);
        let reply = adapter.execute(command);
        assert!(
            matches!(reply, WorkerReply::Error { .. }),
            "{name}: {reply:?}"
        );
        assert!(!adapter.reset_latch.is_set(), "{name}");
    }
    let mut adapter = ProbeRsAdapter::default();
    adapter.reset_latch.note(DHCSR_RESET);
    adapter.execute(WorkerCommand::Halt { timeout_ms: 10 });
    assert!(adapter.reset_latch.is_set());
}

// Cortex-M note reads DHCSR once and latches, other cores read nothing
#[test]
fn a_note_reads_dhcsr_once_on_cortex_m_and_never_elsewhere() {
    for (dhcsr, cortex_m, reads, latched) in [
        (
            DHCSR_RESET,
            true,
            vec![BusAccess::Read(DHCSR, DHCSR_RESET)],
            true,
        ),
        (0, true, vec![BusAccess::Read(DHCSR, 0)], false),
        (DHCSR_RESET, false, Vec::new(), false),
    ] {
        let mut bus = reset_bus(dhcsr);
        let mut latch = ResetLatch::default();
        note_reset_if(&mut bus, cortex_m, &mut latch).unwrap();
        assert_eq!(bus.accesses, reads, "{dhcsr:#x} {cortex_m}");
        assert_eq!(latch.is_set(), latched, "{dhcsr:#x} {cortex_m}");
        if latched {
            // Next note without the bit keeps the latch until reported
            note_reset_if(&mut bus, cortex_m, &mut latch).unwrap();
            assert!(restore_after_reset(&mut bus, &mut latch).unwrap());
            assert!(!restore_after_reset(&mut bus, &mut latch).unwrap());
        }
    }
}

const CORE_WAIT_MS: u64 = 100;

// Fake F072 with its DHCSR read count, the core halted first if asked
fn observed_session(halted: bool) -> (Session, MockCoreHandles) {
    let (probe, handles) = FakeProbe::with_mocked_core_observable();
    let mut session = attached_on(probe, "STM32F072RB");
    if halted {
        session
            .core(0)
            .unwrap()
            .halt(Duration::from_millis(CORE_WAIT_MS))
            .unwrap();
    }
    (session, handles)
}

// Adapter on a fake F072, the core halted first if asked
fn observed_adapter(halted: bool) -> (ProbeRsAdapter, MockCoreHandles) {
    let (session, handles) = observed_session(halted);
    let adapter = ProbeRsAdapter {
        session: Some(session),
        ..Default::default()
    };
    (adapter, handles)
}

// DHCSR reads counted by the fake while the action runs
fn reads_during(handles: &MockCoreHandles, action: impl FnOnce()) -> usize {
    let before = handles.status_reads.load(Ordering::Relaxed);
    action();
    handles.status_reads.load(Ordering::Relaxed) - before
}

// Worker words that end a register refusal
const REGISTER_NOT_ACCESSED: &str = "register not accessed";
// DHCSR reads of a refused read (reset note and status)
const REFUSED_READ_CHECKS: usize = 2;
// DHCSR reads of a refused write (reset note, halted and status)
const REFUSED_WRITE_CHECKS: usize = 3;
// DHCSR reads of a halted write before its access (reset note, halted)
const HALTED_WRITE_CHECKS: usize = 2;

// Register helper refuses Running and Sleeping and no other state
#[test]
fn a_register_command_refuses_a_core_that_runs_or_sleeps() {
    use probe_rs::{CoreStatus, HaltReason};
    for (status, refused) in [
        (CoreStatus::Running, true),
        (CoreStatus::Sleeping, true),
        (CoreStatus::Halted(HaltReason::Request), false),
        (CoreStatus::LockedUp, false),
        (CoreStatus::Unknown, false),
    ] {
        let reply = crate::attached::running_refusal(status);
        if refused {
            let (code, knowledge, message) = refusal(reply.expect("refused"));
            assert_eq!(
                (code, knowledge),
                (WorkerErrorCode::CoreNotHalted, TargetStateKnowledge::Known),
                "{status:?}"
            );
            assert!(message.ends_with(REGISTER_NOT_ACCESSED), "{message}");
        } else {
            assert_eq!(reply, None, "{status:?}");
        }
    }
}

// Fake core that runs is refused with no register access
// Unknown name on a core that runs answers as on a halted one
#[test]
fn a_register_command_on_a_running_fake_core_sends_no_register_access() {
    use crate::attached::{read_register, write_register};
    for halted in [false, true] {
        let (mut session, handles) = observed_session(halted);
        let mut latch = ResetLatch::default();
        let mut read = None;
        let read_count = reads_during(&handles, || {
            read = Some(read_register(&mut session, "r0".into(), &mut latch));
        });
        let mut written = None;
        let write_count = reads_during(&handles, || {
            written = Some(write_register(
                &mut session,
                "r0",
                1,
                &mut latch,
                &mut Console::default(),
            ));
        });
        let (read, written) = (read.unwrap(), written.unwrap());
        if halted {
            assert!(
                matches!(
                    read,
                    WorkerReply::Register {
                        available: true,
                        ..
                    }
                ),
                "{read:?}"
            );
            assert_eq!(
                written,
                WorkerReply::Ack {
                    stop_reason: None,
                    watchpoints: Vec::new(),
                    semihosting: None
                }
            );
            assert!(read_count > REFUSED_READ_CHECKS, "{read_count}");
            assert!(write_count > HALTED_WRITE_CHECKS, "{write_count}");
        } else {
            for reply in [read, written] {
                let (code, knowledge, message) = refusal(reply);
                assert_eq!(
                    (code, knowledge),
                    (WorkerErrorCode::CoreNotHalted, TargetStateKnowledge::Known)
                );
                assert!(message.ends_with(REGISTER_NOT_ACCESSED), "{message}");
            }
            assert_eq!(
                (read_count, write_count),
                (REFUSED_READ_CHECKS, REFUSED_WRITE_CHECKS)
            );
        }
        let unknown = read_register(&mut session, "nope".into(), &mut latch);
        assert!(
            matches!(
                unknown,
                WorkerReply::Register {
                    available: false,
                    ..
                }
            ),
            "{unknown:?}"
        );
        let (code, _, _) = refusal(write_register(
            &mut session,
            "nope",
            1,
            &mut latch,
            &mut Console::default(),
        ));
        assert_eq!(code, WorkerErrorCode::UnsupportedOperation, "{halted}");
    }
}

// Debugger step answer: only its not-halted text is a refusal
// Probe errors and other debugger errors stay errors
#[test]
fn a_step_reply_refuses_only_the_debugger_halt_text_and_keeps_probe_errors() {
    use crate::attached::{STEP_NOT_HALTED, step_reply};
    use probe_rs::{CoreStatus, HaltReason};
    use probe_rs_debug::DebugError;
    let stepped = step_reply(Ok((CoreStatus::Halted(HaltReason::Step), 0)));
    assert_eq!(
        stepped.unwrap(),
        WorkerReply::Ack {
            stop_reason: Some(opi_protocol::StopReason::Step),
            watchpoints: Vec::new(),
            semihosting: None,
        }
    );
    let refused = step_reply(Err(DebugError::Other(STEP_NOT_HALTED.into())));
    let (code, knowledge, message) = refusal(refused.unwrap());
    assert_eq!(
        (code, knowledge, message.as_str()),
        (
            WorkerErrorCode::CoreNotHalted,
            TargetStateKnowledge::Known,
            "core is not halted, not stepped; halt it first"
        )
    );
    let other = step_reply(Err(DebugError::Other("other".into())));
    assert_eq!(other.unwrap_err().to_string(), "other");
    let probe = probe_rs::Error::Other("probe gone".into());
    let text = probe.to_string();
    let failed = step_reply(Err(DebugError::Probe(probe)));
    assert_eq!(failed.unwrap_err().to_string(), text);
}

// Debugger step refuses a running fake core after one status read
// Worker step arm adds only its reset note, the core still runs
#[test]
fn a_debugger_step_refuses_a_running_fake_core_with_one_read_and_steps_a_halted_one() {
    use crate::attached::step_instruction;
    let (mut session, handles) = observed_session(false);
    let mut stepped = None;
    let count = reads_during(&handles, || {
        stepped = Some(step_instruction(&mut session.core(0).unwrap()));
    });
    let (code, knowledge, _) = refusal(stepped.unwrap().unwrap());
    assert_eq!(
        (code, knowledge, count),
        (
            WorkerErrorCode::CoreNotHalted,
            TargetStateKnowledge::Known,
            1
        )
    );
    let status = session.core(0).unwrap().status().unwrap();
    assert_eq!(status, probe_rs::CoreStatus::Running);

    // Arm reads the reset note, then the debugger reads the status
    let (mut adapter, handles) = observed_adapter(false);
    let mut reply = None;
    let count = reads_during(&handles, || {
        reply = Some(adapter.execute(WorkerCommand::Step));
    });
    let (code, knowledge, _) = refusal(reply.unwrap());
    assert_eq!(
        (code, knowledge, count),
        (
            WorkerErrorCode::CoreNotHalted,
            TargetStateKnowledge::Known,
            REFUSED_READ_CHECKS
        )
    );
    let session = adapter.session.as_mut().unwrap();
    let status = session.core(0).unwrap().status().unwrap();
    assert_eq!(status, probe_rs::CoreStatus::Running);

    // Fake core reads no halt cause (DFSR 0), so only the ack is checked
    let (mut session, _) = observed_session(true);
    let stepped = step_instruction(&mut session.core(0).unwrap()).unwrap();
    assert!(
        matches!(
            stepped,
            WorkerReply::Ack {
                stop_reason: Some(_),
                ..
            }
        ),
        "{stepped:?}"
    );
    assert!(session.core(0).unwrap().status().unwrap().is_halted());
}

// Reply to the command whose first DHCSR read fails, that failure spent
fn with_failed_note(halted: bool, command: WorkerCommand) -> (ProbeRsAdapter, WorkerReply) {
    let (mut adapter, handles) = observed_adapter(halted);
    handles.fail_status_read.store(true, Ordering::Relaxed);
    let reply = adapter.execute(command);
    assert!(
        !handles.fail_status_read.load(Ordering::Relaxed),
        "not read"
    );
    (adapter, reply)
}

// Each of the five commands reads DHCSR once before its probe-rs calls
// Same calls made directly on a second fake give the base count
#[test]
fn each_core_command_reads_dhcsr_once_more_than_its_probe_rs_calls() {
    type Direct = fn(&mut probe_rs::Core<'_>, Duration);
    let wait = Duration::from_millis(CORE_WAIT_MS);
    let rows: [(&str, bool, WorkerCommand, Direct); 5] = [
        (
            "halt",
            false,
            WorkerCommand::Halt {
                timeout_ms: CORE_WAIT_MS,
            },
            |core, wait| {
                let _ = core.status();
                let _ = core.halt(wait);
                let _ = core.status();
            },
        ),
        ("run", false, WorkerCommand::Run, |core, _| {
            let _ = crate::adapter::run(core);
        }),
        ("step", true, WorkerCommand::Step, |core, _| {
            let _ = probe_rs_debug::SteppingMode::StepInstruction.step(core, None);
        }),
        (
            "read pc",
            false,
            WorkerCommand::ReadRegister { name: "pc".into() },
            |core, _| {
                let _ = core.status();
                if let Some(register) = find_register(core.registers(), "pc") {
                    let _ = core.read_core_reg::<u64>(register.id());
                }
            },
        ),
        (
            "write r0",
            true,
            WorkerCommand::WriteRegister {
                name: "r0".into(),
                value: 1,
            },
            |core, _| {
                let _ = core.core_halted();
                if let Some(register) = find_register(core.registers(), "r0") {
                    let _ = core.write_core_reg(register.id(), 1u64);
                }
            },
        ),
    ];
    for (name, halted, command, direct) in rows {
        let (mut adapter, handles) = observed_adapter(halted);
        let by_adapter = reads_during(&handles, || {
            adapter.execute(command);
        });
        let (mut session, handles) = observed_session(halted);
        let by_probe_rs = reads_during(&handles, || direct(&mut session.core(0).unwrap(), wait));
        assert_eq!(by_adapter, by_probe_rs + 1, "{name}");
    }
}

// Failed note answers before the halt, so the core still runs
#[test]
fn a_failed_note_before_halt_answers_its_error_and_leaves_the_core_running() {
    let halt = WorkerCommand::Halt {
        timeout_ms: CORE_WAIT_MS,
    };
    let (mut adapter, reply) = with_failed_note(false, halt);
    refusal(reply);
    let session = adapter.session.as_mut().unwrap();
    assert!(!session.core(0).unwrap().status().unwrap().is_halted());
}

// Failed note before a register write is a read, nothing written
#[test]
fn a_failed_note_before_a_register_write_answers_the_known_class() {
    let write = WorkerCommand::WriteRegister {
        name: "r0".into(),
        value: 1,
    };
    let (_, knowledge, message) = refusal(with_failed_note(true, write).1);
    assert_eq!(knowledge, TargetStateKnowledge::Known, "{message}");
}

#[test]
fn a_failed_note_before_step_answers_an_error() {
    refusal(with_failed_note(true, WorkerCommand::Step).1);
}

#[test]
fn a_failed_note_before_a_register_read_answers_an_error() {
    let read = WorkerCommand::ReadRegister { name: "pc".into() };
    refusal(with_failed_note(true, read).1);
}

// cJTAG is reported as the form used on every route, never as JTAG
#[test]
fn a_cjtag_protocol_is_reported_as_its_form_and_never_taken_as_jtag() {
    use crate::adapter::{SessionRoute, used_transport};
    use probe_rs::probe::{CjtagActivation, WireProtocol};

    for (activation, form) in [
        (CjtagActivation::Long, TargetTransport::Cjtag),
        (CjtagActivation::Short, TargetTransport::CjtagShort),
    ] {
        let cjtag = Some(WireProtocol::CJtag(activation));
        for (route, before) in [
            (SessionRoute::Arm(cjtag), None),
            (SessionRoute::Arm(None), cjtag),
            (SessionRoute::Jtag(cjtag), None),
        ] {
            assert_eq!(
                used_transport(route, before, None).map_err(|(code, _)| code),
                Ok(form),
                "{route:?}"
            );
        }
    }
}

// Each asked transport selects its own wire protocol; cjtag uses the long
// activation, cjtag_short the short one
#[test]
fn an_asked_transport_selects_its_wire_protocol_and_cjtag_its_activation() {
    use crate::adapter::wire_protocol;
    use probe_rs::probe::{CjtagActivation, WireProtocol};

    for (asked, protocol) in [
        (TargetTransport::Swd, WireProtocol::Swd),
        (TargetTransport::Jtag, WireProtocol::Jtag),
        (
            TargetTransport::Cjtag,
            WireProtocol::CJtag(CjtagActivation::Long),
        ),
        (
            TargetTransport::CjtagShort,
            WireProtocol::CJtag(CjtagActivation::Short),
        ),
    ] {
        assert_eq!(wire_protocol(asked), protocol, "{asked:?}");
    }
}

// Asked jtag or either cJTAG form takes a cJTAG route and reports the form
// used; asked swd does not, and an asked cJTAG form takes no JTAG or SWD route
#[test]
fn an_asked_jtag_or_cjtag_takes_a_cjtag_route_and_swd_does_not() {
    use crate::adapter::{SessionRoute, used_transport};
    use probe_rs::probe::{CjtagActivation, WireProtocol};

    let used = |route, asked| used_transport(route, None, Some(asked)).map_err(|(code, _)| code);
    for (activation, form) in [
        (CjtagActivation::Long, TargetTransport::Cjtag),
        (CjtagActivation::Short, TargetTransport::CjtagShort),
    ] {
        let cjtag = Some(WireProtocol::CJtag(activation));
        for route in [SessionRoute::Jtag(cjtag), SessionRoute::Arm(cjtag)] {
            for asked in [
                TargetTransport::Jtag,
                TargetTransport::Cjtag,
                TargetTransport::CjtagShort,
            ] {
                assert_eq!(used(route, asked), Ok(form), "{route:?} {asked:?}");
            }
            assert_eq!(
                used(route, TargetTransport::Swd),
                Err(WorkerErrorCode::TransportMismatch),
                "{route:?}"
            );
        }
    }
    for asked in [TargetTransport::Cjtag, TargetTransport::CjtagShort] {
        for route in [
            SessionRoute::Jtag(None),
            SessionRoute::Arm(Some(WireProtocol::Jtag)),
            SessionRoute::Arm(Some(WireProtocol::Swd)),
        ] {
            assert_eq!(
                used(route, asked),
                Err(WorkerErrorCode::TransportMismatch),
                "{route:?} {asked:?}"
            );
        }
    }
}

// opi-hub names USB probes only: TCP probe has no selector, never chosen
#[test]
fn a_tcp_probe_is_never_listed_or_selected() {
    let mut tcp = listed_probe(Some("T"), None);
    tcp.transport = probe_rs::probe::ProbeTransport::Tcp(probe_rs::probe::TcpAddress {
        driver: "cmsis-dap".into(),
        address: "localhost:1234".into(),
    });
    assert_eq!(stable_selector(&tcp), None);
    let chosen = select_one(vec![tcp, listed_probe(Some("A"), None)], None).unwrap();
    assert_eq!(
        usb_probe(&chosen).unwrap().serial_number.as_deref(),
        Some("A")
    );
}

// Probes the engine reaches over a Unix socket or a host device are not
// USB probes: never listed, never selected
#[test]
fn a_unix_socket_or_host_device_probe_is_never_listed_or_selected() {
    let mut unix = listed_probe(Some("U"), None);
    unix.transport = probe_rs::probe::ProbeTransport::Unix(probe_rs::probe::UnixAddress {
        driver: "glasgow".into(),
        path: "/run/probe.sock".into(),
    });
    let mut device = listed_probe(Some("D"), None);
    device.transport = probe_rs::probe::ProbeTransport::Device(probe_rs::probe::DeviceAddress {
        driver: "spidev".into(),
        address: "/dev/spidev0.0".into(),
    });
    for probe in [&unix, &device] {
        assert_eq!(stable_selector(probe), None, "{probe:?}");
    }
    let chosen = select_one(vec![unix, device, listed_probe(Some("A"), None)], None).unwrap();
    assert_eq!(
        usb_probe(&chosen).unwrap().serial_number.as_deref(),
        Some("A")
    );
}

#[test]
fn the_used_transport_is_the_routes_protocol_checked_against_the_one_asked() {
    use crate::adapter::{SessionRoute, used_transport};
    use probe_rs::probe::WireProtocol;

    let used =
        |route, before, asked| used_transport(route, before, asked).map_err(|(code, _)| code);
    let swd = Some(TargetTransport::Swd);
    let jtag = Some(TargetTransport::Jtag);

    assert_eq!(
        used(SessionRoute::Jtag(None), None, None),
        Ok(TargetTransport::Jtag)
    );
    assert_eq!(
        used(SessionRoute::Arm(Some(WireProtocol::Swd)), None, None),
        Ok(TargetTransport::Swd)
    );
    // ST-LINK: no DAP probe after attach, the protocol set before it stands
    assert_eq!(
        used(SessionRoute::Arm(None), Some(WireProtocol::Swd), None),
        Ok(TargetTransport::Swd)
    );
    assert_eq!(
        used(SessionRoute::Arm(None), None, None),
        Err(WorkerErrorCode::TransportUnknown)
    );
    assert_eq!(
        used(SessionRoute::Jtag(None), None, swd),
        Err(WorkerErrorCode::TransportMismatch)
    );
    assert_eq!(
        used(SessionRoute::Unknown, Some(WireProtocol::Swd), swd),
        Err(WorkerErrorCode::TransportUnknown)
    );
    assert_eq!(
        used(SessionRoute::Arm(Some(WireProtocol::Jtag)), None, jtag),
        Ok(TargetTransport::Jtag)
    );
}

#[test]
fn target_voltage_reads_the_selector_after_its_flag() {
    let args = |list: &[&str]| list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
    assert_eq!(opi_protocol::TARGET_VOLTAGE_FLAG, "--target-voltage");
    assert_eq!(
        probe_selector(&args(&[
            "--target-voltage",
            "--probe-selector",
            "usb:1:2:A:0"
        ]))
        .as_deref(),
        Some("usb:1:2:A:0")
    );
    assert_eq!(probe_selector(&args(&["--target-voltage"])), None);
}

#[test]
fn target_voltage_prints_volts_or_null_as_one_json_value() {
    use crate::voltage::voltage_line;
    assert_eq!(voltage_line(Some(3.3)), "3.3");
    assert_eq!(voltage_line(Some(0.0)), "0.0");
    assert_eq!(voltage_line(None), "null");
}

// Error whose text ends in a line break, with one cause
#[derive(Debug)]
struct TwoLineFailure(std::io::Error);

impl std::fmt::Display for TwoLineFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "probe could not be opened\r\nby the driver")
    }
}

impl std::error::Error for TwoLineFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

#[test]
fn target_voltage_failure_is_one_line_with_the_whole_cause_chain() {
    use crate::voltage::failure_line;
    let failure = TwoLineFailure(std::io::Error::other("access denied"));
    let line = failure_line(&failure);
    assert!(!line.contains(['\n', '\r']), "{line:?}");
    assert!(line.starts_with("probe could not be opened"), "{line:?}");
    assert!(line.ends_with(": access denied"), "{line:?}");
}

const RTT_BLOCK: u32 = 0x2000_0400;
// Section index of a symbol defined nowhere
const SHN_UNDEF: u16 = 0;

// Arm ELF with one .data segment (section 1) and a symbol table
// Symbols as name, value and section index
fn elf_with_symbols(address: u32, data: &[u8], symbols: &[(&str, u32, u16)]) -> Vec<u8> {
    const HEADER: u16 = 52;
    const SEGMENT: u16 = 32;
    const SECTION: u16 = 40;
    const SYMBOL: u32 = 16;
    const NAMES: &[u8] = b"\0.data\0.shstrtab\0.symtab\0.strtab\0";
    let (symtab_name, strtab_name) = (17, 25);
    let mut strings = vec![0_u8];
    let mut table = vec![0_u8; SYMBOL as usize];
    for (name, value, section) in symbols {
        let at = u32::try_from(strings.len()).unwrap();
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        table.extend_from_slice(&at.to_le_bytes());
        table.extend_from_slice(&value.to_le_bytes());
        table.extend_from_slice(&4_u32.to_le_bytes());
        // Global object
        table.extend_from_slice(&[0x11, 0]);
        table.extend_from_slice(&section.to_le_bytes());
    }
    let len = |bytes: &[u8]| u32::try_from(bytes.len()).unwrap();
    let data_at = u32::from(HEADER + SEGMENT);
    let names_at = data_at + len(data);
    let table_at = (names_at + len(NAMES)).next_multiple_of(4);
    let strings_at = table_at + len(&table);
    let sections_at = (strings_at + len(&strings)).next_multiple_of(4);
    let words = |elf: &mut Vec<u8>, values: &[u32]| {
        for value in values {
            elf.extend_from_slice(&value.to_le_bytes());
        }
    };
    let mut elf = vec![0x7F, b'E', b'L', b'F', ARM.class, ARM.encoding, 1];
    elf.resize(16, 0);
    for half in [2, ARM.machine] {
        elf.extend_from_slice(&half.to_le_bytes());
    }
    words(
        &mut elf,
        &[1, address, u32::from(HEADER), sections_at, 0x0500_0000],
    );
    for half in [HEADER, SEGMENT, 1, SECTION, 5, 2] {
        elf.extend_from_slice(&half.to_le_bytes());
    }
    words(
        &mut elf,
        &[1, data_at, address, address, len(data), len(data), 6, 4],
    );
    elf.extend_from_slice(data);
    elf.extend_from_slice(NAMES);
    elf.resize(table_at as usize, 0);
    elf.extend_from_slice(&table);
    elf.extend_from_slice(&strings);
    elf.resize(sections_at as usize, 0);
    words(&mut elf, &[0; 10]);
    words(
        &mut elf,
        &[1, 1, 3, address, data_at, len(data), 0, 0, 4, 0],
    );
    words(&mut elf, &[7, 3, 0, 0, names_at, len(NAMES), 0, 0, 1, 0]);
    words(
        &mut elf,
        &[symtab_name, 2, 0, 0, table_at, len(&table), 4, 1, 4, SYMBOL],
    );
    words(
        &mut elf,
        &[strtab_name, 3, 0, 0, strings_at, len(&strings), 0, 0, 1, 0],
    );
    elf
}

// RTT block the loader reports for an image file on the fake F072
fn loaded_block(bytes: &[u8], format: ImageFormat, base_address: Option<u64>) -> Option<u64> {
    use crate::flash::{ProgramImage, image_loader};
    let path = image_file(bytes);
    let mut session = fake_session("STM32F072RB");
    let image = ProgramImage {
        path: &path,
        format,
        base_address,
        runs: &[],
        skip_sections: &[],
    };
    let loader = image_loader(&mut session, TargetRegistry::default().registry(), &image);
    let _ = std::fs::remove_file(&path);
    match loader {
        Ok(parsed) => parsed.rtt_block,
        Err(reply) => panic!("{reply:?}"),
    }
}

// Defined _SEGGER_RTT symbol gives block, whatever comes before it
// No symbol or an undefined one gives none
#[test]
fn an_elf_gives_the_address_of_its_defined_segger_rtt_symbol() {
    use crate::flash::elf_rtt_block;
    let data = [0x5A_u8; 16];
    let defined = elf_with_symbols(
        0x0800_0000,
        &data,
        &[("main", 0x0800_0001, 1), ("_SEGGER_RTT", RTT_BLOCK, 1)],
    );
    assert_eq!(elf_rtt_block(&defined), Some(u64::from(RTT_BLOCK)));
    assert_eq!(
        loaded_block(&defined, ImageFormat::Elf, None),
        Some(u64::from(RTT_BLOCK))
    );
    let undefined = elf_with_symbols(0x0800_0000, &data, &[("_SEGGER_RTT", RTT_BLOCK, SHN_UNDEF)]);
    assert_eq!(elf_rtt_block(&undefined), None);
    let other = elf_with_symbols(0x0800_0000, &data, &[("main", 0x0800_0001, 1)]);
    assert_eq!(elf_rtt_block(&other), None);
    assert_eq!(loaded_block(&other, ImageFormat::Elf, None), None);
    assert_eq!(elf_rtt_block(&elf_at(0x0800_0000, &data)), None);
}

// Hex and raw images give no block, even raw bytes that are an ELF
// naming one
#[test]
fn a_hex_or_raw_image_gives_no_rtt_block() {
    let defined = elf_with_symbols(0x0800_0000, &[0x5A; 16], &[("_SEGGER_RTT", RTT_BLOCK, 1)]);
    assert_eq!(
        loaded_block(&defined, ImageFormat::Raw, Some(0x0800_0000)),
        None
    );
    let hex = b":020000040800F2\n:04000000DEADBEEFC4\n:00000001FF\n";
    assert_eq!(loaded_block(hex, ImageFormat::Hex, None), None);
}

// Garbage behind the ELF magic reads as no block (never a failure)
#[test]
fn garbage_behind_the_elf_magic_gives_no_rtt_block() {
    use crate::flash::elf_rtt_block;
    let defined = elf_with_symbols(0x0800_0000, &[0x5A; 16], &[("_SEGGER_RTT", RTT_BLOCK, 1)]);
    for cut in [4, 20, 52, defined.len() - 8] {
        assert_eq!(elf_rtt_block(&defined[..cut]), None, "{cut}");
    }
    let mut garbage = b"\x7FELF".to_vec();
    garbage.extend_from_slice(&[0xFF; 60]);
    assert_eq!(elf_rtt_block(&garbage), None);
}

// Attach RAM regions: target core non-alias RAM in address order
// As probe-rs RAM scan, alias, other core RAM and NVM left out
#[test]
fn the_attach_lists_the_cores_non_alias_ram_in_address_order() {
    let registry = Registry::from_builtin_families();
    let mut target = registry.get_target_by_name("STM32F072RB").unwrap();
    let core = target.cores[0].name.clone();
    let ram = |range: std::ops::Range<u64>, alias: bool, cores: Vec<String>| {
        MemoryRegion::Ram(RamRegion {
            name: None,
            range,
            cores,
            memory_ports: Vec::new(),
            is_alias: alias,
            access: None,
        })
    };
    target.memory_map = vec![
        ram(0x3000_0000..0x3000_8000, false, vec![core.clone()]),
        ram(0x2000_0000..0x2000_4000, false, vec![core.clone()]),
        ram(0x0000_0000..0x0000_4000, true, vec![core.clone()]),
        ram(0x1000_0000..0x1000_4000, false, vec!["other".into()]),
        nvm_at("BANK_1", 0x0800_0000..0x0802_0000, true, false),
    ];
    assert_eq!(
        crate::core_state::ram_regions(&target),
        vec![
            opi_protocol::RamRegion {
                start: 0x2000_0000,
                end: 0x2000_4000,
            },
            opi_protocol::RamRegion {
                start: 0x3000_0000,
                end: 0x3000_8000,
            },
        ]
    );
    // Round trip on the attached reply
    let regions = crate::core_state::ram_regions(&target);
    let reply = attached_reply(
        "STM32F072RB",
        TargetTransport::Swd,
        None,
        None,
        Some(0),
        None,
        None,
        Vec::new(),
        None,
        regions.clone(),
        None,
        None,
    );
    let line = serde_json::to_string(&reply).unwrap();
    let back: WorkerReply = serde_json::from_str(&line).unwrap();
    let WorkerReply::Attached { ram_regions, .. } = back else {
        panic!("expected Attached, got {back:?}");
    };
    assert_eq!(ram_regions, regions);
}

// Families file under own hash name: user and corrected families
pub(crate) fn families_registry() -> TargetRegistry {
    let bytes: &[u8] =
        include_bytes!("../../opi-target-catalog/tests/fixtures/catalog/target-families.bin");
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("opi-worker-registry-{unique}"));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join(opi_protocol::families_file_name(
        &Sha256::digest(bytes).into(),
    ));
    std::fs::write(&file, bytes).unwrap();
    let registry = crate::families::from_file(&file);
    std::fs::remove_dir_all(&directory).unwrap();
    registry.unwrap()
}

#[test]
fn a_session_attaches_a_user_target_through_the_families_registry() {
    let registry = families_registry();
    let attach = |under_reset, registry: &TargetRegistry| {
        open_session(
            FakeProbe::with_mocked_core().into_probe(),
            "OPI-USER-DEBUG",
            under_reset,
            registry.registry(),
        )
    };
    let session = attach(false, &registry).unwrap();
    assert_eq!(session.target().name, "OPI-USER-DEBUG");
    // Fake probe cannot reset, this arm shows the lookup passing
    let under_reset = attach(true, &registry).map(drop).unwrap_err();
    assert!(
        !matches!(under_reset, probe_rs::Error::ChipNotFound(_)),
        "{under_reset}"
    );
    for under_reset in [false, true] {
        let built_in = attach(under_reset, &TargetRegistry::default()).map(drop);
        assert!(
            matches!(built_in, Err(probe_rs::Error::ChipNotFound(_))),
            "under_reset {under_reset}: {built_in:?}"
        );
    }
}

// Default is the built-ins, not the fork empty registry
#[test]
fn the_default_target_registry_attaches_a_built_in_target() {
    let session = open_session(
        FakeProbe::with_mocked_core().into_probe(),
        "STM32F072RB",
        false,
        TargetRegistry::default().registry(),
    )
    .unwrap();
    assert_eq!(session.target().name, "STM32F072RB");
}

// Asked clock is set on the open probe and reported back
// Order proven by the copy check (probe-rs refuses it once attached)
#[test]
fn an_asked_speed_is_set_on_the_open_probe_before_it_attaches() {
    let mut probe = FakeProbe::with_mocked_core().into_probe();
    assert_eq!(
        crate::adapter::clocked(&mut probe, Some(4000)).unwrap(),
        Some(4000)
    );
    assert_eq!(probe.speed_khz(), 4000);
}

// No asked clock calls nothing on either protocol (probe keeps its own)
#[test]
fn no_asked_speed_leaves_the_probe_clock_alone() {
    use probe_rs::probe::WireProtocol;
    for protocol in [WireProtocol::Swd, WireProtocol::Jtag] {
        let mut probe = FakeProbe::with_mocked_core().into_probe();
        probe.select_protocol(protocol).unwrap();
        assert_eq!(probe.set_speed(4000).unwrap(), 4000);
        assert_eq!(crate::adapter::clocked(&mut probe, None).unwrap(), None);
        assert_eq!(probe.speed_khz(), 4000, "{protocol:?}");
    }
}

// Clock the probe driver keeps without an ask, here 400 kHz
const DRIVER_KHZ: u32 = 400;
// Clock an asked attach sets
const ASKED_KHZ: u32 = 4000;

// Session on a fake probe already at speed_khz (0 reports none)
fn session_at(speed_khz: u32) -> Session {
    let mut probe = FakeProbe::with_mocked_core().into_probe();
    probe.set_speed(speed_khz).unwrap();
    probe.attach("STM32F072RB", Permissions::default()).unwrap()
}

// No-ask attach reports the clock the probe driver keeps
#[test]
fn a_no_ask_attach_reports_the_probes_clock() {
    let mut session = session_at(DRIVER_KHZ);
    assert_eq!(
        crate::adapter::reported_clock(&mut session),
        Some(DRIVER_KHZ)
    );
}

// An asked clock reports what the driver set, read with the session open
#[test]
fn an_asked_clock_reports_what_the_driver_set() {
    let mut probe = FakeProbe::with_mocked_core().into_probe();
    crate::adapter::clocked(&mut probe, Some(ASKED_KHZ)).unwrap();
    let mut session = probe.attach("STM32F072RB", Permissions::default()).unwrap();
    assert_eq!(
        crate::adapter::reported_clock(&mut session),
        Some(ASKED_KHZ)
    );
}

// A driver reporting 0 kHz reports no clock
#[test]
fn a_probe_reporting_no_clock_reports_none() {
    let mut session = session_at(0);
    assert_eq!(crate::adapter::reported_clock(&mut session), None);
}

// Probe double whose driver sets the clock in attach, as jlink does
#[derive(Debug)]
struct LateClock(Box<FakeProbe>);

impl probe_rs::probe::DebugProbe for LateClock {
    fn get_name(&self) -> &str {
        self.0.get_name()
    }

    fn speed_khz(&self) -> u32 {
        self.0.speed_khz()
    }

    fn set_speed(&mut self, speed_khz: u32) -> Result<u32, probe_rs::probe::DebugProbeError> {
        self.0.set_speed(speed_khz)
    }

    fn attach(&mut self) -> Result<(), probe_rs::probe::DebugProbeError> {
        self.0.attach()?;
        self.0.set_speed(DRIVER_KHZ).map(|_| ())
    }

    fn detach(&mut self) -> Result<(), probe_rs::Error> {
        self.0.detach()
    }

    fn target_reset(&mut self) -> Result<(), probe_rs::probe::DebugProbeError> {
        self.0.target_reset()
    }

    fn target_reset_assert(&mut self) -> Result<(), probe_rs::probe::DebugProbeError> {
        self.0.target_reset_assert()
    }

    fn target_reset_deassert(&mut self) -> Result<(), probe_rs::probe::DebugProbeError> {
        self.0.target_reset_deassert()
    }

    fn set_reset_line_connected(&mut self, connected: bool) {
        self.0.set_reset_line_connected(connected);
    }

    fn select_protocol(
        &mut self,
        protocol: probe_rs::probe::WireProtocol,
    ) -> Result<(), probe_rs::probe::DebugProbeError> {
        self.0.select_protocol(protocol)
    }

    fn active_protocol(&self) -> Option<probe_rs::probe::WireProtocol> {
        self.0.active_protocol()
    }

    fn has_arm_interface(&self) -> bool {
        self.0.has_arm_interface()
    }

    fn try_get_arm_debug_interface<'probe>(
        self: Box<Self>,
        sequence: std::sync::Arc<dyn probe_rs::architecture::arm::sequences::ArmDebugSequence>,
    ) -> Result<
        Box<dyn probe_rs::architecture::arm::ArmDebugInterface + 'probe>,
        (
            Box<dyn probe_rs::probe::DebugProbe>,
            probe_rs::architecture::arm::ArmError,
        ),
    > {
        self.0.try_get_arm_debug_interface(sequence)
    }

    fn into_probe(self: Box<Self>) -> Box<dyn probe_rs::probe::DebugProbe> {
        self
    }
}

// Driver setting its clock in attach reports it once session is open
#[test]
fn a_probe_that_sets_its_clock_in_its_attach_reports_it_once_open() {
    let mut fake = FakeProbe::with_mocked_core();
    probe_rs::probe::DebugProbe::set_speed(&mut fake, 0).unwrap();
    let probe = probe_rs::probe::Probe::from_specific_probe(Box::new(LateClock(Box::new(fake))));
    assert_eq!(probe.speed_khz(), 0);
    let mut session = probe.attach("STM32F072RB", Permissions::default()).unwrap();
    assert_eq!(
        crate::adapter::reported_clock(&mut session),
        Some(DRIVER_KHZ)
    );
}

// Refused clock is unsupported_speed naming the request and the cause
// An asked clock the probe refuses (attached) answers the same code
#[test]
fn a_refused_speed_is_unsupported_speed_naming_the_request() {
    let failure = probe_rs::probe::DebugProbeError::UnsupportedSpeed(4000);
    let reply = crate::failure::speed_refused(4000, &failure);
    let WorkerReply::Error {
        code,
        message,
        target_state_uncertain,
        ..
    } = reply
    else {
        panic!("expected Error, got {reply:?}");
    };
    assert_eq!(code, WorkerErrorCode::UnsupportedSpeed);
    assert!(message.starts_with("speed 4000 kHz refused: "), "{message}");
    assert!(message.contains(&failure.to_string()), "{message}");
    assert_eq!(target_state_uncertain, TargetStateKnowledge::Known);

    let mut probe = FakeProbe::with_mocked_core().into_probe();
    probe.attach_to_unspecified().unwrap();
    let asked = *crate::adapter::clocked(&mut probe, Some(4000)).unwrap_err();
    assert_eq!(error_code(&asked), ("unsupported_speed", false));
}

// USB failure while setting the clock is probe_failed, not a refusal
// A failure without one (CMSIS-DAP answer, ST-LINK status) is refused
#[test]
fn a_usb_failure_while_setting_the_speed_is_probe_failed() {
    use crate::failure::speed_refused;
    use probe_rs::probe::DebugProbeError;
    use probe_rs::probe::stlink::StlinkError;
    let gone = || std::io::Error::other("device gone");
    assert_eq!(
        error_code(&speed_refused(4000, &DebugProbeError::Usb(gone()))),
        ("probe_failed", false)
    );
    assert_eq!(
        error_code(&speed_refused(4000, &StlinkError::Usb(gone()).into())),
        ("probe_failed", false)
    );
    assert_eq!(
        error_code(&speed_refused(
            4000,
            &StlinkError::VoltageDivisionByZero.into()
        )),
        ("unsupported_speed", false)
    );
    assert_eq!(
        error_code(&speed_refused(
            4000,
            &DebugProbeError::UnsupportedSpeed(4000)
        )),
        ("unsupported_speed", false)
    );
}

// Attached reply carries the clock probe-rs reported, none if not asked
#[test]
fn the_attached_reply_carries_the_speed_probe_rs_reported() {
    let reply = |speed| {
        attached_reply(
            "STM32F072RB",
            TargetTransport::Swd,
            None,
            None,
            Some(0),
            None,
            None,
            Vec::new(),
            None,
            Vec::new(),
            speed,
            None,
        )
    };
    for speed in [Some(3900), None] {
        let WorkerReply::Attached { speed_khz, .. } = reply(speed) else {
            panic!("expected Attached");
        };
        assert_eq!(speed_khz, speed);
    }
}

// Ranges of one erase in the keep-the-core tests
const KEPT_RANGES: [std::ops::Range<u64>; 3] = [
    0x0800_0000..0x0800_4000,
    0x0800_4000..0x0800_8000,
    0x0800_8000..0x0800_c000,
];

// erase_kept over stub erase, calls as (range index, keep_core)
fn kept_erase(
    ranges: &[std::ops::Range<u64>],
    mut answer: impl FnMut(bool) -> Result<(), probe_rs::flashing::FlashError>,
) -> (
    WorkerReply,
    Vec<(usize, bool)>,
    Vec<crate::progress::Report>,
) {
    let mut calls = Vec::new();
    let mut reports = Vec::new();
    let reply = crate::flash::erase_kept(
        ranges,
        |report| reports.push(report),
        |_, range, options| {
            let index = ranges.iter().position(|kept| kept == range).unwrap();
            calls.push((index, options.keep_core));
            let effects = probe_rs::flashing::TargetEffects::default();
            (answer(options.keep_core), effects)
        },
    );
    (reply, calls, reports)
}

// Warning lines of a flash result reply
fn flash_warnings(reply: WorkerReply) -> Vec<String> {
    let WorkerReply::FlashResult { warnings, .. } = reply else {
        panic!("not a flash result: {reply:?}");
    };
    warnings
}

// Stub erase a target refuses only while keep_core is on
fn refused_when_kept(keep: bool) -> Result<(), probe_rs::flashing::FlashError> {
    if keep { Err(refused()) } else { Ok(()) }
}

fn refused() -> probe_rs::flashing::FlashError {
    probe_rs::flashing::FlashError::KeepCoreRefused {
        reason: "test target".to_owned(),
    }
}

#[test]
fn erase_options_keep_the_core_and_nothing_else() {
    let kept = crate::flash::erase_options(true);
    assert!(kept.keep_core);
    assert!(!kept.restore);
    assert!(!kept.read_flasher_rtt);
    let plain = crate::flash::erase_options(false);
    assert!(!plain.keep_core);
    assert!(!plain.restore);
    assert!(!plain.read_flasher_rtt);
}

#[test]
fn an_erase_passes_keep_core_on_every_range() {
    let (reply, calls, reports) = kept_erase(&KEPT_RANGES, |_| Ok(()));
    assert_eq!(calls, [(0, true), (1, true), (2, true)]);
    assert_eq!(reply, crate::flash::erase_reply());
    let total = 3 * 0x4000;
    let erase_report = crate::progress::Report {
        stage: opi_protocol::FlashStage::Erase,
        bytes_done: 0,
        total_bytes: total,
    };
    assert_eq!(reports, [erase_report, erase_report]);
}

#[test]
fn a_refused_keep_falls_back_once_and_warns() {
    let (reply, calls, _) = kept_erase(&KEPT_RANGES[..1], refused_when_kept);
    assert_eq!(calls, [(0, true), (0, false)]);
    let warnings = flash_warnings(reply);
    assert_eq!(warnings, [opi_protocol::FALLBACK_ERASE_WARNING]);
}

#[test]
fn a_refusal_turns_keep_off_for_the_later_ranges() {
    let (reply, calls, _) = kept_erase(&KEPT_RANGES[..2], refused_when_kept);
    assert_eq!(calls, [(0, true), (0, false), (1, false)]);
    let warnings = flash_warnings(reply);
    assert_eq!(warnings, [opi_protocol::FALLBACK_ERASE_WARNING]);
}

// What an earlier range started says nothing of the range that failed
#[test]
fn a_failed_erase_says_partly_erased_only_of_a_range_it_started() {
    const FIRST: &str = "0x08000000..0x08004000";
    const SECOND: &str = "0x08004000..0x08008000";
    for (failing, started, expected) in [
        (
            0,
            false,
            format!("erase failed in {FIRST} before any erase step started: "),
        ),
        (
            0,
            true,
            format!("erase failed in {FIRST}, which may be partly erased: "),
        ),
        (
            1,
            false,
            format!(
                "erased {FIRST}; erase failed in {SECOND} before any erase step started in it: "
            ),
        ),
        (
            1,
            true,
            format!("erased {FIRST}; erase failed in {SECOND}, which may be partly erased: "),
        ),
    ] {
        let reply = crate::flash::erase_kept(
            &KEPT_RANGES[..2],
            |_| {},
            |_, range, options| {
                let nothing = probe_rs::flashing::TargetEffects::default();
                if options.keep_core {
                    return (Err(refused()), nothing);
                }
                if *range != KEPT_RANGES[failing] {
                    return (Ok(()), crate::test_support::flash_touched());
                }
                let effects = if started {
                    crate::test_support::flash_touched()
                } else {
                    nothing
                };
                (Err(probe_rs::flashing::FlashError::Verify), effects)
            },
        );
        let (code, knowledge, message) = refusal(reply);
        assert_eq!(code, WorkerErrorCode::FlashEraseFailed, "{message}");
        assert!(knowledge.is_uncertain(), "{message}");
        assert!(
            message.starts_with(&expected),
            "{failing} {started}: {message}"
        );
    }
}

#[test]
fn a_reset_during_the_erase_is_not_retried() {
    let (reply, calls, _) = kept_erase(&KEPT_RANGES[..2], |_| {
        Err(probe_rs::flashing::FlashError::KeepCoreResetDuringErase)
    });
    assert_eq!(calls, [(0, true)]);
    let (code, knowledge, message) = refusal(reply);
    assert_eq!(code, WorkerErrorCode::FlashEraseFailed);
    assert!(knowledge.is_uncertain());
    assert!(
        message
            .starts_with("erase failed in 0x08000000..0x08004000 before any erase step started: "),
        "{message}"
    );
    assert!(message.contains("The core was reset"), "{message}");
}

// The restore fails after a bank that is erased: the text names it, and
// the bank that was never tried
#[test]
fn a_failed_restore_is_not_retried() {
    use probe_rs::flashing::FlashError;
    const FIRST: &str = "0x08000000..0x08004000";
    const SECOND: &str = "0x08004000..0x08008000";
    for (banks, failing, erase_failed, what) in [
        (1, 0, false, format!("erased {FIRST}")),
        (2, 0, false, format!("erased {FIRST}; not erased {SECOND}")),
        (2, 1, false, format!("erased {FIRST}, {SECOND}")),
        (
            1,
            0,
            true,
            format!("erase failed in {FIRST} before any erase step started"),
        ),
    ] {
        let mut done = 0;
        let (reply, calls, _) = kept_erase(&KEPT_RANGES[..banks], |_| {
            done += 1;
            if done <= failing {
                return Ok(());
            }
            Err(FlashError::KeepCoreRestoreFailed {
                source: Box::new(FlashError::Verify),
                run_error: erase_failed.then(|| Box::new(FlashError::PreparedTargetNotHalted)),
            })
        });
        let tried: Vec<_> = (0..=failing).map(|bank| (bank, true)).collect();
        assert_eq!(calls, tried, "{what}");
        let (code, knowledge, message) = refusal(reply);
        assert_eq!(code, WorkerErrorCode::FlashEraseFailed);
        assert!(knowledge.is_uncertain());
        let then = if erase_failed {
            "; the erase failed too: The prepared target clock"
        } else {
            ": "
        };
        let expected = format!("{what}; the core was not restored, reset the target{then}");
        assert!(message.starts_with(&expected), "{message}");
        assert!(
            message.contains("Restoring the core after the erase failed"),
            "{message}"
        );
    }
}

#[test]
fn a_kept_erase_has_no_warning() {
    let (reply, calls, _) = kept_erase(&KEPT_RANGES[..1], |_| Ok(()));
    assert_eq!(calls, [(0, true)]);
    let warnings = flash_warnings(reply);
    assert!(warnings.is_empty());
}

// ELF32 header size and section header size (ELF spec)
const ELF32_HEADER_BYTES: usize = 52;
const ELF32_SECTION_BYTES: usize = 40;
// Section name table of minimal ELF (null name, then its own name)
const SHSTRTAB: &[u8] = b"\0.shstrtab\0";

// Minimal little-endian ARM ELF32: header, null section, .shstrtab
// No DWARF, pad bytes after string table set file length
pub(crate) fn minimal_elf(pad: usize) -> Vec<u8> {
    const SHT_STRTAB: u32 = 3;
    const EM_ARM: u16 = 40;
    const ET_EXEC: u16 = 2;
    let section_offset = (ELF32_HEADER_BYTES + SHSTRTAB.len() + pad).next_multiple_of(4);
    let mut elf = vec![0x7f, b'E', b'L', b'F', 1, 1, 1];
    elf.resize(16, 0);
    elf.extend_from_slice(&ET_EXEC.to_le_bytes());
    elf.extend_from_slice(&EM_ARM.to_le_bytes());
    elf.extend_from_slice(&1_u32.to_le_bytes());
    elf.extend_from_slice(&0_u32.to_le_bytes()); // entry
    elf.extend_from_slice(&0_u32.to_le_bytes()); // program headers
    elf.extend_from_slice(&u32::try_from(section_offset).unwrap().to_le_bytes());
    elf.extend_from_slice(&0x0500_0000_u32.to_le_bytes()); // EABI 5
    elf.extend_from_slice(&u16::try_from(ELF32_HEADER_BYTES).unwrap().to_le_bytes());
    elf.extend_from_slice(&32_u16.to_le_bytes());
    elf.extend_from_slice(&0_u16.to_le_bytes());
    elf.extend_from_slice(&u16::try_from(ELF32_SECTION_BYTES).unwrap().to_le_bytes());
    elf.extend_from_slice(&2_u16.to_le_bytes());
    elf.extend_from_slice(&1_u16.to_le_bytes());
    assert_eq!(elf.len(), ELF32_HEADER_BYTES);
    elf.extend_from_slice(SHSTRTAB);
    elf.resize(section_offset, 0);
    elf.resize(section_offset + ELF32_SECTION_BYTES, 0);
    for word in [
        1,
        SHT_STRTAB,
        0,
        0,
        u32::try_from(ELF32_HEADER_BYTES).unwrap(),
        u32::try_from(SHSTRTAB.len()).unwrap(),
        0,
        0,
        1,
        0,
    ] {
        elf.extend_from_slice(&word.to_le_bytes());
    }
    elf
}

// File in temp folder holding bytes, its path text and length
pub(crate) fn written(tag: &str, bytes: &[u8]) -> (std::path::PathBuf, String, u64) {
    let path = crate::test_support::temp_path(tag);
    std::fs::write(&path, bytes).unwrap();
    let text = path.to_str().unwrap().to_owned();
    (path, text, u64::try_from(bytes.len()).unwrap())
}

fn held_bytes(adapter: &ProbeRsAdapter) -> Option<u64> {
    adapter.debug_info.as_ref().map(|held| held.elf_bytes)
}

pub(crate) fn load_debug_info(adapter: &mut ProbeRsAdapter, elf_path: &str) -> WorkerReply {
    adapter.execute(WorkerCommand::LoadDebugInfo {
        elf_path: elf_path.to_owned(),
    })
}

// Good ELF is held, refused ones keep it, later ELF replaces it,
// missing file is staging failure, and detach drops it
#[test]
fn a_debug_info_load_is_held_kept_on_refusal_replaced_and_dropped_on_detach() {
    let (first, first_path, first_len) = written("debug-info-first", &minimal_elf(64));
    let (second, second_path, second_len) = written("debug-info-second", &minimal_elf(900));
    let (junk, junk_path, _) = written("debug-info-junk", b"not an ELF file at all");
    let missing = crate::test_support::temp_path("debug-info-missing");
    assert_ne!(first_len, second_len);
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session("STM32F072RB")),
        ..Default::default()
    };
    assert_eq!(
        load_debug_info(&mut adapter, &first_path),
        WorkerReply::DebugInfoLoaded {
            elf_bytes: first_len
        }
    );
    assert_eq!(held_bytes(&adapter), Some(first_len));

    let (code, knowledge, message) = refusal(load_debug_info(&mut adapter, &junk_path));
    assert_eq!(code, WorkerErrorCode::InvalidDebugInfo, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Known);
    assert!(!message.is_empty());
    assert_eq!(held_bytes(&adapter), Some(first_len));

    assert_eq!(
        load_debug_info(&mut adapter, &second_path),
        WorkerReply::DebugInfoLoaded {
            elf_bytes: second_len
        }
    );
    assert_eq!(held_bytes(&adapter), Some(second_len));

    let (code, knowledge, message) =
        refusal(load_debug_info(&mut adapter, missing.to_str().unwrap()));
    assert_eq!(code, WorkerErrorCode::ImageStagingFailed, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Known);
    assert_eq!(held_bytes(&adapter), Some(second_len));

    adapter.execute(WorkerCommand::Detach);
    assert_eq!(held_bytes(&adapter), None);
    // Worker never deletes the file it read
    assert!(first.exists() && second.exists() && junk.exists());
    for path in [first, second, junk] {
        let _ = std::fs::remove_file(path);
    }
}

// Released adapter holds no debug info
#[test]
fn a_released_adapter_holds_no_debug_info() {
    let (elf, elf_path, elf_len) = written("debug-info-release", &minimal_elf(8));
    let mut adapter = ProbeRsAdapter {
        session: Some(fake_session("STM32F072RB")),
        ..Default::default()
    };
    load_debug_info(&mut adapter, &elf_path);
    assert_eq!(held_bytes(&adapter), Some(elf_len));
    adapter.release();
    assert_eq!(held_bytes(&adapter), None);
    let _ = std::fs::remove_file(elf);
}

// Load with no attached session answers not_attached, holds nothing
#[test]
fn a_debug_info_load_with_no_session_is_not_attached() {
    let (elf, elf_path, _) = written("debug-info-detached", &minimal_elf(8));
    let mut adapter = ProbeRsAdapter::default();
    let (code, _, message) = refusal(load_debug_info(&mut adapter, &elf_path));
    assert_eq!(code, WorkerErrorCode::NotAttached, "{message}");
    assert_eq!(held_bytes(&adapter), None);
    let _ = std::fs::remove_file(elf);
}

// A named Cortex-M core is compared with the chip's Arm CPUID part
// Only another core class warns; v7-M and v7E-M are one class
#[test]
fn a_named_core_of_another_class_than_the_chips_cpuid_part_gives_a_mismatch_text() {
    use crate::core_state::core_mismatch;
    use probe_rs::CoreType;
    // Arm implementer, variant 0, part, revision 1
    let arm = |part: u32| 0x4100_0001 | (part << 4);
    let text = core_mismatch(Some(CoreType::Armv6m), || Some(arm(0xC24)));
    let text = text.expect("a Cortex-M0 name on a Cortex-M4 chip warns");
    assert!(text.contains("Armv6m"), "{text}");
    assert!(text.contains("0xC24"), "{text}");
    for (named, part) in [
        (CoreType::Armv7em, 0xC24),
        (CoreType::Armv7em, 0xC27),
        (CoreType::Armv7m, 0xC24),
        (CoreType::Armv7em, 0xC23),
        (CoreType::Armv6m, 0xC60),
        (CoreType::Armv8m, 0xD21),
    ] {
        assert_eq!(
            core_mismatch(Some(named), || Some(arm(part))),
            None,
            "{named:?} on part {part:#X}"
        );
    }
    // A part outside the table is not compared
    assert_eq!(
        core_mismatch(Some(CoreType::Armv6m), || Some(arm(0x132))),
        None
    );
}

// Every class of the part table is compared, Cortex-M0 and v8-M parts too
#[test]
fn a_named_core_on_a_cortex_m0_or_v8m_part_of_another_class_gives_a_mismatch_text() {
    use crate::core_state::core_mismatch;
    use probe_rs::CoreType;
    // Arm implementer, variant 0, part, revision 1
    let arm = |part: u32| 0x4100_0001 | (part << 4);
    for (named, part) in [
        (CoreType::Armv7em, 0xC20),
        (CoreType::Armv7em, 0xC60),
        (CoreType::Armv7em, 0xD21),
    ] {
        let text = core_mismatch(Some(named), || Some(arm(part)));
        assert!(text.is_some(), "{named:?} on part {part:#X} gave no text");
    }
}

// No warning when the chip cannot be compared: another implementer,
// a failed read, or no Cortex-M name (CPUID then not read at all)
#[test]
fn a_core_that_cannot_be_compared_gives_no_mismatch_and_a_non_cortex_m_name_reads_nothing() {
    use crate::core_state::core_mismatch;
    use probe_rs::CoreType;
    // Cortex-M4 part number under an implementer that is not Arm
    assert_eq!(
        core_mismatch(Some(CoreType::Armv6m), || Some(0x6900_C241)),
        None
    );
    assert_eq!(core_mismatch(Some(CoreType::Armv6m), || None), None);
    for named in [
        None,
        Some(CoreType::Armv7a),
        Some(CoreType::Riscv),
        Some(CoreType::Xtensa),
    ] {
        let read = std::cell::Cell::new(false);
        let text = core_mismatch(named, || {
            read.set(true);
            Some(0x410C_C241)
        });
        assert_eq!(text, None, "{named:?}");
        assert!(!read.get(), "{named:?} read CPUID");
    }
}

// RTT block of the image flashed before, in the previous-block tests
const PREVIOUS_BLOCK: u64 = 0x2400_2000;
// Text of the scripted refusals in the previous-block tests
const REFUSED_RESET_HALT: &str = "scripted reset halt refusal";
const REFUSED_HALT: &str = "scripted halt refusal";
const REFUSED_CLEAR: &str = "scripted clear refusal";

// Core for the previous-block tests, halted or running as last asked
// Can refuse a halt, a reset-halt and the clears of chosen blocks
#[derive(Debug, Default)]
struct PreviousCore {
    calls: Vec<CoreStep>,
    halted: bool,
    refuse_halt: bool,
    refuse_reset_halt: bool,
    refuse_clear_of: Vec<u64>,
}

impl PreviousCore {
    fn refusing(refuse_reset_halt: bool, refuse_clear_of: &[u64]) -> Self {
        Self {
            refuse_reset_halt,
            refuse_clear_of: refuse_clear_of.to_vec(),
            ..Self::default()
        }
    }
}

impl crate::adapter::RunCore for PreviousCore {
    fn status(&mut self) -> Result<probe_rs::CoreStatus, probe_rs::Error> {
        self.calls.push(CoreStep::Status);
        Ok(if self.halted {
            probe_rs::CoreStatus::Halted(probe_rs::HaltReason::Request)
        } else {
            probe_rs::CoreStatus::Running
        })
    }

    fn resume(&mut self) -> Result<(), probe_rs::Error> {
        self.calls.push(CoreStep::Resume);
        self.halted = false;
        Ok(())
    }
}

impl crate::adapter::ResetCore for PreviousCore {
    fn reset(&mut self) -> Result<(), probe_rs::Error> {
        self.calls.push(CoreStep::Reset);
        self.halted = false;
        Ok(())
    }

    fn reset_and_halt(&mut self, timeout: Duration) -> Result<(), probe_rs::Error> {
        self.calls.push(CoreStep::ResetAndHalt(timeout));
        if self.refuse_reset_halt {
            return Err(probe_rs::Error::Other(REFUSED_RESET_HALT.into()));
        }
        self.halted = true;
        Ok(())
    }

    fn halt(&mut self, timeout: Duration) -> Result<(), probe_rs::Error> {
        self.calls.push(CoreStep::Halt(timeout));
        if self.refuse_halt {
            return Err(probe_rs::Error::Other(REFUSED_HALT.into()));
        }
        self.halted = true;
        Ok(())
    }

    fn clear_rtt_block(&mut self, block: u64) -> Result<(), probe_rs::Error> {
        self.calls.push(CoreStep::ClearRtt(block));
        if self.refuse_clear_of.contains(&block) {
            return Err(probe_rs::Error::Other(REFUSED_CLEAR.into()));
        }
        Ok(())
    }

    fn catches_reset(&mut self) -> Result<bool, probe_rs::Error> {
        Ok(false)
    }
}

// Halted core after a plain reset: the reset catch decides, whatever
// DFSR says, a failed read keeps the reason. Others are not asked
#[test]
fn a_halt_after_a_reset_is_named_reset_only_with_the_reset_catch_on() {
    use opi_protocol::StopReason;
    use probe_rs::{BreakpointCause, CoreStatus, HaltReason};
    let vector = CoreStatus::Halted(HaltReason::Exception);
    let stale = CoreStatus::Halted(HaltReason::Breakpoint(BreakpointCause::Hardware));
    let rows = [
        (vector, Some(true), Some(StopReason::Reset)),
        (vector, Some(false), Some(StopReason::Fault)),
        (vector, None, Some(StopReason::Fault)),
        (stale, Some(true), Some(StopReason::Reset)),
        (stale, Some(false), Some(StopReason::Breakpoint)),
        (CoreStatus::Running, Some(true), None),
        (CoreStatus::Sleeping, Some(true), None),
        (CoreStatus::LockedUp, Some(true), None),
    ];
    for (status, reset_catch, expected) in rows {
        let row = format!("{status:?} {reset_catch:?}");
        let mut core = ScriptedCore {
            statuses: [status].into(),
            reset_catch,
            ..ScriptedCore::default()
        };
        let console = Console::default();
        let reason = crate::adapter::halted_after_reset(&mut core, &console);
        assert_eq!(reason, expected, "{row}");
        let asked: &[CoreStep] = match expected {
            Some(_) => &[CoreStep::Status, CoreStep::ReadCatch],
            None => &[CoreStep::Status],
        };
        assert_eq!(core.calls, asked, "{row}");
    }
    let mut unread = ScriptedCore {
        refuse_status: true,
        reset_catch: Some(true),
        ..ScriptedCore::default()
    };
    let console = Console::default();
    let reason = crate::adapter::halted_after_reset(&mut unread, &console);
    assert_eq!((reason, unread.status_reads), (None, 1));
}

// Every post-program reset choice
fn every_program_reset() -> [crate::adapter::ProgramReset; 6] {
    use crate::adapter::ProgramReset;
    [
        ProgramReset::Plain,
        ProgramReset::Block(HELD_BLOCK),
        ProgramReset::Clear {
            image: Some(HELD_BLOCK),
            last: LAST_BLOCK,
        },
        ProgramReset::Clear {
            image: None,
            last: LAST_BLOCK,
        },
        ProgramReset::Halt,
        ProgramReset::HaltClear(LAST_BLOCK),
    ]
}

// Post-program reset result as text (the skipped clear or the failure)
type ResetText = Result<Option<String>, String>;

fn reset_text(result: Result<Option<probe_rs::Error>, probe_rs::Error>) -> ResetText {
    result
        .map(|skipped| skipped.map(|failure| failure.to_string()))
        .map_err(|failure| failure.to_string())
}

// Calls and result of today's reset on a core refusing as `core` does
fn todays_reset(
    choice: crate::adapter::ProgramReset,
    refuse_reset_halt: bool,
    refused: &[u64],
) -> (Vec<CoreStep>, ResetText) {
    let mut today = PreviousCore::refusing(refuse_reset_halt, refused);
    let result = reset_text(crate::adapter::program_reset_on(&mut today, choice));
    (today.calls, result)
}

// Without a previous block every reset choice is today's reset: same
// calls, same result, whatever is refused
#[test]
fn a_reset_after_program_without_a_previous_block_is_todays_reset() {
    use crate::adapter::clear_then_reset;
    for choice in every_program_reset() {
        for (refuse_reset_halt, refused) in [
            (false, &[][..]),
            (true, &[][..]),
            (false, &[HELD_BLOCK][..]),
            (false, &[LAST_BLOCK][..]),
        ] {
            let mut core = PreviousCore::refusing(refuse_reset_halt, refused);
            let got = reset_text(clear_then_reset(&mut core, None, choice));
            let case = format!(
                "{choice:?} reset-halt refused {refuse_reset_halt} clears refused {refused:x?}"
            );
            assert_eq!(
                (core.calls, got),
                todays_reset(choice, refuse_reset_halt, refused),
                "{case}"
            );
        }
    }
}

// With a previous block every choice first halts and clears it, then
// resets as today, whatever the reset then does or refuses
#[test]
fn a_previous_block_is_cleared_after_a_halt_and_before_every_reset_after_program() {
    use crate::adapter::{PreviousBlock, clear_then_reset};
    use CoreStep::{ClearRtt, Halt};
    for choice in every_program_reset() {
        for refuse_reset_halt in [false, true] {
            let mut core = PreviousCore::refusing(refuse_reset_halt, &[]);
            let got = reset_text(clear_then_reset(
                &mut core,
                Some(PreviousBlock(PREVIOUS_BLOCK)),
                choice,
            ));
            let (today, result) = todays_reset(choice, refuse_reset_halt, &[]);
            let mut expected = vec![Halt(DEFAULT_HALT), ClearRtt(PREVIOUS_BLOCK)];
            expected.extend(today);
            let case = format!("{choice:?} reset-halt refused {refuse_reset_halt}");
            assert_eq!((core.calls, got), (expected, result), "{case}");
        }
    }
}

// A refused halt sends no clear, a refused clear is skipped: in both the
// reset after it makes today's calls and gives today's result
#[test]
fn a_failed_previous_clear_is_skipped_and_the_reset_goes_on() {
    use crate::adapter::{PreviousBlock, clear_then_reset};
    use CoreStep::{ClearRtt, Halt};
    for choice in every_program_reset() {
        for halt_refused in [false, true] {
            let mut core = PreviousCore::refusing(false, &[PREVIOUS_BLOCK]);
            core.refuse_halt = halt_refused;
            let got = reset_text(clear_then_reset(
                &mut core,
                Some(PreviousBlock(PREVIOUS_BLOCK)),
                choice,
            ));
            let (today, result) = todays_reset(choice, false, &[PREVIOUS_BLOCK]);
            let mut expected = vec![Halt(DEFAULT_HALT)];
            if !halt_refused {
                expected.push(ClearRtt(PREVIOUS_BLOCK));
            }
            expected.extend(today);
            let case = format!("{choice:?} halt refused {halt_refused}");
            assert_eq!((core.calls, got), (expected, result), "{case}");
        }
    }
}

// Two flashes through the worker on a simulated board, no RTT attach
#[test]
fn a_flash_clears_the_rtt_block_of_the_image_flashed_before() {
    const IMAGE: [u8; 16] = [0; 16];
    const FLASH: u32 = 0x0800_0000;
    // Last KiB of the chip's 16 KiB RAM, above the flash algorithm
    const BLOCK: u32 = 0x2000_3C00;
    let with_rtt = elf_with_symbols(FLASH, &IMAGE, &[("_SEGGER_RTT", BLOCK, 1)]);
    let without_rtt = elf_at(FLASH, &IMAGE);
    let (mut adapter, bench) = crate::semihosting_tests::attached(false, true);
    let mut flash = |image: &[u8]| {
        let path = image_file(image);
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
        std::fs::remove_file(&path).unwrap();
        match reply {
            WorkerReply::FlashResult {
                rtt_control_block, ..
            } => rtt_control_block,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(flash(&with_rtt), Some(u64::from(BLOCK)));
    // The first firmware runs and sets up its block
    bench.board().poke(BLOCK, &probe_rs::rtt::Rtt::RTT_ID);
    assert_eq!(flash(&without_rtt), None);
    assert_eq!(bench.board().word(BLOCK), 0);
}

// Flash result with a given RTT block
fn flash_result(outcome: FlashOutcome, rtt_control_block: Option<u64>) -> WorkerReply {
    WorkerReply::FlashResult {
        bytes_written: 1,
        outcome,
        restarted: true,
        rtt_control_block,
        lowest_address: None,
        warnings: Vec::new(),
        reset_halted: false,
        verify_effect: None,
    }
}

// Previous block is the one of the last flash result that had one
// Any other reply keeps it, so a raw image after an ELF does too
#[test]
fn the_flashed_block_is_the_last_flash_result_that_named_one() {
    use crate::adapter::{PreviousBlock, previous_block};
    let held = Some(PreviousBlock(HELD_BLOCK));
    let elf_a = flash_result(FlashOutcome::Verified, Some(HELD_BLOCK));
    let elf_b = flash_result(FlashOutcome::Programmed, Some(PREVIOUS_BLOCK));
    let raw = flash_result(FlashOutcome::Verified, None);
    let error = WorkerReply::Error {
        code: WorkerErrorCode::FlashFailed,
        message: "program failed".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    };
    let verify_failed = flash_result(FlashOutcome::VerifyFailed, None);
    let ack = WorkerReply::Ack {
        stop_reason: None,
        watchpoints: Vec::new(),
        semihosting: None,
    };
    assert_eq!(previous_block(&elf_a, None), held);
    assert_eq!(
        previous_block(&elf_b, held),
        Some(PreviousBlock(PREVIOUS_BLOCK))
    );
    for kept in [
        &raw,
        &verify_failed,
        &error,
        &ack,
        &WorkerReply::erased(Vec::new()),
    ] {
        assert_eq!(previous_block(kept, held), held, "{kept:?}");
        assert_eq!(previous_block(kept, None), None, "{kept:?}");
    }
    let mut previous = None;
    for reply in [&elf_a, &raw, &raw] {
        previous = previous_block(reply, previous);
    }
    assert_eq!(previous, held);
}

// Reset-halt fact of a flash result
fn reset_halted_of(reply: &WorkerReply) -> bool {
    match reply {
        WorkerReply::FlashResult { reset_halted, .. } => *reset_halted,
        other => panic!("not a flash result: {other:?}"),
    }
}

// The reset after a finished program decides the reset-halt fact, whatever
// the load said: only a reset and halt that worked keeps it
#[test]
fn the_reset_after_a_program_replaces_the_loads_reset_halt() {
    use crate::adapter::after_program_reset;
    use opi_protocol::ResetAfterProgram::{Halt, Run};
    let loaded_at_reset = || WorkerReply::FlashResult {
        bytes_written: 1,
        outcome: FlashOutcome::Programmed,
        restarted: false,
        rtt_control_block: None,
        lowest_address: None,
        warnings: Vec::new(),
        verify_effect: None,
        reset_halted: true,
    };
    for (after, reset, halted) in [
        (Run, Ok(None), false),
        (Run, Err(probe_rs::Error::Timeout), false),
        (Halt, Ok(None), true),
        (Halt, Err(probe_rs::Error::Timeout), false),
    ] {
        let (reply, _) = after_program_reset(after, loaded_at_reset(), reset);
        assert_eq!(reset_halted_of(&reply), halted, "{after:?}");
    }
}
