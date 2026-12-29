//! Target description (STM32F072RB-like M0, no FPU, RAM, main flash)

use std::fmt::Write;
use std::ops::Range;

use opi_protocol::{ERASE_ALL_WARNING, EraseRegion, GdbRegister, GdbRegisterSource, WorkerReply};

pub(crate) const CORE_REGISTERS: [&str; 17] = [
    "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12", "R13", "R14",
    "R15", "XPSR",
];
const REGISTER_BITS: u32 = 32;
// Main flash length and block size (STM32F072RB)
const MAIN_FLASH: FlashMap = FlashMap {
    start: MAIN_FLASH_START,
    length: 0x2_0000,
    block: 0x800,
};
// Main flash of 2 MiB in 128 KiB blocks (STM32H743 sectors)
const LARGE_FLASH: FlashMap = FlashMap {
    start: MAIN_FLASH_START,
    length: 0x20_0000,
    block: 0x2_0000,
};

pub(crate) const MAIN_FLASH_START: u32 = 0x800_0000;
// Second flash region outside boot flash (a data bank)
const DATA_FLASH: FlashMap = FlashMap {
    start: 0x810_0000,
    length: 0x1_0000,
    block: 0x800,
};
/// Name of the second flash region
pub(crate) const DATA_FLASH_NAME: &str = "DATA";

pub(crate) fn description() -> WorkerReply {
    describe("", vec![], &[MAIN_FLASH])
}

/// Same core with 2 MiB of main flash (large GDB loads)
pub(crate) fn with_large_flash() -> WorkerReply {
    describe("", vec![], &[LARGE_FLASH])
}

/// Same core with main flash plus a second flash region
pub(crate) fn with_second_region() -> WorkerReply {
    describe("", vec![], &[MAIN_FLASH, DATA_FLASH])
}

/// Regions of a full erase an attach reports: main flash, and an OTP
pub(crate) fn erase_all_regions() -> Vec<EraseRegion> {
    let main = u64::from(MAIN_FLASH.start);
    vec![
        EraseRegion {
            start: main,
            end: main + u64::from(MAIN_FLASH.length),
            name: None,
            erasable: true,
        },
        EraseRegion {
            start: 0x1fff_7800,
            end: 0x1fff_7a10,
            name: Some("OTP".into()),
            erasable: false,
        },
    ]
}

/// Result line of a full erase
pub(crate) fn full_erase_line() -> String {
    let main = u64::from(MAIN_FLASH.start);
    let end = main + u64::from(MAIN_FLASH.length);
    format!("{ERASE_ALL_WARNING}: {main:#010x}..{end:#010x}")
}

/// Address range of the second flash region
pub(crate) fn data_flash_range() -> Range<u64> {
    let start = u64::from(DATA_FLASH.start);
    start..start + u64::from(DATA_FLASH.length)
}

/// Same core with FPU (as probe-rs lists it)
///
/// d0 after core registers, from S0 (low word) and S1
pub(crate) fn with_fpu() -> WorkerReply {
    describe(
        "org.gnu.gdb.arm.vfp",
        vec![Extra {
            name: "d0",
            kind: "ieee_double",
            bits: 2 * REGISTER_BITS,
            source: two_word("S0", "S1"),
        }],
        &[MAIN_FLASH],
    )
}

/// Core plus three registers wider than 8 bytes
///
/// After the core registers: q0 of 128 bits from one register,
/// v0 of 128 bits from V0L and V0H, w0 of 256 bits from W0L and W0H
/// Wire tests only (no GDB loads their types)
pub(crate) fn with_wide_registers() -> WorkerReply {
    describe(
        "org.opi.scripted.wide",
        vec![
            Extra {
                name: "q0",
                kind: "uint128",
                bits: 128,
                source: GdbRegisterSource::Single { name: "Q0".into() },
            },
            Extra {
                name: "v0",
                kind: "uint128",
                bits: 128,
                source: two_word("V0L", "V0H"),
            },
            Extra {
                name: "w0",
                kind: "int",
                bits: 256,
                source: two_word("W0L", "W0H"),
            },
        ],
        &[MAIN_FLASH],
    )
}

// Flash region (start, length and block size in bytes)
#[derive(Clone, Copy)]
struct FlashMap {
    start: u32,
    length: u32,
    block: u32,
}

// Extra register (own feature after core registers)
struct Extra {
    name: &'static str,
    kind: &'static str,
    bits: u32,
    source: GdbRegisterSource,
}

fn two_word(low: &str, high: &str) -> GdbRegisterSource {
    GdbRegisterSource::TwoWord {
        low: low.into(),
        high: high.into(),
    }
}

fn describe(feature: &str, extras: Vec<Extra>, flash: &[FlashMap]) -> WorkerReply {
    let mut target_xml = String::from(
        "<?xml version=\"1.0\"?><!DOCTYPE target SYSTEM \"gdb-target.dtd\"><target version=\"1.0\">\
         <architecture>armv6-m</architecture><feature name='org.gnu.gdb.arm.m-profile'>",
    );
    for name in CORE_REGISTERS {
        let (gdb_name, kind) = match name {
            "R13" => ("sp", "data_ptr"),
            "R14" => ("lr", "uint32"),
            "R15" => ("pc", "code_ptr"),
            other => (other, "uint32"),
        };
        let _ = write!(
            target_xml,
            "<reg name='{}' bitsize='{REGISTER_BITS}' type='{kind}'/>",
            gdb_name.to_lowercase()
        );
    }
    target_xml.push_str("</feature>");
    if !extras.is_empty() {
        let _ = write!(target_xml, "<feature name='{feature}'>");
        for extra in &extras {
            let _ = write!(
                target_xml,
                "<reg name='{}' bitsize='{}' type='{}'/>",
                extra.name, extra.bits, extra.kind
            );
        }
        target_xml.push_str("</feature>");
    }
    target_xml.push_str("</target>");
    let mut registers: Vec<GdbRegister> = CORE_REGISTERS
        .iter()
        .map(|name| GdbRegister {
            bits: REGISTER_BITS,
            source: GdbRegisterSource::Single {
                name: (*name).into(),
            },
        })
        .collect();
    registers.extend(extras.into_iter().map(|extra| GdbRegister {
        bits: extra.bits,
        source: extra.source,
    }));
    let mut memory_map_xml = String::from(
        "<?xml version=\"1.0\"?><!DOCTYPE memory-map PUBLIC \"+//IDN gnu.org//DTD GDB Memory Map V1.0//EN\" \"http://sourceware.org/gdb/gdb-memory-map.dtd\"><memory-map>\
             <memory type=\"ram\" start=\"0x20000000\" length=\"0x4000\"/>\
             ",
    );
    for region in flash {
        let _ = write!(
            memory_map_xml,
            "<memory type=\"flash\" start=\"{:#x}\" length=\"{:#x}\">\
             <property name=\"blocksize\">{:#x}</property></memory>",
            region.start, region.length, region.block
        );
    }
    memory_map_xml.push_str("</memory-map>");
    WorkerReply::TargetDescription {
        target_xml,
        memory_map_xml,
        registers,
    }
}
