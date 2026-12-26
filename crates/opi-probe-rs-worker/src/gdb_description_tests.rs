//! GDB descriptions and memory maps of probe-rs cores (no hardware)

use opi_protocol::{GdbRegister, GdbRegisterSource, WorkerReply};
use probe_rs::architecture::arm::core::registers::cortex_m::{
    CORTEX_M_CORE_REGISTERS, CORTEX_M_WITH_FP_CORE_REGISTERS,
};
use probe_rs::architecture::riscv::registers::{
    RISCV_CORE_REGISTERS, RISCV_RV32E_CORE_REGISTERS, RISCV_WITH_FP_CORE_REGISTERS,
};
use probe_rs::architecture::riscv::registers64::RISCV64_CORE_REGISTERS;
use probe_rs::architecture::xtensa::registers::{
    XTENSA_CORE_REGISTERS, XTENSA_WITH_FP_CORE_REGISTERS,
};
use probe_rs::config::Registry;
use probe_rs::{CoreRegisters, CoreType, InstructionSet, Target, Xlen};

use crate::gdb_description::{build_target_description, gdb_memory_map};

fn described(registers: &CoreRegisters, core_type: CoreType) -> (String, Vec<GdbRegister>) {
    let reply = build_target_description(registers, core_type, InstructionSet::Thumb2)
        .into_reply(registers, String::new());
    let WorkerReply::TargetDescription {
        target_xml,
        registers,
        ..
    } = reply
    else {
        panic!("not a description: {reply:?}");
    };
    (target_xml, registers)
}

// Register name as the core spells it (any case match)
fn name_in(registers: &CoreRegisters, name: &str) -> String {
    registers
        .all_registers()
        .find(|register| register.name().eq_ignore_ascii_case(name))
        .map_or_else(
            || panic!("no register {name}"),
            |register| register.name().to_owned(),
        )
}

#[test]
fn a_core_without_an_fpu_is_described_with_its_core_registers_only() {
    let (target_xml, registers) = described(&CORTEX_M_CORE_REGISTERS, CoreType::Armv6m);
    assert_eq!(registers.len(), 23, "{registers:?}");
    assert!(
        target_xml.contains("org.gnu.gdb.arm.m-profile"),
        "{target_xml}"
    );
    assert!(!target_xml.contains("org.gnu.gdb.arm.vfp"), "{target_xml}");
    assert_eq!(
        registers[0].source,
        GdbRegisterSource::Single {
            name: name_in(&CORTEX_M_CORE_REGISTERS, "R0")
        }
    );
    assert_eq!(registers[0].bits, 32);
    assert!(
        registers
            .iter()
            .all(|register| !matches!(register.source, GdbRegisterSource::TwoWord { .. })),
        "{registers:?}"
    );
    // GDB XML (one reg per register, each in its feature)
    // GDB names and types for stack pointer, link and program counter
    assert_eq!(target_xml.matches("<reg ").count(), 23, "{target_xml}");
    for reg in [
        "<feature name='org.gnu.gdb.arm.m-profile'><reg name='r0' bitsize='32' type='uint32'/>",
        "<reg name='sp' bitsize='32' type='data_ptr'/>",
        "<reg name='lr' bitsize='32' type='uint32'/>",
        "<reg name='pc' bitsize='32' type='code_ptr'/>",
        "<feature name='org.gnu.gdb.arm.m-system'><reg name='msp' bitsize='32' type='uint32'/>",
    ] {
        assert!(target_xml.contains(reg), "{reg}: {target_xml}");
    }
    assert!(!target_xml.contains("name='r13'"), "{target_xml}");
}

#[test]
fn a_core_with_an_fpu_gets_its_d_registers_from_s_pairs() {
    let fpu = &CORTEX_M_WITH_FP_CORE_REGISTERS;
    let (target_xml, registers) = described(fpu, CoreType::Armv7em);
    assert_eq!(registers.len(), 40, "{registers:?}");
    assert!(target_xml.contains("org.gnu.gdb.arm.vfp"), "{target_xml}");
    let pairs: Vec<&GdbRegister> = registers
        .iter()
        .filter(|register| matches!(register.source, GdbRegisterSource::TwoWord { .. }))
        .collect();
    assert_eq!(pairs.len(), 16, "{registers:?}");
    assert_eq!(
        pairs[0],
        &GdbRegister {
            bits: 64,
            source: GdbRegisterSource::TwoWord {
                low: name_in(fpu, "S0"),
                high: name_in(fpu, "S1"),
            },
        }
    );
    assert_eq!(
        pairs[15].source,
        GdbRegisterSource::TwoWord {
            low: name_in(fpu, "S30"),
            high: name_in(fpu, "S31"),
        }
    );
}

// RISC-V, Xtensa and memory map at the probe-rs pin

const CPU: &str = "org.gnu.gdb.riscv.cpu";
const FPU: &str = "org.gnu.gdb.riscv.fpu";
const CSR: &str = "org.gnu.gdb.riscv.csr";
const TRAP_CSRS: [&str; 4] = ["mepc", "mcause", "mstatus", "mscratch"];
const RV32: InstructionSet = InstructionSet::Riscv {
    xlen: Xlen::X32,
    c: true,
    f: false,
    e: false,
};
const RV32F: InstructionSet = InstructionSet::Riscv {
    xlen: Xlen::X32,
    c: true,
    f: true,
    e: false,
};
const RV64: InstructionSet = InstructionSet::Riscv {
    xlen: Xlen::X64,
    c: true,
    f: false,
    e: false,
};
// GDB numbers of the Xtensa FPU registers (f0 first, then fcr, fsr)
const XTENSA_F0: usize = 87;
const XTENSA_FCR: usize = 103;
const XTENSA_FSR: usize = 104;

fn described_as(
    registers: &CoreRegisters,
    core_type: CoreType,
    isa: InstructionSet,
) -> (String, Vec<GdbRegister>) {
    let reply =
        build_target_description(registers, core_type, isa).into_reply(registers, String::new());
    let WorkerReply::TargetDescription {
        target_xml,
        registers,
        ..
    } = reply
    else {
        panic!("not a description: {reply:?}");
    };
    (target_xml, registers)
}

// One XML register: its feature, name and bitsize
struct XmlRegister {
    feature: String,
    name: String,
    bits: u32,
}

// Text after start up to the next single quote
fn quoted_after<'a>(text: &'a str, start: &str) -> &'a str {
    let rest = &text[text
        .find(start)
        .unwrap_or_else(|| panic!("no {start}: {text}"))
        + start.len()..];
    &rest[..rest.find('\'').unwrap()]
}

fn xml_registers(target_xml: &str) -> Vec<XmlRegister> {
    let mut found = vec![];
    for feature in target_xml.split("<feature ").skip(1) {
        let name = quoted_after(feature, "name='");
        for reg in feature.split("<reg ").skip(1) {
            found.push(XmlRegister {
                feature: name.to_owned(),
                name: quoted_after(reg, "name='").to_owned(),
                bits: quoted_after(reg, "bitsize='").parse().unwrap(),
            });
        }
    }
    found
}

fn features(xml: &[XmlRegister]) -> Vec<&str> {
    let mut names: Vec<&str> = xml.iter().map(|reg| reg.feature.as_str()).collect();
    names.dedup();
    names
}

fn names_in<'a>(xml: &'a [XmlRegister], feature: &str) -> Vec<&'a str> {
    xml.iter()
        .filter(|reg| reg.feature == feature)
        .map(|reg| reg.name.as_str())
        .collect()
}

fn integers_and_pc(count: usize) -> Vec<String> {
    (0..count)
        .map(|i| format!("x{i}"))
        .chain(["pc".to_owned()])
        .collect()
}

// Reply register i is the core register XML register i names
fn same_places(xml: &[XmlRegister], registers: &[GdbRegister]) {
    assert_eq!(xml.len(), registers.len());
    for (place, (reg, register)) in xml.iter().zip(registers).enumerate() {
        let GdbRegisterSource::Single { name } = &register.source else {
            panic!("{place} {}: {:?}", reg.name, register.source);
        };
        assert_eq!(name.to_lowercase(), reg.name, "place {place}");
        assert_eq!(register.bits, reg.bits, "place {place}");
    }
}

#[test]
fn a_risc_v_core_with_an_fpu_has_its_integers_and_one_pc_then_the_fpu_then_its_trap_csrs() {
    let regs = &RISCV_WITH_FP_CORE_REGISTERS;
    let (target_xml, registers) = described_as(regs, CoreType::Riscv, RV32F);
    let xml = xml_registers(&target_xml);
    assert_eq!(features(&xml), [CPU, FPU, CSR], "{target_xml}");
    assert_eq!(names_in(&xml, CPU), integers_and_pc(32), "{target_xml}");
    assert!(
        xml.iter()
            .filter(|reg| reg.feature == CPU)
            .all(|reg| reg.bits == 32),
        "{target_xml}"
    );
    // fflags and frm in the FPU feature, as GDB and OpenOCD place them
    let fpu: Vec<String> = (0..32)
        .map(|i| format!("f{i}"))
        .chain(["fcsr", "fflags", "frm"].map(str::to_owned))
        .collect();
    assert_eq!(names_in(&xml, FPU), fpu, "{target_xml}");
    assert_eq!(names_in(&xml, CSR), TRAP_CSRS, "{target_xml}");
    same_places(&xml, &registers);
}

#[test]
fn a_risc_v_core_without_an_fpu_has_no_fpu_feature_and_keeps_its_trap_csrs() {
    for (regs, integers) in [
        (&*RISCV_CORE_REGISTERS, 32),
        (&*RISCV_RV32E_CORE_REGISTERS, 16),
    ] {
        let (target_xml, registers) = described_as(regs, CoreType::Riscv, RV32);
        let xml = xml_registers(&target_xml);
        assert_eq!(features(&xml), [CPU, CSR], "{target_xml}");
        assert_eq!(
            names_in(&xml, CPU),
            integers_and_pc(integers),
            "{target_xml}"
        );
        assert!(
            xml.iter()
                .filter(|reg| reg.feature == CPU)
                .all(|reg| reg.bits == 32),
            "{target_xml}"
        );
        assert_eq!(names_in(&xml, CSR), TRAP_CSRS, "{target_xml}");
        same_places(&xml, &registers);
    }
}

#[test]
fn an_rv64_core_has_64_bit_integers_and_one_64_bit_pc_and_its_trap_csrs() {
    let regs = &RISCV64_CORE_REGISTERS;
    let (target_xml, registers) = described_as(regs, CoreType::Riscv64, RV64);
    let xml = xml_registers(&target_xml);
    assert_eq!(features(&xml), [CPU, CSR], "{target_xml}");
    assert_eq!(names_in(&xml, CPU), integers_and_pc(32), "{target_xml}");
    assert!(
        xml.iter()
            .filter(|reg| reg.feature == CPU)
            .all(|reg| reg.bits == 64),
        "{target_xml}"
    );
    assert_eq!(names_in(&xml, CSR), TRAP_CSRS, "{target_xml}");
    same_places(&xml, &registers);
}

#[test]
fn an_xtensa_core_with_an_fpu_reads_its_fpu_registers_at_their_gdb_numbers() {
    let fpu = &XTENSA_WITH_FP_CORE_REGISTERS;
    let (target_xml, registers) = described_as(fpu, CoreType::Xtensa, InstructionSet::Xtensa);
    let (_, without) = described_as(
        &XTENSA_CORE_REGISTERS,
        CoreType::Xtensa,
        InstructionSet::Xtensa,
    );
    let xml = xml_registers(&target_xml);
    assert_eq!(xml.len(), registers.len());
    assert_eq!(registers.len(), without.len());
    let fpu_places = (0..16).map(|i| (XTENSA_F0 + i, format!("f{i}"))).chain([
        (XTENSA_FCR, "fcr".to_owned()),
        (XTENSA_FSR, "fsr".to_owned()),
    ]);
    for (place, name) in fpu_places {
        assert_eq!(xml[place].name, name, "{target_xml}");
        assert_eq!(
            registers[place].source,
            GdbRegisterSource::Single {
                name: name_in(fpu, &name)
            },
            "{name}"
        );
        assert_eq!(
            without[place].source,
            GdbRegisterSource::Unavailable,
            "{name}"
        );
    }
}

const MAP_HEAD: &str = r#"<?xml version="1.0"?>
<!DOCTYPE memory-map PUBLIC "+//IDN gnu.org//DTD GDB Memory Map V1.0//EN" "http://sourceware.org/gdb/gdb-memory-map.dtd">
<memory-map>
"#;
const FULL_RAM_32: &str = r#"<memory type="ram" start="0x0" length="0xffffffff"/>
</memory-map>"#;
const FULL_RAM_64: &str = r#"<memory type="ram" start="0x0" length="0xffffffffffffffff"/>
</memory-map>"#;
// STM32F072RB map, option-byte line is the NVM region probe-rs makes
// for a flash algorithm outside the map; then one ram line per address
// range no line covers, up to 0xffffffff
const F072RB_MAP: &str = r#"<memory type="ram" start="0x20000000" length="0x4000"/>\n<memory type="flash" start="0x8000000" length="0x20000"><property name="blocksize">0x800</property></memory>\n<memory type="flash" start="0x1ffff800" length="0x10"><property name="blocksize">0x10</property></memory>\n<memory type="ram" start="0x0" length="0x8000000"/>\n<memory type="ram" start="0x8020000" length="0x17fdf800"/>\n<memory type="ram" start="0x1ffff810" length="0x7f0"/>\n<memory type="ram" start="0x20004000" length="0xdfffbfff"/>\n</memory-map>"#;
const F072RB_OPTION_BYTES: u64 = 0x1fff_f800;

fn builtin(name: &str) -> Target {
    Registry::from_builtin_families()
        .get_target_by_name(name)
        .unwrap()
}

fn cortex_m_map(target: &Target) -> String {
    gdb_memory_map(target, CoreType::Armv6m, InstructionSet::Thumb2)
}

// Flash lines as (start, length, blocksize) text
fn flash_lines(map: &str) -> Vec<(&str, &str, &str)> {
    map.split(r#"<memory type="flash""#)
        .skip(1)
        .map(|line| {
            let field = |key: &str| {
                let rest = &line[line.find(key).unwrap() + key.len()..];
                &rest[..rest.find(['"', '<']).unwrap()]
            };
            (
                field(r#"start=""#),
                field(r#"length=""#),
                field(r#""blocksize">"#),
            )
        })
        .collect()
}

#[test]
fn a_target_with_no_regions_and_no_flash_is_all_ram_at_its_core_width() {
    let mut empty = builtin("STM32F072RB");
    empty.memory_map.clear();
    empty.flash_algorithms.clear();
    for (core_type, isa, full) in [
        (CoreType::Armv6m, InstructionSet::Thumb2, FULL_RAM_32),
        (CoreType::Riscv, RV32, FULL_RAM_32),
        (CoreType::Riscv64, RV64, FULL_RAM_64),
    ] {
        assert_eq!(
            gdb_memory_map(&empty, core_type, isa),
            format!("{MAP_HEAD}{full}"),
            "{core_type:?}"
        );
    }
}

#[test]
fn an_application_core_is_all_ram_at_its_width() {
    let target = builtin("STM32F072RB");
    for (core_type, isa, full) in [
        (CoreType::Armv7a, InstructionSet::A32, FULL_RAM_32),
        (CoreType::Armv8a, InstructionSet::A32, FULL_RAM_32),
        (CoreType::Armv8a, InstructionSet::A64, FULL_RAM_64),
    ] {
        assert_eq!(
            gdb_memory_map(&target, core_type, isa),
            format!("{MAP_HEAD}{full}"),
            "{core_type:?} {isa:?}"
        );
    }
}

#[test]
fn a_cortex_m_target_with_ram_and_flash_keeps_its_map() {
    assert_eq!(
        cortex_m_map(&builtin("STM32F072RB")),
        format!("{MAP_HEAD}{F072RB_MAP}")
    );
}

#[test]
fn flash_sectors_are_clipped_to_each_nvm_region_they_cross() {
    assert_eq!(
        flash_lines(&cortex_m_map(&builtin("SF32LB52"))),
        [("0x12000000", "0xe000000", "0x10000")]
    );
    assert_eq!(
        flash_lines(&cortex_m_map(&builtin("nRF52840_xxAA"))),
        [
            ("0x0", "0x100000", "0x1000"),
            ("0x10001000", "0x1000", "0x1000")
        ]
    );
}

#[test]
fn an_algorithm_outside_every_nvm_region_gives_no_flash_line() {
    let mut target = builtin("STM32F072RB");
    target
        .memory_map
        .retain(|region| region.address_range().start != F072RB_OPTION_BYTES);
    assert_eq!(
        flash_lines(&cortex_m_map(&target)),
        [("0x8000000", "0x20000", "0x800")]
    );
}

#[test]
fn nvm_with_no_flash_sector_is_shown_as_rom() {
    let mut target = builtin("STM32F072RB");
    target
        .memory_map
        .retain(|region| region.address_range().start != F072RB_OPTION_BYTES);
    target
        .flash_algorithms
        .retain(|algorithm| algorithm.flash_properties.address_range.start == F072RB_OPTION_BYTES);
    assert_eq!(target.flash_algorithms.len(), 1);
    let map = cortex_m_map(&target);
    assert!(flash_lines(&map).is_empty(), "{map}");
    assert!(
        map.contains(r#"<memory type="rom" start="0x8000000" length="0x20000"/>"#),
        "{map}"
    );
}

// Golden bytes of every probe-rs register set and builtin target map

const GOLDEN: &str = include_str!("gdb_description_golden.txt");
const WRITE_GOLDEN: &str = "OPI_WRITE_GDB_GOLDEN";

const RV64F: InstructionSet = InstructionSet::Riscv {
    xlen: Xlen::X64,
    c: true,
    f: true,
    e: false,
};

fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(bytes))
}

// Each register set with the core types and ISAs it is described for
fn register_cases() -> Vec<(
    &'static str,
    &'static CoreRegisters,
    CoreType,
    InstructionSet,
)> {
    use probe_rs::architecture::arm::core::registers::{aarch32, aarch64, armv8m};
    let cortex_m = [CoreType::Armv6m, CoreType::Armv7m, CoreType::Armv7em];
    let aarch32_cores = [
        (CoreType::Armv7a, InstructionSet::A32),
        (CoreType::Armv7r, InstructionSet::A32),
        (CoreType::Armv8a, InstructionSet::A32),
        (CoreType::Armv8a, InstructionSet::Thumb2),
    ];
    let aarch64_cores = [
        (CoreType::Armv8a, InstructionSet::A64),
        (CoreType::Armv8a, InstructionSet::Thumb2),
    ];
    let mut cases = Vec::new();
    for (name, set) in [
        ("CORTEX_M_CORE_REGISTERS", &*CORTEX_M_CORE_REGISTERS),
        (
            "CORTEX_M_WITH_FP_CORE_REGISTERS",
            &*CORTEX_M_WITH_FP_CORE_REGISTERS,
        ),
    ] {
        cases.extend(cortex_m.map(|core| (name, set, core, InstructionSet::Thumb2)));
    }
    for (name, set) in [
        ("V8M_BASE_SEC_REGISTERS", &*armv8m::V8M_BASE_SEC_REGISTERS),
        (
            "V8M_BASE_SEC_FP_REGISTERS",
            &*armv8m::V8M_BASE_SEC_FP_REGISTERS,
        ),
        ("V8M_MAIN_REGISTERS", &*armv8m::V8M_MAIN_REGISTERS),
        ("V8M_MAIN_FP_REGISTERS", &*armv8m::V8M_MAIN_FP_REGISTERS),
        ("V8M_MAIN_SEC_REGISTERS", &*armv8m::V8M_MAIN_SEC_REGISTERS),
        (
            "V8M_MAIN_SEC_FP_REGISTERS",
            &*armv8m::V8M_MAIN_SEC_FP_REGISTERS,
        ),
    ] {
        cases.push((name, set, CoreType::Armv8m, InstructionSet::Thumb2));
    }
    for (name, set) in [
        ("AARCH32_CORE_REGISTERS", &*aarch32::AARCH32_CORE_REGISTERS),
        (
            "AARCH32_WITH_FP_16_CORE_REGISTERS",
            &*aarch32::AARCH32_WITH_FP_16_CORE_REGISTERS,
        ),
        (
            "AARCH32_WITH_FP_32_CORE_REGISTERS",
            &*aarch32::AARCH32_WITH_FP_32_CORE_REGISTERS,
        ),
    ] {
        cases.extend(aarch32_cores.map(|(core, isa)| (name, set, core, isa)));
    }
    let aarch64 = &*aarch64::AARCH64_CORE_REGISTERS;
    cases.extend(aarch64_cores.map(|(core, isa)| ("AARCH64_CORE_REGISTERS", aarch64, core, isa)));
    cases.extend([
        (
            "RISCV_RV32E_CORE_REGISTERS",
            &*RISCV_RV32E_CORE_REGISTERS,
            CoreType::Riscv,
            RV32,
        ),
        (
            "RISCV_CORE_REGISTERS",
            &*RISCV_CORE_REGISTERS,
            CoreType::Riscv,
            RV32,
        ),
        (
            "RISCV_WITH_FP_CORE_REGISTERS",
            &*RISCV_WITH_FP_CORE_REGISTERS,
            CoreType::Riscv,
            RV32F,
        ),
        (
            "RISCV64_CORE_REGISTERS",
            &*RISCV64_CORE_REGISTERS,
            CoreType::Riscv64,
            RV64,
        ),
        (
            "RISCV64_WITH_FP_CORE_REGISTERS",
            &*probe_rs::architecture::riscv::registers64::RISCV64_WITH_FP_CORE_REGISTERS,
            CoreType::Riscv64,
            RV64F,
        ),
        (
            "XTENSA_CORE_REGISTERS",
            &*XTENSA_CORE_REGISTERS,
            CoreType::Xtensa,
            InstructionSet::Xtensa,
        ),
        (
            "XTENSA_WITH_FP_CORE_REGISTERS",
            &*XTENSA_WITH_FP_CORE_REGISTERS,
            CoreType::Xtensa,
            InstructionSet::Xtensa,
        ),
    ]);
    cases
}

// Target XML and register hashes of each register set case
fn described_lines() -> Vec<String> {
    register_cases()
        .into_iter()
        .map(|(name, set, core_type, isa)| {
            let (target_xml, registers) = described_as(set, core_type, isa);
            let registers = serde_json::to_string(&registers).unwrap();
            format!(
                "describe {name} {core_type:?} {isa:?} xml {} registers {}",
                sha256(target_xml.as_bytes()),
                sha256(registers.as_bytes())
            )
        })
        .collect()
}

// Each ISA a core type is described with
fn isas_of(core_type: CoreType) -> Vec<InstructionSet> {
    match core_type {
        CoreType::Armv6m | CoreType::Armv7m | CoreType::Armv7em | CoreType::Armv8m => {
            vec![InstructionSet::Thumb2]
        }
        CoreType::Armv7a | CoreType::Armv7r => vec![InstructionSet::A32],
        CoreType::Armv8a => vec![InstructionSet::A32, InstructionSet::A64],
        CoreType::Riscv => vec![RV32],
        CoreType::Riscv64 => vec![RV64],
        CoreType::Xtensa => vec![InstructionSet::Xtensa],
    }
}

// Memory map hash of each target and core type
fn map_lines() -> Vec<String> {
    let registry = Registry::from_builtin_families();
    let mut targets: Vec<(String, Target)> = registry
        .families()
        .iter()
        .flat_map(|family| &family.variants)
        .map(|chip| {
            (
                chip.name.clone(),
                registry.get_target_by_name(&chip.name).unwrap(),
            )
        })
        .collect();
    let mut empty = builtin("STM32F072RB");
    empty.memory_map.clear();
    empty.flash_algorithms.clear();
    targets.push(("edited:empty".to_owned(), empty));
    let mut no_option_bytes = builtin("STM32F072RB");
    no_option_bytes
        .memory_map
        .retain(|region| region.address_range().start != F072RB_OPTION_BYTES);
    let mut rom = no_option_bytes.clone();
    targets.push(("edited:no-option-bytes".to_owned(), no_option_bytes));
    rom.flash_algorithms
        .retain(|algorithm| algorithm.flash_properties.address_range.start == F072RB_OPTION_BYTES);
    targets.push(("edited:rom".to_owned(), rom));
    let mut lines = Vec::new();
    for (name, target) in &targets {
        let mut core_types: Vec<CoreType> =
            target.cores.iter().map(|core| core.core_type).collect();
        if name.starts_with("edited:") {
            core_types = vec![
                CoreType::Armv6m,
                CoreType::Armv7a,
                CoreType::Armv8a,
                CoreType::Riscv,
                CoreType::Riscv64,
            ];
        }
        let mut seen: Vec<CoreType> = Vec::new();
        core_types.retain(|core| {
            let new = !seen.contains(core);
            seen.push(*core);
            new
        });
        for core_type in core_types {
            for isa in isas_of(core_type) {
                let map = gdb_memory_map(target, core_type, isa);
                lines.push(format!(
                    "map {name} {core_type:?} {isa:?} {}",
                    sha256(map.as_bytes())
                ));
            }
        }
    }
    lines
}

#[test]
fn every_register_set_and_builtin_target_keeps_its_golden_bytes() {
    let mut lines = described_lines();
    lines.extend(map_lines());
    // Set to rewrite golden after a deliberate probe-rs data change
    if std::env::var_os(WRITE_GOLDEN).is_some() {
        let text = lines.join("\n") + "\n";
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/gdb_description_golden.txt"
        );
        std::fs::write(path, text).unwrap();
        panic!("golden written, rerun without the variable");
    }
    let golden: std::collections::BTreeSet<&str> = GOLDEN.lines().collect();
    let made: std::collections::BTreeSet<&str> = lines.iter().map(String::as_str).collect();
    let changed: Vec<&&str> = made.symmetric_difference(&golden).take(20).collect();
    assert!(changed.is_empty(), "{changed:#?}");
    assert_eq!(lines.len(), golden.len());
}
