use super::*;
use crate::test_elf::TestElf;
use object::Object as _;
use object::elf::{
    ELFCLASS64, ELFDATA2LSB, EV_CURRENT, SHN_ABS, SHN_UNDEF, STB_GLOBAL, STB_LOCAL, STT_NOTYPE,
};

/// Section index of the builder text section
const TEXT: u16 = 1;
/// Thumb function start (bit 0 cleared)
const F: u32 = 0x0800_012c;
/// Thumb function size
const F_SIZE: u32 = 424;
/// Object address
const TICK: u32 = 0x2000_0158;

/// ELF64 file header size
const ELF64_HEADER: usize = 64;

fn info(bind: u8, st_type: u8) -> u8 {
    (bind << 4) | st_type
}

fn function(elf: TestElf, name: &str, value: u32, size: u32) -> TestElf {
    elf.symbol(name, value, size, info(STB_GLOBAL, STT_FUNC), TEXT)
}

fn object(elf: TestElf, name: &str, value: u32, size: u32) -> TestElf {
    elf.symbol(name, value, size, info(STB_GLOBAL, STT_OBJECT), TEXT)
}

/// Thumb function and object at the bench addresses
fn bench() -> TestElf {
    let elf = function(TestElf::new(), "f", F | 1, F_SIZE);
    object(elf, "tick_count", TICK, 4)
}

/// ELF64 little endian header with no sections
fn elf64_header() -> Vec<u8> {
    let mut header = vec![0; ELF64_HEADER];
    let ident = [0x7f, b'E', b'L', b'F', ELFCLASS64, ELFDATA2LSB, EV_CURRENT];
    header[..ident.len()].copy_from_slice(&ident);
    header
}

fn parsed(elf: &TestElf) -> Symbols {
    Symbols::parse(&elf.bytes()).unwrap()
}

fn names(symbols: &[&Symbol]) -> Vec<String> {
    symbols.iter().map(|symbol| symbol.name.clone()).collect()
}

fn held(symbols: &Symbols, address: u32) -> Vec<(String, u64)> {
    symbols
        .at(address.into())
        .into_iter()
        .map(|(symbol, offset)| (symbol.name.clone(), offset))
        .collect()
}

#[test]
fn a_thumb_function_is_found_by_name_at_its_even_address() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bench.elf");
    std::fs::write(&path, bench().bytes()).unwrap();
    let symbols = Symbols::read(&path).unwrap();
    let found = symbols.by_name("f");
    let expected = Symbol {
        name: "f".to_owned(),
        address: F.into(),
        size: F_SIZE.into(),
        kind: Kind::Function,
    };
    assert_eq!(found, [&expected]);
}

#[test]
fn an_object_is_found_by_name_and_an_unknown_name_is_empty() {
    let symbols = parsed(&bench());
    let found = symbols.by_name("tick_count");
    let expected = Symbol {
        name: "tick_count".to_owned(),
        address: TICK.into(),
        size: 4,
        kind: Kind::Object,
    };
    assert_eq!(found, [&expected]);
    assert!(symbols.by_name("nope").is_empty());
    assert!(symbols.by_name("tick").is_empty());
}

#[test]
fn only_arm_functions_lose_bit_zero() {
    let elf = object(bench(), "odd", TICK | 1, 1);
    let elf = elf.symbol("label", F | 1, 2, info(STB_GLOBAL, STT_NOTYPE), TEXT);
    let symbols = parsed(&elf);
    assert_eq!(symbols.by_name("odd")[0].address, u64::from(TICK | 1));
    assert_eq!(symbols.by_name("label")[0].address, u64::from(F | 1));
    assert_eq!(symbols.by_name("label")[0].kind, Kind::Other);
}

#[test]
fn an_address_gives_its_symbol_and_offset_up_to_the_last_byte() {
    let symbols = parsed(&bench());
    assert_eq!(held(&symbols, F), [("f".to_owned(), 0)]);
    assert_eq!(held(&symbols, F + F_SIZE - 1), [("f".to_owned(), 423)]);
    assert!(held(&symbols, F + F_SIZE).is_empty());
    assert!(held(&symbols, F - 1).is_empty());
}

#[test]
fn a_size_zero_symbol_never_holds_an_address() {
    let elf = function(bench(), "__aeabi_uidiv", F, 0);
    let symbols = parsed(&elf);
    assert_eq!(names(&symbols.by_name("__aeabi_uidiv")), ["__aeabi_uidiv"]);
    assert_eq!(held(&symbols, F), [("f".to_owned(), 0)]);
}

#[test]
fn aliases_of_one_range_are_all_returned() {
    let alias = F + F_SIZE;
    let elf = function(bench(), "__aeabi_ldiv0", alias | 1, 2);
    let elf = function(elf, "__aeabi_idiv0", alias | 1, 2);
    let symbols = parsed(&elf);
    let expected = [
        ("__aeabi_idiv0".to_owned(), 1),
        ("__aeabi_ldiv0".to_owned(), 1),
    ];
    assert_eq!(held(&symbols, alias + 1), expected);
}

#[test]
fn mapping_section_file_and_undefined_entries_are_skipped() {
    let local = |st_type| info(STB_LOCAL, st_type);
    let elf = bench()
        .symbol("$t", F, 0, local(STT_NOTYPE), TEXT)
        .symbol("$d.1", F + 4, 8, local(STT_NOTYPE), TEXT)
        .symbol("", F, F_SIZE, local(STT_SECTION), TEXT)
        .symbol("main.c", 0, 0, local(STT_FILE), SHN_ABS)
        .symbol("memcpy", 0, 0, info(STB_GLOBAL, STT_FUNC), SHN_UNDEF);
    let symbols = parsed(&elf);
    for name in ["$t", "$d.1", "", "main.c", "memcpy"] {
        assert!(symbols.by_name(name).is_empty(), "{name}");
    }
    assert_eq!(held(&symbols, F + 4), [("f".to_owned(), 4)]);
}

#[test]
fn a_text_file_is_not_an_elf() {
    let error = Symbols::parse(b"tick_count is not an ELF file\n").unwrap_err();
    assert!(matches!(error, Error::NotElf(_)), "{error:?}");
}

#[test]
fn an_elf_without_a_symbol_table_is_named() {
    let error = Symbols::parse(&bench().without_symtab().bytes()).unwrap_err();
    assert!(matches!(error, Error::NoSymbolTable), "{error:?}");
}

#[test]
fn an_elf64_file_is_read_as_elf() {
    let error = Symbols::parse(&elf64_header()).unwrap_err();
    assert!(matches!(error, Error::NoSymbolTable), "{error:?}");
}

#[test]
fn a_missing_path_is_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing.elf");
    let error = Symbols::read(&path).unwrap_err();
    assert!(
        matches!(&error, Error::Unreadable { path: named, .. } if *named == path),
        "{error:?}"
    );
}

#[test]
fn each_error_has_its_script_name() {
    let unreadable = Error::Unreadable {
        path: PathBuf::from("missing.elf"),
        source: std::io::ErrorKind::NotFound.into(),
    };
    assert_eq!(unreadable.name(), "unreadable_file");
    assert_eq!(Error::NotElf(None).name(), "not_elf");
    assert_eq!(Error::NoSymbolTable.name(), "no_symbol_table");
}

#[test]
fn each_kind_has_its_output_name() {
    assert_eq!(Kind::Function.as_str(), "function");
    assert_eq!(Kind::Object.as_str(), "object");
    assert_eq!(Kind::Other.as_str(), "other");
}

#[test]
fn the_builder_output_parses_with_object() {
    let bytes = bench().bytes();
    let file = object::read::elf::ElfFile32::<Endianness>::parse(&*bytes).unwrap();
    let sections: Vec<_> = file
        .sections()
        .map(|section| object::ObjectSection::name(&section).unwrap().to_owned())
        .collect();
    assert_eq!(sections, [".text", ".symtab", ".strtab", ".shstrtab"]);
    assert_eq!(file.elf_symbol_table().len(), 3);
    let stripped = TestElf::new().without_symtab().bytes();
    let file = object::read::elf::ElfFile32::<Endianness>::parse(&*stripped).unwrap();
    assert_eq!(file.sections().count(), 2);
}

#[test]
fn only_exact_mapping_names_are_skipped() {
    let local = info(STB_LOCAL, STT_NOTYPE);
    let mut elf = bench();
    let mapping = ["$a", "$t", "$d", "$a.0", "$t.x", "$d.realdata"];
    let kept = ["$table", "$data", "$a1", "$", "a$t", "$T"];
    for name in mapping.into_iter().chain(kept) {
        elf = elf.symbol(name, TICK + 8, 4, local, TEXT);
    }
    let symbols = parsed(&elf);
    for name in mapping {
        assert!(symbols.by_name(name).is_empty(), "{name}");
    }
    for name in kept {
        assert_eq!(names(&symbols.by_name(name)), [name], "{name}");
    }
    let mut expected: Vec<_> = kept.iter().map(|name| (name.to_string(), 0)).collect();
    expected.sort();
    assert_eq!(held(&symbols, TICK + 8), expected);
}

#[test]
fn an_elf_cut_short_is_not_an_elf() {
    let bytes = bench().bytes();
    for len in [20, 52] {
        let error = Symbols::parse(&bytes[..len]).unwrap_err();
        assert!(matches!(error, Error::NotElf(_)), "{len} {error:?}");
    }
}
