use std::path::{Path, PathBuf};

use object::Object;
#[cfg(target_os = "linux")]
use object::ObjectSymbol;
use opi_crash::{CrashRecord, Cut, Frame, Module};

#[cfg(windows)]
use crate::resolve::pdb_name_flags;
#[cfg(target_os = "linux")]
use crate::resolve::{LINE_SECTION, hex};
use crate::resolve::{Unresolved, compile_folder, open_module, resolve, shown_path};

// Hand PDB page size and the GUID the tests share
const PDB_PAGE: usize = 4096;
const GUID: [u8; 16] = [
    0xe4, 0x70, 0xc6, 0x6d, 0x8d, 0x39, 0xa3, 0xe8, 0x4c, 0x4c, 0x44, 0x20, 0x50, 0x44, 0x42, 0x2e,
];
const GUID_TEXT: &str = "6dc670e4-398d-e8a3-4c4c-44205044422e";
// A debug id no test PDB has
const OTHER_DEBUG_ID: &str = "00000000-0000-0000-0000-000000000000-1";
// Reason of a hand PDB that passed the id check, it has no IPI stream
const PAST_THE_ID: &str =
    "symbol file unreadable: The requested stream (4) is not stored in this file";

// Function entry and line!() on one line
#[inline(never)]
#[rustfmt::skip]
fn known_frame() -> u32 { line!() }

fn module(build_id: Option<&str>, debug_id: Option<&str>, debug_file: Option<&str>) -> Module {
    Module {
        name: String::new(),
        build_id: build_id.map(str::to_owned),
        debug_id: debug_id.map(str::to_owned),
        debug_file: debug_file.map(str::to_owned),
    }
}

// MSF 7.00 file with header, page list, directory, PDB info and DBI
fn pdb_file(guid: &[u8; 16], info_age: u32, dbi_age: u32) -> Vec<u8> {
    const MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\x00\x00\x00";
    const PAGES: u32 = 5;
    const PDB_INFO_VERSION: u32 = 20_000_404;
    const DBI_VERSION: u32 = 19_990_903;
    let page = u32::try_from(PDB_PAGE).unwrap();
    let mut file = vec![0_u8; PDB_PAGE * PAGES as usize];
    let mut put = |at: usize, words: &[u32]| {
        for (index, word) in words.iter().enumerate() {
            file[at + 4 * index..at + 4 * index + 4].copy_from_slice(&word.to_le_bytes());
        }
    };
    // Page size, free map page, pages, directory bytes, reserved, list page
    put(32, &[page, 1, PAGES, 28, 0, 1]);
    put(PDB_PAGE, &[2]);
    // Four streams of sizes 0, 32, 0, 64, then pages of streams 1 and 3
    put(2 * PDB_PAGE, &[4, 0, 32, 0, 64, 3, 4]);
    put(3 * PDB_PAGE, &[PDB_INFO_VERSION, 0, info_age]);
    // DBI header with new-format signature, version and age
    put(4 * PDB_PAGE, &[u32::MAX, DBI_VERSION, dbi_age]);
    file[..MAGIC.len()].copy_from_slice(MAGIC);
    file[3 * PDB_PAGE + 12..3 * PDB_PAGE + 28].copy_from_slice(guid);
    file
}

// Folder holding one hand PDB of the shared GUID
fn pdb_dir(file: &str, info_age: u32, dbi_age: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(file), pdb_file(&GUID, info_age, dbi_age)).unwrap();
    dir
}

fn record(frames: Vec<Frame>, modules: Vec<Module>) -> CrashRecord {
    CrashRecord {
        format: 1,
        program: "opi-crash-resolve".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        time: String::new(),
        pid: 0,
        thread: "main".to_owned(),
        message: String::new(),
        site: None,
        frames,
        modules,
        cut: Cut {
            message_bytes: 0,
            frames: 0,
        },
    }
}

// Test executable as module: folder, name, build id, known_frame offset
#[cfg(target_os = "linux")]
struct TestExe {
    dir: PathBuf,
    name: String,
    id: String,
    known_frame: usize,
    known_frame_end: usize,
}

#[cfg(target_os = "linux")]
fn test_exe() -> TestExe {
    let path = std::env::current_exe().unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let file = object::File::parse(&*bytes).unwrap();
    let symbol = file
        .symbols()
        .find(|symbol| symbol.name().is_ok_and(|name| name.contains("known_frame")))
        .unwrap();
    TestExe {
        dir: path.parent().unwrap().to_owned(),
        name: path.file_name().unwrap().to_string_lossy().into_owned(),
        id: hex(file
            .build_id()
            .unwrap()
            .expect("test binary has no GNU build id; the linker wrote none")),
        known_frame: usize::try_from(symbol.address()).unwrap(),
        known_frame_end: usize::try_from(symbol.address() + symbol.size()).unwrap(),
    }
}

#[cfg(any(target_os = "linux", windows))]
fn resolve_frames(dir: &Path, name: &str, offsets: &[usize], module: Module) -> Vec<String> {
    let frames = offsets
        .iter()
        .map(|offset| Frame {
            module: name.to_owned(),
            offset: Some(*offset),
        })
        .collect();
    let modules = vec![Module {
        name: name.to_owned(),
        ..module
    }];
    resolve(&record(frames, modules), dir)
}

#[cfg(target_os = "linux")]
fn resolve_in_exe(exe: &TestExe, offsets: &[usize], build_id: Option<&str>) -> Vec<String> {
    resolve_frames(&exe.dir, &exe.name, offsets, module(build_id, None, None))
}

#[cfg(target_os = "linux")]
fn one_frame(exe: &TestExe, build_id: Option<&str>) -> Vec<String> {
    resolve_in_exe(exe, &[exe.known_frame], build_id)
}

fn reason<T>(result: Result<T, Unresolved>) -> String {
    match result {
        Ok(_) => panic!("resolved, expected an unresolved reason"),
        Err(reason) => reason.to_string(),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_matching_build_id_resolves_a_known_function_to_its_file_and_line() {
    let exe = test_exe();
    let lines = one_frame(&exe, Some(&exe.id));
    let expected = format!(
        "#0 {}+{:#x} opi_crash_resolve::tests::known_frame at crates/opi-crash-resolve/src/tests.rs:{}",
        exe.name,
        exe.known_frame,
        known_frame()
    );
    assert_eq!(lines, [expected]);
}

#[cfg(target_os = "linux")]
#[test]
fn a_later_frame_is_looked_up_one_byte_before_its_return_address() {
    let exe = test_exe();
    let lines = resolve_in_exe(&exe, &[exe.known_frame, exe.known_frame_end], Some(&exe.id));
    let expected = format!(
        "#1 {}+{:#x} opi_crash_resolve::tests::known_frame at crates/opi-crash-resolve/src/tests.rs:{}",
        exe.name,
        exe.known_frame_end,
        known_frame()
    );
    assert_eq!(lines[1], expected);
}

#[cfg(target_os = "linux")]
#[test]
fn a_different_build_id_is_unresolved_with_its_reason() {
    let exe = test_exe();
    let lines = one_frame(&exe, Some("00"));
    assert_eq!(
        lines,
        [format!(
            "#0 {}+{:#x} unresolved: build id does not match",
            exe.name, exe.known_frame
        )]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_record_module_without_a_build_id_is_unresolved_with_its_reason() {
    let exe = test_exe();
    let lines = one_frame(&exe, None);
    assert_eq!(
        lines,
        [format!(
            "#0 {}+{:#x} unresolved: record has no build id",
            exe.name, exe.known_frame
        )]
    );
}

#[test]
fn a_symbol_file_without_a_build_id_is_unresolved_with_its_reason() {
    let dir = tempfile::tempdir().unwrap();
    // ELF64 little-endian x86-64 executable header, no sections
    let mut header = [0_u8; 64];
    header[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    header[16..20].copy_from_slice(&[2, 0, 0x3e, 0]);
    header[20] = 1;
    header[52] = 64;
    std::fs::write(dir.path().join("bare"), header).unwrap();
    let result = open_module(dir.path(), "bare", Some(&module(Some("00"), None, None)));
    assert_eq!(reason(result), "symbol file has no build id");
}

#[cfg(target_os = "linux")]
#[test]
fn a_symbol_file_without_line_tables_is_unresolved_with_its_reason() {
    let exe = test_exe();
    let mut bytes = std::fs::read(exe.dir.join(&exe.name)).unwrap();
    // Section names sit after the sections, so take the last match
    let name = [LINE_SECTION.as_bytes(), b"\0"].concat();
    let at = bytes
        .windows(name.len())
        .rposition(|window| window == name.as_slice())
        .unwrap();
    bytes[at + 1] = b'x';
    let file = object::File::parse(&*bytes).unwrap();
    assert!(file.section_by_name(LINE_SECTION).is_none());
    assert!(file.build_id().unwrap().is_some());
    // Beside the test binary, too large for a temp folder quota
    let dir = tempfile::tempdir_in(&exe.dir).unwrap();
    std::fs::write(dir.path().join(&exe.name), &bytes).unwrap();
    let result = open_module(
        dir.path(),
        &exe.name,
        Some(&module(Some(&exe.id), None, None)),
    );
    assert_eq!(reason(result), "symbol file has no line tables");
}

#[test]
fn an_unknown_module_is_unresolved_with_its_reason() {
    let dir = std::env::temp_dir();
    let result = open_module(
        &dir,
        "opi-no-such-module",
        Some(&module(Some("00"), None, None)),
    );
    assert_eq!(reason(result), "no symbol file in the folder");
}

#[test]
fn a_frame_in_no_module_is_unresolved_with_its_reason() {
    let frames = vec![Frame {
        module: "?".to_owned(),
        offset: None,
    }];
    let lines = resolve(&record(frames, Vec::new()), Path::new("."));
    assert_eq!(lines, ["#0 ? unresolved: frame in no loaded module"]);
}

#[test]
fn each_path_prints_by_the_first_rule_that_keeps_more_than_its_file_name() {
    let registry = "/h/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/backtrace-0.3.77";
    let rustc = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860";
    let cases = [
        (
            format!("{registry}/src/capture.rs"),
            Some(registry),
            "backtrace-0.3.77/src/capture.rs",
        ),
        (
            "/w/crates/a/src/main.rs".to_owned(),
            Some("/w"),
            "crates/a/src/main.rs",
        ),
        (
            format!("{rustc}/library/core/src/option.rs"),
            Some(rustc),
            "library/core/src/option.rs",
        ),
        ("/home/user/x/y.rs".to_owned(), Some("/w"), "y.rs"),
        ("src/lib.rs".to_owned(), None, "lib.rs"),
    ];
    for (file, comp_dir, shown) in cases {
        assert_eq!(shown_path(&file, comp_dir), shown, "{file}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn no_printed_path_holds_the_home_folder() {
    let exe = test_exe();
    let bytes = std::fs::read(exe.dir.join(&exe.name)).unwrap();
    let file = object::File::parse(&*bytes).unwrap();
    let offsets: Vec<usize> = file
        .symbols()
        .filter(|symbol| symbol.kind() == object::SymbolKind::Text && symbol.address() != 0)
        .map(|symbol| usize::try_from(symbol.address()).unwrap() + 1)
        .collect();
    let lines = resolve_in_exe(&exe, &offsets, Some(&exe.id));
    let home = std::env::var("HOME").unwrap_or_default();
    assert!(!home.is_empty(), "HOME unset or empty");
    assert!(lines.iter().any(|line| line.contains(" at library/")));
    assert!(
        lines
            .iter()
            .any(|line| line.contains(" at crates/opi-crash-resolve/"))
    );
    for marker in [home.as_str(), "/home/", "/Users/", "\\Users\\"] {
        assert!(lines.iter().all(|line| !line.contains(marker)), "{marker}");
    }
}

#[test]
fn a_windows_record_without_a_debug_id_is_unresolved_with_its_reason() {
    let dir = pdb_dir("opi_hub.pdb", 1, 1);
    let result = open_module(
        dir.path(),
        "opi-hub.exe",
        Some(&module(Some("00"), None, None)),
    );
    assert_eq!(reason(result), "record has no debug id");
}

#[test]
fn a_windows_module_whose_pdb_is_not_in_the_folder_is_unresolved_with_its_reason() {
    let dir = tempfile::tempdir().unwrap();
    let id = format!("{GUID_TEXT}-1");
    for name in ["opi-hub.exe", "ntdll.DLL"] {
        let result = open_module(dir.path(), name, Some(&module(None, Some(&id), None)));
        assert_eq!(reason(result), "no symbol file in the folder", "{name}");
    }
}

// Only the PDB path says this, so dll in any letter case takes it
#[test]
fn a_dll_in_any_letter_case_takes_the_pdb_path() {
    let dir = pdb_dir("ntdll.pdb", 1, 1);
    for name in ["ntdll.DLL", "ntdll.dll"] {
        let result = open_module(dir.path(), name, Some(&module(None, None, None)));
        assert_eq!(reason(result), "record has no debug id", "{name}");
    }
}

#[test]
fn a_pdb_is_found_by_its_debug_file_else_by_its_crate_name() {
    let id = format!("{GUID_TEXT}-1");
    let by_crate = pdb_dir("opi_hub.pdb", 1, 1);
    let result = open_module(
        by_crate.path(),
        "opi-hub.exe",
        Some(&module(None, Some(&id), None)),
    );
    assert_eq!(reason(result), PAST_THE_ID);
    let by_file = pdb_dir("named.pdb", 1, 1);
    // A crate-name pdb with another GUID must not be taken first
    let other_guid = [0xff; 16];
    std::fs::write(
        by_file.path().join("opi_hub.pdb"),
        pdb_file(&other_guid, 1, 1),
    )
    .unwrap();
    let named = module(None, Some(&id), Some(r"C:\x\named.pdb"));
    let result = open_module(by_file.path(), "opi-hub.exe", Some(&named));
    assert_eq!(reason(result), PAST_THE_ID);
}

#[test]
fn a_pdb_with_a_different_debug_id_is_unresolved_with_its_reason() {
    let dir = pdb_dir("opi_hub.pdb", 1, 1);
    let other = OTHER_DEBUG_ID;
    let result = open_module(
        dir.path(),
        "opi-hub.exe",
        Some(&module(None, Some(other), None)),
    );
    assert_eq!(reason(result), "debug id does not match");
}

#[test]
fn the_debug_id_compare_ignores_letter_case_and_takes_the_dbi_age() {
    let dir = pdb_dir("opi_hub.pdb", 3, 1);
    let upper = format!("{}-1", GUID_TEXT.to_uppercase());
    let result = open_module(
        dir.path(),
        "opi-hub.exe",
        Some(&module(None, Some(&upper), None)),
    );
    assert_eq!(reason(result), PAST_THE_ID);
    let info_age = format!("{GUID_TEXT}-3");
    let result = open_module(
        dir.path(),
        "opi-hub.exe",
        Some(&module(None, Some(&info_age), None)),
    );
    assert_eq!(reason(result), "debug id does not match");
}

#[test]
fn windows_paths_print_with_no_user_folder_and_no_whole_windows_path() {
    let registry = r"C:\Users\u\.cargo\registry\src\index.crates.io-x\backtrace-0.3.77";
    let cases = [
        (
            r"C:\Users\u\dev\opi-hub\crates\a\src\main.rs".to_owned(),
            Some(r"C:\Users\u\dev\opi-hub"),
            "crates/a/src/main.rs",
        ),
        (
            format!(r"{registry}\src\capture.rs"),
            Some(r"C:\Users\u\dev\opi-hub"),
            "backtrace-0.3.77/src/capture.rs",
        ),
        (
            r"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library\core\src\option.rs"
                .to_owned(),
            None,
            "library/core/src/option.rs",
        ),
        (r"C:\Users\u\x\y.rs".to_owned(), Some(r"C:\w"), "y.rs"),
    ];
    for (file, comp_dir, shown) in cases {
        assert_eq!(shown_path(&file, comp_dir), shown, "{file}");
    }
}

#[test]
fn the_longest_compile_folder_holding_the_file_is_its_folder() {
    let folders = [
        r"C:\w".to_owned(),
        "C:/w/crates/a".to_owned(),
        r"C:\other".to_owned(),
        r"C:\w\crates\ab".to_owned(),
    ];
    let file = r"C:\w\crates\a\src\lib.rs";
    assert_eq!(compile_folder(file, &folders), Some("C:/w/crates/a"));
    assert_eq!(compile_folder(r"C:\w\x.rs", &folders), Some(r"C:\w"));
    assert_eq!(compile_folder(r"D:\y.rs", &folders), None);
}

#[test]
fn a_pdb_with_no_dbi_age_is_unresolved_with_its_reason() {
    let dir = pdb_dir("opi_hub.pdb", 1, 0);
    let id = format!("{GUID_TEXT}-1");
    let result = open_module(
        dir.path(),
        "opi-hub.exe",
        Some(&module(None, Some(&id), None)),
    );
    assert_eq!(reason(result), "symbol file has no debug id");
}

// Test executable and its own PDB, with folder, name and both ids
#[cfg(windows)]
struct TestPdb {
    dir: PathBuf,
    name: String,
    debug_id: String,
    debug_file: String,
}

#[cfg(windows)]
fn test_pdb() -> TestPdb {
    let path = std::env::current_exe().unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let file = object::File::parse(&*bytes).unwrap();
    let view = file
        .pdb_info()
        .unwrap()
        .expect("test exe has no CodeView record");
    let pdb_path = String::from_utf8_lossy(view.path()).into_owned();
    TestPdb {
        dir: path.parent().unwrap().to_owned(),
        name: path.file_name().unwrap().to_string_lossy().into_owned(),
        debug_id: opi_crash::pdb_debug_id(&view.guid(), view.age()),
        debug_file: opi_crash::pdb_file_name(&pdb_path).unwrap(),
    }
}

// Start addresses of the PDB's functions, by name
#[cfg(windows)]
fn pdb_functions(exe: &TestPdb) -> Vec<(u32, String)> {
    let file = std::fs::File::open(exe.dir.join(&exe.debug_file)).unwrap();
    let pdb = pdb_addr2line::pdb::PDB::open(file).unwrap();
    let data = pdb_addr2line::ContextPdbData::try_from_pdb(pdb).unwrap();
    let context = data
        .make_context_with_formatter_flags(pdb_name_flags())
        .unwrap();
    context
        .functions()
        .map(|function| (function.start_rva, function.name.unwrap_or_default()))
        .collect()
}

#[cfg(windows)]
fn resolve_in_pdb(exe: &TestPdb, offsets: &[usize], debug_id: &str) -> Vec<String> {
    let module = module(None, Some(debug_id), Some(&exe.debug_file));
    resolve_frames(&exe.dir, &exe.name, offsets, module)
}

#[cfg(windows)]
#[test]
fn a_matching_debug_id_resolves_a_known_function_to_its_file_and_line_from_the_pdb() {
    let exe = test_pdb();
    let start = pdb_functions(&exe)
        .into_iter()
        .find(|(_, name)| name.ends_with("::known_frame"))
        .map(|(start, _)| usize::try_from(start).unwrap())
        .unwrap();
    let lines = resolve_in_pdb(&exe, &[start], &exe.debug_id);
    let expected = format!(
        "#0 {}+{start:#x} opi_crash_resolve::tests::known_frame at crates/opi-crash-resolve/src/tests.rs:{}",
        exe.name,
        known_frame()
    );
    assert_eq!(lines, [expected]);
}

// Function part of a resolved frame line, None for an unresolved line
#[cfg(windows)]
fn printed_function(line: &str) -> Option<&str> {
    let rest = line.splitn(3, ' ').nth(2)?;
    rest.rsplit_once(" at ").map(|(function, _)| function)
}

// Name with each generic argument list left out, nested ones too
#[cfg(windows)]
fn without_generics(name: &str) -> String {
    let mut depth = 0_usize;
    let mut kept = String::new();
    for letter in name.chars() {
        match letter {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => kept.push(letter),
            _ => {}
        }
    }
    kept
}

// Offsets so each frame probes the first byte of its function
#[cfg(windows)]
fn probe_offsets(starts: &[u32]) -> Vec<usize> {
    // Later frames are looked up one byte before their offset
    starts
        .iter()
        .enumerate()
        .map(|(index, start)| {
            let start = usize::try_from(*start).unwrap();
            if index == 0 { start } else { start + 1 }
        })
        .collect()
}

// A return type shows as a space, an argument list as a paren
#[cfg(windows)]
#[test]
fn every_function_of_this_crate_prints_from_the_pdb_without_a_return_type_or_argument_list() {
    const CRATE_PATH: &str = "opi_crash_resolve::";
    let exe = test_pdb();
    let starts: Vec<u32> = pdb_functions(&exe)
        .into_iter()
        .filter(|(_, name)| name.contains(CRATE_PATH))
        .map(|(start, _)| start)
        .collect();
    assert_ne!(starts.len(), 0);
    let offsets = probe_offsets(&starts);
    let lines = resolve_in_pdb(&exe, &offsets, &exe.debug_id);
    for line in &lines {
        let function = printed_function(line).unwrap_or("?");
        assert_ne!(function, "?", "{line}");
        assert!(!without_generics(function).contains(' '), "{line}");
        assert!(!function.ends_with(')'), "{line}");
    }
}

#[cfg(windows)]
#[test]
fn a_different_debug_id_with_a_real_pdb_is_unresolved_with_its_reason() {
    let exe = test_pdb();
    let other = OTHER_DEBUG_ID;
    let lines = resolve_in_pdb(&exe, &[0x1000], other);
    assert_eq!(
        lines,
        [format!(
            "#0 {}+0x1000 unresolved: debug id does not match",
            exe.name
        )]
    );
}

#[cfg(windows)]
#[test]
fn no_printed_path_from_the_pdb_holds_the_user_folder() {
    let exe = test_pdb();
    let starts: Vec<u32> = pdb_functions(&exe)
        .into_iter()
        .map(|(start, _)| start)
        .collect();
    let offsets = probe_offsets(&starts);
    let lines = resolve_in_pdb(&exe, &offsets, &exe.debug_id);
    let profile = std::env::var("USERPROFILE").unwrap_or_default();
    assert!(!profile.is_empty(), "USERPROFILE unset or empty");
    assert!(
        lines
            .iter()
            .any(|line| line.contains(" at crates/opi-crash-resolve/"))
    );
    let forward = profile.replace('\\', "/");
    for marker in [profile.as_str(), forward.as_str(), "\\Users\\", "/Users/"] {
        assert!(lines.iter().all(|line| !line.contains(marker)), "{marker}");
    }
}
