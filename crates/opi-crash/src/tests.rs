use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Output};

use super::{
    CrashRecord, Durability, Module, RECORD_MAX_BYTES, RECORDS_KEPT_AT_START, Temporary, UtcTime,
    expected, fit, install, is_record_name, module_entry, pdb_debug_id, pdb_file_name, prepare,
    reduce_site, write_private_atomic,
};
use crate::test_support::{files_under, lines_with, take_write_steps, user_traces};

// Set only in a child, names the crash folder it installs
const CHILD_DIR: &str = "OPI_CRASH_TEST_DIR";
const PROGRAM: &str = "opi-crash-test";
const VERSION: &str = "9.8.7";
const MESSAGE: &str = "opi-crash test panic";
const PANIC_EXIT: i32 = 101;

// Folder of one test under the temp folder (emptied first)
fn scratch(test: &str) -> PathBuf {
    opi_spawn::rerun_scratch(&format!("crash-{test}")).unwrap()
}

// Child with the folder set, or None in the parent
fn child_dir() -> Option<PathBuf> {
    std::env::var_os(CHILD_DIR).map(PathBuf::from)
}

// Start of the line a crash with a record writes to stderr
fn written_prefix() -> String {
    format!("{PROGRAM}: crash record written: ")
}

// Start of the line a crash without a record writes to stderr
fn not_written_prefix() -> String {
    format!("{PROGRAM}: no crash record written: ")
}

fn rerun(test: &str, dir: &Path) -> Child {
    opi_spawn::rerun_test(&format!("tests::{test}"), &[(CHILD_DIR, dir.as_os_str())]).unwrap()
}

fn finish(child: Child) -> Output {
    opi_spawn::wait_rerun(child, opi_spawn::RERUN_BOUND).expect("the child test did not finish")
}

fn records(dir: &Path) -> Vec<PathBuf> {
    files_under(dir)
        .unwrap()
        .into_iter()
        .filter(|path| is_record_name(&path.file_name().unwrap().to_string_lossy()))
        .collect()
}

fn read_record(path: &Path) -> CrashRecord {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn this_executable() -> String {
    std::env::current_exe()
        .unwrap()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

// One panic gives one full record, module frames and the stderr line
#[test]
fn a_panic_writes_one_record_with_every_field() {
    const TEST: &str = "a_panic_writes_one_record_with_every_field";
    if let Some(dir) = child_dir() {
        install(PROGRAM, VERSION, Some(dir));
        panic!("{MESSAGE}");
    }
    let dir = scratch(TEST);
    let child = rerun(TEST, &dir);
    let pid = child.id();
    let output = finish(child);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(PANIC_EXIT), "{stderr}");
    assert!(stderr.contains("panicked at"), "{stderr}");
    assert!(stderr.contains(MESSAGE), "{stderr}");
    assert_eq!(
        lines_with(stderr.as_bytes(), &written_prefix()).len(),
        1,
        "{stderr}"
    );
    assert!(
        stderr.contains("; send it with opi diagnostics create\n"),
        "{stderr}"
    );
    assert!(!stdout.contains(MESSAGE), "{stdout}");
    assert!(!stdout.contains("crash record"), "{stdout}");
    let found = records(&dir);
    assert_eq!(found.len(), 1, "{found:?}");
    let name = found[0].file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.ends_with(&format!("-{PROGRAM}-{pid}.json")), "{name}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&found[0]).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    }
    let text = fs::read_to_string(&found[0]).unwrap();
    let record = read_record(&found[0]);
    assert_eq!(record.format, 1);
    assert_eq!(record.program, PROGRAM);
    assert_eq!(record.version, VERSION);
    assert_eq!(record.pid, pid);
    assert!(!record.thread.is_empty());
    assert_eq!(record.message, MESSAGE);
    assert!(is_record_name(&format!(
        "{}-x.json",
        record.time.replace(['-', ':'], "")
    )));
    let site = record.site.unwrap();
    assert_eq!(site.file, file!());
    assert!(site.line > 0 && site.column > 0);
    assert_eq!(record.cut, super::Cut::default());
    let executable = this_executable();
    assert!(
        record
            .frames
            .iter()
            .any(|frame| frame.module == executable && frame.offset.is_some()),
        "{} frames hold no frame of {executable}: {:?}",
        std::env::consts::OS,
        record.frames
    );
    assert!(
        record
            .modules
            .iter()
            .any(|module| module.name == executable)
    );
    for name in record
        .frames
        .iter()
        .map(|frame| &frame.module)
        .chain(record.modules.iter().map(|module| &module.name))
    {
        assert!(!name.contains(['/', '\\']), "{name}");
    }
    assert_eq!(user_traces(&text), Vec::<String>::new(), "{text}");
    let _ = fs::remove_dir_all(&dir);
}

// Site rules on each kind of path the compiler gives
#[test]
fn the_site_rules_reduce_each_plan_example() {
    for (given, kept) in [
        (
            "crates/opi-hub/src/rpc/rtt.rs",
            "crates/opi-hub/src/rpc/rtt.rs",
        ),
        (
            "/rustc/17067e9ac6d7e98f18d4d2b0fc3d1b4fa8f9c5e1/library/core/src/option.rs",
            "library/core/src/option.rs",
        ),
        (
            "/home/user/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/http-1.5.0/src/uri/scheme.rs",
            "http-1.5.0/src/uri/scheme.rs",
        ),
        (
            "/home/user/.cargo/git/checkouts/opi-hub-4f1c2d3e5a6b7c8d/0d1c63f/crates/opi-client/src/lib.rs",
            "0d1c63f/crates/opi-client/src/lib.rs",
        ),
        (
            r"C:\Users\user\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\http-1.5.0\src\uri\scheme.rs",
            r"http-1.5.0\src\uri\scheme.rs",
        ),
        (
            "/home/user/build/opi-hub/crates/opi-hub/src/main.rs",
            "main.rs",
        ),
        (r"D:\work\opi-hub\crates\opi-hub\src\main.rs", "main.rs"),
        (r"crates\opi-hub\src\main.rs", r"crates\opi-hub\src\main.rs"),
    ] {
        assert_eq!(reduce_site(given), kept, "{given}");
    }
}

// Record over the size is cut (message first, then tail frames)
#[test]
fn a_record_over_the_size_is_cut_to_fit() {
    const TEST: &str = "a_record_over_the_size_is_cut_to_fit";
    if let Some(dir) = child_dir() {
        install(PROGRAM, VERSION, Some(dir));
        std::panic::panic_any("é".repeat(150 * 1024));
    }
    let dir = scratch(TEST);
    let output = finish(rerun(TEST, &dir));
    assert_eq!(output.status.code(), Some(PANIC_EXIT));
    let found = records(&dir);
    assert_eq!(found.len(), 1);
    assert!(fs::metadata(&found[0]).unwrap().len() <= RECORD_MAX_BYTES as u64);
    let record = read_record(&found[0]);
    assert!(record.cut.message_bytes > 0);
    assert_eq!(record.message.len() + record.cut.message_bytes, 300 * 1024);
    assert!(record.message.chars().all(|letter| letter == 'é'));
    let _ = fs::remove_dir_all(&dir);

    let frame = super::Frame {
        module: "m".repeat(1024),
        offset: Some(1),
    };
    let fitted = fit(CrashRecord {
        message: "short".into(),
        frames: vec![frame; 300],
        ..read_record_template()
    });
    assert!(fitted.len() <= RECORD_MAX_BYTES);
    let record: CrashRecord = serde_json::from_slice(&fitted).unwrap();
    assert_eq!(record.message, "");
    assert_eq!(record.cut.message_bytes, "short".len());
    assert_eq!(record.frames.len() + record.cut.frames, 300);
    assert!(record.cut.frames > 0);
}

fn read_record_template() -> CrashRecord {
    CrashRecord {
        format: 1,
        program: PROGRAM.into(),
        version: VERSION.into(),
        time: "1970-01-01T00:00:00.000Z".into(),
        pid: 1,
        thread: "main".into(),
        message: String::new(),
        site: None,
        frames: Vec::new(),
        modules: Vec::new(),
        cut: super::Cut::default(),
    }
}

// Module with no build id records none
#[test]
fn an_empty_build_id_is_written_as_none() {
    let module = module_entry("libnone.so", Some(""));
    assert_eq!(module.build_id, None);
    let text = serde_json::to_string(&module).unwrap();
    assert!(text.contains(r#""build_id":null"#), "{text}");
    assert_eq!(
        module_entry("libsome.so", Some("ab12")).build_id.as_deref(),
        Some("ab12")
    );
}

// Cap at start keeps the newest, then one panic adds one
#[test]
fn prepare_keeps_the_newest_records_and_the_stray() {
    const TEST: &str = "prepare_keeps_the_newest_records_and_the_stray";
    if let Some(dir) = child_dir() {
        install(PROGRAM, VERSION, Some(dir));
        panic!("{MESSAGE}");
    }
    let base = scratch(TEST);
    let dir = base.join("diagnostics");
    prepare(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "{mode:o}");
    }
    let names: Vec<String> = (0..40)
        .map(|second| format!("20260101T0000{second:02}.000Z-opi-hub-1.json"))
        .collect();
    for name in &names {
        fs::write(dir.join(name), "{}").unwrap();
    }
    fs::write(dir.join("notes.txt"), "stray").unwrap();
    prepare(&dir).unwrap();
    let kept: Vec<String> = records(&dir)
        .iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(RECORDS_KEPT_AT_START, 31);
    assert_eq!(kept, names[9..]);
    assert!(dir.join("notes.txt").is_file());
    let output = finish(rerun(TEST, &dir));
    assert_eq!(output.status.code(), Some(PANIC_EXIT));
    assert_eq!(records(&dir).len(), 32);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 33);
    let _ = fs::remove_dir_all(&base);
}

// Failed write gives one stderr line and the normal panic exit
#[test]
fn a_failed_write_gives_one_no_record_line() {
    const TEST: &str = "a_failed_write_gives_one_no_record_line";
    if let Some(dir) = child_dir() {
        install(PROGRAM, VERSION, Some(dir));
        panic!("{MESSAGE}");
    }
    let dir = scratch(TEST);
    let file = dir.join("diagnostics");
    fs::write(&file, "not a folder").unwrap();
    let output = finish(rerun(TEST, &file));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(PANIC_EXIT), "{stderr}");
    assert!(stderr.contains(MESSAGE), "{stderr}");
    assert_eq!(
        lines_with(stderr.as_bytes(), &not_written_prefix()).len(),
        1,
        "{stderr}"
    );
    assert_eq!(
        lines_with(stderr.as_bytes(), &written_prefix()).len(),
        0,
        "{stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// Program given no folder says no record was written
#[test]
fn no_folder_gives_one_no_record_line() {
    const TEST: &str = "no_folder_gives_one_no_record_line";
    if child_dir().is_some() {
        install(PROGRAM, VERSION, None);
        panic!("{MESSAGE}");
    }
    let dir = scratch(TEST);
    let output = finish(rerun(TEST, &dir));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(PANIC_EXIT), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "{PROGRAM}: no crash record written: no crash folder given\n"
        )),
        "{stderr}"
    );
    assert_eq!(
        lines_with(stderr.as_bytes(), &not_written_prefix()).len(),
        1,
        "{stderr}"
    );
    assert!(records(&dir).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

// Failing stderr still gets the record and the panic exit
#[test]
fn a_failing_stderr_still_gets_the_record_written() {
    const TEST: &str = "a_failing_stderr_still_gets_the_record_written";
    if let Some(dir) = child_dir() {
        install(PROGRAM, VERSION, Some(dir));
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        panic!("{MESSAGE}");
    }
    let dir = scratch(TEST);
    let mut child = rerun(TEST, &dir);
    drop(child.stderr.take());
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"go\n").unwrap();
    drop(stdin);
    let output = finish(child);
    assert_eq!(output.status.code(), Some(PANIC_EXIT));
    assert_eq!(records(&dir).len(), 1);
    let _ = fs::remove_dir_all(&dir);
}

// Panic inside expected writes none, a later one writes one
#[test]
fn a_panic_inside_expected_writes_no_record_and_a_later_one_does() {
    const TEST: &str = "a_panic_inside_expected_writes_no_record_and_a_later_one_does";
    if let Some(dir) = child_dir() {
        install(PROGRAM, VERSION, Some(dir.clone()));
        assert!(expected(|| panic!("expected panic")).is_err());
        assert_eq!(expected(|| 7).unwrap(), 7);
        assert!(records(&dir).is_empty());
        panic!("{MESSAGE}");
    }
    let dir = scratch(TEST);
    let output = finish(rerun(TEST, &dir));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(PANIC_EXIT), "{stderr}");
    let found = records(&dir);
    assert_eq!(found.len(), 1, "{stderr}");
    assert_eq!(read_record(&found[0]).message, MESSAGE);
    assert_eq!(
        lines_with(stderr.as_bytes(), &written_prefix()).len(),
        1,
        "{stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn record_names_sort_by_utc_time() {
    let time = UtcTime::from_millis(1_700_000_000_123);
    assert_eq!(time.text(), "2023-11-14T22:13:20.123Z");
    assert_eq!(time.compact(), "20231114T221320.123Z");
    assert_eq!(UtcTime::from_millis(0).text(), "1970-01-01T00:00:00.000Z");
    assert_eq!(
        UtcTime::from_millis(951_782_400_000).text(),
        "2000-02-29T00:00:00.000Z"
    );
    assert!(is_record_name("20231114T221320.123Z-opi-hub-42.json"));
    assert!(!is_record_name("20231114T221320.123Z-opi-hub-42.txt"));
    assert!(!is_record_name("notes.json"));
}

#[test]
fn the_crash_folder_is_diagnostics_under_the_log_folder() {
    assert_eq!(
        super::diagnostics_dir(Path::new("logs")),
        Path::new("logs").join("diagnostics")
    );
}

// Both PDB ids round trip, none leaves both keys out
#[test]
fn a_module_with_both_pdb_ids_round_trips_and_one_without_leaves_them_out() {
    let both = Module {
        name: "opi-hub.exe".into(),
        build_id: Some("ab12".into()),
        debug_id: Some("0-1".into()),
        debug_file: Some("opi_hub.pdb".into()),
    };
    let text = serde_json::to_string(&both).unwrap();
    assert_eq!(serde_json::from_str::<Module>(&text).unwrap(), both);
    let none = module_entry("libnone.so", None);
    let text = serde_json::to_string(&none).unwrap();
    assert!(!text.contains("debug_id"), "{text}");
    assert!(!text.contains("debug_file"), "{text}");
    let older: Module = serde_json::from_str(r#"{"name":"libold.so","build_id":"cd34"}"#).unwrap();
    assert_eq!(older.debug_id, None);
    assert_eq!(older.debug_file, None);
}

// Windows and Unix folders both go, an empty name is none
#[test]
fn the_pdb_file_name_drops_any_folder() {
    for text in [r"C:\b\deps\opi_hub.pdb", "/b/opi_hub.pdb", "opi_hub.pdb"] {
        assert_eq!(
            pdb_file_name(text).as_deref(),
            Some("opi_hub.pdb"),
            "{text}"
        );
    }
    assert_eq!(pdb_file_name(r"C:\b\"), None);
}

// Stored GUID bytes as the usual text, then the age in hex
#[test]
fn the_pdb_debug_id_is_the_guid_text_and_the_age_in_hex() {
    let guid = [
        0xe4, 0x70, 0xc6, 0x6d, 0x8d, 0x39, 0xa3, 0xe8, 0x4c, 0x4c, 0x44, 0x20, 0x50, 0x44, 0x42,
        0x2e,
    ];
    assert_eq!(
        pdb_debug_id(&guid, 1),
        "6dc670e4-398d-e8a3-4c4c-44205044422e-1"
    );
    assert_eq!(
        pdb_debug_id(&guid, 0x1a),
        "6dc670e4-398d-e8a3-4c4c-44205044422e-1a"
    );
}

// Record written by a panicking child
fn child_record(test: &str) -> CrashRecord {
    let dir = scratch(test);
    let output = finish(rerun(test, &dir));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(PANIC_EXIT), "{stderr}");
    let found = records(&dir);
    assert_eq!(found.len(), 1, "{found:?}");
    let record = read_record(&found[0]);
    let _ = fs::remove_dir_all(&dir);
    record
}

// The executable carries its PDB id and file name
#[cfg(windows)]
#[test]
fn a_windows_panic_records_both_pdb_ids_for_the_executable() {
    const TEST: &str = "a_windows_panic_records_both_pdb_ids_for_the_executable";
    if let Some(dir) = child_dir() {
        install(PROGRAM, VERSION, Some(dir));
        panic!("{MESSAGE}");
    }
    let record = child_record(TEST);
    let executable = this_executable();
    let module = record
        .modules
        .iter()
        .find(|module| module.name == executable)
        .unwrap();
    assert!(module.build_id.is_some(), "{module:?}");
    let debug_id = module.debug_id.as_deref().unwrap();
    let (guid, age) = debug_id.rsplit_once('-').unwrap();
    let groups: Vec<usize> = guid.split('-').map(str::len).collect();
    assert_eq!(groups, [8, 4, 4, 4, 12], "{debug_id}");
    assert!(
        guid.chars()
            .all(|c| c == '-' || c.is_ascii_digit() || matches!(c, 'a'..='f')),
        "{debug_id}"
    );
    assert!(u32::from_str_radix(age, 16).is_ok(), "{debug_id}");
    let file = module.debug_file.as_deref().unwrap();
    let extension = Path::new(file).extension().unwrap();
    assert!(extension.eq_ignore_ascii_case("pdb"), "{file}");
    assert!(!file.contains(['/', '\\']), "{file}");
}

// A Linux record has no PDB id on any module
#[cfg(target_os = "linux")]
#[test]
fn a_linux_panic_records_no_pdb_ids() {
    const TEST: &str = "a_linux_panic_records_no_pdb_ids";
    if let Some(dir) = child_dir() {
        install(PROGRAM, VERSION, Some(dir));
        panic!("{MESSAGE}");
    }
    let record = child_record(TEST);
    assert!(!record.modules.is_empty());
    for module in &record.modules {
        assert_eq!(module.debug_id, None, "{module:?}");
        assert_eq!(module.debug_file, None, "{module:?}");
    }
}

// Each variable is planted long in one run and short in the other
#[test]
fn user_traces_finds_planted_values_raw_and_json_escaped_and_skips_short_ones() {
    const TEST: &str = "user_traces_finds_planted_values_raw_and_json_escaped_and_skips_short_ones";
    const SET: &str = "OPI_CRASH_TEST_SET";
    const UNIX_SET: &str = "unix";
    const WINDOWS_SET: &str = "windows";
    const UNIX_HOME: &str = r"/srv\nest-folder";
    const UNIX_USER: &str = "planted";
    const WINDOWS_HOME: &str = r"D:\plant\sowed";
    const WINDOWS_USER: &str = "abc";
    const SHORT_HOME: &str = "q";
    const SHORT_USER: &str = "ab";
    if child_dir().is_some() {
        let (home, user) = match std::env::var(SET).as_deref() {
            Ok(UNIX_SET) => (UNIX_HOME, UNIX_USER),
            _ => (WINDOWS_HOME, WINDOWS_USER),
        };
        let escaped = home.replace('\\', "\\\\");
        assert_eq!(user_traces(&format!("at {home} end")), [home]);
        assert_eq!(user_traces(&format!("at {escaped} end")), [home]);
        assert_eq!(user_traces(&format!("by {user} end")), [user]);
        let short = format!("{SHORT_USER} {SHORT_HOME}");
        assert_eq!(user_traces(&short), Vec::<String>::new());
        return;
    }
    let dir = scratch(TEST);
    for (set, home, short_home, user, short_user) in [
        (UNIX_SET, UNIX_HOME, SHORT_HOME, UNIX_USER, SHORT_USER),
        (
            WINDOWS_SET,
            SHORT_HOME,
            WINDOWS_HOME,
            SHORT_USER,
            WINDOWS_USER,
        ),
    ] {
        let child = opi_spawn::rerun_test(
            &format!("tests::{TEST}"),
            &[
                (CHILD_DIR, dir.as_os_str()),
                (SET, set.as_ref()),
                ("HOME", home.as_ref()),
                ("USERPROFILE", short_home.as_ref()),
                ("USER", user.as_ref()),
                ("USERNAME", short_user.as_ref()),
            ],
        )
        .unwrap();
        let output = finish(child);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{set} {stderr}");
    }
    let _ = fs::remove_dir_all(&dir);
}

// Temporary names a write may use
const TEMPORARIES: [Temporary; 2] = [Temporary::Fixed, Temporary::PerProcess];
// Pid of another writer, never this test pid (asserted)
const OTHER_PID: u32 = 1;

// Temporary file name a write of name by this process uses
fn temporary_name(name: &str, temporary: Temporary) -> String {
    match temporary {
        Temporary::Fixed => format!("{name}.tmp"),
        Temporary::PerProcess => format!("{name}.{}.tmp", std::process::id()),
    }
}

// Synced write: file synced before rename, folder after it (POSIX)
// Plain write renamed only (call order, not sync effect or Windows)
#[test]
fn a_synced_write_syncs_the_file_before_the_rename_and_plain_writes_do_not() {
    let dir = scratch("synced-write");
    let file = dir.join("records.json");
    let _ = take_write_steps();
    write_private_atomic(&file, b"one", Temporary::Fixed, Durability::Synced).unwrap();
    assert_eq!(
        take_write_steps(),
        ["write", "sync", "rename", "sync folder"]
    );
    assert_eq!(fs::read(&file).unwrap(), b"one");
    write_private_atomic(&file, b"two", Temporary::Fixed, Durability::Plain).unwrap();
    assert_eq!(take_write_steps(), ["write", "rename"]);
    assert_eq!(fs::read(&file).unwrap(), b"two");
    let _ = fs::remove_dir_all(&dir);
}

// Turns the folder sync hook back off, even when an assert fails
#[cfg(windows)]
struct SyncsAgain;

#[cfg(windows)]
impl Drop for SyncsAgain {
    fn drop(&mut self) {
        opi_os_security::fail_folder_syncs(false);
    }
}

// A refused folder sync is the caller's error, the new file already in place
#[cfg(windows)]
#[test]
fn a_refused_folder_sync_is_an_error_after_the_new_file_is_in_place() {
    let dir = scratch("refused-folder-sync");
    let file = dir.join("records.json");
    let _ = take_write_steps();
    {
        let _syncs_again = SyncsAgain;
        opi_os_security::fail_folder_syncs(true);
        let error =
            write_private_atomic(&file, b"one", Temporary::Fixed, Durability::Synced).unwrap_err();
        // Windows access denied
        assert_eq!(error.raw_os_error(), Some(5), "{error}");
    }
    assert_eq!(take_write_steps(), ["write", "sync", "rename"]);
    assert_eq!(fs::read(&file).unwrap(), b"one");
    write_private_atomic(&file, b"two", Temporary::Fixed, Durability::Synced).unwrap();
    assert_eq!(
        take_write_steps(),
        ["write", "sync", "rename", "sync folder"]
    );
    assert_eq!(fs::read(&file).unwrap(), b"two");
    let _ = fs::remove_dir_all(&dir);
}

// A bare file name syncs the current folder
#[cfg(unix)]
#[test]
fn a_bare_file_name_syncs_the_current_folder() {
    let _ = take_write_steps();
    crate::sync_folder(Path::new("records.json")).unwrap();
    assert_eq!(take_write_steps(), ["sync folder"]);
}

// A missing parent folder is an error, not the current folder
#[cfg(unix)]
#[test]
fn a_missing_parent_folder_is_an_error_not_the_current_folder() {
    let dir = scratch("sync-missing-parent");
    let error = crate::sync_folder(&dir.join("missing").join("records.json")).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    let _ = fs::remove_dir_all(&dir);
}

// Target is a folder, so rename fails and temporary goes
#[test]
fn a_failed_rename_leaves_no_temporary() {
    let dir = scratch("failed-rename");
    let target = dir.join("table.json");
    fs::create_dir(&target).unwrap();
    for temporary in TEMPORARIES {
        let written = write_private_atomic(&target, b"new", temporary, Durability::Plain);
        assert!(written.is_err(), "{temporary:?}");
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0, "{temporary:?}");
        assert_eq!(
            files_under(&dir).unwrap(),
            Vec::<PathBuf>::new(),
            "{temporary:?}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

// Left temporary of same name is removed first, then write goes on
#[test]
fn a_stale_temporary_is_replaced_and_the_write_succeeds() {
    let dir = scratch("stale-temporary");
    let target = dir.join("table.json");
    for temporary in TEMPORARIES {
        fs::write(dir.join(temporary_name("table.json", temporary)), b"old").unwrap();
        write_private_atomic(&target, b"new", temporary, Durability::Plain).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new", "{temporary:?}");
        assert_eq!(
            files_under(&dir).unwrap(),
            std::slice::from_ref(&target),
            "{temporary:?}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

// Temporary of other name (other kind or other pid) is kept
#[test]
fn a_write_leaves_another_temporary_name_alone() {
    assert_ne!(std::process::id(), OTHER_PID);
    let dir = scratch("other-temporary");
    let target = dir.join("table.json");
    let fixed = dir.join(temporary_name("table.json", Temporary::Fixed));
    let other = dir.join(format!("table.json.{OTHER_PID}.tmp"));
    fs::write(&fixed, b"fixed").unwrap();
    fs::write(&other, b"other").unwrap();
    write_private_atomic(&target, b"one", Temporary::PerProcess, Durability::Plain).unwrap();
    assert_eq!(fs::read(&fixed).unwrap(), b"fixed");
    assert_eq!(fs::read(&other).unwrap(), b"other");
    let own = dir.join(temporary_name("table.json", Temporary::PerProcess));
    fs::write(&own, b"own").unwrap();
    write_private_atomic(&target, b"two", Temporary::Fixed, Durability::Plain).unwrap();
    assert_eq!(fs::read(&own).unwrap(), b"own");
    assert_eq!(fs::read(&other).unwrap(), b"other");
    assert_eq!(fs::read(&target).unwrap(), b"two");
    let _ = fs::remove_dir_all(&dir);
}

// New file and replaced 0644 file are both 0600 (POSIX)
#[test]
fn a_written_file_is_owner_only() {
    let dir = scratch("owner-only");
    for temporary in TEMPORARIES {
        let fresh = dir.join(format!("fresh-{temporary:?}.json"));
        let existing = dir.join(format!("existing-{temporary:?}.json"));
        fs::write(&existing, b"old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&existing, fs::Permissions::from_mode(0o644)).unwrap();
        }
        for path in [&fresh, &existing] {
            write_private_atomic(path, b"new", temporary, Durability::Plain).unwrap();
            assert_eq!(fs::read(path).unwrap(), b"new");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{} {mode:o}", path.display());
            }
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

// Account ids of the private-folder rule tests
const USER: u32 = 1000;
#[cfg(unix)]
const OTHER_USER: u32 = 1001;
const ROOT: u32 = 0;

// Plain file facts from owner, link count and mode
fn file_facts(owner: u32, links: u64, mode: u32) -> crate::private::Facts {
    crate::private::Facts {
        kind: crate::private::EntryKind::File,
        owner,
        group: owner,
        mode,
        links,
    }
}

// Owner-only plain file of the user with one link is used
#[cfg(unix)]
#[test]
fn an_owner_only_plain_file_with_one_link_is_used() {
    use crate::private::{EntryVerdict, FolderFound, entry_verdict};
    for found in [FolderFound::Private, FolderFound::Loose] {
        let facts = file_facts(USER, 1, 0o100_600);
        assert_eq!(entry_verdict(&facts, USER, found), EntryVerdict::Use);
    }
}

// A third owner passes its folder in the named-file rule only
#[test]
fn the_credential_owner_s_folder_passes_only_the_named_file_rule() {
    use crate::private::named::passed_verdict;
    use crate::private::{EntryReason, FolderRefusal, parent_verdict, parent_verdict_for};
    const OWNER_A: u32 = 2001;
    const OWNER_B: u32 = 2002;
    let folder = PathBuf::from("keys");
    assert!(!parent_verdict(OWNER_A, 0o755, USER, false));
    assert!(parent_verdict_for(OWNER_A, 0o755, USER, &[OWNER_A], false));
    let passed = [(folder.clone(), OWNER_A)];
    assert!(passed_verdict(&passed, OWNER_A, USER).is_ok());
    let refused = passed_verdict(&passed, OWNER_B, USER).unwrap_err();
    assert!(
        matches!(
            &refused,
            FolderRefusal::Parent { kind: None, path, reason: EntryReason::Owner(OWNER_A) }
                if *path == folder
        ),
        "{refused:?}"
    );
}

// An opened file of another owner or link count than its stat
#[test]
fn opened_facts_that_differ_from_the_stat_are_refused() {
    use crate::private::EntryReason;
    use crate::private::named::reopened_verdict;
    let stat = file_facts(USER, 1, 0o100_600);
    assert_eq!(reopened_verdict(&stat, &stat), None);
    let owner = file_facts(ROOT, 1, 0o100_600);
    assert_eq!(
        reopened_verdict(&stat, &owner),
        Some(EntryReason::Owner(ROOT))
    );
    let links = file_facts(USER, 2, 0o100_600);
    assert_eq!(reopened_verdict(&stat, &links), Some(EntryReason::Links(2)));
}

// Link, folder, pipe, two links and another owner each refused
#[cfg(unix)]
#[test]
fn each_other_entry_is_refused_with_its_reason() {
    use crate::private::{EntryKind, EntryReason, EntryVerdict, FolderFound, entry_verdict};
    let kinded = |kind| crate::private::Facts {
        kind,
        ..file_facts(USER, 1, 0o600)
    };
    let rows = [
        (kinded(EntryKind::Link), EntryReason::Link),
        (kinded(EntryKind::Folder), EntryReason::Other),
        (kinded(EntryKind::Other), EntryReason::Other),
        (file_facts(USER, 2, 0o600), EntryReason::Links(2)),
        (
            file_facts(OTHER_USER, 1, 0o600),
            EntryReason::Owner(OTHER_USER),
        ),
    ];
    for (facts, reason) in rows {
        assert_eq!(
            entry_verdict(&facts, USER, FolderFound::Private),
            EntryVerdict::Refuse(reason),
            "{facts:?}"
        );
    }
}

// Loose file in a folder found private is made owner-only
#[cfg(unix)]
#[test]
fn a_loose_file_is_made_owner_only_in_a_folder_found_private() {
    use crate::private::{EntryVerdict, FolderFound, entry_verdict};
    let facts = file_facts(USER, 1, 0o664);
    assert_eq!(
        entry_verdict(&facts, USER, FolderFound::Private),
        EntryVerdict::OwnerOnly
    );
}

// Loose file in a folder found loose is refused for its rights
#[cfg(unix)]
#[test]
fn a_loose_file_in_a_folder_found_loose_is_refused() {
    use crate::private::{EntryReason, EntryVerdict, FolderFound, entry_verdict};
    let facts = file_facts(USER, 1, 0o664);
    assert_eq!(
        entry_verdict(&facts, USER, FolderFound::Loose),
        EntryVerdict::Refuse(EntryReason::Rights(0o664))
    );
}

// Link of the user in a private folder of the user is followed
#[cfg(unix)]
#[test]
fn a_link_of_the_user_in_a_private_folder_is_followed() {
    assert!(crate::private::link_verdict(USER, USER, 0o700, USER, false));
}

// Link of root in a folder of root others cannot write is followed
#[cfg(unix)]
#[test]
fn a_link_of_root_in_a_closed_root_folder_is_followed() {
    assert!(crate::private::link_verdict(ROOT, ROOT, 0o755, USER, false));
}

// Link of another account, or in a folder others write, is refused
#[cfg(unix)]
#[test]
fn a_foreign_link_or_one_in_an_open_folder_is_refused() {
    use crate::private::link_verdict;
    assert!(!link_verdict(OTHER_USER, USER, 0o700, USER, false));
    assert!(!link_verdict(USER, OTHER_USER, 0o700, USER, false));
    assert!(!link_verdict(USER, USER, 0o1777, USER, false));
    assert!(!link_verdict(USER, USER, 0o770, USER, false));
}

// Parent of the user, group-writable by the user's own group, passes
#[cfg(unix)]
#[test]
fn a_parent_writable_by_the_users_own_group_passes() {
    assert!(crate::private::parent_verdict(USER, 0o775, USER, true));
}

// Same parent writable by a group not the user's own is refused
#[cfg(unix)]
#[test]
fn a_parent_writable_by_a_shared_group_is_refused() {
    assert!(!crate::private::parent_verdict(USER, 0o775, USER, false));
}

// Link of the user in a folder its own group may write is followed
#[cfg(unix)]
#[test]
fn a_link_in_a_folder_writable_by_the_users_own_group_is_followed() {
    assert!(crate::private::link_verdict(USER, USER, 0o775, USER, true));
}

// Same link, in a folder writable by a shared group, is refused
#[cfg(unix)]
#[test]
fn a_link_in_a_folder_writable_by_a_shared_group_is_refused() {
    assert!(!crate::private::link_verdict(
        USER, USER, 0o775, USER, false
    ));
}

// Own group: the user's primary group alone, asked when it may write
#[cfg(unix)]
#[test]
fn only_the_users_primary_group_with_no_other_member_is_own() {
    use crate::private::{Facts, own_group};
    use nix::unistd::{User, getuid};
    let account = User::from_uid(getuid()).unwrap().unwrap();
    let primary = account.gid.as_raw();
    let other = if primary == ROOT { USER } else { ROOT };
    let folder = |group, mode| Facts {
        group,
        ..file_facts(USER, 1, mode)
    };
    assert!(!own_group(&folder(other, 0o775)).unwrap());
    assert!(!own_group(&folder(primary, 0o755)).unwrap());
    // Members of the primary group as /etc/group lists them
    let groups = fs::read_to_string("/etc/group").unwrap_or_default();
    let gid = primary.to_string();
    let Some(line) = groups
        .lines()
        .find(|line| line.split(':').nth(2) == Some(gid.as_str()))
    else {
        return;
    };
    let members = line.rsplit(':').next().unwrap_or_default();
    let alone = members
        .split(',')
        .all(|member| member.is_empty() || member == account.name);
    assert_eq!(own_group(&folder(primary, 0o775)).unwrap(), alone, "{line}");
}

// Unsupported system refuses the owner-only step and its facts
#[cfg(target_os = "linux")]
#[test]
fn the_unsupported_module_refuses_owner_only() {
    use crate::private::unsupported;
    let dir = scratch("unsupported");
    let file = fs::File::create(dir.join("entry")).unwrap();
    let refused = unsupported::make_owner_only(&file).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "cannot check access lists on this system"
    );
    assert!(unsupported::facts(&file).is_err());
    let _ = fs::remove_dir_all(&dir);
}

// Allow entry of account with rights, explicit and not inherit-only
fn allowed(account: crate::private::Account, rights: u32) -> crate::private::AccessEntry {
    crate::private::AccessEntry {
        account,
        access: crate::private::EntryAccess::Allow,
        rights,
        inherited: false,
        inherit_only: false,
    }
}

// Folder facts from owner and mode
fn folder_facts(owner: u32, mode: u32) -> crate::private::Facts {
    crate::private::Facts {
        kind: crate::private::EntryKind::Folder,
        ..file_facts(owner, 1, mode)
    }
}

// Windows account other than the user, SYSTEM and Administrators
const EVERYONE: crate::private::Account = crate::private::Account::Other(2);
// Every right of an access mask
const ALL_RIGHTS: u32 = u32::MAX;

// List of the user, SYSTEM and Administrators grants no loose bits
#[test]
fn an_access_list_of_the_user_system_and_administrators_grants_no_loose_bits() {
    use crate::private::{Account, EntryAccess, access_bits_of};
    let list = [
        allowed(Account::User, ALL_RIGHTS),
        allowed(Account::System, ALL_RIGHTS),
        allowed(Account::Administrators, ALL_RIGHTS),
        crate::private::AccessEntry {
            access: EntryAccess::Deny,
            ..allowed(EVERYONE, ALL_RIGHTS)
        },
    ];
    assert_eq!(access_bits_of(Some(&list[..]), false, None), 0);
    assert_eq!(access_bits_of(Some(&list[..]), true, None), 0);
}

// Everyone with read rights reads as read bits, Windows refuses it
#[test]
fn everyone_with_read_rights_reads_as_read_bits_and_the_windows_entry_rule_refuses_the_file() {
    use crate::private::{
        EntryAccess, EntryReason, EntryVerdict, FolderFound, OwnerRules, WINDOWS_USER,
        access_bits_of, entry_verdict_by,
    };
    let unknown = crate::private::AccessEntry {
        access: EntryAccess::Unknown,
        ..allowed(EVERYONE, 0)
    };
    for list in [[allowed(EVERYONE, 0x1)], [unknown]] {
        let bits = access_bits_of(Some(&list[..]), false, None);
        assert_eq!(bits, 0o044, "{list:?}");
        let facts = file_facts(WINDOWS_USER, 1, 0o700 | bits);
        assert_eq!(
            entry_verdict_by(
                OwnerRules::WINDOWS,
                &facts,
                WINDOWS_USER,
                FolderFound::Private
            ),
            EntryVerdict::Refuse(EntryReason::Rights(0o744))
        );
    }
}

// Another account with a change right reads as write bits
#[test]
fn another_account_with_a_change_right_reads_as_write_bits_and_the_parent_rule_refuses() {
    use crate::private::{WINDOWS_USER, access_bits_of, parent_verdict};
    let file = access_bits_of(Some(&[allowed(EVERYONE, 0x2)][..]), false, None);
    assert_eq!(file, 0o022);
    // Add-name and change rights, in one entry or two, on a folder
    let one = [allowed(EVERYONE, 0x2 | 0x1_0000)];
    let two = [allowed(EVERYONE, 0x2 | 0x4), allowed(EVERYONE, 0x1_0000)];
    for list in [&one[..], &two[..]] {
        let bits = access_bits_of(Some(list), true, None);
        assert_eq!(bits, 0o022, "{list:?}");
        assert!(!parent_verdict(
            WINDOWS_USER,
            0o700 | bits,
            WINDOWS_USER,
            false
        ));
    }
}

// An inherited entry for Everyone maps as an explicit one
#[test]
fn an_inherited_entry_for_everyone_maps_as_an_explicit_one() {
    use crate::private::access_bits_of;
    let inherited = crate::private::AccessEntry {
        inherited: true,
        ..allowed(EVERYONE, 0x1 | 0x2)
    };
    assert_eq!(access_bits_of(Some(&[inherited][..]), false, None), 0o066);
}

// No access list grants every account everything
#[test]
fn no_access_list_maps_to_every_loose_bit() {
    use crate::private::access_bits_of;
    assert_eq!(access_bits_of(None, false, None), 0o077);
    assert_eq!(access_bits_of(None, true, None), 0o077);
}

// The entry of the object owner is not others access, another is
#[test]
fn the_credential_owner_s_own_access_entry_is_not_others_access() {
    use crate::private::{Account, access_bits_of};
    let owner = Account::Other(5);
    let own = [allowed(owner, 0x1 | 0x2)];
    assert_eq!(access_bits_of(Some(&own[..]), false, Some(owner)), 0);
    assert_eq!(access_bits_of(Some(&own[..]), false, None), 0o066);
    let other = [allowed(Account::Other(6), 0x1 | 0x2)];
    assert_eq!(access_bits_of(Some(&other[..]), false, Some(owner)), 0o066);
}

// Add-name rights alone on a folder read as sticky write
#[test]
fn add_name_rights_on_a_folder_read_as_sticky_write_so_a_link_there_is_refused() {
    use crate::private::{WINDOWS_USER, access_bits_of, link_verdict, parent_verdict};
    let bits = access_bits_of(Some(&[allowed(EVERYONE, 0x2 | 0x4)][..]), true, None);
    assert_eq!(bits, 0o1022);
    let mode = 0o700 | bits;
    assert!(parent_verdict(WINDOWS_USER, mode, WINDOWS_USER, false));
    assert!(!link_verdict(
        WINDOWS_USER,
        WINDOWS_USER,
        mode,
        WINDOWS_USER,
        false
    ));
}

// SYSTEM and Administrators as owner map to root and pass
#[test]
fn system_and_administrators_as_owner_map_to_root_and_pass_the_parent_rule() {
    use crate::private::{Account, WINDOWS_USER, account_number, parent_verdict};
    for account in [Account::System, Account::Administrators] {
        assert_eq!(account_number(account), ROOT);
        assert!(parent_verdict(
            account_number(account),
            0o700,
            WINDOWS_USER,
            false
        ));
    }
    assert_eq!(account_number(Account::User), WINDOWS_USER);
}

// Other account number reaches the owner refusal as its owner
#[test]
fn another_account_number_is_the_owner_the_refusal_names() {
    use crate::private::{FolderKind, FolderRefusal, WINDOWS_USER};
    let number = u32::MAX - 1;
    let refusal = FolderRefusal::Owner {
        kind: FolderKind::Run,
        path: PathBuf::from("hub"),
        owner: number,
        you: WINDOWS_USER,
    };
    let text = refusal.to_string();
    assert!(
        text.contains(&format!("belongs to user id {number},")),
        "{text}"
    );
}

// Folder on a volume without access lists is refused with its reason
#[test]
fn a_volume_without_access_lists_is_refused_with_its_reason() {
    use crate::private::{EntryReason, FolderKind, FolderRefusal, volume_verdict};
    assert_eq!(volume_verdict(true), None);
    let reason = volume_verdict(false).unwrap();
    assert_eq!(reason, EntryReason::NoAccessLists);
    let refusal = FolderRefusal::Folder {
        kind: Some(FolderKind::Run),
        path: PathBuf::from("hub"),
        reason,
    };
    assert_eq!(
        refusal.to_string(),
        "opi-hub will not use the run folder: it is on a drive that keeps no access lists. \
         Use --data-dir or OPI_HUB_DATA_DIR for a folder on an NTFS drive. Folder: hub"
    );
}

// Both refusals of `above/keys`, with and without a folder kind
fn refused_with(
    reason: crate::private::EntryReason,
    shown: &str,
    unnamed: &str,
    entry: &str,
    folder: &str,
    label: Option<&str>,
) {
    use crate::private::{FolderKind, FolderRefusal};
    let path = || PathBuf::from("above/keys");
    let kind = Some(FolderKind::State);
    let (at_file, at_folder) = (label.unwrap_or("File"), label.unwrap_or("Folder"));
    for (refusal, text) in [
        (
            FolderRefusal::Entry {
                kind,
                path: path(),
                reason,
            },
            format!(
                "opi-hub will not use keys in the state folder: it {shown}. {entry}. \
                 {at_file}: above/keys"
            ),
        ),
        (
            FolderRefusal::Folder {
                kind,
                path: path(),
                reason,
            },
            format!(
                "opi-hub will not use the state folder: it {shown}. {folder}. \
                 {at_folder}: above/keys"
            ),
        ),
        (
            FolderRefusal::Entry {
                kind: None,
                path: path(),
                reason,
            },
            format!("keys {shown}. {unnamed}. {at_file}: above/keys"),
        ),
        (
            FolderRefusal::Folder {
                kind: None,
                path: path(),
                reason,
            },
            format!("keys {shown}. {unnamed}. {at_folder}: above/keys"),
        ),
    ] {
        let error = std::io::Error::from(refusal);
        assert_eq!(error.to_string(), text);
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }
}

// Each reason has its own step, no text says to remove anything, and a
// text without a folder kind names no program and no setting
#[test]
fn a_refused_folder_or_entry_names_its_step_and_ends_with_the_path() {
    use crate::private::EntryReason;
    const OTHER_OWNER: u32 = u32::MAX - 1;
    const SETTING: &str = "--data-dir or OPI_HUB_DATA_DIR";
    let rights = if cfg!(windows) {
        "Make it owner-only (`icacls <path> /reset`)"
    } else {
        "Make it owner-only (`chmod go-rwx`)"
    };
    let back = "Give it back to your account (an administrator can)";
    let there = "Put the file or folder itself there";
    let away = "Move it out of the folder";
    let copy = "Make it a file of its own: copy it, then move the copy over it";
    let or_setting = format!(", or use {SETTING}");
    let or_yours = format!("{or_setting} for a folder of yours");
    let owned = format!("belongs to user id {OTHER_OWNER}");
    let ntfs = format!("Use {SETTING} for a folder on an NTFS drive");
    let open = format!("{rights}{or_setting}");
    for (reason, shown, unnamed, entry, folder, label) in [
        (
            EntryReason::Link,
            "is a link",
            there,
            format!("{there}{or_setting}"),
            format!("{there}{or_setting}"),
            Some("Link"),
        ),
        (
            EntryReason::Other,
            "is not a plain file",
            away,
            format!("{away}{or_setting}"),
            format!("{away}{or_setting}"),
            Some("Path"),
        ),
        (
            EntryReason::Owner(OTHER_OWNER),
            owned.as_str(),
            back,
            format!("{back}{or_yours}"),
            format!("{back}{or_yours}"),
            None,
        ),
        (
            EntryReason::Links(2),
            "has another hard link",
            copy,
            copy.to_owned(),
            copy.to_owned(),
            None,
        ),
        (
            EntryReason::Rights(0o640),
            "is readable by other accounts",
            rights,
            rights.to_owned(),
            open.clone(),
            None,
        ),
        (
            EntryReason::Rights(0o620),
            "is writable by other accounts",
            rights,
            rights.to_owned(),
            open.clone(),
            None,
        ),
        (
            EntryReason::NoAccessLists,
            "is on a drive that keeps no access lists",
            "It needs a drive that keeps access lists (NTFS)",
            ntfs.clone(),
            ntfs.clone(),
            None,
        ),
    ] {
        refused_with(reason, shown, unnamed, &entry, &folder, label);
    }
}

// Only open rights are fixed by rights, a link or an owner is not
#[test]
fn a_refused_parent_folder_gets_the_advice_its_reason_allows() {
    use crate::private::{EntryReason, FolderKind, FolderRefusal};
    const OTHER_OWNER: u32 = u32::MAX - 1;
    const SETTING: &str = "--data-dir or OPI_HUB_DATA_DIR";
    let close = if cfg!(windows) {
        "Its owner can take that away (`icacls <path> /reset`)"
    } else {
        "Its owner can take that away (`chmod go-w`)"
    };
    let owned = format!("belongs to user id {OTHER_OWNER}");
    for (reason, shown, hub_step, file_step) in [
        (
            EntryReason::Link,
            "is a link",
            format!(" opi-hub will not follow. Use {SETTING} with a path without it. Link"),
            "Choose another path.".to_owned(),
        ),
        (
            EntryReason::Owner(OTHER_OWNER),
            owned.as_str(),
            format!(". Use {SETTING} for a folder outside it. Folder above"),
            "Choose another path.".to_owned(),
        ),
        (
            EntryReason::Rights(0o777),
            "is writable by other accounts",
            format!(". {close}, or use {SETTING}. Folder above"),
            format!("{close}, or choose another path."),
        ),
    ] {
        for (kind, text) in [
            (
                Some(FolderKind::State),
                format!(
                    "opi-hub will not use the state folder: a folder above it {shown}{hub_step}: \
                     keys"
                ),
            ),
            (
                None,
                format!(
                    "keys, a folder on the path to the file, {shown}, so the file will not be \
                     used. {file_step}"
                ),
            ),
        ] {
            let path = PathBuf::from("keys");
            let error = std::io::Error::from(FolderRefusal::Parent { kind, path, reason });
            assert_eq!(error.to_string(), text);
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        }
    }
}

// Io and owner-only refusals give their OS error as source, others none
#[test]
fn every_folder_refusal_answers_its_inner_os_error_as_source_or_none() {
    use crate::private::{EntryReason, FolderKind, FolderRefusal, OwnerOnlyStep, WINDOWS_USER};
    use std::error::Error;
    const OS_CODE: i32 = 13;
    let io = FolderRefusal::Io(std::io::Error::from_raw_os_error(OS_CODE));
    assert_eq!(source_os_error(&io), Some(OS_CODE));
    let owner_only = FolderRefusal::OwnerOnly {
        step: OwnerOnlyStep::File,
        path: PathBuf::from("hub"),
        error: std::io::Error::from_raw_os_error(OS_CODE),
    };
    assert_eq!(source_os_error(&owner_only), Some(OS_CODE));
    let owner = FolderRefusal::Owner {
        kind: FolderKind::Run,
        path: PathBuf::from("hub"),
        owner: u32::MAX - 1,
        you: WINDOWS_USER,
    };
    assert!(owner.source().is_none(), "{owner}");
    let entry = FolderRefusal::Entry {
        kind: Some(FolderKind::Run),
        path: PathBuf::from("hub"),
        reason: EntryReason::Link,
    };
    assert!(entry.source().is_none(), "{entry}");
}

// Windows passes an entry of Administrators, Linux refuses root's
#[test]
fn the_windows_owner_check_passes_administrators_and_the_linux_entry_rule_refuses_root() {
    use crate::private::{
        Account, EntryReason, EntryVerdict, FolderFound, OwnerRules, WINDOWS_USER, account_number,
        entry_verdict_by,
    };
    let owner = account_number(Account::Administrators);
    assert!(OwnerRules::WINDOWS.owner_ok(owner, WINDOWS_USER));
    let windows = file_facts(owner, 1, 0o700);
    assert_eq!(
        entry_verdict_by(
            OwnerRules::WINDOWS,
            &windows,
            WINDOWS_USER,
            FolderFound::Private
        ),
        EntryVerdict::Use
    );
    assert!(!OwnerRules::POSIX.owner_ok(ROOT, USER));
    let linux = file_facts(ROOT, 1, 0o600);
    assert_eq!(
        entry_verdict_by(OwnerRules::POSIX, &linux, USER, FolderFound::Private),
        EntryVerdict::Refuse(EntryReason::Owner(ROOT))
    );
}

// Inherit-only entry for Everyone grants the object itself nothing
#[test]
fn an_inherit_only_entry_for_everyone_with_change_rights_grants_nothing() {
    use crate::private::{WINDOWS_USER, access_bits_of, parent_verdict};
    let entry = crate::private::AccessEntry {
        inherit_only: true,
        ..allowed(EVERYONE, 0x1 | 0x2 | 0x1_0000)
    };
    for folder in [false, true] {
        assert_eq!(access_bits_of(Some(&[entry][..]), folder, None), 0);
    }
    let folder = folder_facts(
        WINDOWS_USER,
        0o700 | access_bits_of(Some(&[entry][..]), true, None),
    );
    assert!(parent_verdict(
        folder.owner,
        folder.mode,
        WINDOWS_USER,
        false
    ));
}

// Other SIDs keep one number each, the refusal names their account
#[cfg(windows)]
#[test]
fn other_sids_keep_one_number_each_and_the_refusal_names_them_by_account() {
    use crate::private::windows::account_of;
    use crate::private::{Account, WINDOWS_USER, owner_name};
    use opi_os_security::{Sid, authenticated_users, everyone, user_sid};
    let user = user_sid().unwrap();
    let (everyone, signed_in) = (everyone(), authenticated_users());
    let number = |sid: &Sid| match account_of(sid, &user) {
        Account::Other(number) => number,
        other => panic!("{other:?}"),
    };
    let first = number(&everyone);
    let second = number(&signed_in);
    assert_eq!(number(&everyone), first);
    assert_ne!(first, second);
    for (number, sid) in [(first, &everyone), (second, &signed_in)] {
        assert!(number >= 2 && number != WINDOWS_USER, "{number}");
        assert_eq!(owner_name(number), sid.account_name().unwrap());
    }
}

// An entry whose SID is not read counts as another account
#[cfg(windows)]
#[test]
fn an_entry_with_no_sid_read_counts_as_another_account_and_reads() {
    use crate::private::windows::mapped;
    use opi_os_security::{Ace, AceKind, HandleFacts, user_sid};
    // Neither a read nor a change right: only an unknown entry reads
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let entry = Ace {
        sid: None,
        kind: AceKind::Other,
        mask: SYNCHRONIZE,
        inherited: false,
        inherit_only: false,
    };
    let facts = HandleFacts {
        reparse: false,
        folder: false,
        links: 1,
        owner: user_sid().unwrap(),
        access_list: Some(vec![entry]),
    };
    assert_eq!(mapped(facts).unwrap().mode, 0o744);
}

// Full access, as the entries of a folder Python made private
#[cfg(windows)]
const FULL_ACCESS: u32 = 0x1F_01FF;

// Folder facts owned by `owner` with one full-access entry for `sid`
#[cfg(windows)]
fn folder_with_one_entry(
    owner: opi_os_security::Sid,
    sid: opi_os_security::Sid,
) -> opi_os_security::HandleFacts {
    use opi_os_security::{Ace, AceKind, HandleFacts};
    let entry = Ace {
        sid: Some(sid),
        kind: AceKind::Allow,
        mask: FULL_ACCESS,
        inherited: false,
        inherit_only: false,
    };
    HandleFacts {
        reparse: false,
        folder: true,
        links: 1,
        owner,
        access_list: Some(vec![entry]),
    }
}

// An OWNER RIGHTS entry on the user's folder is the user's own entry
#[cfg(windows)]
#[test]
fn an_owner_rights_entry_on_the_users_folder_grants_others_nothing() {
    use crate::private::windows::mapped;
    use opi_os_security::{everyone, owner_rights, user_sid};
    let own = mapped(folder_with_one_entry(user_sid().unwrap(), owner_rights())).unwrap();
    assert_eq!(own.mode, 0o700);
    let open = mapped(folder_with_one_entry(user_sid().unwrap(), everyone())).unwrap();
    assert_ne!(open.mode, 0o700);
}

// Another owner fails the owner check; its OWNER RIGHTS entry is that owner's
#[cfg(windows)]
#[test]
fn a_folder_another_account_owns_fails_the_owner_check_with_an_owner_rights_entry() {
    use crate::private::windows::{account_of, mapped};
    use crate::private::{OwnerRules, WINDOWS_USER, account_number};
    use opi_os_security::{everyone, owner_rights, user_sid};
    let facts = mapped(folder_with_one_entry(everyone(), owner_rights())).unwrap();
    let owner = account_number(account_of(&everyone(), &user_sid().unwrap()));
    assert_eq!(facts.owner, owner);
    assert!(!OwnerRules::WINDOWS.owner_ok(facts.owner, WINDOWS_USER));
    // The entry is the owner's own, so no others bits
    assert_eq!(facts.mode, 0o700);
}

// An object owned by OWNER RIGHTS itself is another account
#[cfg(windows)]
#[test]
fn an_object_owned_by_owner_rights_fails_the_owner_check() {
    use crate::private::windows::mapped;
    use crate::private::{OwnerRules, WINDOWS_USER};
    use opi_os_security::owner_rights;
    let facts = mapped(folder_with_one_entry(owner_rights(), owner_rights())).unwrap();
    assert_ne!(facts.owner, WINDOWS_USER);
    assert!(!OwnerRules::WINDOWS.owner_ok(facts.owner, WINDOWS_USER));
}

// Walk of a drive path starts at that drive's root
#[cfg(windows)]
#[test]
fn a_drive_path_starts_its_walk_at_its_own_drive_root() {
    use crate::private::{Step, steps_of};
    let steps: Vec<Step> = steps_of(Path::new(r"D:\x")).into_iter().collect();
    assert_eq!(
        steps,
        [Step::Root(Some("D:".into())), Step::Name("x".into())]
    );
}

// OS error number of the io::Error an error gives as its source
fn source_os_error(error: &dyn std::error::Error) -> Option<i32> {
    error
        .source()
        .expect("no source")
        .downcast_ref::<std::io::Error>()
        .expect("not an io::Error")
        .raw_os_error()
}

// Error of a failed owner-only step names the step, path and OS error
#[cfg(unix)]
fn assert_owner_only_failure(error: &dyn std::error::Error, step: &str, path: &Path) {
    let code = nix::errno::Errno::EACCES as i32;
    let text = error.to_string();
    assert!(text.contains(&path.display().to_string()), "{text}");
    assert!(text.contains(&format!("make the {step} ")), "{text}");
    assert!(
        text.contains(&std::io::Error::from_raw_os_error(code).to_string()),
        "{text}"
    );
    assert_eq!(source_os_error(error), Some(code));
}

// Folder step that fails is named with the folder and the OS error
#[cfg(unix)]
#[test]
fn an_owner_only_folder_step_that_fails_names_the_folder_the_step_and_the_os_error() {
    use crate::private::{FolderKind, FolderRefusal, OWNER_ONLY_FAULT, PrivateFolder};
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("owner-only-folder-fails");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    OWNER_ONLY_FAULT.set(Some(nix::errno::Errno::EACCES as i32));
    let refusal = PrivateFolder::check(&dir, FolderKind::State).unwrap_err();
    OWNER_ONLY_FAULT.set(None);
    assert!(
        matches!(refusal, FolderRefusal::OwnerOnly { .. }),
        "{refusal:?}"
    );
    assert_owner_only_failure(&refusal, "folder", &dir);
    let _ = fs::remove_dir_all(&dir);
}

// File step that fails is named with the file and the OS error
#[cfg(unix)]
#[test]
fn an_owner_only_file_step_that_fails_names_the_file_the_step_and_the_os_error() {
    use crate::private::{EntryOpen, FolderKind, FolderRefusal, OWNER_ONLY_FAULT, PrivateFolder};
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("owner-only-file-fails");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let folder = PrivateFolder::check(&dir, FolderKind::State).unwrap();
    let file = dir.join("entry");
    fs::write(&file, b"x").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    OWNER_ONLY_FAULT.set(Some(nix::errno::Errno::EACCES as i32));
    let refusal = folder.open_entry("entry", EntryOpen::Read).unwrap_err();
    OWNER_ONLY_FAULT.set(None);
    assert!(
        matches!(refusal, FolderRefusal::OwnerOnly { .. }),
        "{refusal:?}"
    );
    assert_owner_only_failure(&refusal, "file", &file);
    let _ = fs::remove_dir_all(&dir);
}

// Guarded open keeps the refusal text and the OS error as its source
#[cfg(unix)]
#[test]
fn a_guarded_open_whose_owner_only_step_fails_keeps_the_text_and_the_os_error() {
    use crate::private::{FolderFound, OWNER_ONLY_FAULT, open_existing};
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("owner-only-open-fails");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let file = dir.join("entry");
    fs::write(&file, b"x").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    OWNER_ONLY_FAULT.set(Some(nix::errno::Errno::EACCES as i32));
    let options = fs::OpenOptions::new().read(true).clone();
    let error = open_existing(&file, &options, FolderFound::Private).unwrap_err();
    OWNER_ONLY_FAULT.set(None);
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_owner_only_failure(&error, "file", &file);
    let _ = fs::remove_dir_all(&dir);
}

// Read-only check refuses a loose last folder and leaves its rights
#[cfg(unix)]
#[test]
fn a_read_only_check_refuses_a_loose_last_folder_and_keeps_its_mode() {
    use crate::private::{EntryReason, FolderKind, FolderRefusal, PrivateFolder};
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("read-only-loose-folder");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
    let refusal = PrivateFolder::check_read_only(&dir, FolderKind::Run).unwrap_err();
    assert!(
        matches!(
            &refusal,
            FolderRefusal::Folder { path, reason: EntryReason::Rights(_), .. } if *path == dir
        ),
        "{refusal:?}"
    );
    let mode = fs::metadata(&dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o750, "{mode:o}");
    let _ = fs::remove_dir_all(&dir);
}

// Read-only check makes no missing folder, last or in the middle
#[cfg(unix)]
#[test]
fn a_read_only_check_makes_no_missing_folder() {
    use crate::private::{FolderKind, FolderRefusal, PrivateFolder};
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("read-only-missing");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    for (path, made) in [
        (dir.join("run"), dir.join("run")),
        (dir.join("middle").join("run"), dir.join("middle")),
    ] {
        let refusal = PrivateFolder::check_read_only(&path, FolderKind::Run).unwrap_err();
        assert!(
            matches!(&refusal, FolderRefusal::Io(error) if error.kind() == std::io::ErrorKind::NotFound),
            "{refusal:?}"
        );
        assert!(!made.exists(), "{}", made.display());
    }
    let _ = fs::remove_dir_all(&dir);
}

// Read-only folder refuses a loose entry and leaves its rights
#[cfg(unix)]
#[test]
fn a_read_only_folder_refuses_a_loose_entry_and_keeps_its_mode() {
    use crate::private::{EntryOpen, EntryReason, FolderKind, FolderRefusal, PrivateFolder};
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("read-only-loose-entry");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let file = dir.join("entry");
    fs::write(&file, b"x").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    let folder = PrivateFolder::check_read_only(&dir, FolderKind::Run).unwrap();
    let refusal = folder.open_entry("entry", EntryOpen::Read).unwrap_err();
    assert!(
        matches!(
            &refusal,
            FolderRefusal::Entry { path, reason: EntryReason::Rights(_), .. } if *path == file
        ),
        "{refusal:?}"
    );
    let mode = fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o644, "{mode:o}");
    let _ = fs::remove_dir_all(&dir);
}

// Read-only check reads an entry, a missing one is not found
#[cfg(unix)]
#[test]
fn a_read_only_check_reads_an_entry_of_a_private_path() {
    use crate::private::{FolderKind, FolderRefusal, PrivateFolder};
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("read-only-reads");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let file = dir.join("entry");
    fs::write(&file, b"bytes").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let folder = PrivateFolder::check_read_only(&dir, FolderKind::Run).unwrap();
    assert_eq!(folder.read_existing("entry").unwrap(), b"bytes");
    let missing = folder.read_existing("absent").unwrap_err();
    assert!(
        matches!(&missing, FolderRefusal::Io(error) if error.kind() == std::io::ErrorKind::NotFound),
        "{missing:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// A name with no entry is not an entry, and reads as no entry
#[test]
fn a_missing_name_is_not_an_entry() {
    use crate::private::{FolderKind, PrivateFolder};
    let dir = scratch("missing-name");
    let folder = PrivateFolder::check(&dir.join("state"), FolderKind::State).unwrap();
    assert!(!folder.has_entry("absent").unwrap());
    assert!(folder.read_entry("absent").unwrap().is_none());
    let _ = fs::remove_dir_all(&dir);
}

// Two appends through two opens keep both lines, a link is refused
#[test]
fn an_append_entry_appends_and_refuses_a_link() {
    use crate::private::{EntryOpen, FolderKind, PrivateFolder};
    let dir = scratch("append-entry");
    let state = dir.join("state");
    let folder = PrivateFolder::check(&state, FolderKind::State).unwrap();
    for line in ["one\n", "two\n"] {
        let mut file = folder.open_entry("log", EntryOpen::Append).unwrap();
        file.write_all(line.as_bytes()).unwrap();
    }
    assert_eq!(fs::read_to_string(state.join("log")).unwrap(), "one\ntwo\n");
    #[cfg(unix)]
    {
        fs::write(dir.join("target"), "kept").unwrap();
        std::os::unix::fs::symlink(dir.join("target"), state.join("linked")).unwrap();
        let refused = folder.open_entry("linked", EntryOpen::Append);
        assert!(refused.is_err(), "{refused:?}");
        assert_eq!(fs::read_to_string(dir.join("target")).unwrap(), "kept");
    }
    let _ = fs::remove_dir_all(&dir);
}

// A rename by name replaces the entry at the new name
#[test]
fn a_renamed_entry_replaces_its_target() {
    use crate::private::{FolderKind, PrivateFolder};
    let dir = scratch("renamed-entry");
    let state = dir.join("state");
    let folder = PrivateFolder::check(&state, FolderKind::State).unwrap();
    fs::write(state.join("new"), "new").unwrap();
    fs::write(state.join("old"), "old").unwrap();
    folder.rename_entry("new", "old").unwrap();
    assert!(!folder.has_entry("new").unwrap());
    assert_eq!(fs::read_to_string(state.join("old")).unwrap(), "new");
    let _ = fs::remove_dir_all(&dir);
}

// A folder at an entry name is a read error, never a missing entry
#[test]
fn a_folder_at_an_entry_name_is_a_read_error_not_missing() {
    use crate::private::{FolderKind, PrivateFolder};
    let dir = scratch("folder-at-entry");
    let state = dir.join("state");
    let folder = PrivateFolder::check(&state, FolderKind::State).unwrap();
    fs::create_dir(state.join("entry")).unwrap();
    assert!(folder.has_entry("entry").unwrap());
    let read = folder.read_entry("entry");
    assert!(read.is_err(), "{read:?}");
    let _ = fs::remove_dir_all(&dir);
}

// A linked folder and a .. step: the resolved path drops both, the
// spelling keeps them
#[cfg(unix)]
#[test]
fn the_named_path_resolves_a_linked_folder_and_a_parent_step() {
    use crate::private::{NamedEntry, OtherFile, check_named_path};
    use crate::test_support::OWNER_ONLY_FILE;
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("named-path-resolved");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let real = dir.join("real");
    fs::create_dir_all(real.join("sub")).unwrap();
    let file = real.join("key");
    fs::write(&file, b"key").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(OWNER_ONLY_FILE)).unwrap();
    std::os::unix::fs::symlink(&real, dir.join("via")).unwrap();
    // A relative target keeps the link folder, so its name must go
    std::os::unix::fs::symlink("real", dir.join("near")).unwrap();
    let direct = fs::canonicalize(&real).unwrap().join("key");
    for spelling in [
        dir.join("via").join("key"),
        real.join("sub").join("..").join("key"),
        dir.join("via").join("sub").join("..").join("key"),
        dir.join("near").join("key"),
    ] {
        let named = check_named_path(&spelling, OtherFile::Closed).unwrap();
        assert_eq!(named.resolved, direct, "{}", spelling.display());
        assert_eq!(named.walked, spelling);
        assert!(matches!(named.entry, NamedEntry::Own(_)));
    }
    let _ = fs::remove_dir_all(&dir);
}

// Print why a test did not run here and say it did not
#[cfg(unix)]
fn skipped(test: &str, reason: &str) {
    eprintln!("skipped: {test}: {reason}");
}

// Owner-only folder rights (unix permission bits)
#[cfg(unix)]
const OWNER_ONLY_FOLDER: u32 = 0o700;

// Create own owner-only file name in dir
#[cfg(unix)]
fn own_file(dir: &Path, name: &str) -> PathBuf {
    let file = dir.join(name);
    fs::write(&file, b"bytes").unwrap();
    crate::test_support::set_mode(&file, crate::test_support::OWNER_ONLY_FILE).unwrap();
    file
}

// Own 0700 folder holding real, a folder or file, and a link to it
#[cfg(unix)]
fn scratch_with_link(test: &str, folder: bool) -> PathBuf {
    let dir = scratch(test);
    crate::test_support::set_mode(&dir, OWNER_ONLY_FOLDER).unwrap();
    let link = if folder {
        fs::create_dir(dir.join("real")).unwrap();
        "to_dir"
    } else {
        own_file(&dir, "real");
        "to_file"
    };
    std::os::unix::fs::symlink("real", dir.join(link)).unwrap();
    dir
}

// A file at a folder name is refused as not a folder
#[cfg(unix)]
#[test]
fn a_file_at_a_folder_name_is_not_a_folder() {
    use crate::private::{FolderKind, FolderRefusal, PrivateFolder};
    let dir = scratch("file-at-folder");
    let file = own_file(&dir, "f");
    let refused = PrivateFolder::check(&file, FolderKind::Run).unwrap_err();
    assert!(
        matches!(&refused, FolderRefusal::Io(error) if error.kind() == std::io::ErrorKind::NotADirectory),
        "{refused:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// A file at an inner folder's path is refused, never taken as the
// folder; a folder beside it in the same parent is taken
#[test]
fn an_inner_folder_at_a_files_path_is_refused() {
    use crate::private::{FolderKind, PrivateFolder};
    let dir = scratch("inner-at-file");
    let file = dir.join("f");
    fs::write(&file, b"bytes").unwrap();
    for kind in [None, Some(FolderKind::State)] {
        assert!(PrivateFolder::inner(&file, kind).is_err(), "{kind:?}");
        PrivateFolder::inner(&dir.join("folder"), kind).unwrap();
    }
    assert_eq!(fs::read(&file).unwrap(), b"bytes");
    let _ = fs::remove_dir_all(&dir);
}

// A record sync refuses a file or a link where its folder should be
#[cfg(unix)]
#[test]
fn a_record_sync_refuses_a_file_or_link_at_its_folder() {
    let dir = scratch_with_link("sync-file-or-link", true);
    let file = own_file(&dir, "f");
    assert!(crate::sync_folder(&file.join("records.json")).is_err());
    assert!(crate::sync_folder(&dir.join("to_dir").join("records.json")).is_err());
    crate::sync_folder(&dir.join("real").join("records.json")).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

// A folder entry that only reads maps to read bits, not add-name ones
#[test]
fn a_read_only_entry_on_a_folder_reads_as_read_bits() {
    use crate::private::access_bits_of;
    assert_eq!(
        access_bits_of(Some(&[allowed(EVERYONE, 0x1)]), true, None),
        0o044
    );
}

// Each read and change right alone maps to its mode bits
#[test]
fn each_read_and_change_bit_alone_maps_to_its_mode_bits() {
    use crate::private::access_bits_of;
    // FILE_READ_DATA, GENERIC_READ, GENERIC_ALL, MAXIMUM_ALLOWED
    let read = [0x1, 0x8000_0000, 0x1000_0000, 0x0200_0000];
    // FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_EA, FILE_DELETE_CHILD,
    // FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE,
    // GENERIC_ALL, MAXIMUM_ALLOWED
    let change = [
        0x2,
        0x4,
        0x10,
        0x40,
        0x100,
        0x1_0000,
        0x4_0000,
        0x8_0000,
        0x4000_0000,
        0x1000_0000,
        0x0200_0000,
    ];
    let bits = |right| access_bits_of(Some(&[allowed(EVERYONE, right)]), false, None);
    for right in read {
        assert_eq!(bits(right) & 0o044, 0o044, "{right:#x}");
    }
    for right in change {
        assert_eq!(bits(right) & 0o022, 0o022, "{right:#x}");
    }
}

// A chain of exactly forty links on a path is followed
#[cfg(unix)]
#[test]
fn a_chain_of_forty_links_is_followed() {
    use crate::private::{FolderKind, PrivateFolder};
    use crate::test_support::set_mode;
    let dir = scratch("forty-links");
    set_mode(&dir, OWNER_ONLY_FOLDER).unwrap();
    fs::create_dir(dir.join("target")).unwrap();
    set_mode(&dir.join("target"), OWNER_ONLY_FOLDER).unwrap();
    // l1 -> l2 -> ... -> l40 -> target
    let chain = 40;
    for link in 1..=chain {
        let next = if link == chain {
            "target".to_owned()
        } else {
            format!("l{}", link + 1)
        };
        std::os::unix::fs::symlink(next, dir.join(format!("l{link}"))).unwrap();
    }
    PrivateFolder::check(&dir.join("l1").join("run"), FolderKind::Run).unwrap();
    assert!(dir.join("target").join("run").is_dir());
    let _ = fs::remove_dir_all(&dir);
}

// An inner folder another account owns is refused by its owner
#[cfg(unix)]
#[test]
fn an_inner_folder_of_another_account_is_refused_by_owner() {
    use crate::private::{EntryReason, FolderKind, FolderRefusal, PrivateFolder};
    use crate::test_support::{OTHER_UID, is_root};
    use std::os::unix::fs::MetadataExt;
    let test = "an_inner_folder_of_another_account_is_refused_by_owner";
    let dir = scratch("inner-other-owner");
    let (folder, owner) = if is_root() {
        // Never a system folder: a fix would change its rights
        let folder = dir.join("other");
        fs::create_dir(&folder).unwrap();
        nix::unistd::chown(&folder, Some(nix::unistd::Uid::from_raw(OTHER_UID)), None).unwrap();
        (folder, OTHER_UID)
    } else {
        let usr = PathBuf::from("/usr");
        match fs::symlink_metadata(&usr) {
            Ok(facts) if facts.is_dir() && facts.uid() == ROOT => (usr, ROOT),
            _ => {
                skipped(test, "/usr is missing or not a root folder");
                let _ = fs::remove_dir_all(&dir);
                return;
            }
        }
    };
    let refused = PrivateFolder::inner(&folder, Some(FolderKind::Run)).unwrap_err();
    assert!(
        matches!(
            &refused,
            FolderRefusal::Folder { reason: EntryReason::Owner(found), .. } if *found == owner
        ),
        "{refused:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// A read that fails for a reason other than no entry is an error
#[cfg(unix)]
#[test]
fn a_read_error_is_not_a_missing_entry() {
    use crate::private::{FolderKind, FolderRefusal, PrivateFolder};
    // Longer than any file name the system takes
    const TOO_LONG: usize = 300;
    let dir = scratch("read-error");
    let folder = PrivateFolder::check(&dir.join("state"), FolderKind::State).unwrap();
    let read = folder.read_entry(&"a".repeat(TOO_LONG));
    assert!(matches!(&read, Err(FolderRefusal::Io(_))), "{read:?}");
    let _ = fs::remove_dir_all(&dir);
}

// A folder the walk may not make is a permission error, not missing
#[cfg(unix)]
#[test]
fn a_refused_make_is_a_permission_error() {
    use crate::private::{FolderKind, FolderRefusal, PrivateFolder};
    use crate::test_support::{is_root, set_mode};
    if is_root() {
        skipped(
            "a_refused_make_is_a_permission_error",
            "root makes the folder",
        );
        return;
    }
    let dir = scratch("refused-make");
    let read_only = dir.join("ro");
    fs::create_dir(&read_only).unwrap();
    set_mode(&read_only, 0o500).unwrap();
    let refused = PrivateFolder::check(&read_only.join("run"), FolderKind::Run).unwrap_err();
    set_mode(&read_only, OWNER_ONLY_FOLDER).unwrap();
    assert!(
        matches!(&refused, FolderRefusal::Io(error) if error.kind() == std::io::ErrorKind::PermissionDenied),
        "{refused:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// Another account's named file is given closed, and refused when opened
#[cfg(unix)]
#[test]
fn another_account_s_named_file_is_checked_closed_and_refused_open() {
    use crate::private::{NamedEntry, OtherFile, check_named_path};
    use crate::test_support::is_root;
    use std::os::unix::fs::MetadataExt;
    let test = "another_account_s_named_file_is_checked_closed_and_refused_open";
    if is_root() {
        skipped(test, "root opens every file");
        return;
    }
    // Owned by the first process's account, never readable by others
    let file = Path::new("/proc/1/environ");
    let user = nix::unistd::getuid().as_raw();
    match fs::symlink_metadata(file) {
        Ok(facts) if facts.uid() != user => {}
        _ => {
            skipped(test, "/proc/1/environ is missing or the user's");
            return;
        }
    }
    let closed = check_named_path(file, OtherFile::Closed).unwrap();
    assert!(
        matches!(closed.entry, NamedEntry::Other { file: None, .. }),
        "{:?}",
        closed.entry
    );
    assert!(check_named_path(file, OtherFile::Open).is_err());
}

// An atomic write refuses a folder at its temporary name
#[cfg(unix)]
#[test]
fn an_atomic_write_refuses_a_folder_at_its_temporary_name() {
    let dir = scratch("temporary-folder");
    let target = dir.join("target");
    fs::create_dir(dir.join(temporary_name("target", Temporary::Fixed))).unwrap();
    let error =
        write_private_atomic(&target, b"bytes", Temporary::Fixed, Durability::Plain).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists, "{error:?}");
    assert!(!target.exists());
    let _ = fs::remove_dir_all(&dir);
}

// A folder whose sync fails gives the error back
#[cfg(target_os = "linux")]
#[test]
fn a_folder_sync_error_is_returned() {
    // A kernel settings folder refuses a sync
    assert!(crate::sync_folder(Path::new("/proc/sys/x")).is_err());
}

// The folder open refuses a link and opens the folder by its own name
#[cfg(unix)]
#[test]
fn the_folder_open_refuses_a_link() {
    use crate::private::posix::{open_folder, open_path};
    use std::ffi::OsStr;
    let dir = scratch_with_link("folder-open-link", true);
    let folder = open_path(&dir).unwrap();
    assert!(open_folder(&folder, OsStr::new("to_dir"), false).is_err());
    open_folder(&folder, OsStr::new("real"), false).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

// The entry open refuses a link and opens the file by its own name
#[cfg(unix)]
#[test]
fn the_entry_open_refuses_a_link() {
    use crate::private::EntryOpen;
    use crate::private::posix::{open_entry, open_path};
    use std::ffi::OsStr;
    let dir = scratch_with_link("entry-open-link", false);
    let folder = open_path(&dir).unwrap();
    assert!(open_entry(&folder, OsStr::new("to_file"), EntryOpen::Read).is_err());
    open_entry(&folder, OsStr::new("real"), EntryOpen::Read).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

// The guard flags refuse a link and open the file by its own path
#[cfg(unix)]
#[test]
fn the_guard_flags_refuse_a_link() {
    use crate::private::posix::guard_flags;
    let dir = scratch_with_link("guard-flags-link", false);
    let mut options = fs::OpenOptions::new();
    options.read(true);
    guard_flags(&mut options);
    assert!(options.open(dir.join("to_file")).is_err());
    options.open(dir.join("real")).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

// A group is own only when every member it lists is the user
#[cfg(unix)]
#[test]
fn the_group_is_own_only_when_every_member_is_the_user() {
    use crate::private::posix::members_alone;
    let (me, other) = ("me".to_owned(), "other".to_owned());
    assert!(members_alone(&[], &me));
    assert!(members_alone(std::slice::from_ref(&me), &me));
    assert!(!members_alone(std::slice::from_ref(&other), &me));
    assert!(!members_alone(&[me.clone(), other], &me));
}
