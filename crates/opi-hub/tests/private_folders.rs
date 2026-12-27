//! Run and state folder checks of built opi-hub (links, owners, rights)
#![cfg(target_os = "linux")]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use common::{DATA_FOLDER_DOCS, TestHome, data_args, entry_refusal, logged, stop_hub};
use opi_crash::private::owner_name;
use opi_crash::test_support::{
    OPEN_FOLDER, OTHER_UID, OWNER_ONLY_FILE, STICKY_OPEN_FOLDER, is_root, mode, set_mode,
};
use opi_spawn::RunningHub;

mod common;

const OWNER_ONLY_FOLDER: u32 = 0o700;
const GROUP_FOLDER: u32 = 0o775;
const LOOSE_FILE: u32 = 0o664;
const KEPT: &[u8] = b"kept\n";
// Lock left by a stopped hub (pid and mark)
const LEFT_LOCK: &[u8] = b"4000000 0\n";
// User family the hub writes into its families file
const USER_FAMILY: &str = "../opi-target-catalog/tests/fixtures/catalog/user-debug-only.yaml";

// Scratch home, state, runtime and target folders of one test hub
struct Floor {
    test: TestHome,
}

impl Floor {
    fn new() -> Self {
        Self {
            test: TestHome::create(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.test.path(name)
    }

    // Make owner-only folder name in the scratch folder
    fn folder(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        fs::create_dir_all(&path).unwrap();
        set_mode(&path, OWNER_ONLY_FOLDER).unwrap();
        path
    }

    // State folder of the XDG rows
    fn xdg_state(&self) -> PathBuf {
        self.test.state.join("opi-hub")
    }

    // Stderr of a hub start that must fail with exit 1
    fn refused(&self, args: &[&OsStr], changes: &[(&str, &OsStr)]) -> String {
        self.test.refused(args, changes)
    }

    fn started(&self, args: &[&OsStr], changes: &[(&str, &OsStr)]) -> RunningHub {
        self.test.started(args, changes)
    }

    // Start, stop, then read hub log in log folder
    fn run_log(&self, args: &[&OsStr], changes: &[(&str, &OsStr)], log_dir: &Path) -> String {
        stop_hub(self.started(args, changes));
        fs::read_to_string(log_dir.join("hub.log")).unwrap()
    }
}

// Owner refusal start and end, the owner name between them
fn owner_refusal_parts(path: &Path) -> (String, String) {
    (
        format!("opi-hub: Folder: {}\nIt belongs to ", path.display()),
        format!(", so OPI will not use it\nSee <{DATA_FOLDER_DOCS}>\n"),
    )
}

// Fact of an open folder above the run folder
const ABOVE_OPEN: &str = "is a folder above the run folder and is writable by other accounts";

// Write file name outside the hub folders, with known bytes
fn outside_file(floor: &Floor, name: &str) -> PathBuf {
    let path = floor.path(name);
    fs::write(&path, KEPT).unwrap();
    path
}

// Families file the hub wrote in the run folder
fn families_file(run_dir: &Path) -> String {
    fs::read_dir(run_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .find(|name| opi_protocol::families_file_digest(name).is_some())
        .expect("no families file written")
}

// Data folder whose user targets hold one family, after a clean start
fn data_dir_with_families(floor: &Floor) -> PathBuf {
    let data_dir = floor.folder("data");
    fs::create_dir_all(&floor.test.targets.user_targets).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join(USER_FAMILY);
    fs::copy(
        &fixture,
        floor.test.targets.user_targets.join("user-debug-only.yaml"),
    )
    .unwrap();
    stop_hub(floor.started(&data_args(&data_dir), &[]));
    data_dir
}

#[test]
fn a_loose_data_folder_is_made_owner_only() {
    let floor = Floor::new();
    let data_dir = floor.folder("data");
    set_mode(&data_dir, OPEN_FOLDER).unwrap();
    let hub = floor.started(&data_args(&data_dir), &[]);
    assert_eq!(mode(&data_dir).unwrap(), OWNER_ONLY_FOLDER);
    stop_hub(hub);
}

#[test]
fn a_data_folder_named_with_a_last_parent_step_is_used() {
    let floor = Floor::new();
    let data_dir = floor.folder("data");
    fs::create_dir(data_dir.join("inner")).unwrap();
    let named = data_dir.join("inner").join("..");
    let hub = floor.started(&data_args(&named), &[]);
    assert!(data_dir.join("hub.lock").exists());
    assert!(!data_dir.join("inner").join("hub.lock").exists());
    stop_hub(hub);
}

// Folder of root, or one given away when the test runs as root
#[test]
fn a_data_folder_of_another_account_stops_the_hub_with_the_owner_refusal() {
    let floor = Floor::new();
    let (data_dir, owner) = if is_root() {
        let data_dir = floor.folder("data");
        std::os::unix::fs::chown(&data_dir, Some(OTHER_UID), None).unwrap();
        (data_dir, None)
    } else {
        (PathBuf::from("/usr/share"), Some("root"))
    };
    let stderr = floor.refused(&data_args(&data_dir), &[]);
    let (start, end) = owner_refusal_parts(&data_dir);
    assert!(stderr.starts_with(&start), "{stderr}");
    assert!(stderr.ends_with(&end), "{stderr}");
    let named = &stderr[start.len()..stderr.len() - end.len()];
    match owner {
        Some(owner) => assert_eq!(named, owner),
        None => assert_eq!(named, owner_name(OTHER_UID)),
    }
}

#[test]
fn a_run_folder_that_is_a_link_stops_the_hub() {
    let floor = Floor::new();
    let real = floor.folder("real");
    let data_dir = floor.path("data");
    symlink(&real, &data_dir).unwrap();
    let stderr = floor.refused(&data_args(&data_dir), &[]);
    assert_eq!(stderr, entry_refusal("Link", &data_dir, "is a link", "it"));
}

#[test]
fn a_parent_link_in_a_sticky_open_folder_stops_the_hub() {
    let floor = Floor::new();
    let real = floor.folder("real");
    let sticky = floor.folder("sticky");
    set_mode(&sticky, STICKY_OPEN_FOLDER).unwrap();
    let parent = sticky.join("parent");
    symlink(&real, &parent).unwrap();
    let stderr = floor.refused(&data_args(&parent.join("data")), &[]);
    let fact = "is a link another account could have made";
    assert_eq!(
        stderr,
        entry_refusal("Link", &parent, fact, "the run folder")
    );
}

#[test]
fn a_data_folder_under_an_open_folder_stops_the_hub() {
    let floor = Floor::new();
    let open = floor.folder("open");
    set_mode(&open, OPEN_FOLDER).unwrap();
    let stderr = floor.refused(&data_args(&open.join("data")), &[]);
    assert_eq!(
        stderr,
        entry_refusal("Folder above", &open, ABOVE_OPEN, "the run folder")
    );
}

// Link of the user to a folder under an open folder is walked
#[test]
fn a_parent_link_to_a_folder_under_an_open_folder_stops_the_hub() {
    let floor = Floor::new();
    let open = floor.folder("open");
    set_mode(&open, OPEN_FOLDER).unwrap();
    let target = open.join("target");
    fs::create_dir(&target).unwrap();
    set_mode(&target, OWNER_ONLY_FOLDER).unwrap();
    let link = floor.folder("mine").join("link");
    symlink(&target, &link).unwrap();
    let stderr = floor.refused(&data_args(&link.join("data")), &[]);
    assert_eq!(
        stderr,
        entry_refusal("Folder above", &open, ABOVE_OPEN, "the run folder")
    );
}

#[test]
fn an_xdg_runtime_folder_under_an_open_folder_stops_the_hub() {
    let floor = Floor::new();
    let open = floor.folder("open");
    set_mode(&open, OPEN_FOLDER).unwrap();
    let stderr = floor.refused(&[], &[("XDG_RUNTIME_DIR", open.as_os_str())]);
    assert_eq!(
        stderr,
        entry_refusal("Folder above", &open, ABOVE_OPEN, "the run folder")
    );
}

#[test]
fn a_parent_link_in_a_private_folder_is_followed() {
    let floor = Floor::new();
    let real = floor.folder("real");
    let private = floor.folder("private");
    let parent = private.join("parent");
    symlink(&real, &parent).unwrap();
    let hub = floor.started(&data_args(&parent.join("data")), &[]);
    assert!(real.join("data").join("hub.lock").exists());
    stop_hub(hub);
}

// Link to itself stops walk at link cap, hub does not hang
#[test]
fn a_link_cycle_above_the_data_folder_stops_the_hub() {
    let floor = Floor::new();
    let cycle = floor.folder("private").join("cycle");
    symlink("cycle", &cycle).unwrap();
    let stderr = floor.refused(&data_args(&cycle.join("data")), &[]);
    let fact = "leads through more than 40 links";
    assert_eq!(
        stderr,
        entry_refusal("Link", &cycle, fact, "the run folder")
    );
}

// Link to missing target folder makes nothing at the target
#[test]
fn a_parent_link_to_a_missing_folder_stops_the_hub_and_makes_nothing() {
    let floor = Floor::new();
    let private = floor.folder("private");
    let link = private.join("link");
    symlink("missing", &link).unwrap();
    let stderr = floor.refused(&data_args(&link.join("data")), &[]);
    assert_eq!(stderr, "opi-hub: No such file or directory (os error 2)\n");
    assert!(!private.join("missing").exists(), "{stderr}");
}

// Missing folder after link target is made as without link
#[test]
fn a_missing_folder_below_a_followed_link_is_made_owner_only() {
    let floor = Floor::new();
    let real = floor.folder("real");
    let link = floor.folder("private").join("link");
    symlink(&real, &link).unwrap();
    let hub = floor.started(&data_args(&link.join("sub").join("data")), &[]);
    assert_eq!(mode(&real.join("sub")).unwrap(), OWNER_ONLY_FOLDER);
    assert_eq!(
        mode(&real.join("sub").join("data")).unwrap(),
        OWNER_ONLY_FOLDER
    );
    assert!(real.join("sub").join("data").join("hub.lock").exists());
    stop_hub(hub);
}

#[test]
fn the_default_state_and_run_folders_are_owner_only() {
    let floor = Floor::new();
    let unset = [
        ("XDG_STATE_HOME", OsStr::new("")),
        ("XDG_RUNTIME_DIR", OsStr::new("")),
    ];
    let hub = floor.started(&[], &unset);
    let state = floor.test.home.join(".local/state/opi-hub");
    assert_eq!(mode(&state).unwrap(), OWNER_ONLY_FOLDER);
    assert_eq!(mode(&state.join("run")).unwrap(), OWNER_ONLY_FOLDER);
    stop_hub(hub);
}

#[test]
fn a_start_entry_that_is_a_link_stops_the_hub() {
    for name in [
        "hub.instance.lock",
        "hub.lock",
        "endpoint.json",
        "hub.state.lock",
    ] {
        let floor = Floor::new();
        let data_dir = floor.folder("data");
        let target = outside_file(&floor, "outside");
        symlink(&target, data_dir.join(name)).unwrap();
        if name == "endpoint.json" {
            fs::write(data_dir.join("hub.lock"), LEFT_LOCK).unwrap();
            set_mode(&data_dir.join("hub.lock"), OWNER_ONLY_FILE).unwrap();
        }
        let stderr = floor.refused(&data_args(&data_dir), &[]);
        assert_eq!(
            stderr,
            entry_refusal("Link", &data_dir.join(name), "is a link", "it")
        );
        assert_eq!(fs::read(&target).unwrap(), KEPT, "{name}");
    }
}

#[test]
fn a_written_whole_entry_link_is_replaced_and_its_target_kept() {
    let floor = Floor::new();
    let data_dir = data_dir_with_families(&floor);
    for name in ["operator.token".to_owned(), families_file(&data_dir)] {
        let target = outside_file(&floor, &format!("outside-{name}"));
        let _ = fs::remove_file(data_dir.join(&name));
        symlink(&target, data_dir.join(&name)).unwrap();
        let hub = floor.started(&data_args(&data_dir), &[]);
        assert!(
            !fs::symlink_metadata(data_dir.join(&name))
                .unwrap()
                .is_symlink()
        );
        stop_hub(hub);
        assert_eq!(fs::read(&target).unwrap(), KEPT, "{name}");
    }
}

#[test]
fn a_loose_families_file_is_written_owner_only() {
    let floor = Floor::new();
    let data_dir = data_dir_with_families(&floor);
    let families = data_dir.join(families_file(&data_dir));
    set_mode(&families, LOOSE_FILE).unwrap();
    let hub = floor.started(&data_args(&data_dir), &[]);
    assert_eq!(mode(&families).unwrap(), OWNER_ONLY_FILE);
    stop_hub(hub);
}

#[test]
fn a_loose_lock_left_by_a_stopped_hub_is_made_owner_only() {
    let floor = Floor::new();
    let data_dir = floor.folder("data");
    let lock = data_dir.join("hub.lock");
    fs::write(&lock, LEFT_LOCK).unwrap();
    set_mode(&lock, LOOSE_FILE).unwrap();
    let hub = floor.started(&data_args(&data_dir), &[]);
    assert_eq!(mode(&lock).unwrap(), OWNER_ONLY_FILE);
    stop_hub(hub);
}

// Loose run folder with a loose lock and loose log folder likewise
#[test]
fn a_loose_entry_in_a_loose_folder_stops_the_hub() {
    for row in ["hub.lock", "hub.log"] {
        let floor = Floor::new();
        let data_dir = floor.folder("data");
        let (folder, entry) = if row == "hub.lock" {
            (data_dir.clone(), data_dir.join("hub.lock"))
        } else {
            let logs = floor.folder("data/logs");
            (logs.clone(), logs.join("hub.log"))
        };
        fs::write(&entry, LEFT_LOCK).unwrap();
        set_mode(&entry, LOOSE_FILE).unwrap();
        set_mode(&folder, OPEN_FOLDER).unwrap();
        let stderr = floor.refused(&data_args(&data_dir), &[]);
        assert_eq!(
            stderr,
            entry_refusal("File", &entry, "is writable by other accounts", "it"),
            "{row}"
        );
    }
}

#[test]
fn a_lock_with_a_second_hard_link_stops_the_hub() {
    for name in ["hub.lock", "hub.instance.lock"] {
        let floor = Floor::new();
        let data_dir = floor.folder("data");
        let other = outside_file(&floor, "other");
        set_mode(&other, OWNER_ONLY_FILE).unwrap();
        fs::hard_link(&other, data_dir.join(name)).unwrap();
        let stderr = floor.refused(&data_args(&data_dir), &[]);
        let fact = "has another hard link";
        assert_eq!(
            stderr,
            entry_refusal("File", &data_dir.join(name), fact, "it")
        );
        assert_eq!(fs::read(&other).unwrap(), KEPT, "{name}");
    }
}

#[test]
fn a_hard_linked_temporary_leaves_the_other_name_alone() {
    let floor = Floor::new();
    let data_dir = floor.folder("data");
    let other = outside_file(&floor, "other");
    fs::hard_link(&other, data_dir.join("endpoint.json.tmp")).unwrap();
    let hub = floor.started(&data_args(&data_dir), &[]);
    assert_eq!(fs::read(&other).unwrap(), KEPT);
    stop_hub(hub);
}

// Linked logs or run folder stops start, linked images folder is logged
#[test]
fn a_subfolder_that_is_a_link_is_refused() {
    for row in ["logs", "run", "images"] {
        let floor = Floor::new();
        let outside = floor.folder("outside");
        fs::write(outside.join("kept"), KEPT).unwrap();
        let state = floor.xdg_state();
        fs::create_dir_all(&state).unwrap();
        set_mode(&state, OWNER_ONLY_FOLDER).unwrap();
        let link = state.join(row);
        symlink(&outside, &link).unwrap();
        let unset_runtime = [("XDG_RUNTIME_DIR", OsStr::new(""))];
        match row {
            "logs" => {
                let stderr = floor.refused(&[], &[]);
                assert_eq!(stderr, entry_refusal("Link", &link, "is a link", "it"));
            }
            "run" => {
                let stderr = floor.refused(&[], &unset_runtime);
                assert_eq!(stderr, entry_refusal("Link", &link, "is a link", "it"));
            }
            _ => {
                let log = floor.run_log(&[], &[], &state.join("logs"));
                let refusal = entry_refusal("Link", &link, "is a link", "it");
                let expected = format!("folder {} not read: {}", link.display(), logged(&refusal));
                assert!(log.contains(&expected), "{log}");
            }
        }
        let names: Vec<OsString> = fs::read_dir(&outside)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [OsString::from("kept")], "{row}");
        assert_eq!(fs::read(outside.join("kept")).unwrap(), KEPT, "{row}");
    }
}

#[test]
fn a_crash_folder_link_warns_and_the_hub_starts() {
    let floor = Floor::new();
    let data_dir = floor.folder("data");
    let logs = floor.folder("data/logs");
    let outside = floor.folder("outside");
    fs::write(outside.join("kept"), KEPT).unwrap();
    let link = logs.join("diagnostics");
    symlink(&outside, &link).unwrap();
    let log = floor.run_log(&data_args(&data_dir), &[], &logs);
    let refusal = entry_refusal("Link", &link, "is a link", "it");
    let warning = format!(
        "opi-hub: warning: crash folder {}: {}",
        link.display(),
        logged(&refusal)
    );
    assert!(log.contains(&warning), "{log}");
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    assert_eq!(fs::read(outside.join("kept")).unwrap(), KEPT);
}

// Linked hub.log stops start, two linked state files go to hub log
#[test]
fn a_later_file_that_is_a_link_is_left_alone() {
    for name in ["hub.log", "gdb-ports.json", "flash-uncertain.json"] {
        let floor = Floor::new();
        let data_dir = floor.folder("data");
        let logs = floor.folder("data/logs");
        let target = outside_file(&floor, "outside");
        let file = if name == "hub.log" {
            logs.join(name)
        } else {
            data_dir.join(name)
        };
        symlink(&target, &file).unwrap();
        let refusal = entry_refusal("Link", &file, "is a link", "it");
        if name == "hub.log" {
            assert_eq!(floor.refused(&data_args(&data_dir), &[]), refusal);
        } else {
            let log = floor.run_log(&data_args(&data_dir), &[], &logs);
            assert!(log.contains(logged(&refusal)), "{log}");
        }
        assert_eq!(fs::read(&target).unwrap(), KEPT, "{name}");
    }
}

#[test]
fn a_hub_log_with_a_second_hard_link_is_refused() {
    let floor = Floor::new();
    let data_dir = floor.folder("data");
    let logs = floor.folder("data/logs");
    let other = outside_file(&floor, "other");
    set_mode(&other, OWNER_ONLY_FILE).unwrap();
    fs::hard_link(&other, logs.join("hub.log")).unwrap();
    let stderr = floor.refused(&data_args(&data_dir), &[]);
    let fact = "has another hard link";
    assert_eq!(
        stderr,
        entry_refusal("File", &logs.join("hub.log"), fact, "it")
    );
    assert_eq!(fs::read(&other).unwrap(), KEPT);
}

#[test]
fn a_loose_log_folder_is_made_owner_only() {
    let floor = Floor::new();
    let data_dir = floor.folder("data");
    let logs = floor.folder("data/logs");
    set_mode(&logs, OPEN_FOLDER).unwrap();
    let hub = floor.started(&data_args(&data_dir), &[]);
    assert_eq!(mode(&logs).unwrap(), OWNER_ONLY_FOLDER);
    stop_hub(hub);
}

#[test]
fn a_lock_that_is_a_pipe_stops_the_hub_at_once() {
    let floor = Floor::new();
    let data_dir = floor.folder("data");
    let lock = data_dir.join("hub.lock");
    nix::unistd::mkfifo(
        &lock,
        nix::sys::stat::Mode::from_bits_truncate(OWNER_ONLY_FILE),
    )
    .unwrap();
    let stderr = floor.refused(&data_args(&data_dir), &[]);
    assert_eq!(
        stderr,
        entry_refusal("Path", &lock, "is not a plain file", "it")
    );
}

// Loose state files in a 0775 XDG state or 0777 data folder
#[test]
fn a_loose_state_file_in_a_loose_state_folder_is_refused_in_the_log() {
    for row in ["gdb-ports.json", "flash-uncertain.json", "data-dir"] {
        let floor = Floor::new();
        let (folder, args) = if row == "data-dir" {
            let data_dir = floor.folder("data");
            set_mode(&data_dir, OPEN_FOLDER).unwrap();
            let args = data_args(&data_dir).map(OsStr::to_os_string);
            (data_dir, args.to_vec())
        } else {
            let state = floor.xdg_state();
            fs::create_dir_all(&state).unwrap();
            set_mode(&state, GROUP_FOLDER).unwrap();
            (state, Vec::new())
        };
        let name = if row == "data-dir" {
            "gdb-ports.json"
        } else {
            row
        };
        let file = folder.join(name);
        fs::write(&file, b"{}\n").unwrap();
        set_mode(&file, LOOSE_FILE).unwrap();
        let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        let log = floor.run_log(&args, &[], &folder.join("logs"));
        let refusal = entry_refusal("File", &file, "is writable by other accounts", "it");
        assert!(log.contains(logged(&refusal)), "{row}: {log}");
    }
}

#[test]
fn xdg_runtime_run_folder_is_made_owner_only() {
    let floor = Floor::new();
    let run_dir = floor.test.runtime.join("opi-hub");
    fs::create_dir_all(&run_dir).unwrap();
    set_mode(&run_dir, OPEN_FOLDER).unwrap();
    let hub = floor.started(&[], &[]);
    assert_eq!(mode(&run_dir).unwrap(), OWNER_ONLY_FOLDER);
    stop_hub(hub);
}

#[test]
fn the_hub_writes_its_operator_token_with_and_without_a_data_folder() {
    let floor = Floor::new();
    let data_dir = floor.folder("data");
    let with_data = data_args(&data_dir);
    let default_run = floor.test.runtime.join("opi-hub");
    for (args, run_dir) in [(&with_data[..], data_dir.clone()), (&[][..], default_run)] {
        let hub = floor.started(args, &[]);
        assert!(run_dir.join("operator.token").exists(), "{run_dir:?}");
        stop_hub(hub);
    }
}

#[test]
fn xdg_state_lock_link_is_refused() {
    let floor = Floor::new();
    let state = floor.xdg_state();
    fs::create_dir_all(&state).unwrap();
    set_mode(&state, OWNER_ONLY_FOLDER).unwrap();
    let target = outside_file(&floor, "outside");
    let lock = state.join("hub.state.lock");
    symlink(&target, &lock).unwrap();
    let stderr = floor.refused(&[], &[]);
    assert_eq!(stderr, entry_refusal("Link", &lock, "is a link", "it"));
    assert_eq!(fs::read(&target).unwrap(), KEPT);
}

#[test]
fn xdg_state_folder_is_made_owner_only() {
    let floor = Floor::new();
    let state = floor.xdg_state();
    fs::create_dir_all(&state).unwrap();
    set_mode(&state, OPEN_FOLDER).unwrap();
    let hub = floor.started(&[], &[]);
    assert_eq!(mode(&state).unwrap(), OWNER_ONLY_FOLDER);
    stop_hub(hub);
}

#[test]
fn xdg_state_folder_link_is_refused() {
    let floor = Floor::new();
    let real = floor.folder("real");
    fs::create_dir_all(&floor.test.state).unwrap();
    let state = floor.xdg_state();
    symlink(&real, &state).unwrap();
    let stderr = floor.refused(&[], &[]);
    assert_eq!(stderr, entry_refusal("Link", &state, "is a link", "it"));
}

// Root only, as another user a unit test covers the entry rule
#[test]
fn xdg_state_folder_of_another_account_is_refused() {
    if !is_root() {
        return;
    }
    let floor = Floor::new();
    let state = floor.xdg_state();
    fs::create_dir_all(&state).unwrap();
    std::os::unix::fs::chown(&state, Some(OTHER_UID), None).unwrap();
    let stderr = floor.refused(&[], &[]);
    let (start, end) = owner_refusal_parts(&state);
    assert!(stderr.starts_with(&start), "{stderr}");
    assert!(stderr.ends_with(&end), "{stderr}");
    let named = &stderr[start.len()..stderr.len() - end.len()];
    assert_eq!(named, owner_name(OTHER_UID));
}
