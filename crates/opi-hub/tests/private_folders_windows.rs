//! Run and state folder checks of the built opi-hub on Windows
//!
//! A dropped hub is killed (no stop signal on Windows)
#![cfg(windows)]

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use common::{TestHome, data_args, entry_refusal};
use opi_crash::private::{FolderKind, PrivateFolder};
use opi_crash::{Durability, Temporary};
use opi_os_security::masks::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, READ_CONTROL,
};
use opi_os_security::{
    Ace, AceKind, OpenAt, Sid, dacl_protected, everyone, grant_everyone, grant_everyone_inherited,
    handle_facts, make_owner_only, open_at, plant_junction, remove_at, rename_at, user_sid,
};
use opi_protocol::{OPERATOR_TOKEN_FILE, discovery_path_in};
use opi_spawn::RunningHub;

mod common;

// Read data, the read right a planted entry grants
const READ_DATA: u32 = 0x1;
// Add file and add folder rights (names only)
const ADD_NAMES: u32 = 0x2 | 0x4;
// Delete and add file rights (a change right)
const DELETE_AND_ADD: u32 = 0x1_0000 | 0x2;
// Fact of a folder above the run folder that everyone may change
const ABOVE_OPEN: &str = "is a folder above the run folder and is writable by other accounts";
const LOCK_FILE: &str = "hub.lock";
const KEY_FILE: &str = "hub-identity.key";

// LOCALAPPDATA of a test hub, in its scratch folder
fn local_app_data(home: &TestHome) -> PathBuf {
    home.path("local")
}

// Make folder name in the scratch folder
fn folder(home: &TestHome, name: &str) -> PathBuf {
    let path = home.path(name);
    fs::create_dir_all(&path).unwrap();
    path
}

// Stderr of a hub start that must fail, with the scratch LOCALAPPDATA
fn refused(home: &TestHome, args: &[&OsStr]) -> String {
    let local = local_app_data(home);
    home.refused(args, &[("LOCALAPPDATA", local.as_os_str())])
}

// opi-hub started with the scratch LOCALAPPDATA
fn started(home: &TestHome, args: &[&OsStr]) -> RunningHub {
    let local = local_app_data(home);
    home.started(args, &[("LOCALAPPDATA", local.as_os_str())])
}

// Handle reading owner and access list of a path, not following it
fn look(path: &Path) -> File {
    OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .unwrap()
}

// Access list of a path as text, to compare before and after
fn list(path: &Path) -> String {
    format!("{:?}", handle_facts(&look(path)).unwrap().access_list)
}

// Allow entries only for the user, SYSTEM or Administrators, protected
fn grants_only_the_user(path: &Path) -> bool {
    let file = look(path);
    let user = user_sid().unwrap();
    let entries = handle_facts(&file).unwrap().access_list.unwrap();
    let only = entries
        .iter()
        .filter(|entry| entry.kind != AceKind::Deny)
        .all(|entry| {
            entry
                .sid
                .as_ref()
                .is_some_and(|sid| *sid == user || sid.is_system() || sid.is_administrators())
        });
    only && dacl_protected(&file).unwrap()
}

// Entries of a private folder Python 3.12.4 and later makes (mkdtemp, mkdir 0o700)
const PYTHON_PRIVATE_LIST: [&str; 3] = [
    "*S-1-5-18:(OI)(CI)F",
    "*S-1-5-32-544:(OI)(CI)F",
    "*S-1-3-4:(OI)(CI)F",
];

// Give `path` the protected list Python gives its private folders, by icacls
//
// Written here so the test does not depend on which Python the machine has;
// run_hub runs any program once to its end, the only bounded one-shot spawn tests have
fn python_private_list(path: &Path) {
    // Whatever entries the folder had, now one for the user, taken out below
    make_owner_only(&look(path)).unwrap();
    let user = format!("*{}", user_sid().unwrap().text());
    let mut args = vec![path.as_os_str(), OsStr::new("/grant:r")];
    args.extend(PYTHON_PRIVATE_LIST.map(OsStr::new));
    args.extend(["/remove:g", &user].map(OsStr::new));
    let made = opi_spawn::run_hub(PathBuf::from("icacls"), &args).unwrap();
    assert!(made.success, "{}", String::from_utf8_lossy(&made.stdout));
    let file = look(path);
    let entries = handle_facts(&file).unwrap().access_list.unwrap();
    let python_entry =
        |sid: &Sid| sid.is_system() || sid.is_administrators() || sid.is_owner_rights();
    assert_eq!(entries.len(), PYTHON_PRIVATE_LIST.len(), "{entries:?}");
    assert!(
        entries
            .iter()
            .all(|entry| entry.sid.as_ref().is_some_and(python_entry)),
        "{entries:?}"
    );
    assert!(dacl_protected(&file).unwrap());
}

#[test]
fn a_default_start_reaches_ready_and_the_run_folder_grants_only_the_user() {
    let home = TestHome::create();
    let hub = started(&home, &[]);
    let run_dir = local_app_data(&home).join("OPI").join("Hub");
    assert!(run_dir.join(LOCK_FILE).exists());
    assert!(grants_only_the_user(&run_dir));
    drop(hub);
}

#[test]
fn an_open_data_folder_is_made_owner_only_and_protected() {
    let home = TestHome::create();
    let data_dir = folder(&home, "data");
    grant_everyone(&data_dir, DELETE_AND_ADD | READ_DATA).unwrap();
    assert!(!grants_only_the_user(&data_dir));
    let hub = started(&home, &data_args(&data_dir));
    assert!(grants_only_the_user(&data_dir));
    drop(hub);
}

#[test]
fn an_open_folder_is_made_owner_only_by_the_hubs_folder_check() {
    let home = TestHome::create();
    let data_dir = folder(&home, "data");
    grant_everyone(&data_dir, DELETE_AND_ADD | READ_DATA).unwrap();
    assert!(!grants_only_the_user(&data_dir));
    PrivateFolder::check(&data_dir, FolderKind::Run).unwrap();
    assert!(grants_only_the_user(&data_dir));
}

#[test]
fn a_file_open_to_everyone_is_made_owner_only_through_a_read_handle() {
    let home = TestHome::create();
    let dir = folder(&home, "files");
    let path = dir.join("entry");
    fs::write(&path, b"x").unwrap();
    grant_everyone(&path, DELETE_AND_ADD | READ_DATA).unwrap();
    assert!(!grants_only_the_user(&path));
    let file = open_at(&look(&dir), OsStr::new("entry"), OpenAt::Read).unwrap();
    make_owner_only(&file).unwrap();
    assert!(grants_only_the_user(&path));
}

#[test]
fn a_data_folder_that_is_a_junction_stops_the_hub_and_its_target_is_unchanged() {
    let home = TestHome::create();
    let target = folder(&home, "target");
    let data_dir = home.path("data");
    plant_junction(&data_dir, &target).unwrap();
    let before = list(&target);
    let stderr = refused(&home, &data_args(&data_dir));
    assert_eq!(stderr, entry_refusal("Link", &data_dir, "is a link", "it"));
    assert_eq!(list(&target), before);
    assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
}

#[test]
fn a_junction_above_the_data_folder_in_a_folder_only_the_user_may_change_is_followed() {
    let home = TestHome::create();
    let real = folder(&home, "real");
    let link = home.path("link");
    plant_junction(&link, &real).unwrap();
    let hub = started(&home, &data_args(&link.join("data")));
    assert!(real.join("data").join(LOCK_FILE).exists());
    drop(hub);
}

#[test]
fn a_junction_above_the_data_folder_in_a_folder_everyone_may_change_stops_the_hub() {
    let home = TestHome::create();
    let open = folder(&home, "open");
    let real = folder(&home, "real");
    let link = open.join("link");
    plant_junction(&link, &real).unwrap();
    // Names only, so the parent rule passes it as sticky, not the link
    grant_everyone(&open, ADD_NAMES).unwrap();
    let stderr = refused(&home, &data_args(&link.join("data")));
    let fact = "is a link another account could have made";
    assert_eq!(stderr, entry_refusal("Link", &link, fact, "the run folder"));
    assert!(!real.join("data").exists());
}

#[test]
fn a_lock_with_a_second_hard_link_stops_the_hub() {
    let home = TestHome::create();
    let data_dir = folder(&home, "data");
    let lock = data_dir.join(LOCK_FILE);
    fs::write(&lock, b"").unwrap();
    fs::hard_link(&lock, home.path("second")).unwrap();
    let stderr = refused(&home, &data_args(&data_dir));
    assert_eq!(
        stderr,
        entry_refusal("File", &lock, "has another hard link", "it")
    );
}

#[test]
fn a_lock_open_to_everyone_stops_the_hub_and_its_list_is_unchanged() {
    let home = TestHome::create();
    let data_dir = folder(&home, "data");
    let lock = data_dir.join(LOCK_FILE);
    fs::write(&lock, b"").unwrap();
    grant_everyone(&lock, READ_DATA).unwrap();
    let before = list(&lock);
    let stderr = refused(&home, &data_args(&data_dir));
    assert_eq!(
        stderr,
        entry_refusal("File", &lock, "is open to other accounts", "it")
    );
    assert_eq!(list(&lock), before);
}

#[test]
fn a_lock_planted_as_a_junction_stops_the_hub() {
    let home = TestHome::create();
    let target = folder(&home, "target");
    let data_dir = folder(&home, "data");
    let lock = data_dir.join(LOCK_FILE);
    plant_junction(&lock, &target).unwrap();
    let before = list(&target);
    let stderr = refused(&home, &data_args(&data_dir));
    assert_eq!(stderr, entry_refusal("Link", &lock, "is a link", "it"));
    assert_eq!(list(&target), before);
    assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
}

#[test]
fn the_hub_writes_its_operator_token_with_and_without_a_data_folder() {
    let home = TestHome::create();
    let data_dir = folder(&home, "data");
    let with_data = data_args(&data_dir);
    let default_run = local_app_data(&home).join("OPI").join("Hub");
    for (args, run_dir) in [(&with_data[..], data_dir.clone()), (&[][..], default_run)] {
        let hub = started(&home, args);
        assert!(run_dir.join(OPERATOR_TOKEN_FILE).exists(), "{run_dir:?}");
        drop(hub);
    }
}

#[test]
fn with_a_data_folder_the_hub_writes_an_owner_only_protected_token() {
    let home = TestHome::create();
    let data_dir = folder(&home, "data");
    let hub = started(&home, &data_args(&data_dir));
    let token = data_dir.join(OPERATOR_TOKEN_FILE);
    assert!(token.exists());
    assert!(grants_only_the_user(&token));
    drop(hub);
}

#[test]
fn the_discovery_file_grants_only_the_user() {
    let home = TestHome::create();
    let data_dir = folder(&home, "data");
    let hub = started(&home, &data_args(&data_dir));
    assert!(grants_only_the_user(&discovery_path_in(&data_dir)));
    drop(hub);
}

#[test]
fn the_token_file_is_owned_by_the_user() {
    let home = TestHome::create();
    let data_dir = folder(&home, "data");
    let hub = started(&home, &data_args(&data_dir));
    let token = look(&data_dir.join(OPERATOR_TOKEN_FILE));
    assert_eq!(handle_facts(&token).unwrap().owner, user_sid().unwrap());
    drop(hub);
}

#[test]
fn a_token_temporary_planted_as_a_junction_is_removed_and_the_write_goes_on() {
    let home = TestHome::create();
    let target = folder(&home, "target");
    let data_dir = folder(&home, "data");
    let staged = data_dir.join(format!("{OPERATOR_TOKEN_FILE}.tmp"));
    plant_junction(&staged, &target).unwrap();
    let hub = started(&home, &data_args(&data_dir));
    assert!(!staged.exists());
    assert!(data_dir.join(OPERATOR_TOKEN_FILE).exists());
    assert!(target.is_dir());
    drop(hub);
}

// A junction at the target name is replaced or refused, never written through
#[test]
fn a_write_over_a_junction_at_the_target_name_never_reaches_its_target() {
    let home = TestHome::create();
    let target = folder(&home, "target");
    let data_dir = folder(&home, "data");
    let name = "records.json";
    plant_junction(&data_dir.join(name), &target).unwrap();
    let before = list(&target);
    let private = PrivateFolder::check(&data_dir, FolderKind::Run).unwrap();
    for durability in [Durability::Plain, Durability::Synced] {
        let written = private.write_entry(name, b"new", Temporary::Fixed, durability);
        eprintln!("{durability:?}: {written:?}");
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0, "{durability:?}");
        assert_eq!(list(&target), before, "{durability:?}");
        assert!(
            !data_dir.join(format!("{name}.tmp")).exists(),
            "{durability:?}"
        );
        if written.is_ok() {
            assert_eq!(fs::read(data_dir.join(name)).unwrap(), b"new");
        }
    }
}

#[test]
fn a_data_folder_below_a_folder_everyone_may_change_stops_the_hub_and_its_list_is_unchanged() {
    let home = TestHome::create();
    let open = folder(&home, "open");
    grant_everyone(&open, DELETE_AND_ADD).unwrap();
    let before = list(&open);
    let stderr = refused(&home, &data_args(&open.join("data")));
    assert_eq!(
        stderr,
        entry_refusal("Folder above", &open, ABOVE_OPEN, "the run folder")
    );
    assert_eq!(list(&open), before);
}

// Folder others may only add names to reads as sticky
#[test]
fn a_middle_folder_everyone_may_only_add_names_to_passes_as_sticky() {
    let home = TestHome::create();
    let middle = folder(&home, "middle");
    grant_everyone(&middle, ADD_NAMES).unwrap();
    let hub = started(&home, &data_args(&middle.join("data")));
    assert!(middle.join("data").join(LOCK_FILE).exists());
    drop(hub);
}

// Allow entries for Everyone on a path
fn everyone_entries(path: &Path) -> Vec<Ace> {
    let everyone = everyone();
    handle_facts(&look(path))
        .unwrap()
        .access_list
        .unwrap()
        .into_iter()
        .filter(|entry| entry.kind == AceKind::Allow && entry.sid.as_ref() == Some(&everyone))
        .collect()
}

// A filled open folder: only the folder is made owner-only; the lists of
// the files and folders in it stay as they were, inherited open entries
// too (the hub walks no tree), and the hub starts
#[test]
fn a_filled_open_data_folder_is_made_owner_only_and_the_lists_inside_stay() {
    let home = TestHome::create();
    let data_dir = folder(&home, "data");
    // Entries made after this inherit the open entry
    grant_everyone_inherited(&data_dir, DELETE_AND_ADD | READ_DATA).unwrap();
    let file = data_dir.join("file");
    let sub = data_dir.join("sub");
    let inner = sub.join("inner");
    let own = data_dir.join("own");
    fs::write(&file, b"x").unwrap();
    fs::create_dir(&sub).unwrap();
    fs::write(&inner, b"x").unwrap();
    fs::write(&own, b"x").unwrap();
    grant_everyone(&own, READ_DATA).unwrap();
    let inside = [&file, &sub, &inner, &own];
    for path in inside {
        let entries = everyone_entries(path);
        assert!(
            entries.iter().any(|entry| entry.inherited),
            "{path:?} {entries:?}"
        );
    }
    let before = inside.map(|path| list(path));
    let hub = started(&home, &data_args(&data_dir));
    assert!(grants_only_the_user(&data_dir));
    assert_eq!(inside.map(|path| list(path)), before);
    drop(hub);
}

// A data folder open with an inherited entry, holding a hub key that
// inherited it (the key a first hub made in another folder)
fn open_key(home: &TestHome) -> (PathBuf, PathBuf, Vec<u8>) {
    let first = folder(home, "first");
    drop(started(home, &data_args(&first)));
    let bytes = fs::read(first.join(KEY_FILE)).unwrap();
    let data_dir = folder(home, "data");
    grant_everyone_inherited(&data_dir, DELETE_AND_ADD | READ_DATA).unwrap();
    let key = data_dir.join(KEY_FILE);
    fs::write(&key, &bytes).unwrap();
    let entries = everyone_entries(&key);
    assert!(entries.iter().any(|entry| entry.inherited), "{entries:?}");
    (data_dir, key, bytes)
}

// The folder is made owner-only but the key keeps its open entry: every
// start stops and names the key, which stays as it was
#[test]
fn an_identity_key_that_inherited_an_open_entry_stops_every_start() {
    let home = TestHome::create();
    let (data_dir, key, bytes) = open_key(&home);
    let stderr = refused(&home, &data_args(&data_dir));
    assert!(
        stderr.contains(&key.display().to_string())
            && stderr.contains("is writable by other accounts"),
        "{stderr}"
    );
    assert_eq!(refused(&home, &data_args(&data_dir)), stderr);
    assert_eq!(fs::read(&key).unwrap(), bytes);
}

// Its open entry taken away, the hub starts and keeps the same key
#[test]
fn an_identity_key_whose_open_entry_is_removed_starts_the_hub_with_the_same_key() {
    let home = TestHome::create();
    let (data_dir, key, bytes) = open_key(&home);
    refused(&home, &data_args(&data_dir));
    let file = open_at(&look(&data_dir), OsStr::new(KEY_FILE), OpenAt::Read).unwrap();
    make_owner_only(&file).unwrap();
    drop(file);
    let hub = started(&home, &data_args(&data_dir));
    assert_eq!(fs::read(&key).unwrap(), bytes);
    drop(hub);
}

// The owner-only step acts on the checked folder through its handle:
// moved away and replaced by an open folder, the moved one is made
// owner-only and the one now at its path is untouched
#[test]
fn a_folder_moved_away_after_its_check_is_the_one_made_owner_only() {
    let home = TestHome::create();
    let data_dir = folder(&home, "data");
    grant_everyone(&data_dir, DELETE_AND_ADD | READ_DATA).unwrap();
    let checked = look(&data_dir);
    let moved = home.path("moved");
    fs::rename(&data_dir, &moved).unwrap();
    fs::create_dir(&data_dir).unwrap();
    grant_everyone(&data_dir, DELETE_AND_ADD | READ_DATA).unwrap();
    let before = list(&data_dir);
    make_owner_only(&checked).unwrap();
    assert!(grants_only_the_user(&moved));
    assert_eq!(list(&data_dir), before);
    assert!(!grants_only_the_user(&data_dir));
}

// Only the owner-only step opens the handle's own object; an empty name
// is still refused by each call that takes a name in the folder
#[test]
fn an_empty_name_is_refused_by_open_rename_and_remove() {
    let home = TestHome::create();
    let dir = folder(&home, "names");
    fs::write(dir.join("entry"), b"x").unwrap();
    let handle = look(&dir);
    let empty = OsStr::new("");
    let entry = OsStr::new("entry");
    for how in [OpenAt::Folder, OpenAt::Look, OpenAt::Read, OpenAt::Write] {
        let error = open_at(&handle, empty, how).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
    }
    for (from, to) in [(empty, entry), (entry, empty)] {
        let error = rename_at(&handle, from, to).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
    }
    let error = remove_at(&handle, empty).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
    assert!(dir.join("entry").exists());
}

#[test]
fn a_data_folder_in_a_folder_with_pythons_private_list_starts_the_hub_and_its_list_stays() {
    let home = TestHome::create();
    let python = folder(&home, "py");
    python_private_list(&python);
    let before = list(&python);
    let data_dir = python.join("data");
    let hub = started(&home, &data_args(&data_dir));
    assert!(data_dir.join(LOCK_FILE).exists());
    drop(hub);
    assert_eq!(list(&python), before);
}

#[test]
fn a_data_folder_in_a_folder_with_pythons_private_list_everyone_may_change_stops_the_hub() {
    let home = TestHome::create();
    let python = folder(&home, "py");
    python_private_list(&python);
    grant_everyone(&python, DELETE_AND_ADD).unwrap();
    let before = list(&python);
    let stderr = refused(&home, &data_args(&python.join("data")));
    assert_eq!(
        stderr,
        entry_refusal("Folder above", &python, ABOVE_OPEN, "the run folder")
    );
    assert_eq!(list(&python), before);
}

#[test]
fn a_data_folder_with_pythons_private_list_keeps_it_and_the_hubs_files_grant_only_the_user() {
    let home = TestHome::create();
    let data_dir = folder(&home, "data");
    python_private_list(&data_dir);
    let before = list(&data_dir);
    let hub = started(&home, &data_args(&data_dir));
    assert!(data_dir.join(LOCK_FILE).exists());
    for entry in fs::read_dir(&data_dir).unwrap() {
        let path = entry.unwrap().path();
        assert!(grants_only_the_user(&path), "{path:?}: {}", list(&path));
    }
    drop(hub);
    assert_eq!(list(&data_dir), before);
}
