use std::path::{Path, PathBuf};

use opi_crash::private::{FolderKind, PrivateFolder};
use opi_identity::Fingerprint;
use opi_protocol::HostOs;
use tempfile::TempDir;

use super::{
    CLIENT_PINS_FILE, read_store, same_key_file, save_pin, save_pin_on, saved_pin, saved_pin_on,
};

const KEY_FILE: &str = r"C:\Users\user\access.key";
const KEY_FILE_LOWER: &str = r"c:\users\user\access.key";
const KEY_FILE_OTHER_CASE: &str = r"c:\users\USER\ACCESS.KEY";

fn pin(hex_pair: &str) -> Fingerprint {
    hex_pair.repeat(32).parse().unwrap()
}

fn state_folder() -> (TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    (root, state)
}

// Saved entries as path and pin, read as the client reads them
fn entries(state: &Path) -> Vec<(String, Fingerprint)> {
    let folder = PrivateFolder::check_read_only(state, FolderKind::State).unwrap();
    let store = read_store(&folder, &state.join(CLIENT_PINS_FILE))
        .unwrap()
        .unwrap();
    store
        .pins
        .into_iter()
        .map(|saved| (saved.path, saved.fingerprint))
        .collect()
}

fn matches_both_ways(host: HostOs, one: &str, other: &str) -> bool {
    let forward = same_key_file(host, one, other);
    assert_eq!(
        forward,
        same_key_file(host, other, one),
        "{one} and {other}"
    );
    forward
}

#[test]
fn a_windows_path_matches_in_any_ascii_letter_case_only() {
    assert!(matches_both_ways(
        HostOs::Windows,
        KEY_FILE,
        KEY_FILE_OTHER_CASE
    ));
    for (one, other) in [
        (r"C:\a\É", r"C:\a\é"),
        (r"C:\a\ß", r"C:\a\SS"),
        (r"C:\a\b", r"C:\a\c"),
        (r"C:\a", r"C:\ab"),
    ] {
        assert!(
            !matches_both_ways(HostOs::Windows, one, other),
            "{one} and {other}"
        );
    }
    let linux = "/home/user/access.key";
    assert!(!matches_both_ways(
        HostOs::Linux,
        linux,
        "/home/user/Access.key"
    ));
    assert!(matches_both_ways(HostOs::Linux, linux, linux));
    assert!(!matches_both_ways(
        HostOs::Unsupported,
        KEY_FILE,
        KEY_FILE_LOWER
    ));
}

#[test]
fn a_pin_saved_on_windows_is_found_by_another_letter_case() {
    let (_root, state) = state_folder();
    save_pin_on(HostOs::Windows, &state, KEY_FILE, pin("ab")).unwrap();
    let other_case = Path::new(KEY_FILE_OTHER_CASE);
    assert_eq!(
        saved_pin_on(HostOs::Windows, &state, other_case).unwrap(),
        Some(pin("ab"))
    );
    assert_eq!(
        saved_pin_on(HostOs::Linux, &state, other_case).unwrap(),
        None
    );
}

#[test]
fn a_new_trust_on_windows_leaves_one_entry_per_key_file() {
    let (_root, state) = state_folder();
    save_pin_on(HostOs::Linux, &state, KEY_FILE, pin("aa")).unwrap();
    save_pin_on(HostOs::Linux, &state, KEY_FILE_LOWER, pin("bb")).unwrap();
    assert_eq!(entries(&state).len(), 2);
    let before_save =
        |spelling: &str| saved_pin_on(HostOs::Windows, &state, Path::new(spelling)).unwrap();
    assert_eq!(before_save(KEY_FILE), Some(pin("aa")));
    assert_eq!(before_save(KEY_FILE_LOWER), Some(pin("bb")));
    assert_eq!(before_save(KEY_FILE_OTHER_CASE), Some(pin("aa")));
    save_pin_on(HostOs::Windows, &state, KEY_FILE_OTHER_CASE, pin("cc")).unwrap();
    assert_eq!(
        entries(&state),
        vec![(KEY_FILE_OTHER_CASE.to_owned(), pin("cc"))]
    );
    for spelling in [KEY_FILE, KEY_FILE_LOWER, KEY_FILE_OTHER_CASE] {
        let found = saved_pin_on(HostOs::Windows, &state, Path::new(spelling)).unwrap();
        assert_eq!(found, Some(pin("cc")), "{spelling}");
    }
}

#[test]
fn the_crate_functions_match_as_this_build_s_host() {
    let (_root, state) = state_folder();
    let upper = "/home/user/Access.key";
    let lower = "/home/user/access.key";
    save_pin(&state, upper, pin("aa")).unwrap();
    save_pin(&state, lower, pin("bb")).unwrap();
    let found = |path: &str| saved_pin(&state, Path::new(path)).unwrap();
    match HostOs::current() {
        HostOs::Windows => {
            assert_eq!(entries(&state).len(), 1);
            assert_eq!(found(upper), Some(pin("bb")));
            assert_eq!(found(lower), Some(pin("bb")));
        }
        HostOs::Linux | HostOs::Unsupported => {
            assert_eq!(entries(&state).len(), 2);
            assert_eq!(found(upper), Some(pin("aa")));
            assert_eq!(found(lower), Some(pin("bb")));
        }
    }
}

// A state folder below a file is a pin store error, not a missing pin
#[cfg(unix)]
#[test]
fn a_state_folder_below_a_file_is_a_store_error_not_no_pin() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file");
    std::fs::write(&file, b"bytes").unwrap();
    let saved = saved_pin_on(HostOs::Linux, &file.join("state"), Path::new(KEY_FILE));
    assert!(
        matches!(&saved, Err(crate::AccessError::PinStore { .. })),
        "{saved:?}"
    );
}
