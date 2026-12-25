use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use opi_crash::private::FolderKind;
use rustls_pki_types::UnixTime;
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use super::*;

// Test-only P-256 key, its fingerprint read with openssl
const FIXED_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg3ILTou3ulSuQnxOC
I8Rt0sFPf28UtYDDBQ0PdYShFi6hRANCAARnJ0Qj3euzQYiLveb5pLZmOf2ddZqE
W8PxNriZioskMB6Yx0ZQw3SGBRb4tiy9RSdB/bPN6VoSe/cfbdhc7zG+
-----END PRIVATE KEY-----
";
const FIXED_FINGERPRINT: &str = "b8:b3:6c:ac:5f:ee:2d:92:a8:d9:33:2d:f5:82:5d:b1:91:7b:9c:e8:6c:f7:0c:d2:43:94:c4:92:9c:79:3b:1b";
// GeneralizedTime 9999-12-31 23:59:59 as DER (tag, length, text)
const NO_EXPIRY_DER: &[u8] = b"\x18\x0f99991231235959Z";

fn folder(path: &Path) -> PrivateFolder {
    PrivateFolder::check(path, FolderKind::State).unwrap()
}

fn names(path: &Path) -> Vec<OsString> {
    let mut names = folder(path).names().unwrap();
    names.sort();
    names
}

// A key made at first load is owner-only and gives the certificate
#[cfg(unix)]
#[test]
fn a_first_start_makes_an_owner_only_key_and_the_certificate() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let identity = HubIdentity::load_or_make(&folder(dir.path())).unwrap();
    let key = dir.path().join(IDENTITY_KEY_FILE);
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let pem = fs::read_to_string(&key).unwrap();
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"), "{pem}");
    assert!(
        identity
            .cert_pem()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );
    assert_eq!(names(dir.path()), [IDENTITY_KEY_FILE]);
}

#[test]
fn a_second_load_reads_the_same_key() {
    let dir = tempfile::tempdir().unwrap();
    let first = HubIdentity::load_or_make(&folder(dir.path())).unwrap();
    let bytes = fs::read(dir.path().join(IDENTITY_KEY_FILE)).unwrap();
    let second = HubIdentity::load_or_make(&folder(dir.path())).unwrap();
    assert_eq!(first.fingerprint(), second.fingerprint());
    assert_eq!(fs::read(dir.path().join(IDENTITY_KEY_FILE)).unwrap(), bytes);
}

// A linked key file is the entry link refusal, nothing made
#[cfg(unix)]
#[test]
fn a_linked_key_is_refused_and_no_key_is_made() {
    let dir = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    let elsewhere = target.path().join("elsewhere");
    fs::write(&elsewhere, b"kept").unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.path().join(IDENTITY_KEY_FILE)).unwrap();
    let state = folder(dir.path());
    let refused = HubIdentity::load_or_make(&state).unwrap_err();
    let IdentityError::Refused(refusal) = &refused else {
        panic!("{refused:?}");
    };
    assert!(
        matches!(refusal, FolderRefusal::Entry { .. }),
        "{refusal:?}"
    );
    assert_eq!(refused.to_string(), refusal.to_string());
    assert_eq!(fs::read(&elsewhere).unwrap(), b"kept");
    assert_eq!(names(dir.path()), [IDENTITY_KEY_FILE]);
}

#[test]
fn the_certificate_is_self_signed_for_the_key_with_no_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let identity = HubIdentity::load_or_make(&folder(dir.path())).unwrap();
    let run = tempfile::tempdir().unwrap();
    identity.write_cert(&folder(run.path())).unwrap();
    let written = fs::read_to_string(run.path().join(HUB_CERT_FILE)).unwrap();
    assert_eq!(written, identity.cert_pem());
    let der = identity.cert_der();
    let anchor = anchor_from_trusted_cert(&der).unwrap();
    let cert = EndEntityCert::try_from(&der).unwrap();
    cert.verify_for_usage(
        &[webpki::ring::ECDSA_P256_SHA256],
        &[anchor],
        &[],
        UnixTime::since_unix_epoch(SystemTime::now().duration_since(UNIX_EPOCH).unwrap()),
        KeyUsage::server_auth(),
        None,
        None,
    )
    .unwrap();
    let ends = der
        .windows(NO_EXPIRY_DER.len())
        .filter(|window| *window == NO_EXPIRY_DER)
        .count();
    assert_eq!(ends, 1);
}

#[test]
fn a_fixed_key_gives_its_known_fingerprint() {
    let dir = tempfile::tempdir().unwrap();
    let state = folder(dir.path());
    state
        .write_entry(
            IDENTITY_KEY_FILE,
            FIXED_KEY.as_bytes(),
            Temporary::Fixed,
            Durability::Plain,
        )
        .unwrap();
    let identity = HubIdentity::load_or_make(&state).unwrap();
    assert_eq!(identity.fingerprint().to_string(), FIXED_FINGERPRINT);
}

#[test]
fn rotate_refuses_while_the_state_lock_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let run = tempfile::tempdir().unwrap();
    let state = folder(dir.path());
    HubIdentity::load_or_make(&state).unwrap();
    let key = fs::read(dir.path().join(IDENTITY_KEY_FILE)).unwrap();
    let held = lock_state(&state).unwrap().unwrap();
    let refused = rotate(&folder(dir.path()), &folder(run.path())).unwrap_err();
    assert!(matches!(refused, RotateError::HubRunning), "{refused:?}");
    assert_eq!(fs::read(dir.path().join(IDENTITY_KEY_FILE)).unwrap(), key);
    assert!(names(run.path()).is_empty());
    drop(held);
}

#[test]
fn rotate_writes_a_new_key_and_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let run = tempfile::tempdir().unwrap();
    let old = HubIdentity::load_or_make(&folder(dir.path())).unwrap();
    old.write_cert(&folder(run.path())).unwrap();
    let old_cert = fs::read(run.path().join(HUB_CERT_FILE)).unwrap();
    let rotated = rotate(&folder(dir.path()), &folder(run.path())).unwrap();
    assert_ne!(rotated, old.fingerprint());
    let new = HubIdentity::load_or_make(&folder(dir.path())).unwrap();
    assert_eq!(rotated, new.fingerprint());
    let new_cert = fs::read(run.path().join(HUB_CERT_FILE)).unwrap();
    assert_ne!(new_cert, old_cert);
    let der = rustls_pki_types::pem::PemObject::from_pem_slice(&new_cert).unwrap();
    let cert = EndEntityCert::try_from(&der).unwrap();
    assert_eq!(
        cert.subject_public_key_info().as_ref(),
        &new.key.subject_public_key_info()[..]
    );
}

#[test]
fn the_state_lock_holds_the_holders_pid() {
    let dir = tempfile::tempdir().unwrap();
    let state = folder(dir.path());
    let held = lock_state(&state).unwrap().unwrap();
    let text = fs::read_to_string(dir.path().join(STATE_PID_FILE)).unwrap();
    assert_eq!(text, format!("{}\n", std::process::id()));
    assert!(lock_state(&folder(dir.path())).unwrap().is_none());
    drop(held);
}

// A taken state lock empties the lock file and replaces a pid left
// by an earlier holder (no digits of it stay)
#[test]
fn the_state_lock_replaces_a_left_pid_and_empties_the_lock_file() {
    const LEFT_PID: &str = "4000000000\n";
    let dir = tempfile::tempdir().unwrap();
    let state = folder(dir.path());
    state
        .write_entry(
            STATE_PID_FILE,
            LEFT_PID.as_bytes(),
            Temporary::Fixed,
            Durability::Plain,
        )
        .unwrap();
    state
        .write_entry(
            STATE_LOCK_FILE,
            LEFT_PID.as_bytes(),
            Temporary::Fixed,
            Durability::Plain,
        )
        .unwrap();
    let held = lock_state(&state).unwrap().unwrap();
    let pid = fs::read_to_string(dir.path().join(STATE_PID_FILE)).unwrap();
    assert_eq!(pid, format!("{}\n", std::process::id()));
    drop(held);
    // Read once let go (Windows refuses a read of a locked file);
    // the pid file is kept
    assert_eq!(fs::read(dir.path().join(STATE_LOCK_FILE)).unwrap(), b"");
    let kept = fs::read_to_string(dir.path().join(STATE_PID_FILE)).unwrap();
    assert_eq!(kept, format!("{}\n", std::process::id()));
}

#[test]
fn a_key_file_with_no_key_is_refused_and_kept() {
    let dir = tempfile::tempdir().unwrap();
    let state = folder(dir.path());
    state
        .write_entry(
            IDENTITY_KEY_FILE,
            b"not a key",
            Temporary::Fixed,
            Durability::Plain,
        )
        .unwrap();
    let refused = HubIdentity::load_or_make(&state).unwrap_err();
    assert!(
        matches!(refused, IdentityError::Unreadable(_)),
        "{refused:?}"
    );
    assert_eq!(
        fs::read(dir.path().join(IDENTITY_KEY_FILE)).unwrap(),
        b"not a key"
    );
    assert_eq!(names(dir.path()), [IDENTITY_KEY_FILE]);
}

// The run folder exists and each folder holds its own path
fn made_at(folders: &HubFolders, run: &Path, state: &Path) {
    assert!(run.is_dir());
    assert_eq!(folders.run.path(), run);
    assert_eq!(folders.state.path(), state);
}

// Equal run and state paths give one folder at that path
// Path check on every host, the loose test covers the single check
#[test]
fn one_folder_gives_a_run_and_a_state_folder_at_that_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hub");
    let folders = HubFolders::check(&path, &path).unwrap();
    made_at(&folders, &path, &path);
}

// A run folder inside the state folder is made by the inner rule
#[test]
fn a_run_folder_inside_the_state_folder_is_made() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let run = state.join("run");
    let folders = HubFolders::check(&run, &state).unwrap();
    made_at(&folders, &run, &state);
}

// Separate run and state folders are each made at their own path
#[test]
fn separate_folders_are_each_made_at_their_own_path() {
    let dir = tempfile::tempdir().unwrap();
    let (run, state) = (dir.path().join("run"), dir.path().join("state"));
    let folders = HubFolders::check(&run, &state).unwrap();
    assert!(state.is_dir());
    made_at(&folders, &run, &state);
}

// Linked run folder in the state folder is refused, target left alone
#[cfg(unix)]
#[test]
fn a_linked_run_folder_inside_the_state_folder_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    fs::write(target.path().join("kept"), b"kept").unwrap();
    let state = dir.path().join("state");
    let run = state.join("run");
    folder(&state);
    std::os::unix::fs::symlink(target.path(), &run).unwrap();
    let refused = HubFolders::check(&run, &state).unwrap_err();
    assert!(
        matches!(
            refused,
            FolderRefusal::Entry {
                reason: opi_crash::private::EntryReason::Link,
                ..
            }
        ),
        "{refused:?}"
    );
    assert!(fs::symlink_metadata(&run).unwrap().is_symlink());
    assert_eq!(fs::read(target.path().join("kept")).unwrap(), b"kept");
}

// One loose folder is checked once, so run and state both found it loose
#[cfg(unix)]
#[test]
fn one_loose_folder_reports_loose_for_run_and_state() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hub");
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let folders = HubFolders::check(&path, &path).unwrap();
    assert_eq!(folders.run.found(), opi_crash::private::FolderFound::Loose);
    assert_eq!(
        folders.state.found(),
        opi_crash::private::FolderFound::Loose
    );
}

// Run folder below an open middle folder of the state folder is made
// Inner rule checks the run folder only
#[cfg(unix)]
#[test]
fn a_run_folder_below_an_open_middle_folder_is_made() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let middle = state.join("open");
    let run = middle.join("run");
    fs::create_dir_all(&middle).unwrap();
    // Set after create, the umask strips a mode given at create
    fs::set_permissions(&middle, fs::Permissions::from_mode(0o777)).unwrap();
    let folders = HubFolders::check(&run, &state).unwrap();
    made_at(&folders, &run, &state);
}

#[test]
fn a_fingerprint_reads_from_64_hex_or_colon_pairs() {
    let digits = FIXED_FINGERPRINT.replace(':', "");
    let first: Fingerprint = FIXED_FINGERPRINT.parse().unwrap();
    for text in [
        FIXED_FINGERPRINT.to_owned(),
        FIXED_FINGERPRINT.to_uppercase(),
        digits.clone(),
        digits.to_uppercase(),
    ] {
        let read: Fingerprint = text.parse().unwrap();
        assert_eq!(read, first, "{text}");
        assert_eq!(read.to_string(), FIXED_FINGERPRINT, "{text}");
    }
}

#[test]
fn a_fingerprint_with_any_other_shape_is_refused() {
    let digits = FIXED_FINGERPRINT.replace(':', "");
    let mut non_ascii = digits[..62].to_owned();
    non_ascii.push('é');
    let cases = [
        digits[..63].to_owned(),
        format!("{digits}0"),
        format!(" {}", &digits[1..]),
        format!("0x{}", &digits[2..]),
        FIXED_FINGERPRINT.replace(':', "-"),
        format!("+f{}", &digits[2..]),
        non_ascii,
        String::new(),
    ];
    for text in cases {
        let refused = text.parse::<Fingerprint>().unwrap_err();
        assert_eq!(
            refused.to_string(),
            "an opi-hub key fingerprint is 64 hexadecimal digits, or 32 two-digit hexadecimal pairs joined by colons",
            "{text}"
        );
    }
}
