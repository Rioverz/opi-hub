//! Built opi-hub writes its identity key, hub.crt and access.key at start

use std::ffi::OsStr;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};

use common::{HUB, TestHome, data_args};
use opi_spawn::run_hub_with;
use serde_json::Value;

mod common;

const KEY_FILE: &str = "hub-identity.key";
const CERT_FILE: &str = "hub.crt";
const ACCESS_FILE: &str = "access.key";
// Hex digits of the owner token secret (32 random bytes)
const SECRET_DIGITS: usize = 64;

// Token and certificate PEM of an access.key
fn access(run: &Path) -> (String, String) {
    let access: Value = serde_json::from_slice(&fs::read(run.join(ACCESS_FILE)).unwrap()).unwrap();
    (
        access["token"].as_str().unwrap().to_owned(),
        access["cert"].as_str().unwrap().to_owned(),
    )
}

fn assert_owner_token(token: &str) {
    let secret = token
        .strip_prefix("opi_owner_")
        .unwrap_or_else(|| panic!("{token}"));
    assert_eq!(secret.len(), SECRET_DIGITS, "{token}");
    assert!(
        secret
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "{token}"
    );
}

#[test]
fn a_start_writes_access_key_with_the_token_and_the_certificate() {
    let test = TestHome::create();
    let data = test.path("data");
    let hub = test.started(&data_args(&data), &[]);
    let (token, cert) = access(&data);
    assert_owner_token(&token);
    assert_eq!(cert, fs::read_to_string(data.join(CERT_FILE)).unwrap());
    assert!(cert.starts_with("-----BEGIN CERTIFICATE-----"), "{cert}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(data.join(KEY_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(data.join(KEY_FILE).is_file());
    drop(hub);
}

#[test]
fn two_starts_write_two_tokens() {
    let test = TestHome::create();
    let data = test.path("data");
    let mut tokens = Vec::new();
    let mut keys = Vec::new();
    for _ in 0..2 {
        let hub = test.started(&data_args(&data), &[]);
        tokens.push(access(&data).0);
        keys.push(fs::read(data.join(KEY_FILE)).unwrap());
        drop(hub);
    }
    assert_ne!(tokens[0], tokens[1]);
    assert_eq!(keys[0], keys[1]);
}

#[test]
fn a_start_whose_bind_fails_wrote_access_key_and_no_discovery_file() {
    let test = TestHome::create();
    let data = test.path("data");
    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = held.local_addr().unwrap().to_string();
    let [data_flag, data_dir] = data_args(&data);
    let args = [
        OsStr::new("--listen"),
        OsStr::new(&endpoint),
        data_flag,
        data_dir,
    ];
    let run = run_hub_with(PathBuf::from(HUB), &args, &test.environment(&[]))
        .expect("opi-hub did not exit within its run bound");
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert_eq!(run.status_code, Some(1), "{stderr}");
    assert_owner_token(&access(&data).0);
    assert!(!data.join(opi_protocol::DISCOVERY_FILE).exists());
    drop(held);
}

// Separate state and run folders get the key and the access files apart
#[cfg(target_os = "linux")]
#[test]
fn a_start_writes_the_key_to_state_and_access_key_to_run() {
    let test = TestHome::create();
    let hub = test.started(&[], &[]);
    let state = test.state.join("opi-hub");
    let run = test.runtime.join("opi-hub");
    assert!(state.join(KEY_FILE).is_file());
    for name in [CERT_FILE, ACCESS_FILE] {
        assert!(run.join(name).is_file(), "{name}");
        assert!(!state.join(name).exists(), "{name}");
    }
    assert!(!run.join(KEY_FILE).exists());
    drop(hub);
}
