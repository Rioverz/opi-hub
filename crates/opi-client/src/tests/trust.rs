// Trust call and saved pins, proof before save, the pin over the file
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Instant;

use opi_crash::private::{FolderKind, PrivateFolder};
use opi_crash::{Durability, Temporary};
use opi_identity::Fingerprint;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::server::ParsedCertificate;
use serde_json::Value;

use super::pinned::{
    CLIENT_NAME, KEY_FILE, Listener, SECOND_TOKEN, TOKEN, TestKey, Upgrade, certified, hidden,
    listen, named_key, no_secure_connection_at, pinned_options, private_file, server_config,
    test_key, tls_hub, whole,
};
use super::{CASE_BOUND, CONNECT_CASE_BOUND, CONNECT_SLACK, TICK, connect_options, ended_at};
use crate::pins::{CLIENT_PINS_FILE, PINS_HELD};
use crate::{
    AccessError, Client, ClientError, Options, TrustSource, connect_key_file_with_pins,
    trust_key_file,
};

// Certificate file name a trust by certificate reads
const CERT_FILE: &str = "given.crt";
// Saved paths of other key files a store may hold
const OTHER_PATHS: [&str; 2] = ["/elsewhere/one.key", "/elsewhere/two.key"];
// Watch step for a listener to see its connection close
const CLOSE_STEP: std::time::Duration = std::time::Duration::from_millis(5);

// Fingerprint of the key in a test certificate
fn pin_of(key: &TestKey) -> Fingerprint {
    pin_of_cert(&key.cert)
}

fn pin_of_cert(cert: &CertificateDer<'_>) -> Fingerprint {
    let parsed = ParsedCertificate::try_from(cert).unwrap();
    Fingerprint::of_spki(parsed.subject_public_key_info().as_ref())
}

// Listener serving a key, upgrading the token or never
async fn serving(key: &TestKey, upgrade: Upgrade) -> Listener {
    let config = server_config(certified(&key.cert, &key.key), &rustls::version::TLS13);
    listen(config, upgrade).await
}

fn upgrading(token: &str) -> Upgrade {
    Upgrade::Token {
        wanted: token.to_owned(),
        rewrite: None,
    }
}

// The path a store keys a key file by, as the walk resolves it
// Windows canonicalize adds a verbatim prefix the walk never spells
fn resolved(path: &Path) -> String {
    #[cfg(unix)]
    let folder = fs::canonicalize(path.parent().unwrap()).unwrap();
    #[cfg(windows)]
    let folder = std::path::absolute(path.parent().unwrap()).unwrap();
    folder
        .join(path.file_name().unwrap())
        .to_str()
        .unwrap()
        .to_owned()
}

fn store_path(state: &Path) -> PathBuf {
    state.join(CLIENT_PINS_FILE)
}

fn store_bytes(state: &Path) -> Option<Vec<u8>> {
    fs::read(store_path(state)).ok()
}

// Saved entries as path and fingerprint text
fn saved(state: &Path) -> Vec<(String, String)> {
    let Some(bytes) = store_bytes(state) else {
        return Vec::new();
    };
    let store: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(store["format"], 1);
    assert!(store.get("schema").is_none(), "{store}");
    store["pins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pin| {
            (
                pin["path"].as_str().unwrap().to_owned(),
                pin["fingerprint"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

// Store written as the trust call writes it, owner-only
fn write_store(state: &Path, text: &str) {
    let folder = PrivateFolder::check(state, FolderKind::State).unwrap();
    folder
        .write_entry(
            CLIENT_PINS_FILE,
            text.as_bytes(),
            Temporary::Fixed,
            Durability::Plain,
        )
        .unwrap();
}

// A store holding two other paths, its format under the given key
fn two_entry_store(state: &Path, pin: Fingerprint, format_key: &str) {
    let text = serde_json::json!({
        format_key: 1,
        "pins": OTHER_PATHS
            .iter()
            .map(|path| serde_json::json!({"path": path, "fingerprint": pin.to_string()}))
            .collect::<Vec<_>>(),
    });
    write_store(state, &text.to_string());
}

async fn trust(
    url: &str,
    key_file: &Path,
    source: TrustSource,
    state: &Path,
) -> Result<Fingerprint, ClientError> {
    trust_with(url, key_file, source, state, pinned_options()).await
}

async fn trust_with(
    url: &str,
    key_file: &Path,
    source: TrustSource,
    state: &Path,
    options: Options,
) -> Result<Fingerprint, ClientError> {
    tokio::time::timeout(
        CASE_BOUND,
        trust_key_file(url, key_file, &source, state, options),
    )
    .await
    .expect("trust never ended")
}

async fn connect(url: &str, key_file: &Path, state: &Path) -> Result<Client, ClientError> {
    tokio::time::timeout(
        CASE_BOUND,
        connect_key_file_with_pins(url, key_file, state, pinned_options()),
    )
    .await
    .expect("connect never ended")
}

// Wait for a never-upgrade listener to see its closes
async fn closed(listener: &Listener, count: usize) {
    let started = Instant::now();
    while listener.closed.load(Ordering::SeqCst) < count {
        assert!(started.elapsed() < CASE_BOUND, "no close seen");
        tokio::time::sleep(CLOSE_STEP).await;
    }
}

fn by(fingerprint: Fingerprint) -> TrustSource {
    TrustSource::Fingerprint(fingerprint)
}

fn access(error: &ClientError) -> &AccessError {
    match error {
        ClientError::Access(access) => access,
        other => panic!("not an access error: {other:?}"),
    }
}

fn pin_store_at(error: &ClientError, path: &Path, kind: io::ErrorKind) {
    assert!(
        matches!(
            access(error),
            AccessError::PinStore { path: at, source } if at == path && source.kind() == kind
        ),
        "{error:?}"
    );
}

// Trust by fingerprint makes one handshake, no request, saves the pin
#[tokio::test]
async fn a_trust_by_fingerprint_saves_the_pin_and_sends_no_token() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let state = dir.path().join("state");
    let listener = serving(&key, Upgrade::Never).await;
    let pin = trust(&listener.url(), &key_file, by(pin_of(&key)), &state)
        .await
        .unwrap();
    assert_eq!(pin, pin_of(&key));
    closed(&listener, 1).await;
    assert_eq!(listener.connections.load(Ordering::SeqCst), 1);
    assert_eq!(listener.handshakes.load(Ordering::SeqCst), 1);
    assert!(listener.plain.lock().unwrap().is_empty());
    assert!(listener.authorizations.lock().unwrap().is_empty());
    let raw = String::from_utf8_lossy(&listener.raw.lock().unwrap()).into_owned();
    assert!(!raw.contains(TOKEN) && !raw.contains("GET "), "{raw}");
    assert_eq!(
        saved(&state),
        [(resolved(&key_file), pin_of(&key).to_string())]
    );
}

// Trust by the certificate file saves the pin a fingerprint saves
#[tokio::test]
async fn a_trust_by_certificate_saves_the_same_pin() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let cert = private_file(dir.path(), CERT_FILE, key.pem.as_bytes());
    let state = dir.path().join("state");
    let listener = serving(&key, Upgrade::Never).await;
    let pin = trust(
        &listener.url(),
        &key_file,
        TrustSource::Certificate(cert),
        &state,
    )
    .await
    .unwrap();
    assert_eq!(pin, pin_of(&key));
    assert_eq!(
        saved(&state),
        [(resolved(&key_file), pin_of(&key).to_string())]
    );
}

// Two certificates, none or bad PEM are unusable, no dial, no save
#[tokio::test]
async fn a_certificate_that_is_not_one_pem_certificate_is_unusable() {
    let (key, other) = (test_key(false), test_key(false));
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let state = dir.path().join("state");
    let listener = serving(&key, Upgrade::Never).await;
    let broken = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    for (name, text) in [
        ("two.crt", format!("{}{}", key.pem, other.pem)),
        ("none.crt", "no certificate here\n".to_owned()),
        ("broken.crt", broken.to_owned()),
    ] {
        let cert = private_file(dir.path(), name, text.as_bytes());
        let error = trust(
            &listener.url(),
            &key_file,
            TrustSource::Certificate(cert.clone()),
            &state,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                access(&error),
                AccessError::CertUnusable { path, source }
                    if *path == cert && source.kind() == io::ErrorKind::InvalidData
            ),
            "{name}: {error:?}"
        );
    }
    assert_eq!(listener.connections.load(Ordering::SeqCst), 0);
    assert!(!state.exists());
}

// A missing key file gives the named form, no dial, no state folder
#[tokio::test]
async fn a_trust_for_a_missing_key_file_gives_the_named_form_and_saves_nothing() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join(KEY_FILE);
    let state = dir.path().join("state");
    let listener = serving(&key, Upgrade::Never).await;
    let error = trust(&listener.url(), &key_file, by(pin_of(&key)), &state)
        .await
        .unwrap_err();
    assert!(
        matches!(
            access(&error),
            AccessError::Unreadable { path, source }
                if *path == key_file && source.kind() == io::ErrorKind::NotFound
        ),
        "{error:?}"
    );
    assert_eq!(listener.connections.load(Ordering::SeqCst), 0);
    assert!(!state.exists());
}

// A listener with another key names both keys, the store unchanged
#[tokio::test]
async fn a_trust_with_a_wrong_fingerprint_saves_nothing_and_keeps_the_other_pins() {
    let (key, given) = (test_key(false), test_key(false));
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let state = dir.path().join("state");
    two_entry_store(&state, pin_of(&key), "format");
    let before = store_bytes(&state);
    let listener = serving(&key, Upgrade::Never).await;
    let error = trust(&listener.url(), &key_file, by(pin_of(&given)), &state)
        .await
        .unwrap_err();
    let expected = ClientError::Access(AccessError::TrustMismatch {
        url: listener.url(),
        given: pin_of(&given),
        presented: pin_of(&key),
    });
    assert_eq!(whole(&error), whole(&expected));
    assert_eq!(store_bytes(&state), before);
    assert_eq!(listener.handshakes.load(Ordering::SeqCst), 0);
}

// Two paths keep two pins, a new trust of one replaces only its own
#[tokio::test]
async fn two_trusted_paths_keep_both_pins_and_a_new_trust_replaces_one() {
    let (first, rotated) = (test_key(false), test_key(false));
    let dir = tempfile::tempdir().unwrap();
    let (one, two) = (dir.path().join("one"), dir.path().join("two"));
    fs::create_dir(&one).unwrap();
    fs::create_dir(&two).unwrap();
    let (file_one, file_two) = (
        named_key(&one, TOKEN, &first.pem),
        named_key(&two, TOKEN, &first.pem),
    );
    let state = dir.path().join("state");
    let hub = serving(&first, upgrading(TOKEN)).await;
    for file in [&file_one, &file_two] {
        trust(&hub.url(), file, by(pin_of(&first)), &state)
            .await
            .unwrap();
        connect(&hub.url(), file, &state).await.unwrap();
    }
    let again = serving(&rotated, Upgrade::Never).await;
    trust(&again.url(), &file_one, by(pin_of(&rotated)), &state)
        .await
        .unwrap();
    let mut entries = saved(&state);
    entries.sort();
    let mut expected = vec![
        (resolved(&file_one), pin_of(&rotated).to_string()),
        (resolved(&file_two), pin_of(&first).to_string()),
    ];
    expected.sort();
    assert_eq!(entries, expected);
}

// No state folder, then an empty one, give the file pin, make nothing
#[tokio::test]
async fn a_first_connect_with_no_state_folder_uses_the_file_s_pin() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let state = dir.path().join("state");
    let hub = serving(&key, upgrading(TOKEN)).await;
    connect(&hub.url(), &key_file, &state).await.unwrap();
    assert!(!state.exists());
    PrivateFolder::check(&state, FolderKind::State).unwrap();
    connect(&hub.url(), &key_file, &state).await.unwrap();
    assert!(fs::read_dir(&state).unwrap().next().is_none());
    assert_eq!(hub.connections.load(Ordering::SeqCst), 2);
}

// The saved pin is used, the key the file names never
#[tokio::test]
async fn a_saved_pin_wins_over_the_file_s_certificate() {
    let (hub_key, file_key) = (test_key(false), test_key(false));
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let hub = serving(&hub_key, upgrading(TOKEN)).await;
    // The file names another key, so the saved pin connects
    let (named_other, names_hub) = (dir.path().join("other"), dir.path().join("hub"));
    fs::create_dir(&named_other).unwrap();
    fs::create_dir(&names_hub).unwrap();
    let other_file = named_key(&named_other, TOKEN, &file_key.pem);
    trust(&hub.url(), &other_file, by(pin_of(&hub_key)), &state)
        .await
        .unwrap();
    connect(&hub.url(), &other_file, &state).await.unwrap();
    // The file names the opi-hub key and the saved pin another, nothing sent
    let hub_file = named_key(&names_hub, TOKEN, &hub_key.pem);
    let elsewhere = serving(&file_key, Upgrade::Never).await;
    trust(&elsewhere.url(), &hub_file, by(pin_of(&file_key)), &state)
        .await
        .unwrap();
    let sent = hub.authorizations.lock().unwrap().len();
    let error = connect(&hub.url(), &hub_file, &state).await.unwrap_err();
    hidden(&error, TOKEN);
    let expected = ClientError::Access(AccessError::SavedPinMismatch {
        url: hub.url(),
        path: hub_file,
        presented: pin_of(&hub_key),
        saved: pin_of(&file_key),
    });
    assert_eq!(whole(&error), whole(&expected));
    assert_eq!(hub.authorizations.lock().unwrap().len(), sent);
}

// A new token in a replaced file and a new port keep the saved pin
#[tokio::test]
async fn a_new_token_and_a_new_port_keep_the_saved_pin() {
    let (key, file_key) = (test_key(false), test_key(false));
    let dir = tempfile::tempdir().unwrap();
    // The file names another key, so only the saved pin connects
    let key_file = named_key(dir.path(), TOKEN, &file_key.pem);
    let state = dir.path().join("state");
    let hub = serving(&key, upgrading(TOKEN)).await;
    trust(&hub.url(), &key_file, by(pin_of(&key)), &state)
        .await
        .unwrap();
    connect(&hub.url(), &key_file, &state).await.unwrap();
    // Replaced whole, as a hub start writes it
    let staged = dir.path().join("staged");
    fs::create_dir(&staged).unwrap();
    let fresh = named_key(&staged, SECOND_TOKEN, &file_key.pem_again);
    fs::rename(&fresh, &key_file).unwrap();
    let moved = serving(&key, upgrading(SECOND_TOKEN)).await;
    connect(&moved.url(), &key_file, &state).await.unwrap();
    assert_eq!(
        *moved.authorizations.lock().unwrap(),
        [format!("Bearer {SECOND_TOKEN}")]
    );
    assert_eq!(saved(&state).len(), 1);
}

// A rotated hub gives the saved-pin form, a new trust connects again
#[tokio::test]
async fn a_rotated_hub_gives_the_saved_pin_form_then_a_new_trust_passes() {
    let (first, rotated) = (test_key(false), test_key(false));
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &first.pem);
    let state = dir.path().join("state");
    let old = serving(&first, Upgrade::Never).await;
    trust(&old.url(), &key_file, by(pin_of(&first)), &state)
        .await
        .unwrap();
    // The rotated hub writes its new certificate in the key file
    let staged = dir.path().join("staged");
    fs::create_dir(&staged).unwrap();
    fs::rename(named_key(&staged, TOKEN, &rotated.pem), &key_file).unwrap();
    let hub = serving(&rotated, upgrading(TOKEN)).await;
    let error = connect(&hub.url(), &key_file, &state).await.unwrap_err();
    hidden(&error, TOKEN);
    let expected = ClientError::Access(AccessError::SavedPinMismatch {
        url: hub.url(),
        path: key_file.clone(),
        presented: pin_of(&rotated),
        saved: pin_of(&first),
    });
    assert_eq!(whole(&error), whole(&expected));
    assert!(hub.authorizations.lock().unwrap().is_empty());
    trust(&hub.url(), &key_file, by(pin_of(&rotated)), &state)
        .await
        .unwrap();
    connect(&hub.url(), &key_file, &state).await.unwrap();
}

// A store that does not read, other format or bad pin, dials nothing
#[tokio::test]
async fn a_pin_store_that_does_not_read_sends_nothing() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let state = dir.path().join("state");
    let hub = serving(&key, upgrading(TOKEN)).await;
    for text in [
        "not json",
        r#"{"schema": 2, "pins": []}"#,
        r#"{"format": 1, "pins": [{"path": "x", "fingerprint": "zz"}]}"#,
    ] {
        write_store(&state, text);
        let error = connect(&hub.url(), &key_file, &state).await.unwrap_err();
        pin_store_at(&error, &store_path(&state), io::ErrorKind::InvalidData);
        if text.contains("\"schema\": 2") {
            assert!(
                format!("{error:?}").contains("format 2 is not"),
                "{error:?}"
            );
        }
        assert_eq!(store_bytes(&state).unwrap(), text.as_bytes());
    }
    assert_eq!(hub.connections.load(Ordering::SeqCst), 0);
}

// A store with the old schema key keeps its pins, written with format
#[tokio::test]
async fn a_store_with_the_old_schema_key_keeps_its_pins_and_is_written_with_format() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let state = dir.path().join("state");
    two_entry_store(&state, pin_of(&key), "schema");
    let hub = serving(&key, upgrading(TOKEN)).await;
    trust(&hub.url(), &key_file, by(pin_of(&key)), &state)
        .await
        .unwrap();
    let paths: Vec<String> = saved(&state).into_iter().map(|(path, _)| path).collect();
    assert_eq!(paths.len(), 3, "{paths:?}");
    assert!(
        OTHER_PATHS
            .iter()
            .all(|other| paths.iter().any(|path| path == other))
    );
}

// A trust to a listener that never answers ends at the connect bound
#[tokio::test]
async fn a_trust_to_a_stalled_listener_ends_at_the_connect_bound() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let state = dir.path().join("state");
    let (address, held) = super::never_upgrades().await;
    let started = Instant::now();
    let error = trust_with(
        &format!("wss://{address}"),
        &key_file,
        by(pin_of(&key)),
        &state,
        connect_options(),
    )
    .await
    .unwrap_err();
    no_secure_connection_at(&error, &format!("wss://{address}"));
    ended_at(started.elapsed(), CONNECT_CASE_BOUND, TICK + CONNECT_SLACK);
    assert!(!state.exists());
    held.abort();
}

// The four trust and pin forms read as the design texts
#[test]
fn the_trust_and_pin_texts_are_the_design_texts() {
    let (presented, saved): (Fingerprint, Fingerprint) = (
        "11".repeat(32).parse().unwrap(),
        "22".repeat(32).parse().unwrap(),
    );
    let url = "wss://127.0.0.1:7878";
    let path = PathBuf::from("keys").join(KEY_FILE);
    let mismatch = AccessError::SavedPinMismatch {
        url: url.to_owned(),
        path: path.clone(),
        presented,
        saved,
    };
    assert_eq!(
        mismatch.to_string(),
        format!(
            "the program at {url} shows opi-hub key {presented}, but this account trusts {saved}, so the client sent \
             it nothing. If the hub identity was changed on purpose, verify it again: run `opi doctor` \
             where the hub runs, then `opi hub trust --fingerprint <fingerprint>` here."
        )
    );
    let trust = AccessError::TrustMismatch {
        url: url.to_owned(),
        given: saved,
        presented,
    };
    assert_eq!(
        trust.to_string(),
        format!(
            "the program at {url} shows opi-hub key {presented}, not the key {saved} you gave, so the client saved \
             nothing and sent it nothing."
        )
    );
    let source = std::sync::Arc::new(io::Error::other(PINS_HELD));
    let store = AccessError::PinStore {
        path: path.clone(),
        source: source.clone(),
    };
    assert_eq!(
        store.to_string(),
        format!(
            "cannot use the saved opi-hub pins at {}: held by another client; the client sent nothing.",
            path.display()
        )
    );
    let cert = AccessError::CertUnusable {
        path: path.clone(),
        source,
    };
    assert_eq!(
        cert.to_string(),
        format!(
            "cannot use the certificate at {}: held by another client; the client saved nothing.",
            path.display()
        )
    );
}

// A trust handshake against the TLS test hub leaves it serving
#[tokio::test]
async fn a_trust_handshake_leaves_the_tls_hub_serving() {
    let (dir, run, hub) = tls_hub().await;
    let key_file = run.path().join(opi_protocol::ACCESS_KEY_FILE);
    let record: opi_protocol::AccessKeyRecord =
        serde_json::from_slice(&fs::read(&key_file).unwrap()).unwrap();
    let pin = pin_of_cert(&CertificateDer::from_pem_slice(record.cert.as_bytes()).unwrap());
    let state = dir.path().join("client-state");
    let url = format!("wss://{}", hub.local_addr());
    trust(&url, &key_file, by(pin), &state).await.unwrap();
    let client = connect(&url, &key_file, &state).await.unwrap();
    assert_eq!(client.name(), CLIENT_NAME);
    hub.shutdown().await;
}

#[cfg(unix)]
use opi_crash::test_support::{OTHER_UID, is_root, mode, set_mode};

#[cfg(unix)]
use super::pinned::{FILE_TYPE, LOOSE_FILE, account_name, their_folder};

// Key file of another account with a real key, in a folder of theirs
#[cfg(unix)]
fn their_key_file(dir: &Path, key: &TestKey) -> PathBuf {
    let theirs = their_folder(dir);
    let path = named_key(&theirs, TOKEN, &key.pem);
    std::os::unix::fs::chown(&path, Some(OTHER_UID), None).unwrap();
    path
}

// A key file of another account, owner form, then trust and connect
#[cfg(unix)]
#[tokio::test]
async fn another_account_s_key_file_after_trust_connects_with_its_token() {
    if !is_root() {
        return;
    }
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = their_key_file(dir.path(), &key);
    let state = dir.path().join("state");
    let hub = serving(&key, upgrading(TOKEN)).await;
    let error = connect(&hub.url(), &key_file, &state).await.unwrap_err();
    let expected = ClientError::Access(AccessError::OtherOwner {
        path: key_file.clone(),
        owner: account_name(OTHER_UID),
    });
    assert_eq!(whole(&error), whole(&expected));
    assert_eq!(hub.connections.load(Ordering::SeqCst), 0);
    trust(&hub.url(), &key_file, by(pin_of(&key)), &state)
        .await
        .unwrap();
    connect(&hub.url(), &key_file, &state).await.unwrap();
    assert_eq!(
        *hub.authorizations.lock().unwrap(),
        [format!("Bearer {TOKEN}")]
    );
}

// Key file of another account others may read is refused, pin or not
#[cfg(unix)]
#[tokio::test]
async fn another_account_s_key_file_readable_by_others_is_refused_with_a_saved_pin() {
    if !is_root() {
        return;
    }
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = their_key_file(dir.path(), &key);
    let state = dir.path().join("state");
    let hub = serving(&key, upgrading(TOKEN)).await;
    trust(&hub.url(), &key_file, by(pin_of(&key)), &state)
        .await
        .unwrap();
    let dials = hub.connections.load(Ordering::SeqCst);
    set_mode(&key_file, LOOSE_FILE).unwrap();
    let error = connect(&hub.url(), &key_file, &state).await.unwrap_err();
    let expected = ClientError::Access(AccessError::NamedUnsafe(opi_crash::private::Refusal {
        place: opi_crash::private::Place::Entry,
        kind: None,
        path: key_file.clone(),
        reason: opi_crash::private::EntryReason::Rights(FILE_TYPE | LOOSE_FILE),
    }));
    assert_eq!(whole(&error), whole(&expected));
    assert_eq!(hub.connections.load(Ordering::SeqCst), dials);
    assert!(hub.authorizations.lock().unwrap().is_empty());
}

// A certificate file of another account is unusable, no dial
#[cfg(unix)]
#[tokio::test]
async fn a_certificate_of_another_account_is_unusable() {
    if !is_root() {
        return;
    }
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let theirs = their_folder(dir.path());
    let cert = private_file(&theirs, CERT_FILE, key.pem.as_bytes());
    std::os::unix::fs::chown(&cert, Some(OTHER_UID), None).unwrap();
    let state = dir.path().join("state");
    let listener = serving(&key, Upgrade::Never).await;
    let error = trust(
        &listener.url(),
        &key_file,
        TrustSource::Certificate(cert.clone()),
        &state,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(access(&error), AccessError::CertUnusable { path, .. } if *path == cert),
        "{error:?}"
    );
    assert_eq!(listener.connections.load(Ordering::SeqCst), 0);
    assert!(!state.exists());
}

// Trusts through a linked folder and a .. save one entry, the direct
// path then connects with that pin
#[cfg(unix)]
#[tokio::test]
async fn a_trust_by_another_spelling_is_found_by_the_direct_path() {
    let (hub_key, file_key) = (test_key(false), test_key(false));
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    fs::create_dir_all(real.join("sub")).unwrap();
    let key_file = named_key(&real, TOKEN, &file_key.pem);
    let via = dir.path().join("via");
    std::os::unix::fs::symlink(&real, &via).unwrap();
    let state = dir.path().join("state");
    let hub = serving(&hub_key, upgrading(TOKEN)).await;
    for spelling in [
        via.join(KEY_FILE),
        real.join("sub").join("..").join(KEY_FILE),
    ] {
        trust(&hub.url(), &spelling, by(pin_of(&hub_key)), &state)
            .await
            .unwrap();
    }
    assert_eq!(
        saved(&state),
        [(resolved(&key_file), pin_of(&hub_key).to_string())]
    );
    connect(&hub.url(), &key_file, &state).await.unwrap();
}

// A key file path that is not UTF-8 is refused, the store unchanged
#[cfg(unix)]
#[tokio::test]
async fn a_key_file_path_that_is_not_utf8_is_refused_by_the_trust() {
    use std::os::unix::ffi::OsStrExt;
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    two_entry_store(&state, pin_of(&key), "format");
    let before = store_bytes(&state);
    let odd = dir.path().join(std::ffi::OsStr::from_bytes(b"keys-\xff"));
    fs::create_dir(&odd).unwrap();
    let key_file = named_key(&odd, TOKEN, &key.pem);
    let listener = serving(&key, Upgrade::Never).await;
    let error = trust(&listener.url(), &key_file, by(pin_of(&key)), &state)
        .await
        .unwrap_err();
    pin_store_at(&error, &store_path(&state), io::ErrorKind::InvalidInput);
    assert_eq!(store_bytes(&state), before);
    assert_eq!(listener.connections.load(Ordering::SeqCst), 0);
}

// A group-readable store is refused, nothing sent, its mode kept
#[cfg(unix)]
#[tokio::test]
async fn a_group_readable_pin_store_is_refused_and_nothing_is_sent() {
    const GROUP_READABLE: u32 = 0o640;
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let state = dir.path().join("state");
    let hub = serving(&key, upgrading(TOKEN)).await;
    trust(&hub.url(), &key_file, by(pin_of(&key)), &state)
        .await
        .unwrap();
    let dials = hub.connections.load(Ordering::SeqCst);
    set_mode(&store_path(&state), GROUP_READABLE).unwrap();
    let error = connect(&hub.url(), &key_file, &state).await.unwrap_err();
    assert!(
        matches!(access(&error), AccessError::PinStore { path, .. } if *path == store_path(&state)),
        "{error:?}"
    );
    assert_eq!(hub.connections.load(Ordering::SeqCst), dials);
    assert!(hub.authorizations.lock().unwrap().is_empty());
    assert_eq!(mode(&store_path(&state)).unwrap(), GROUP_READABLE);
}

// New: a pin store refused by the folder check prints the whole refusal
#[cfg(unix)]
#[tokio::test]
async fn a_refused_pin_store_prints_the_whole_refusal() {
    const GROUP_READABLE: u32 = 0o640;
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let state = dir.path().join("state");
    let hub = serving(&key, upgrading(TOKEN)).await;
    trust(&hub.url(), &key_file, by(pin_of(&key)), &state)
        .await
        .unwrap();
    let dials = hub.connections.load(Ordering::SeqCst);
    set_mode(&store_path(&state), GROUP_READABLE).unwrap();
    let error = connect(&hub.url(), &key_file, &state).await.unwrap_err();
    assert_eq!(
        access(&error).to_string(),
        format!(
            "cannot use the saved opi-hub pins, the client sent nothing: File: {}\nIt is open to other \
             accounts, so OPI will not use it\nSee <https://github.com/Rioverz/opi-hub/blob/main/docs/run.md#the-data-folder>",
            store_path(&state).display()
        )
    );
    assert_eq!(hub.connections.load(Ordering::SeqCst), dials);
}

// New: a certificate refused by the named-file check prints the whole refusal
#[cfg(unix)]
#[tokio::test]
async fn a_refused_certificate_prints_the_whole_refusal() {
    let key = test_key(false);
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let cert = private_file(dir.path(), CERT_FILE, key.pem.as_bytes());
    fs::hard_link(&cert, dir.path().join("second.crt")).unwrap();
    let state = dir.path().join("state");
    let listener = serving(&key, Upgrade::Never).await;
    let error = trust(
        &listener.url(),
        &key_file,
        TrustSource::Certificate(cert.clone()),
        &state,
    )
    .await
    .unwrap_err();
    assert_eq!(
        access(&error).to_string(),
        format!(
            "cannot use the certificate, the client saved nothing: File: {}\nIt has another hard link, \
             so OPI will not use it\nSee <https://github.com/Rioverz/opi-hub/blob/main/docs/run.md#the-data-folder>",
            cert.display()
        )
    );
    assert_eq!(listener.connections.load(Ordering::SeqCst), 0);
    assert!(!state.exists());
}

// A held pins lock refuses the save with its path, the store kept
#[cfg(unix)]
#[tokio::test]
async fn a_held_pin_lock_refuses_the_trust_and_keeps_the_store() {
    use crate::pins::CLIENT_PINS_LOCK;
    let (key, rotated) = (test_key(false), test_key(false));
    let dir = tempfile::tempdir().unwrap();
    let key_file = named_key(dir.path(), TOKEN, &key.pem);
    let state = dir.path().join("state");
    let hub = serving(&key, Upgrade::Never).await;
    trust(&hub.url(), &key_file, by(pin_of(&key)), &state)
        .await
        .unwrap();
    let before = store_bytes(&state);
    let folder = PrivateFolder::check(&state, FolderKind::State).unwrap();
    let held = opi_identity::lock_kept(&folder, CLIENT_PINS_LOCK)
        .unwrap()
        .unwrap();
    let again = serving(&rotated, Upgrade::Never).await;
    let error = trust(&again.url(), &key_file, by(pin_of(&rotated)), &state)
        .await
        .unwrap_err();
    pin_store_at(
        &error,
        &state.join(CLIENT_PINS_LOCK),
        io::ErrorKind::WouldBlock,
    );
    assert_eq!(store_bytes(&state), before);
    drop(held);
}
