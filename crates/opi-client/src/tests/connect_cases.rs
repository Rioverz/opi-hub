// Every connect case of the contract, run through the client's connect
use std::fs;
use std::io;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use opi_crash::private::{EntryReason, Place, lets_others_write};
use opi_crash::test_support::{OTHER_UID, is_root, set_mode};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::{sleep, timeout};

use super::pinned::{
    Listener, TLS_HANDSHAKE_RECORD, TOKEN, TestKey, Upgrade, certified, hidden, listen,
    pinned_options, server_config, test_key,
};
use super::{CASE_BOUND, TICK, status};
use crate::error::Fault;
use crate::pinned::NOT_A_KEY_FILE;
use crate::{AccessError, Client, ClientError, connect_discovered_pinned, connect_key_file};

const CONTRACT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/connect.json");
const FORMAT: u32 = 1;
// A case dropped from the file is a case no client runs
const CASES: usize = 49;
// Folder of root, which is another account to everyone else
const ROOT_FOLDER: &str = "/usr";
// Bytes of the test's own connection, made after the client's
const LAST: &[u8] = b"last connection";

#[derive(Deserialize)]
struct Contract {
    format: u32,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    // For readers, tools/build_contract.py checks them
    #[serde(rename = "rules")]
    _rules: IgnoredAny,
    layout: Vec<Entry>,
    client: Given,
    // None when nothing listens at the address
    server: Option<Server>,
    expect: Expected,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    kind: Kind,
    mode: Option<String>,
    to: Option<String>,
    content: Option<Value>,
    owner: Option<Owner>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Folder,
    File,
    Link,
    HardLink,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Owner {
    Other,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Given {
    RunFolder { run_folder: String },
    KeyFile { url: String, key_file: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server {
    tls: String,
    cert: String,
    signer: String,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    outcome: String,
    reason: Option<String>,
    server_gets: String,
}

// Values the placeholders of a case stand for
struct Values<'a> {
    url: String,
    address: String,
    hub: &'a TestKey,
    other: &'a TestKey,
}

impl Values<'_> {
    fn text(&self, text: &str) -> String {
        text.replace("<url>", &self.url)
            .replace("<address>", &self.address)
            .replace("<token>", TOKEN)
            .replace("<hub cert>", &self.hub.pem)
            .replace("<other cert>", &self.other.pem)
    }

    // File bytes of a content, an object as JSON and a string as it is
    fn content(&self, content: &Value) -> String {
        match content {
            Value::String(text) => self.text(text),
            Value::Object(members) => {
                let filled = members.iter().map(|(name, value)| {
                    let value = value
                        .as_str()
                        .map_or_else(|| value.clone(), |text| Value::from(self.text(text)));
                    (name.clone(), value)
                });
                Value::Object(filled.collect()).to_string()
            }
            other => panic!("content {other} is no object or string"),
        }
    }
}

// Make the layout below dir
// Returns root's folder standing in for a folder of another account
fn lay_out(dir: &Path, layout: &[Entry], values: &Values<'_>) -> Option<PathBuf> {
    let mut stand_in = None;
    for entry in layout {
        let path = dir.join(&entry.path);
        let target = || dir.join(entry.to.as_ref().unwrap());
        match entry.kind {
            Kind::Folder => fs::create_dir(&path).unwrap(),
            Kind::File => {
                let content = entry.content.as_ref().unwrap();
                fs::write(&path, values.content(content)).unwrap();
            }
            Kind::Link => symlink(target(), &path).unwrap(),
            Kind::HardLink => fs::hard_link(target(), &path).unwrap(),
        }
        if let Some(mode) = &entry.mode {
            set_mode(&path, u32::from_str_radix(mode, 8).unwrap()).unwrap();
        }
        match entry.owner {
            Some(Owner::Other) if is_root() => {
                std::os::unix::fs::chown(&path, Some(OTHER_UID), None).unwrap();
            }
            Some(Owner::Other) => stand_in = Some(PathBuf::from(ROOT_FOLDER)),
            None => {}
        }
    }
    stand_in
}

async fn serve(server: &Server, hub: &TestKey, other: &TestKey) -> Listener {
    let version = match server.tls.as_str() {
        "1.2" => &rustls::version::TLS12,
        "1.3" => &rustls::version::TLS13,
        tls => panic!("TLS {tls}"),
    };
    let key = |name: &str| match name {
        "hub" => hub,
        "other" => other,
        key => panic!("key {key}"),
    };
    let upgrade = Upgrade::Token {
        wanted: TOKEN.to_owned(),
        rewrite: None,
    };
    listen(
        server_config(
            certified(&key(&server.cert).cert, &key(&server.signer).key),
            version,
        ),
        upgrade,
    )
    .await
}

// Host and port of the listener
fn address_of(listener: &Listener) -> String {
    listener.url().replace("wss://", "")
}

fn holds(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

// The most the listener saw, once each connection it was sent has ended
async fn server_got(listener: &Listener) -> &'static str {
    // Accepted after every connection of the client, and no TLS hello
    let mut last = TcpStream::connect(address_of(listener)).await.unwrap();
    last.write_all(LAST).await.unwrap();
    drop(last);
    // The listener and its accept loop hold one each, a connection one more
    let ended = async {
        while !holds(&listener.raw.lock().unwrap(), LAST) || Arc::strong_count(&listener.raw) > 2 {
            sleep(TICK).await;
        }
    };
    timeout(CASE_BOUND, ended).await.unwrap();
    let authorizations = listener.authorizations.lock().unwrap();
    if !authorizations.is_empty() {
        assert!(
            authorizations
                .iter()
                .all(|sent| *sent == format!("Bearer {TOKEN}"))
        );
        return "token";
    }
    if listener.connections.load(Ordering::SeqCst) == 1 {
        return "nothing";
    }
    let raw = listener.raw.lock().unwrap();
    assert_eq!(raw.first(), Some(&TLS_HANDSHAKE_RECORD));
    assert!(!holds(&raw, TOKEN.as_bytes()));
    "hello"
}

fn reason_of(error: &ClientError) -> &'static str {
    if let ClientError::Transport(cause) = error {
        if let Some(Fault::Discovery { source, .. }) = cause.downcast_ref::<Fault>()
            && source.kind() == io::ErrorKind::NotFound
        {
            return "no_hub";
        }
        if let Some(refused) = cause.downcast_ref::<io::Error>()
            && refused.kind() == io::ErrorKind::ConnectionRefused
        {
            return "no_hub";
        }
    }
    let ClientError::Access(access) = error else {
        panic!("{error:?}")
    };
    match access {
        AccessError::Unsafe(refusal) | AccessError::NamedUnsafe(refusal) => {
            match (refusal.place, refusal.reason) {
                (Place::LinkAbove | Place::LinkLimit, _)
                | (_, EntryReason::Link | EntryReason::Links(_)) => "link",
                (_, EntryReason::Other) => "not_plain_file",
                (_, EntryReason::Rights(mode)) if !lets_others_write(mode) => "readable_by_other",
                _ => "writable_by_other",
            }
        }
        AccessError::Unreadable { source, .. } if source.to_string() == NOT_A_KEY_FILE => {
            "not_a_key_file"
        }
        AccessError::Unreadable { source, .. } if source.kind() == io::ErrorKind::NotFound => {
            "missing"
        }
        AccessError::NotTheHub { .. } => "not_the_hub",
        AccessError::NoSecureConnection { .. } => "no_secure_connection",
        other => panic!("{other:?}"),
    }
}

async fn run(case: &Case, hub: &TestKey, other: &TestKey) -> Expected {
    let listener = match &case.server {
        Some(server) => Some(serve(server, hub, other).await),
        None => None,
    };
    // Bound and never listening, so its port refuses and stays ours
    let silent = TcpSocket::new_v4().unwrap();
    silent.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let address = listener
        .as_ref()
        .map_or_else(|| silent.local_addr().unwrap().to_string(), address_of);
    let values = Values {
        url: format!("wss://{address}"),
        address,
        hub,
        other,
    };
    let dir = tempfile::tempdir().unwrap();
    let stand_in = lay_out(dir.path(), &case.layout, &values);
    let connected: Result<Client, ClientError> = match &case.client {
        Given::RunFolder { run_folder } => {
            let run_folder = stand_in.unwrap_or_else(|| dir.path().join(run_folder));
            connect_discovered_pinned(&run_folder, pinned_options()).await
        }
        Given::KeyFile { url, key_file } => {
            let key_file = dir.path().join(key_file);
            connect_key_file(&values.text(url), &key_file, pinned_options()).await
        }
    };
    let (outcome, reason) = match connected {
        // Negotiated, and still answered after it
        Ok(client) => {
            status(&client).await.unwrap();
            ("connect", None)
        }
        Err(error) => {
            hidden(&error, TOKEN);
            ("refuse", Some(reason_of(&error).to_owned()))
        }
    };
    let server_gets = match &listener {
        Some(listener) => server_got(listener).await,
        None => "nothing",
    };
    Expected {
        outcome: outcome.to_owned(),
        reason,
        server_gets: server_gets.to_owned(),
    }
}

#[tokio::test]
async fn every_connect_case_in_the_contract_gets_its_expected_outcome() {
    let contract: Contract = serde_json::from_slice(&fs::read(CONTRACT).unwrap()).unwrap();
    assert_eq!(contract.format, FORMAT);
    assert_eq!(contract.cases.len(), CASES);
    let (hub, other) = (test_key(false), test_key(false));
    for case in &contract.cases {
        let got = run(case, &hub, &other).await;
        assert_eq!(got, case.expect, "case {}", case.name);
        println!("case {}: {} ok", case.name, got.outcome);
    }
}
