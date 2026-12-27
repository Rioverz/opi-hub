use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use opi_crash::private::{FolderKind, PrivateFolder};
use serde_json::Value;
use tempfile::TempDir;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, ORIGIN};

use super::*;

// Bound of one wait on the writer
const TEST_BOUND: Duration = Duration::from_secs(10);

pub(crate) fn state_folder() -> (TempDir, PrivateFolder) {
    let dir = tempfile::tempdir().unwrap();
    let folder = PrivateFolder::check(&dir.path().join("state"), FolderKind::State).unwrap();
    (dir, folder)
}

fn attach(session: u32) -> ActionLine {
    ActionLine {
        session: Some(session.to_string()),
        ..ActionLine::call(Event::Attach, Outcome::Done, Method::SessionAttach)
    }
}

// Action log in a new state folder, its writer held by a closed gate
pub(crate) fn held_action_log() -> (TempDir, PrivateFolder, Settings, Arc<Gate>) {
    let (dir, folder) = state_folder();
    let gate = Arc::new(Gate::default());
    gate.hold();
    let settings = Settings {
        gate: Some(Arc::clone(&gate)),
        ..Settings::default()
    };
    (dir, folder, settings, gate)
}

pub(crate) fn lines_of(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

pub(crate) fn log_file(dir: &TempDir) -> std::path::PathBuf {
    dir.path().join("state").join(ACTION_LOG_FILE)
}

fn events(lines: &[Value]) -> Vec<&str> {
    lines
        .iter()
        .map(|line| line["event"].as_str().unwrap())
        .collect()
}

fn flushed(log: &ActionLog) {
    let flush = log.flush_until(Instant::now() + TEST_BOUND);
    assert!(flush.ended, "{flush:?}");
}

// Wait until the queue state passes done
fn waited(log: &ActionLog, what: &str, done: impl Fn(&QueueState) -> bool) {
    let shared = log.0.as_ref().unwrap();
    let until = Instant::now() + TEST_BOUND;
    while !done(&shared.lock()) {
        assert!(Instant::now() < until, "{what}");
        thread::sleep(Duration::from_millis(1));
    }
}

// Wait until the writer holds no line and none is queued
fn settled(log: &ActionLog) {
    waited(log, "the writer did not settle", |state| {
        state.lines.is_empty() && state.busy == 0
    });
}

fn unwritten(log: &ActionLog) -> u64 {
    log.doctor_view().unwrap().1
}

// Contracts doc text from heading to the next section
pub(crate) fn contracts_section(heading: &str) -> &'static str {
    let doc = include_str!("../../../../docs/CONTRACTS.md");
    let section = doc.split(heading).nth(1).unwrap();
    section.split("\n## ").next().unwrap()
}

// Event rows of the action log section of the contracts doc
fn contract_rows() -> Vec<(String, Vec<String>)> {
    contracts_section("## 9. Action log")
        .lines()
        .filter(|line| line.starts_with("| `"))
        .map(|line| {
            let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            let fields = cells[1]
                .split(", ")
                .map(|field| field.trim_matches('`').to_owned())
                .collect();
            (cells[0].trim_matches('`').to_owned(), fields)
        })
        .collect()
}

#[test]
fn the_contracts_section_lists_each_event_and_its_fields() {
    let rows = contract_rows();
    let table: Vec<(String, Vec<String>)> = FIELDS
        .iter()
        .map(|(event, fields)| {
            let fields = fields.iter().map(|field| (*field).to_owned()).collect();
            ((*event).to_owned(), fields)
        })
        .collect();
    assert_eq!(rows, table);
    let words: Vec<&str> = Event::ALL.iter().map(|event| event.word()).collect();
    let listed: Vec<&str> = FIELDS.iter().map(|(event, _)| *event).collect();
    assert_eq!(words, listed);
}

// Entry names of a folder, sorted
pub(crate) fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

// Live file and previous files 1..=3, in that order, spelled out
const KEPT_NAMES: [&str; 4] = [
    "actions.jsonl",
    "actions.jsonl.1",
    "actions.jsonl.2",
    "actions.jsonl.3",
];

// Live file and previous files 1..=kept
fn kept_names(kept: usize) -> &'static [&'static str] {
    &KEPT_NAMES[..=kept]
}

// Attach sessions of one file, in order
fn sessions_in(path: &Path) -> Vec<u32> {
    lines_of(path)
        .iter()
        .filter(|line| line["event"] == "attach")
        .map(|line| line["session_id"].as_str().unwrap().parse().unwrap())
        .collect()
}

// Two previous files, as a roll over a full log finds them
const TWO_PREVIOUS: &[(u32, &str)] = &[(1, "old one\n"), (2, "old two\n")];

// Folder at the third previous name, so a roll cannot shift into it
fn blocked_roll(state: &Path) -> PathBuf {
    let blocker = state.join(previous_name(3));
    fs::create_dir(&blocker).unwrap();
    fs::write(blocker.join("held"), "held\n").unwrap();
    blocker
}

// Log whose live file is a folder, so each write fails
fn log_over_a_folder() -> (TempDir, ActionLog) {
    let (dir, folder) = state_folder();
    fs::create_dir(log_file(&dir)).unwrap();
    (dir, ActionLog::start_with(folder, Settings::default()))
}

// Writes planted previous files (number, text) into state
fn plant(state: &Path, planted: &[(u32, &str)]) {
    for (n, text) in planted {
        fs::write(state.join(previous_name(*n)), text).unwrap();
    }
}

// Action log over state folder with full live file and planted files
fn full_log(kept: u32, planted: &[(u32, &str)]) -> (TempDir, ActionLog) {
    let (dir, folder) = state_folder();
    let state = dir.path().join("state");
    fs::write(state.join(ACTION_LOG_FILE), FULL_LIVE).unwrap();
    plant(&state, planted);
    let log = ActionLog::start_with(
        folder,
        Settings {
            cap_bytes: FULL_LIVE.len() as u64,
            kept_files: kept,
            ..Settings::default()
        },
    );
    (dir, log)
}

const FULL_LIVE: &str = "old live file, full\n";

#[test]
fn a_log_past_its_cap_keeps_the_newest_files_each_opened_with_rotated() {
    let (dir, folder) = state_folder();
    let log = ActionLog::start_with(
        folder,
        Settings {
            cap_bytes: 400,
            kept_files: 3,
            ..Settings::default()
        },
    );
    for session in 0..30 {
        log.send(attach(session));
    }
    flushed(&log);
    assert_eq!(entries(&dir.path().join("state")), kept_names(3));
    let state = dir.path().join("state");
    let newest_first: Vec<Vec<u32>> = kept_names(3)
        .iter()
        .map(|name| sessions_in(&state.join(name)))
        .collect();
    // More files made than kept, so session 0 is in none
    assert!(
        newest_first.iter().flatten().all(|session| *session != 0),
        "{newest_first:?}"
    );
    assert_eq!(newest_first[0].last(), Some(&29), "{newest_first:?}");
    for pair in newest_first.windows(2) {
        let (newer, older) = (&pair[0], &pair[1]);
        assert!(
            older.last().unwrap() < newer.first().unwrap(),
            "{newest_first:?}"
        );
    }
    for name in kept_names(3) {
        let first = &lines_of(&state.join(name))[0];
        assert_eq!(first["event"], "rotated", "{name}: {first}");
        assert_eq!(first["reason"], ACTION_LOG_PREVIOUS, "{name}: {first}");
        assert!(
            fs::metadata(state.join(name)).unwrap().len() <= 400,
            "{name}"
        );
    }
}

#[test]
fn a_roll_fills_the_lowest_gap_and_leaves_the_files_above_it() {
    let (dir, log) = full_log(3, &[(1, "old one\n"), (3, "old three\n")]);
    log.send(attach(1));
    flushed(&log);
    assert_eq!(entries(&dir.path().join("state")), kept_names(3));
    let state = dir.path().join("state");
    let text = |n| fs::read_to_string(state.join(previous_name(n))).unwrap();
    assert_eq!(text(1), FULL_LIVE);
    assert_eq!(text(2), "old one\n");
    assert_eq!(text(3), "old three\n");
    assert_eq!(events(&lines_of(&log_file(&dir))), ["rotated", "attach"]);
}

#[test]
fn a_roll_with_only_the_newest_file_moves_it_to_two_and_makes_no_three() {
    let (dir, log) = full_log(3, &[(1, "old one\n")]);
    log.send(attach(1));
    flushed(&log);
    assert_eq!(entries(&dir.path().join("state")), kept_names(2));
    let state = dir.path().join("state");
    let text = |n| fs::read_to_string(state.join(previous_name(n))).unwrap();
    assert_eq!(text(1), FULL_LIVE);
    assert_eq!(text(2), "old one\n");
}

#[test]
fn a_roll_that_cannot_shift_counts_the_batch_and_the_next_roll_recovers() {
    let (dir, log) = full_log(3, TWO_PREVIOUS);
    let state = dir.path().join("state");
    let blocker = blocked_roll(&state);
    log.send(attach(1));
    settled(&log);
    assert_eq!(unwritten(&log), 1);
    let warnings = log.warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with("action log: cannot write actions.jsonl"));
    let text = |name: &str| fs::read_to_string(state.join(name)).unwrap();
    assert_eq!(text(ACTION_LOG_FILE), FULL_LIVE);
    assert_eq!(text(&previous_name(1)), "old one\n");
    assert_eq!(text(&previous_name(2)), "old two\n");
    fs::remove_dir_all(&blocker).unwrap();
    log.send(attach(2));
    flushed(&log);
    assert_eq!(entries(&dir.path().join("state")), kept_names(3));
    assert_eq!(text(&previous_name(1)), FULL_LIVE);
    assert_eq!(text(&previous_name(2)), "old one\n");
    assert_eq!(text(&previous_name(3)), "old two\n");
    let lines = lines_of(&log_file(&dir));
    assert_eq!(events(&lines), ["rotated", "gap", "attach"], "{lines:?}");
    assert_eq!(lines[1]["count"], 1);
    assert_eq!(lines[2]["session_id"], "2");
    assert_eq!(log.warnings().len(), 1);
}

#[test]
fn the_log_keeps_20_files_of_8_mib_and_dot_one_is_the_newest() {
    let settings = Settings::default();
    assert_eq!(settings.cap_bytes, 8 * 1024 * 1024);
    assert_eq!(settings.kept_files, 20);
    assert_eq!(previous_name(1), ACTION_LOG_PREVIOUS);
}

#[test]
fn refusals_past_the_limit_are_counted_in_one_dropped_line() {
    let (dir, folder) = state_folder();
    let log = ActionLog::start_with(folder, Settings::default());
    for _ in 0..15 {
        log.send(ActionLine::refused_connection(Reason::Token));
    }
    log.send(ActionLine::refused_connection(Reason::Host));
    flushed(&log);
    let lines = lines_of(&log_file(&dir));
    let refusals = lines.iter().filter(|line| line["event"] == "refused");
    assert_eq!(refusals.count(), 11);
    let dropped: Vec<&Value> = lines
        .iter()
        .filter(|line| line["event"] == "dropped")
        .collect();
    assert_eq!(dropped.len(), 1, "{lines:?}");
    assert_eq!(dropped[0]["reason"], "token");
    assert_eq!(dropped[0]["count"], 5);
    assert!(dropped[0]["from_ms"].as_u64() <= dropped[0]["to_ms"].as_u64());

    // An ended window gives its dropped line before the next line
    let (dir, folder) = state_folder();
    let window = Duration::from_millis(20);
    let log = ActionLog::start_with(
        folder,
        Settings {
            window,
            ..Settings::default()
        },
    );
    for _ in 0..12 {
        log.send(ActionLine::refused_connection(Reason::Origin));
    }
    thread::sleep(window * 2);
    log.send(attach(1));
    settled(&log);
    let lines = lines_of(&log_file(&dir));
    assert_eq!(events(&lines)[10..], ["dropped", "attach"]);
    assert_eq!(lines[10]["count"], 2);
}

#[test]
fn a_full_queue_counts_lines_and_never_blocks_the_caller() {
    let (dir, folder, settings, gate) = held_action_log();
    let log = ActionLog::start_with(
        folder,
        Settings {
            queue_bound: 4,
            ..settings
        },
    );
    log.send(attach(0));
    waited(&log, "the writer took no batch", |state| state.busy != 0);
    let (sent, done) = mpsc::channel();
    let sender = log.clone();
    thread::spawn(move || {
        for session in 1..8 {
            sender.send(attach(session));
        }
        let _ = sent.send(());
    });
    done.recv_timeout(TEST_BOUND)
        .expect("a send waited for the held writer");
    assert_eq!(unwritten(&log), 3);
    assert!(log.doctor_view().unwrap().2.is_some());
    gate.open();
    settled(&log);
    log.send(attach(8));
    flushed(&log);
    let lines = lines_of(&log_file(&dir));
    assert_eq!(
        events(&lines),
        [
            "attach", "attach", "attach", "attach", "attach", "gap", "attach"
        ]
    );
    assert_eq!(lines[5]["count"], 3);
    assert_eq!(lines[6]["session_id"], "8");
    let warnings = log.warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("was full"), "{warnings:?}");
}

#[test]
fn a_failed_write_is_logged_once_counted_and_followed_by_a_gap_line() {
    let (dir, log) = log_over_a_folder();
    log.send(attach(1));
    settled(&log);
    log.send(attach(2));
    settled(&log);
    assert_eq!(unwritten(&log), 2);
    fs::remove_dir(log_file(&dir)).unwrap();
    log.send(attach(3));
    flushed(&log);
    let warnings = log.warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with("action log: cannot write actions.jsonl"));
    let lines = lines_of(&log_file(&dir));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["event"], "gap");
    assert_eq!(lines[0]["count"], 2);
    assert!(lines[0]["from_ms"].as_u64() <= lines[0]["to_ms"].as_u64());
    assert_eq!(lines[1]["session_id"], "3");
    assert_eq!(unwritten(&log), 2);
}

// Append writer with room for a few bytes, then a full disk
struct Full {
    file: File,
    room: usize,
}

impl Write for Full {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.room == 0 {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let taken = self.file.write(&bytes[..bytes.len().min(self.room)])?;
        self.room -= taken;
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

// A line torn after a few bytes is cut off before the next write
// Also when that cut fails first (a folder has the log's name)
#[test]
fn a_torn_write_is_cut_back_and_the_gap_line_parses() {
    for (room, cut_fails) in [(1, false), (40, false), (40, true)] {
        let (dir, folder) = state_folder();
        let (_other, off_disk) = state_folder();
        let log = ActionLog::start_with(off_disk, Settings::default());
        let shared = log.0.as_ref().unwrap();
        let live = log_file(&dir);
        let (mut failing, mut torn) = (None, None);
        let write = |session, failing: &mut _, torn: &mut _| {
            let batch = VecDeque::from([(unix_time_ms(), attach(session))]);
            write_batch(shared, &folder, u64::MAX, 1, batch, failing, torn);
        };
        write(1, &mut failing, &mut torn);
        let whole = fs::metadata(&live).unwrap().len();
        let mut full = Full {
            file: File::options().append(true).open(&live).unwrap(),
            room,
        };
        let entry = attach(2).rendered(unix_time_ms());
        assert!(append(&mut full, whole, &entry, &mut torn).is_err());
        drop(full);
        assert_eq!(fs::metadata(&live).unwrap().len(), whole + room as u64);
        failing = Some(Failing {
            from_ms: unix_time_ms(),
            count: 1,
        });
        if cut_fails {
            let aside = live.with_extension("aside");
            fs::rename(&live, &aside).unwrap();
            fs::create_dir(&live).unwrap();
            write(3, &mut failing, &mut torn);
            fs::remove_dir(&live).unwrap();
            fs::rename(&aside, &live).unwrap();
        }
        write(4, &mut failing, &mut torn);
        let lines = lines_of(&live);
        assert_eq!(events(&lines), ["attach", "gap", "attach"], "{lines:?}");
        assert_eq!(lines[1]["count"], 1 + u64::from(cut_fails));
        assert_eq!(lines[2]["session_id"], "4");
    }
}

// Byte length of one attach line, as the writer renders it
fn one_attach_len() -> u64 {
    let (dir, folder) = state_folder();
    let log = ActionLog::start_with(folder, Settings::default());
    log.send(attach(1));
    flushed(&log);
    fs::metadata(log_file(&dir)).unwrap().len()
}

#[test]
fn a_line_names_the_principal_only_after_it_is_set() {
    let (dir, folder) = state_folder();
    let log = ActionLog::start_with(folder, Settings::default());
    log.send(attach(1));
    settled(&log);
    log.set_principal();
    log.send(attach(2));
    flushed(&log);
    let lines = lines_of(&log_file(&dir));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].get("principal").is_none(), "{lines:?}");
    assert_eq!(lines[1]["principal"], "owner");
}

#[test]
fn two_lines_that_fill_the_cap_exactly_stay_in_one_file() {
    let line_len = one_attach_len();
    let (dir, folder) = state_folder();
    let log = ActionLog::start_with(
        folder,
        Settings {
            cap_bytes: 2 * line_len,
            ..Settings::default()
        },
    );
    log.send(attach(1));
    log.send(attach(2));
    flushed(&log);
    assert_eq!(entries(&dir.path().join("state")), kept_names(0));
    assert_eq!(sessions_in(&log_file(&dir)), [1, 2]);
}

#[test]
fn a_failed_batch_counts_each_line_it_could_not_write() {
    let line_len = one_attach_len();
    let (dir, folder, settings, gate) = held_action_log();
    let state = dir.path().join("state");
    plant(&state, TWO_PREVIOUS);
    blocked_roll(&state);
    // Room for two and a half lines, so second batch line rolls
    let log = ActionLog::start_with(
        folder,
        Settings {
            cap_bytes: line_len * 5 / 2,
            kept_files: 3,
            ..settings
        },
    );
    log.send(attach(0));
    waited(&log, "the writer took no batch", |state| state.busy != 0);
    for session in 1..=3 {
        log.send(attach(session));
    }
    gate.open();
    flushed(&log);
    assert_eq!(sessions_in(&log_file(&dir)), [0, 1]);
    assert_eq!(unwritten(&log), 2);
}

#[test]
fn a_gap_after_recovery_counts_every_dropped_line() {
    let (dir, folder, settings, gate) = held_action_log();
    fs::create_dir(log_file(&dir)).unwrap();
    let log = ActionLog::start_with(
        folder,
        Settings {
            queue_bound: 2,
            ..settings
        },
    );
    log.send(attach(0));
    waited(&log, "the writer took no batch", |state| state.busy != 0);
    // Two lines queue and two are dropped
    for session in 1..=4 {
        log.send(attach(session));
    }
    gate.open();
    settled(&log);
    fs::remove_dir(log_file(&dir)).unwrap();
    log.send(attach(5));
    flushed(&log);
    let lines = lines_of(&log_file(&dir));
    assert_eq!(events(&lines), ["gap", "attach"], "{lines:?}");
    assert_eq!(lines[0]["count"], 5);
}

#[test]
fn a_dropped_and_a_gap_line_carry_a_start_time_not_after_their_end() {
    let (dir, folder) = state_folder();
    let log = ActionLog::start_with(folder, Settings::default());
    for _ in 0..12 {
        log.send(ActionLine::refused_connection(Reason::Token));
    }
    flushed(&log);
    let lines = lines_of(&log_file(&dir));
    let dropped = lines.iter().find(|line| line["event"] == "dropped");
    let dropped = dropped.unwrap_or_else(|| panic!("{lines:?}"));
    let from_ms = dropped["from_ms"].as_u64().expect("dropped from_ms");
    assert!(from_ms <= dropped["to_ms"].as_u64().unwrap());

    let (dir, log) = log_over_a_folder();
    log.send(attach(1));
    settled(&log);
    fs::remove_dir(log_file(&dir)).unwrap();
    log.send(attach(2));
    flushed(&log);
    let lines = lines_of(&log_file(&dir));
    assert_eq!(lines[0]["event"], "gap", "{lines:?}");
    let from_ms = lines[0]["from_ms"].as_u64().expect("gap from_ms");
    assert!(from_ms <= lines[0]["to_ms"].as_u64().unwrap());
}

#[cfg(unix)]
#[test]
fn a_link_at_the_log_s_name_is_refused_and_counted() {
    let (dir, folder) = state_folder();
    let target = dir.path().join("target");
    fs::write(&target, "kept").unwrap();
    std::os::unix::fs::symlink(&target, log_file(&dir)).unwrap();
    let log = ActionLog::start_with(folder, Settings::default());
    log.send(attach(1));
    flushed(&log);
    assert_eq!(fs::read_to_string(&target).unwrap(), "kept");
    assert_eq!(unwritten(&log), 1);
}

#[tokio::test]
async fn no_line_holds_the_token_or_the_key() {
    let (dir, folder) = state_folder();
    let catalog = crate::rpc::test_hub::load_shipped_catalog_alone().unwrap();
    let state =
        crate::RpcState::with_supervisor(crate::rpc::tests::worker_config(), Arc::new(catalog))
            .with_action_log(folder);
    let endpoint = crate::EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap();
    let origins = crate::OriginPolicy::new([]);
    let task = crate::HubServer::for_test(endpoint, origins, state.clone())
        .unwrap()
        .spawn()
        .await
        .unwrap();
    let at = crate::TestHubAt::of(&task).unwrap();
    let record: Value = serde_json::from_slice(&fs::read(&at.key_file).unwrap()).unwrap();
    let token = record["token"].as_str().unwrap().to_owned();
    // Token with one more digit, refused
    let wrong = format!("{token}0");
    for (sent, origin) in [(&wrong, None), (&token, Some("https://example.com"))] {
        let tls = crate::tls_to_task(&task).await.unwrap();
        let mut request = at.url.as_str().into_client_request().unwrap();
        let bearer = HeaderValue::from_str(&format!("Bearer {sent}")).unwrap();
        request.headers_mut().insert(AUTHORIZATION, bearer);
        if let Some(origin) = origin {
            request
                .headers_mut()
                .insert(ORIGIN, HeaderValue::from_static(origin));
        }
        assert!(tokio_tungstenite::client_async(request, tls).await.is_err());
    }
    flushed(state.actions());
    let reasons: Vec<Value> = lines_of(&log_file(&dir))
        .iter()
        .map(|line| line["reason"].clone())
        .collect();
    assert_eq!(reasons, ["token", "origin"]);
    let text = fs::read_to_string(log_file(&dir)).unwrap();
    for secret in [token.as_str(), wrong.as_str(), "Bearer", "PRIVATE KEY"] {
        assert!(!text.contains(secret), "{text}");
    }
}

// Rendered line of an attach whose reply carries this error
fn replied_line(error: &Value) -> Value {
    let reply: RpcResponse =
        serde_json::from_value(serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": error}))
            .unwrap();
    let line = ActionLine::replied(
        Event::Attach,
        Method::SessionAttach,
        &reply,
        Outcome::Failed,
    );
    serde_json::from_str(&line.rendered(0)).unwrap()
}

// Line keys are format 2, time_ms and session_id (no old key)
#[test]
fn a_line_carries_format_2_time_ms_and_session_id_and_no_old_key() {
    let line: Value = serde_json::from_str(&attach(7).rendered(5)).unwrap();
    assert_eq!(line["format"], 2, "{line}");
    assert_eq!(line["time_ms"], 5, "{line}");
    assert_eq!(line["session_id"], "7", "{line}");
    for old in ["v", "at_ms", "session"] {
        assert!(line.get(old).is_none(), "{old}: {line}");
    }
}

#[test]
fn a_reply_error_is_refused_only_from_the_hub_or_the_request_and_named_by_its_code_word() {
    let cases = [
        (
            serde_json::json!({"code": -32001, "message": "m", "data": {"origin": "hub", "code": "session_busy"}}),
            "refused",
            "session_busy",
        ),
        (
            serde_json::json!({"code": -32602, "message": "m", "data": {"origin": "request", "code": "invalid_params"}}),
            "refused",
            "invalid_params",
        ),
        (
            serde_json::json!({"code": -32010, "message": "m", "data": {"origin": "worker", "code": "probe_lost"}}),
            "failed",
            "probe_lost",
        ),
        (
            serde_json::json!({"code": -32010, "message": "m", "data": {"origin": "target", "code": "target_lost"}}),
            "failed",
            "target_lost",
        ),
        (
            serde_json::json!({"code": -32001, "message": "m", "data": {"origin": "hub"}}),
            "refused",
            "-32001",
        ),
        (
            serde_json::json!({"code": -32603, "message": "m"}),
            "failed",
            "-32603",
        ),
    ];
    for (error, outcome, reason) in cases {
        let line = replied_line(&error);
        assert_eq!(line["outcome"], outcome, "{error}");
        assert_eq!(line["reason"], reason, "{error}");
    }
}
