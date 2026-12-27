//! RTT soak hooks of the walk (scheduled events, rate upkeep, S6 opi-hub)
use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use opi_hub::SupervisorConfig;
use opi_protocol::{CommandDeadlines, WORKER_START_BOUND};
use opi_spawn::{WorkerProgram, ipc_forwarder, process_start_times, scripted_worker};

use super::{
    ATTACH_DEADLINE, Action, BASE64, CALL_DEADLINE, Config, HubTargetCatalog, MockHub, Soak, Value,
    Who, catalog_with, json, print_failures, soak_catalog,
};
use base64::Engine as _;

// Replies to an id no call waits for (desync count of the run)
pub(super) static WRONG_ID_REPLIES: AtomicU64 = AtomicU64::new(0);
// Calls with no reply inside their deadline
pub(super) static UNANSWERED: AtomicU64 = AtomicU64::new(0);
// Late replies to no hung call a list keeps (the count holds the rest)
pub(super) const LATE_REPLY_KEEP: usize = 16;
// Late replies to a hung call a list keeps (at most one per hang)
pub(super) const LATE_MATCHED_KEEP: usize = 16;
// Error message chars a late reply keeps
pub(super) const LATE_MESSAGE_CHARS: usize = 200;

// Reply to an id no call waits for
#[derive(Debug, Clone)]
pub(super) struct LateReply {
    pub(super) id: Value,
    pub(super) read_unix_ms: u64,
    pub(super) outcome: String,
    // Error message cut to LATE_MESSAGE_CHARS (none for a success)
    pub(super) message: Option<String>,
    pub(super) bytes: usize,
    // Method and send time of the hung call it answers
    pub(super) hung: Option<(String, u64)>,
}

impl LateReply {
    pub(super) fn to_json(&self) -> Value {
        let mut entry = json!({
            "id": self.id,
            "read_unix_ms": self.read_unix_ms,
            "outcome": self.outcome,
            "bytes": self.bytes,
        });
        if let Some(message) = &self.message {
            entry["message"] = message.as_str().into();
        }
        if let Some((method, sent_unix_ms)) = &self.hung {
            entry["method"] = method.as_str().into();
            entry["sent_unix_ms"] = (*sent_unix_ms).into();
        }
        entry
    }
}

// Adds a late reply while its kind has room under its own bound
pub(super) fn push_late(list: &mut Vec<LateReply>, reply: LateReply) {
    let matched = reply.hung.is_some();
    let bound = if matched {
        LATE_MATCHED_KEEP
    } else {
        LATE_REPLY_KEEP
    };
    if list
        .iter()
        .filter(|kept| kept.hung.is_some() == matched)
        .count()
        < bound
    {
        list.push(reply);
    }
}

pub(super) fn cut_message(text: &str) -> String {
    if text.chars().count() <= LATE_MESSAGE_CHARS {
        return text.to_owned();
    }
    let cut: String = text.chars().take(LATE_MESSAGE_CHARS).collect();
    format!("{cut}...")
}

// Wait for the runner worker kill before the walk re-attaches
const KILL_SETTLE: Duration = Duration::from_secs(2);
// Event kind of a recovery after a forwarder freeze (S6)
const FREEZE_EVENT: &str = "freeze";

// What took the worker (after a kill the walk calls it once more)
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WorkerLoss {
    Kill,
    Freeze,
}
// Rate word read back after a write (image boot may zero it)
const RATE_SETTLE: Duration = Duration::from_millis(500);
const RATE_TRIES: u32 = 10;
// Mock image walk wait after a boot (the bench writes the rate there)
// RATE_SETTLE plus the bench attach, for a bench-like reset gap
const IMAGE_BOOT_SETTLE: Duration = Duration::from_millis(700);
// Image format the walk sends with a reflash
const REFLASH_FORMAT: &str = "elf";
// S6 mock worker scenario (floods RTT like the image)
const S6_MOCK_SCENARIO: &str = "rtt-flood";
// Mock walks whose flood is like the image (MOCK_JUDGED_LOSS)
const IMAGE_WALKS: [&str; 3] = ["S2", "S3", "S5"];
// Flag the scripted worker reads for that flood
const IMAGE_FLAG: &str = "--rtt-image";
// Scripted worker under the production worker name
// The name opi-spawn PRODUCTION_WORKER spawns beside the forwarder
const WORKER_NAME: &str = "opi-probe-rs-worker";
// Arguments file the scripted worker reads beside its exe
// The name of ARGS_FILE in the scripted worker main.rs
const WORKER_ARGS_FILE: &str = "opi-scripted-worker.args";
// Mock user correction of the shipped STM32F072RB (probe-rs variant)
// S6 flashes the target as this correction names it
const MOCK_CORRECTION: &str = include_str!("../fixtures/stm32f072rb-mock-correction.yaml");
// Earlier worker gone this long after the restart that replaced it
pub(super) const OLD_WORKER_GONE_BOUND: Duration = Duration::from_secs(30);
pub(super) const HOLD_POLL: Duration = Duration::from_millis(500);

/// Earlier worker alive past the bound after its replacement started
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Stray {
    pub(super) pid: u32,
    // Hold-file index of the worker that replaced it
    pub(super) restart: usize,
}

/// Kinds of the runner event list (kebab-case names)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EventKind {
    Reset,
    ResetHalt,
    Reflash,
    ClientDrop,
    Competitor,
    SecondRttClient,
    WorkerKill,
}

impl FromStr for EventKind {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        Ok(match name {
            "reset" => Self::Reset,
            "reset-halt" => Self::ResetHalt,
            "reflash" => Self::Reflash,
            "client-drop" => Self::ClientDrop,
            "competitor" => Self::Competitor,
            "second-rtt-client" => Self::SecondRttClient,
            "worker-kill" => Self::WorkerKill,
            other => return Err(format!("unknown event kind {other:?}")),
        })
    }
}

impl EventKind {
    fn name(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::ResetHalt => "reset-halt",
            Self::Reflash => "reflash",
            Self::ClientDrop => "client-drop",
            Self::Competitor => "competitor",
            Self::SecondRttClient => "second-rtt-client",
            Self::WorkerKill => "worker-kill",
        }
    }
}

#[derive(Debug)]
struct Scheduled {
    at: Duration,
    kind: EventKind,
}

/// RTT chunk state of the walk (only when the runner set it)
#[derive(Debug, Default)]
pub(super) struct RttHooks {
    events: VecDeque<Scheduled>,
    // Rate word address and image line rate
    rate: Option<(u64, u32)>,
    // Image boot zeroed the rate word and it is not written back yet
    rate_due: bool,
    // Wait after a boot of a mock image walk (it sets no rate)
    boot_settle: Option<Duration>,
    // Image the reflash event programs (the one the chunk flashed)
    reflash: Option<PathBuf>,
    // Boot mark address, magic and boot bound in ms
    boot_mark: Option<(u64, u32, u64)>,
    events_run: Vec<Value>,
    // Open walk session and its open time (closed ones go out as lines)
    session_open: Option<(Value, u64)>,
    // Earlier S6 workers alive past the bound (S6 only)
    stray_workers: Option<Vec<Stray>>,
    // Forwarder hold log and the freezes recovered from (S6 only)
    fault_log: Option<PathBuf>,
    freezes_seen: usize,
    // Late replies of the chunk, each kind to its own bound
    late_replies: Vec<LateReply>,
}

impl RttHooks {
    /// Hooks from the runner environment, none when it set nothing
    pub(super) fn from_env() -> Result<Option<Self>, String> {
        let events = soak_var("OPI_SOAK_EVENTS");
        let rate = soak_var("OPI_SOAK_RTT_RATE");
        if events.is_none() && rate.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            events: events
                .map_or_else(|| Ok(VecDeque::new()), |path| load_events(Path::new(&path)))?,
            rate: rate
                .as_deref()
                .map(|text| {
                    let [address, lines] = numbers("OPI_SOAK_RTT_RATE", "addr:lines", text)?;
                    Ok::<_, String>((address, narrow(lines, text)?))
                })
                .transpose()?,
            // Chunk flash boots the image with rate 0
            rate_due: true,
            boot_settle: None,
            reflash: soak_var("OPI_SOAK_REFLASH").map(PathBuf::from),
            boot_mark: soak_var("OPI_SOAK_BOOT_MARK")
                .map(|text| {
                    let [address, magic, bound] =
                        numbers("OPI_SOAK_BOOT_MARK", "addr:magic:ms", &text)?;
                    Ok::<_, String>((address, narrow(magic, &text)?, bound))
                })
                .transpose()?,
            events_run: Vec::new(),
            session_open: None,
            stray_workers: None,
            fault_log: None,
            freezes_seen: 0,
            late_replies: Vec::new(),
        }))
    }
}

// Event list file of the runner (at_s and kind per entry)
fn load_events(path: &Path) -> Result<VecDeque<Scheduled>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("event list {}: {error}", path.display()))?;
    let list: Value = serde_json::from_str(&text)
        .map_err(|error| format!("event list {}: {error}", path.display()))?;
    let entries = list
        .as_array()
        .ok_or_else(|| format!("event list {} is not an array", path.display()))?;
    entries
        .iter()
        .map(|entry| {
            let at = entry["at_s"]
                .as_f64()
                .filter(|at| *at >= 0.0)
                .ok_or_else(|| format!("event without at_s: {entry}"))?;
            let kind = entry["kind"]
                .as_str()
                .ok_or_else(|| format!("event without kind: {entry}"))?
                .parse()?;
            Ok(Scheduled {
                at: Duration::from_secs_f64(at),
                kind,
            })
        })
        .collect()
}

// Colon-separated numbers of a setting (hex with 0x)
fn numbers<const N: usize>(name: &str, form: &str, text: &str) -> Result<[u64; N], String> {
    let refusal = || format!("{name} must be {form}, got {text:?}");
    let parsed: Vec<u64> = text
        .split(':')
        .map(|part| {
            part.strip_prefix("0x").map_or_else(
                || part.parse().ok(),
                |hex| u64::from_str_radix(hex, 16).ok(),
            )
        })
        .collect::<Option<_>>()
        .ok_or_else(refusal)?;
    parsed.try_into().map_err(|_| refusal())
}

fn narrow(value: u64, text: &str) -> Result<u32, String> {
    u32::try_from(value).map_err(|_| format!("{value} of {text:?} is over 32 bits"))
}

pub(super) fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

impl Soak {
    /// Run every event due at this point of the chunk
    pub(super) async fn run_due_events(&mut self, elapsed: Duration) {
        self.track_session();
        self.recover_after_freezes().await;
        loop {
            let Some(hooks) = &mut self.rtt else {
                return;
            };
            if hooks.events.front().is_none_or(|event| event.at > elapsed) {
                return;
            }
            let event = hooks.events.pop_front().unwrap();
            let at_unix_ms = unix_ms();
            let session = self.session.clone();
            let outcome = self.run_event(event.kind).await;
            let mut entry = json!({
                "kind": event.kind.name(),
                "at_s": event.at.as_secs_f64(),
                "at_unix_ms": at_unix_ms,
                "session": session,
                "outcome": outcome,
            });
            // Target identity reflash ran under
            if event.kind == EventKind::Reflash {
                entry["target"] = self.session_target().await;
            }
            if let Some(hooks) = &mut self.rtt {
                hooks.events_run.push(entry);
            }
            self.track_session();
        }
    }

    // Detach and attach again after each new forwarder freeze
    async fn recover_after_freezes(&mut self) {
        let Some(hooks) = &self.rtt else {
            return;
        };
        let Some(log) = &hooks.fault_log else {
            return;
        };
        let freezes = logged_freezes(log);
        for (_, hold) in freezes.iter().skip(hooks.freezes_seen) {
            let at_unix_ms = unix_ms();
            let session = self.session.clone();
            // The hub restarts the worker once the hold ends
            // Or kills it at the core deadline plus the release bound
            let deadlines = CommandDeadlines::FROZEN;
            let killed_at = deadlines.core + deadlines.release_bound();
            tokio::time::sleep((*hold).min(killed_at)).await;
            let outcome = self.recover_after_kill(WorkerLoss::Freeze).await;
            if let Some(hooks) = &mut self.rtt {
                hooks.events_run.push(json!({
                    "kind": FREEZE_EVENT, "at_s": null, "at_unix_ms": at_unix_ms,
                    "session": session, "outcome": outcome,
                }));
            }
            self.track_session();
        }
        if let Some(hooks) = &mut self.rtt {
            hooks.freezes_seen = freezes.len();
        }
    }

    // On session change print the open span as a line, open a new one
    // Runs once per walk step, so a span ends up to one step late
    fn track_session(&mut self) {
        let Some(hooks) = &mut self.rtt else {
            return;
        };
        if hooks.session_open.as_ref().map(|(session, _)| session) == self.session.as_ref() {
            return;
        }
        let now = unix_ms();
        if let Some((session, opened)) = hooks.session_open.take() {
            let id = session
                .as_str()
                .map_or_else(|| session.to_string(), str::to_owned);
            println!("SOAK SESSION session={id} opened_unix_ms={opened} closed_unix_ms={now}");
        }
        hooks.session_open = self.session.clone().map(|session| (session, now));
    }

    async fn run_event(&mut self, kind: EventKind) -> String {
        // The runner does the second client and the kill itself
        let on_session = !matches!(kind, EventKind::SecondRttClient | EventKind::WorkerKill);
        if on_session && self.session.is_none() {
            self.step(Action::Attach).await;
        }
        if on_session && self.session.is_none() {
            return "no session".to_owned();
        }
        match kind {
            EventKind::SecondRttClient => return "runner".to_owned(),
            EventKind::WorkerKill => return self.recover_after_kill(WorkerLoss::Kill).await,
            EventKind::Reset => self.step(Action::Reset).await,
            EventKind::ResetHalt => {
                self.step(Action::ResetHalt).await;
                self.step(Action::Run).await;
            }
            EventKind::Reflash => {
                if let Err(detail) = self.reflash().await {
                    self.fail(Action::Reset, "reflash", detail.clone());
                    return detail;
                }
            }
            EventKind::ClientDrop => {
                self.reconnect(Who::Owner).await;
                self.step(Action::OwnerForcesControl).await;
                return "reconnected".to_owned();
            }
            EventKind::Competitor => {
                self.step(Action::CompetitorAttach).await;
                return "ok".to_owned();
            }
        }
        self.restore_rate().await
    }

    // Detach and attach again after the runner killed the worker
    // (measures only its own detach and attach and not the hub rebuild)
    pub(super) async fn recover_after_kill(&mut self, loss: WorkerLoss) -> String {
        tokio::time::sleep(KILL_SETTLE).await;
        // A worker call meets the kill so the hub rebuilds the session
        if loss == WorkerLoss::Kill {
            self.step(Action::ListRegisters).await;
        }
        let started = Instant::now();
        self.step(Action::Detach).await;
        self.step(Action::Attach).await;
        if self.session.is_none() {
            return "not reattached".to_owned();
        }
        let rate = self.restore_rate().await;
        format!("reattached in {} ms, {rate}", started.elapsed().as_millis())
    }

    // Target the hub holds for the walk session (null without one)
    async fn session_target(&mut self) -> Value {
        if self.session.is_none() {
            return Value::Null;
        }
        let params = self.session_params(json!({}));
        self.call(
            Who::Owner,
            Action::SessionList,
            "session.status",
            params,
            CALL_DEADLINE,
        )
        .await
        .and_then(|response| response.result)
        .map_or(Value::Null, |status| status["target"].clone())
    }

    // Program as the rig does (halt, clear boot mark, verified write)
    async fn reflash(&mut self) -> Result<(), String> {
        let hooks = self.rtt.as_ref();
        let path = hooks
            .and_then(|hooks| hooks.reflash.clone())
            .ok_or("no-image")?;
        // Mock chunk has no boot mark (no image to boot)
        let boot = hooks.and_then(|hooks| hooks.boot_mark);
        let image = std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        self.step(Action::Halt).await;
        if let Some((mark, _, _)) = boot
            && !self.clear_boot_mark(mark).await
        {
            return Err("boot mark not cleared".to_owned());
        }
        let params = self.session_params(json!({
            "client_id": "soak",
            "format": REFLASH_FORMAT,
            "verify": true,
            "image": BASE64.encode(&image),
        }));
        let response = self
            .call(
                Who::Owner,
                Action::Reset,
                "flash.program",
                params,
                ATTACH_DEADLINE,
            )
            .await
            .ok_or("flash.program no reply")?;
        let result = response.result.unwrap_or(Value::Null);
        if result["outcome"] != "verified" || result["affected_region"] != "main" {
            return Err(format!(
                "flash.program not verified main: {result} {:?}",
                response.error
            ));
        }
        // The program ends with a reset that runs the core
        self.held_reason = None;
        match boot {
            Some((mark, magic, bound)) => {
                self.booted(mark, magic, Duration::from_millis(bound)).await
            }
            None => Ok(()),
        }
    }

    // Zero the boot mark so the boot wait sees the next boot
    async fn clear_boot_mark(&mut self, mark: u64) -> bool {
        let clear = self.session_params(json!({"address": mark, "data": BASE64.encode([0u8; 4])}));
        self.call(
            Who::Owner,
            Action::Reset,
            "debug.write_memory",
            clear,
            CALL_DEADLINE,
        )
        .await
        .is_some_and(|response| response.error.is_none())
    }

    // New epoch began once the image writes its boot mark again
    async fn booted(&mut self, mark: u64, magic: u32, bound: Duration) -> Result<(), String> {
        let started = Instant::now();
        while started.elapsed() < bound {
            let read = self.session_params(json!({"address": mark, "length": 4}));
            let booted = self
                .call(
                    Who::Owner,
                    Action::Reset,
                    "debug.read_memory",
                    read,
                    CALL_DEADLINE,
                )
                .await
                .and_then(|response| response.result)
                .and_then(|result| super::memory_bytes(&result))
                .is_some_and(|bytes| bytes == magic.to_le_bytes());
            if booted {
                return Ok(());
            }
        }
        Err(format!("image did not boot in {bound:?}"))
    }

    /// Write the image rate until it reads back (reset zeroes it)
    async fn restore_rate(&mut self) -> String {
        let Some((address, lines)) = self.rtt.as_ref().and_then(|hooks| hooks.rate) else {
            return "ok".to_owned();
        };
        for attempt in 1..=RATE_TRIES {
            if self.write_rate(address, lines).await {
                return format!("rate restored in {attempt}");
            }
        }
        self.fail(
            Action::Reset,
            "rate upkeep",
            format!("rate word at {address:#x} not held after {RATE_TRIES} writes"),
        );
        "rate not restored".to_owned()
    }

    /// A walk reset or reset-halt zeroes the rate when the image boots
    pub(super) fn rate_reset(&mut self) {
        if let Some(hooks) = &mut self.rtt {
            hooks.rate_due = true;
        }
    }

    /// One rate write per walk step while the core runs, until it holds
    /// With no rate, a mock image walk waits once per boot instead
    pub(super) async fn keep_rate(&mut self) {
        let Some(hooks) = self.rtt.as_mut().filter(|hooks| hooks.rate_due) else {
            return;
        };
        // Written before the boot, the boot would zero it again
        if !self.running || self.session.is_none() {
            return;
        }
        if let Some((address, lines)) = hooks.rate {
            self.write_rate(address, lines).await;
        } else if let Some(settle) = hooks.boot_settle {
            hooks.rate_due = false;
            tokio::time::sleep(settle).await;
        }
    }

    // Write the rate word and read it back after the boot settles
    async fn write_rate(&mut self, address: u64, lines: u32) -> bool {
        let data = BASE64.encode(lines.to_le_bytes());
        let write = self.session_params(json!({"address": address, "data": data}));
        self.call(
            Who::Owner,
            Action::Reset,
            "debug.write_memory",
            write,
            CALL_DEADLINE,
        )
        .await;
        tokio::time::sleep(RATE_SETTLE).await;
        let read = self.session_params(json!({"address": address, "length": 4}));
        let held = self
            .call(
                Who::Owner,
                Action::Reset,
                "debug.read_memory",
                read,
                CALL_DEADLINE,
            )
            .await
            .and_then(|response| response.result)
            .and_then(|result| super::memory_bytes(&result))
            .is_some_and(|bytes| bytes == lines.to_le_bytes());
        if held && let Some(hooks) = &mut self.rtt {
            hooks.rate_due = false;
        }
        held
    }

    /// Keep a call's late replies while the chunk list has room
    // A reply unread when its client is replaced is lost uncounted
    pub(super) fn keep_late(&mut self, late: Vec<LateReply>) {
        if let Some(hooks) = &mut self.rtt {
            for reply in late {
                push_late(&mut hooks.late_replies, reply);
            }
        }
    }

    /// Report keys of an RTT chunk (none without the hooks)
    pub(super) fn rtt_report(&self, report: &mut Value) {
        let Some(hooks) = &self.rtt else {
            return;
        };
        report["events_run"] = Value::Array(hooks.events_run.clone());
        // Only the open span, the runner has the closed ones
        report["sessions"] = hooks
            .session_open
            .iter()
            .map(|(session, opened)| {
                json!({"session": session, "opened_unix_ms": opened, "closed_unix_ms": null})
            })
            .collect();
        report["wrong_id_replies"] = WRONG_ID_REPLIES.load(Ordering::Relaxed).into();
        report["late_replies"] = hooks.late_replies.iter().map(LateReply::to_json).collect();
        report["unanswered"] = UNANSWERED.load(Ordering::Relaxed).into();
        if let Some(strays) = &hooks.stray_workers {
            report["s6_stray_workers"] = strays
                .iter()
                .map(|stray| json!({"pid": stray.pid, "restart": stray.restart}))
                .collect();
        }
    }
}

// Soak variable (None when unset or empty)
fn soak_var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

// Whether a mock walk scenario floods like the image
fn image_walk(scenario: Option<&str>) -> bool {
    scenario.is_some_and(|scenario| IMAGE_WALKS.contains(&scenario))
}

// Wait after a boot (None on the bench and off the image walks)
fn boot_settle(bench: bool, scenario: Option<&str>) -> Option<Duration> {
    (!bench && image_walk(scenario)).then_some(IMAGE_BOOT_SETTLE)
}

// S6 worker program (forwarder before the worker)
fn s6_program(
    forward: &[String],
    bench: bool,
    scenario: Option<&str>,
) -> std::io::Result<(WorkerProgram, Option<PathBuf>)> {
    let args: Vec<&str> = forward.iter().map(String::as_str).collect();
    if bench {
        return Ok((WorkerProgram::scripted(ipc_forwarder(), &args), None));
    }
    // Mock worker under the production name in a fresh temp dir
    let dir = std::env::temp_dir().join(format!("opi-soak-s6-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let suffix = std::env::consts::EXE_SUFFIX;
    let built = ipc_forwarder();
    let forwarder = dir.join(built.file_name().expect("the forwarder path names a file"));
    std::fs::copy(&built, &forwarder)?;
    std::fs::copy(
        scripted_worker(),
        dir.join(format!("{WORKER_NAME}{suffix}")),
    )?;
    let flag = if image_walk(scenario) {
        format!("{IMAGE_FLAG}\n")
    } else {
        String::new()
    };
    std::fs::write(
        dir.join(WORKER_ARGS_FILE),
        format!("{S6_MOCK_SCENARIO}\n{flag}"),
    )?;
    Ok((WorkerProgram::scripted(forwarder, &args), Some(dir)))
}

// Catalog of the mock S6 opi-hub (the correction in a dir under this)
fn mock_catalog(dir: &Path) -> std::io::Result<HubTargetCatalog> {
    let targets = dir.join("targets");
    std::fs::create_dir_all(&targets)?;
    let file = targets.join("stm32f0-correction.yaml");
    std::fs::write(&file, MOCK_CORRECTION)?;
    let catalog = catalog_with(targets);
    // Skipped correction would leave S6 on shipped record
    let name = file.display().to_string();
    let skipped: Vec<String> = catalog
        .warnings()
        .into_iter()
        .filter(|line| line.contains(&name))
        .collect();
    assert!(
        skipped.is_empty(),
        "mock correction not loaded: {skipped:?}"
    );
    Ok(catalog)
}

/// Worker pids in the hold file, in start order
pub(super) fn held_pids(hold_file: &Path) -> Vec<u32> {
    std::fs::read_to_string(hold_file)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.trim().parse().ok())
        .collect()
}

/// Earlier workers alive past the bound, each listed once
///
/// After stop the hold file is not read, pending workers still settle
pub(super) fn stray_workers(hold_file: &Path, stop: &AtomicBool) -> Vec<Stray> {
    let mut watch = WorkerWatch::new(OLD_WORKER_GONE_BOUND);
    let mut held = Vec::new();
    loop {
        let stopped = stop.load(Ordering::Relaxed);
        if stopped && !watch.pending() {
            return watch.strays();
        }
        if !stopped {
            held = held_pids(hold_file);
        }
        watch.poll(&held, Instant::now(), process_start_times);
        std::thread::sleep(HOLD_POLL);
    }
}

// What the watch knows of one hold-file worker
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    Unread,
    Started(u64),
    // Gone, or listed as stray: never read again
    Settled,
}

// Hold-file workers by start time, each checked once replaced
struct WorkerWatch {
    bound: Duration,
    seen: Vec<Seen>,
    // Replaced workers not yet settled (hold-file index, replaced at)
    pending: Vec<(usize, Instant)>,
    strays: Vec<Stray>,
}

impl WorkerWatch {
    fn new(bound: Duration) -> Self {
        Self {
            bound,
            seen: Vec::new(),
            pending: Vec::new(),
            strays: Vec::new(),
        }
    }

    fn pending(&self) -> bool {
        !self.pending.is_empty()
    }

    fn strays(self) -> Vec<Stray> {
        self.strays
    }

    // One poll: new workers and replaced ones read in one call
    fn poll(
        &mut self,
        held: &[u32],
        now: Instant,
        read: impl FnOnce(&[u32]) -> io::Result<Vec<Option<u64>>>,
    ) {
        let known = self.seen.len();
        // Unreadable hold file (empty read) waits for next poll
        if held.len() < known {
            return;
        }
        if held.len() > known {
            self.seen.resize(held.len(), Seen::Unread);
            // Each worker before the newest is replaced once
            // (one already gone at its first read is not checked again)
            let seen = &self.seen;
            self.pending.extend(
                (known.saturating_sub(1)..held.len() - 1)
                    .filter(|&index| seen[index] != Seen::Settled)
                    .map(|index| (index, now)),
            );
        }
        let asked: Vec<usize> = (0..self.seen.len())
            .filter(|&index| {
                self.seen[index] == Seen::Unread
                    || self.pending.iter().any(|&(pending, _)| pending == index)
            })
            .collect();
        if asked.is_empty() {
            return;
        }
        let pids: Vec<u32> = asked.iter().map(|&index| held[index]).collect();
        if let Ok(read) = read(&pids) {
            for (&index, start) in asked.iter().zip(read) {
                self.seen[index] = match (self.seen[index], start) {
                    (Seen::Unread, Some(start)) => Seen::Started(start),
                    (Seen::Started(first), Some(start)) if first == start => Seen::Started(first),
                    // Ended, or another process on the same pid
                    (Seen::Unread, None) | (Seen::Started(_) | Seen::Settled, _) => Seen::Settled,
                };
            }
        }
        let (bound, seen) = (self.bound, &mut self.seen);
        let strays = &mut self.strays;
        self.pending.retain(|&(index, since)| {
            if seen[index] == Seen::Settled {
                return false;
            }
            if now.duration_since(since) <= bound {
                return true;
            }
            seen[index] = Seen::Settled;
            strays.push(Stray {
                pid: held[index],
                restart: index + 1,
            });
            false
        });
    }
}

// Path after a forwarder flag (none when the flag is absent)
fn forward_path(forward: &[String], flag: &str) -> Option<PathBuf> {
    let at = forward.iter().position(|arg| arg == flag)?;
    forward.get(at + 1).map(PathBuf::from)
}

// Freeze holds in the forwarder log (lines index kind hold_ms)
fn logged_freezes(log: &Path) -> Vec<(u64, Duration)> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter_map(
            |line| match line.split_whitespace().collect::<Vec<_>>()[..] {
                [index, "freeze", hold_ms, ..] => Some((
                    index.parse().ok()?,
                    Duration::from_millis(hold_ms.parse().ok()?),
                )),
                _ => None,
            },
        )
        .collect()
}

/// S6 entry (in-process hub over the forwarder, walk in endpoint mode)
#[tokio::test]
async fn rtt_soak_slow_probe() {
    let Some(forward) = soak_var("OPI_SOAK_FORWARD") else {
        println!("SOAK S6: not asked for (OPI_SOAK_FORWARD unset)");
        return;
    };
    let forward: Vec<String> =
        serde_json::from_str(&forward).expect("OPI_SOAK_FORWARD is a JSON list of flags");
    // Started before the hub so its allocations are profiled too
    #[cfg(feature = "heap-profile")]
    let heap = super::heap_profile();
    let mut config = Config::from_env();
    let bench = config.endpoint.is_none() && config.probe != "scripted-probe";
    // Mock walk scenario (unset or empty is none)
    let scenario = soak_var("OPI_SOAK_SCENARIO");
    let (program, temp) =
        s6_program(&forward, bench, scenario.as_deref()).expect("S6 worker program");
    let catalog = match &temp {
        Some(dir) => mock_catalog(dir).expect("mock user target"),
        None => soak_catalog(),
    };
    let hub = MockHub::with_catalog(
        "s6-forwarder",
        SupervisorConfig {
            program,
            queue_capacity: SupervisorConfig::QUEUE_CAPACITY,
            startup_timeout: WORKER_START_BOUND,
            deadlines: CommandDeadlines::FROZEN,
            max_restarts: SupervisorConfig::MAX_RESTARTS,
            discovery_deadline: SupervisorConfig::DISCOVERY_DEADLINE,
        },
        catalog,
    )
    .await;
    let at = hub.at();
    println!("SOAK HUB: {} key={}", at.url, at.key_file.display());
    config.endpoint = Some(at.url);
    config.key_file = Some(at.key_file);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watch = forward_path(&forward, "--hold-file").map(|path| {
        let stop = stop.clone();
        std::thread::spawn(move || stray_workers(&path, &stop))
    });
    let mut soak = Soak::new(config).await;
    let hooks = RttHooks::from_env().unwrap_or_else(|refusal| panic!("{refusal}"));
    // Under the RTT runner the judge owns the failures by their tags
    let runner = hooks.is_some();
    let mut hooks = hooks.unwrap_or_default();
    hooks.fault_log = forward_path(&forward, "--fault-log");
    hooks.boot_settle = boot_settle(bench, scenario.as_deref());
    soak.rtt = Some(hooks);
    soak.run().await;
    stop.store(true, Ordering::Relaxed);
    let strays = watch
        .map(|thread| thread.join().unwrap())
        .unwrap_or_default();
    if let Some(hooks) = &mut soak.rtt {
        hooks.stray_workers = Some(strays.clone());
    }
    // The profile is written here, before the report and the exit
    #[cfg(feature = "heap-profile")]
    if let Some((profiler, sampler)) = heap {
        sampler.abort();
        drop(profiler);
    }
    if let Some(path) = &soak.config.report {
        soak.write_report(path, "finished").unwrap();
    }
    hub.task.shutdown().await;
    if let Some(dir) = temp {
        let _ = std::fs::remove_dir_all(dir);
    }
    println!("SOAK S6 STRAY WORKERS: {}", strays.len());
    print_failures(&soak.failures);
    println!("SOAK FAILURES: {}", soak.failures.len());
    assert!(strays.is_empty(), "earlier workers still alive: {strays:?}");
    assert!(
        runner || soak.failures.is_empty(),
        "S6 walk found {} failures",
        soak.failures.len()
    );
    println!("SOAK PASS");
}

// Line rate the rate rows write (image rate, 50 lines a second)
const ROW_RATE_LINES: u32 = 50;
// Walk length of the reset row (several resets in the history)
const ROW_RATE_ITERATIONS: u64 = 12;

// Mock success walk, rate word at scratch address, nothing due yet
async fn rate_soak(iterations: u64, weights: Vec<(Action, u64)>) -> (Soak, u64) {
    let mut config = super::mock_config(iterations, false, None);
    config.seed = super::SUCCESS_FIRST_SEED;
    config.weights = weights;
    let address = config.scratch;
    let mut soak = Soak::new(config).await;
    assert_eq!(soak.scenario, "success");
    soak.rtt = Some(RttHooks {
        rate: Some((address, ROW_RATE_LINES)),
        rate_due: false,
        ..RttHooks::default()
    });
    (soak, address)
}

// One walk step as the run loop takes it (step, then rate upkeep)
async fn walk(soak: &mut Soak, action: Action) {
    soak.step(action).await;
    soak.keep_rate().await;
}

// Methods in the history, a rate write marked by its own name
fn rate_methods(soak: &mut Soak, address: u64) -> Vec<String> {
    let data = BASE64.encode(ROW_RATE_LINES.to_le_bytes());
    soak.exchanges
        .drain(..)
        .filter(|exchange| exchange.method != "session.list")
        .map(|exchange| {
            let params: Value = serde_json::from_str(&exchange.params).unwrap_or(Value::Null);
            let rate_write = exchange.method == "debug.write_memory"
                && params["address"] == address
                && params["data"] == data.as_str();
            if rate_write {
                "rate write".to_owned()
            } else {
                exchange.method
            }
        })
        .collect()
}

fn rate_due(soak: &Soak) -> bool {
    soak.rtt.as_ref().is_some_and(|hooks| hooks.rate_due)
}

// Walk with the rate set and only attaches and resets drawn
// Every walk reset is followed by the rate write before the next reset
#[tokio::test]
async fn a_walk_reset_is_followed_by_a_rate_write_before_the_next_reset() {
    let weights = vec![(Action::Attach, 1), (Action::Reset, 1)];
    let (mut soak, address) = rate_soak(ROW_RATE_ITERATIONS, weights).await;
    soak.run().await;
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
    let methods = rate_methods(&mut soak, address);
    let resets: Vec<usize> = methods
        .iter()
        .enumerate()
        .filter(|(_, method)| *method == "debug.reset")
        .map(|(at, _)| at)
        .collect();
    assert!(!resets.is_empty(), "no walk reset in {methods:?}");
    for at in resets {
        let next = methods[at + 1..]
            .iter()
            .find(|method| *method == "debug.reset" || *method == "rate write");
        assert_eq!(
            next.map(String::as_str),
            Some("rate write"),
            "after reset {at}: {methods:?}"
        );
    }
    assert!(!rate_due(&soak), "rate still due at the end");
}

// Walk attach under reset boots the image, which zeroes the rate word
// The rate is written again before the walk goes on
#[tokio::test]
async fn a_walk_attach_under_reset_is_followed_by_a_rate_write() {
    let (mut soak, address) = rate_soak(1, super::WEIGHTED_ACTIONS.to_vec()).await;
    assert!(soak.config.under_reset);
    walk(&mut soak, Action::Attach).await;
    assert!(soak.session.is_some() && soak.running);
    let methods = rate_methods(&mut soak, address);
    assert!(
        methods.iter().any(|method| method == "rate write"),
        "{methods:?}"
    );
    assert!(!rate_due(&soak));
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
}

// Reset-halt zeroes the rate, a write while halted is lost at boot
// None sent while halted, sent on the run after
#[tokio::test]
async fn a_rate_zeroed_by_a_reset_halt_is_written_only_once_the_core_runs() {
    let (mut soak, address) = rate_soak(1, super::WEIGHTED_ACTIONS.to_vec()).await;
    walk(&mut soak, Action::Attach).await;
    soak.exchanges.clear();
    walk(&mut soak, Action::ResetHalt).await;
    assert!(!soak.running);
    let methods = rate_methods(&mut soak, address);
    assert!(
        methods.iter().all(|method| method != "rate write"),
        "{methods:?}"
    );
    assert!(rate_due(&soak));
    walk(&mut soak, Action::Run).await;
    let methods = rate_methods(&mut soak, address);
    assert!(
        methods.iter().any(|method| method == "rate write"),
        "{methods:?}"
    );
    assert!(!rate_due(&soak));
    assert!(soak.failures.is_empty(), "{:?}", soak.failures);
}

// Walk session open-and-end cycles in one host test
const SESSION_CYCLES: u64 = 3;

// Each closed span goes out as a line and the walk keeps none of it
// The report holds no span after each end, so the walk stays flat
#[tokio::test]
async fn a_closed_walk_session_span_is_not_kept() {
    let mut soak = Soak::new(super::mock_config(1, false, None)).await;
    soak.rtt = Some(RttHooks::default());
    for cycle in 0..SESSION_CYCLES {
        soak.session = Some(json!(format!("sess-{cycle}")));
        soak.track_session();
        let mut report = json!({});
        soak.rtt_report(&mut report);
        assert_eq!(
            report["sessions"].as_array().map(Vec::len),
            Some(1),
            "cycle {cycle}: {report}"
        );
        soak.session = None;
        soak.track_session();
        let mut report = json!({});
        soak.rtt_report(&mut report);
        assert_eq!(report["sessions"], json!([]), "cycle {cycle} after its end");
    }
}

#[test]
fn an_unknown_event_kind_is_refused_naming_it() {
    assert_eq!(
        "reboot".parse::<EventKind>().err().as_deref(),
        Some("unknown event kind \"reboot\"")
    );
    assert_eq!(
        "worker-kill".parse::<EventKind>().map(EventKind::name),
        Ok("worker-kill")
    );
}

// Fake start time reader: logs pids per call, answers from table
fn start_reader<'a>(
    table: &'a [(u32, Option<u64>)],
    calls: &'a mut Vec<Vec<u32>>,
) -> impl FnOnce(&[u32]) -> io::Result<Vec<Option<u64>>> + 'a {
    move |pids| {
        calls.push(pids.to_vec());
        Ok(pids
            .iter()
            .map(|pid| {
                table
                    .iter()
                    .find(|(held, _)| held == pid)
                    .and_then(|(_, start)| *start)
            })
            .collect())
    }
}

const WATCH_BOUND: Duration = Duration::from_secs(1);

#[test]
fn a_reused_pid_with_another_start_time_is_not_a_stray() {
    let mut watch = WorkerWatch::new(WATCH_BOUND);
    let (at, mut calls) = (Instant::now(), Vec::new());
    watch.poll(&[10], at, start_reader(&[(10, Some(1))], &mut calls));
    // Worker 10 ended and a new process took its pid
    let reused = [(10, Some(7)), (11, Some(2))];
    watch.poll(&[10, 11], at, start_reader(&reused, &mut calls));
    watch.poll(
        &[10, 11],
        at + WATCH_BOUND * 2,
        start_reader(&reused, &mut calls),
    );
    assert!(!watch.pending());
    assert_eq!(watch.strays(), []);
}

#[test]
fn an_earlier_worker_alive_past_the_bound_is_listed_once_with_its_restart() {
    let mut watch = WorkerWatch::new(WATCH_BOUND);
    let (at, mut calls) = (Instant::now(), Vec::new());
    let alive = [(10, Some(1)), (11, Some(2)), (12, Some(3))];
    watch.poll(&[10], at, start_reader(&alive, &mut calls));
    watch.poll(&[10, 11], at, start_reader(&alive, &mut calls));
    watch.poll(
        &[10, 11],
        at + WATCH_BOUND,
        start_reader(&alive, &mut calls),
    );
    assert!(watch.pending(), "settled before its bound");
    watch.poll(
        &[10, 11],
        at + WATCH_BOUND * 2,
        start_reader(&alive, &mut calls),
    );
    assert!(!watch.pending(), "a listed stray is still pending");
    let later = at + WATCH_BOUND * 3;
    watch.poll(&[10, 11, 12], later, start_reader(&alive, &mut calls));
    assert!(!calls.last().unwrap().contains(&10), "{calls:?}");
    watch.poll(
        &[10, 11, 12],
        later + WATCH_BOUND * 2,
        start_reader(&alive, &mut calls),
    );
    assert_eq!(
        watch.strays(),
        [
            Stray {
                pid: 10,
                restart: 1
            },
            Stray {
                pid: 11,
                restart: 2
            }
        ]
    );
}

#[test]
fn a_worker_found_gone_is_never_checked_again() {
    let mut watch = WorkerWatch::new(WATCH_BOUND);
    let (at, mut calls) = (Instant::now(), Vec::new());
    let table = [(10, Some(1)), (11, Some(2)), (12, Some(3))];
    watch.poll(&[10], at, start_reader(&table, &mut calls));
    let gone = [(10, None), (11, Some(2))];
    watch.poll(&[10, 11], at, start_reader(&gone, &mut calls));
    assert!(!watch.pending());
    watch.poll(
        &[10, 11, 12],
        at + WATCH_BOUND,
        start_reader(&table, &mut calls),
    );
    watch.poll(
        &[10, 11, 12],
        at + WATCH_BOUND * 3,
        start_reader(&table, &mut calls),
    );
    assert!(
        calls[2..].iter().all(|call| !call.contains(&10)),
        "{calls:?}"
    );
}

#[test]
fn a_new_pid_is_read_on_the_poll_it_appears_while_an_old_one_waits() {
    let mut watch = WorkerWatch::new(WATCH_BOUND);
    let (at, mut calls) = (Instant::now(), Vec::new());
    let table = [(10, Some(1)), (11, Some(2)), (12, Some(3))];
    watch.poll(&[10], at, start_reader(&table, &mut calls));
    watch.poll(&[10, 11], at, start_reader(&table, &mut calls));
    assert!(watch.pending());
    let half = at + WATCH_BOUND / 2;
    watch.poll(&[10, 11, 12], half, start_reader(&table, &mut calls));
    let mut last = calls.last().unwrap().clone();
    last.sort_unstable();
    assert_eq!(last, [10, 11, 12], "{calls:?}");
    assert_eq!(calls.len(), 3, "one read per poll");
}
