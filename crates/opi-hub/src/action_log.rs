//! Action log, one JSON line per board change in the state folder

use std::collections::{HashMap, VecDeque};
use std::fmt::{self, Debug};
use std::fs::File;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use opi_crash::private::{EntryOpen, PrivateFolder};
use opi_protocol::{Method, RpcError, RpcResponse, SessionId};
use serde::Serialize;
use serde_json::Value;

use crate::lifecycle::{Flush, hub_log, lock_until, unix_time_ms};

/// Queue bound in lines (under 400 bytes each, under 2 MiB queued)
pub(crate) const ACTION_QUEUE_BOUND: usize = 4096;
/// File size that starts a new file (8 MiB)
///
/// About 26 h at top soak rate with 20 files
pub(crate) const ACTION_LOG_CAP_BYTES: u64 = 8 * 1024 * 1024;
/// Previous files kept (20, newest is .1)
pub(crate) const ACTION_LOG_KEPT_FILES: u32 = 20;
/// Refusal lines per reason in one window
pub(crate) const REFUSALS_PER_WINDOW: u32 = 10;
/// Refusal rate window
pub(crate) const REFUSAL_WINDOW: Duration = Duration::from_mins(1);
pub(crate) const ACTION_LOG_FILE: &str = "actions.jsonl";
/// Newest previous file (rotated line reason word)
pub(crate) const ACTION_LOG_PREVIOUS: &str = "actions.jsonl.1";
/// Line format number
const FORMAT: u32 = 2;
const WRITER_THREAD: &str = "opi-action-log";

/// What a line records
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    Attach,
    Detach,
    ControlAcquire,
    ControlRelease,
    ControlForce,
    FlashProgram,
    FlashVerify,
    FlashErase,
    HubStop,
    Refused,
    Dropped,
    Rotated,
    Gap,
}

impl Event {
    #[cfg(test)]
    pub(crate) const ALL: [Event; 13] = [
        Event::Attach,
        Event::Detach,
        Event::ControlAcquire,
        Event::ControlRelease,
        Event::ControlForce,
        Event::FlashProgram,
        Event::FlashVerify,
        Event::FlashErase,
        Event::HubStop,
        Event::Refused,
        Event::Dropped,
        Event::Rotated,
        Event::Gap,
    ];

    pub(crate) const fn word(self) -> &'static str {
        match self {
            Event::Attach => "attach",
            Event::Detach => "detach",
            Event::ControlAcquire => "control_acquire",
            Event::ControlRelease => "control_release",
            Event::ControlForce => "control_force",
            Event::FlashProgram => "flash_program",
            Event::FlashVerify => "flash_verify",
            Event::FlashErase => "flash_erase",
            Event::HubStop => "hub_stop",
            Event::Refused => "refused",
            Event::Dropped => "dropped",
            Event::Rotated => "rotated",
            Event::Gap => "gap",
        }
    }
}

/// How the action ended
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Done,
    Refused,
    Failed,
    Unknown,
}

impl Outcome {
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Outcome::Done => "done",
            Outcome::Refused => "refused",
            Outcome::Failed => "failed",
            Outcome::Unknown => "unknown",
        }
    }
}

/// Who a stop answered to
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Authority {
    Operator,
    Holder,
    Signal,
    None,
}

impl Authority {
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Authority::Operator => "operator",
            Authority::Holder => "holder",
            Authority::Signal => "signal",
            Authority::None => "none",
        }
    }
}

/// Fixed reason word, never request bytes
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Reason {
    Token,
    Origin,
    Host,
    Unattended,
    ReplyUnsent,
    Previous,
    /// Error code word of a reply
    Code(String),
}

impl Reason {
    pub(crate) fn word(&self) -> &str {
        match self {
            Reason::Token => "token",
            Reason::Origin => "origin",
            Reason::Host => "host",
            Reason::Unattended => "unattended",
            Reason::ReplyUnsent => "reply_unsent",
            Reason::Previous => ACTION_LOG_PREVIOUS,
            Reason::Code(code) => code,
        }
    }
}

/// Fields each event writes after the four keys every line has
pub(crate) const FIELDS: &[(&str, &[&str])] = &[
    (
        "attach",
        &["path", "session_id", "probe", "principal", "reason"],
    ),
    ("detach", &["path", "session_id", "principal", "reason"]),
    (
        "control_acquire",
        &["path", "session_id", "principal", "reason"],
    ),
    (
        "control_release",
        &["path", "session_id", "principal", "reason"],
    ),
    (
        "control_force",
        &["path", "session_id", "principal", "reason"],
    ),
    (
        "flash_program",
        &["path", "session_id", "principal", "reason", "flash_record"],
    ),
    // A verify keeps no flash record
    (
        "flash_verify",
        &["path", "session_id", "principal", "reason"],
    ),
    (
        "flash_erase",
        &[
            "path",
            "session_id",
            "principal",
            "reason",
            "flash_record",
            "erase_all",
        ],
    ),
    ("hub_stop", &["path", "principal", "authority", "cut"]),
    ("refused", &["path", "reason"]),
    ("dropped", &["reason", "count", "from_ms", "to_ms"]),
    ("rotated", &["reason"]),
    ("gap", &["count", "from_ms", "to_ms"]),
];

/// One action, stamped when queued
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActionLine {
    pub(crate) event: Event,
    pub(crate) outcome: Outcome,
    pub(crate) path: Option<String>,
    pub(crate) session: Option<String>,
    pub(crate) probe: Option<String>,
    pub(crate) principal: bool,
    pub(crate) reason: Option<Reason>,
    pub(crate) flash_record: Option<String>,
    /// Full erase (`flash.erase` with `erase_all`)
    pub(crate) erase_all: bool,
    pub(crate) authority: Option<Authority>,
    pub(crate) cut: Vec<String>,
    pub(crate) count: Option<u64>,
    pub(crate) from_ms: Option<u64>,
    pub(crate) to_ms: Option<u64>,
}

// Line keys in format order
#[derive(Serialize)]
struct Wire<'a> {
    format: u32,
    time_ms: u64,
    event: &'static str,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    principal: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    flash_record: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    erase_all: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authority: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cut: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    from_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    to_ms: Option<u64>,
}

impl ActionLine {
    pub(crate) fn new(event: Event, outcome: Outcome) -> Self {
        Self {
            event,
            outcome,
            path: None,
            session: None,
            probe: None,
            principal: false,
            reason: None,
            flash_record: None,
            erase_all: false,
            authority: None,
            cut: Vec::new(),
            count: None,
            from_ms: None,
            to_ms: None,
        }
    }

    /// Line of a call, path api and its method
    pub(crate) fn call(event: Event, outcome: Outcome, method: Method) -> Self {
        Self {
            path: Some(format!("api:{}", method.name())),
            ..Self::new(event, outcome)
        }
    }

    /// Line of a decided reply, its code word on an error
    ///
    ///   failed: outcome of an error opi-hub or the request did not refuse
    pub(crate) fn replied(
        event: Event,
        method: Method,
        reply: &RpcResponse,
        failed: Outcome,
    ) -> Self {
        let Some(error) = &reply.error else {
            return Self::call(event, Outcome::Done, method);
        };
        let outcome = if refused_here(error) {
            Outcome::Refused
        } else {
            failed
        };
        Self::call(event, outcome, method).reason(Reason::Code(code_word(error)))
    }

    /// Same line written failed, its reply never sent
    #[must_use]
    pub(crate) fn unsent(self) -> Self {
        Self {
            outcome: Outcome::Failed,
            ..self
        }
        .reason(Reason::ReplyUnsent)
    }

    /// Refused connection, path api and its reason
    pub(crate) fn refused_connection(reason: Reason) -> Self {
        Self {
            path: Some("api".to_owned()),
            ..Self::new(Event::Refused, Outcome::Refused)
        }
        .reason(reason)
    }

    #[must_use]
    pub(crate) fn session(mut self, session: SessionId) -> Self {
        self.session = Some(session.to_string());
        self
    }

    #[must_use]
    pub(crate) fn reason(mut self, reason: Reason) -> Self {
        self.reason = Some(reason);
        self
    }

    // Count line of a window
    fn counted(event: Event, count: u64, from_ms: u64, to_ms: u64) -> Self {
        Self {
            count: Some(count),
            from_ms: Some(from_ms),
            to_ms: Some(to_ms),
            ..Self::new(event, Outcome::Done)
        }
    }

    /// JSON line with newline, only fields its event lists
    pub(crate) fn rendered(&self, at_ms: u64) -> String {
        let listed = fields_of(self.event);
        let has = |field: &str| listed.contains(&field);
        let wire = Wire {
            format: FORMAT,
            time_ms: at_ms,
            event: self.event.word(),
            outcome: self.outcome.word(),
            path: self.path.as_deref().filter(|_| has("path")),
            session_id: self.session.as_deref().filter(|_| has("session_id")),
            probe: self.probe.as_deref().filter(|_| has("probe")),
            principal: (self.principal && has("principal")).then_some("owner"),
            reason: self
                .reason
                .as_ref()
                .map(Reason::word)
                .filter(|_| has("reason")),
            flash_record: self.flash_record.as_deref().filter(|_| has("flash_record")),
            erase_all: (self.erase_all && has("erase_all")).then_some(true),
            authority: self
                .authority
                .map(Authority::word)
                .filter(|_| has("authority")),
            cut: has("cut").then_some(self.cut.as_slice()),
            count: self.count.filter(|_| has("count")),
            from_ms: self.from_ms.filter(|_| has("from_ms")),
            to_ms: self.to_ms.filter(|_| has("to_ms")),
        };
        let mut line = serde_json::to_string(&wire).unwrap_or_default();
        line.push('\n');
        line
    }
}

// Error the hub or the request itself refused (none ran on the board)
fn refused_here(error: &RpcError) -> bool {
    let origin = error.data.as_ref().and_then(|data| data.get("origin"));
    origin.is_some_and(|origin| origin == "hub" || origin == "request")
}

// Fixed code word of an error, its number when it has none
fn code_word(error: &RpcError) -> String {
    error
        .data
        .as_ref()
        .and_then(|data| data.get("code"))
        .and_then(Value::as_str)
        .map_or_else(|| error.code.to_string(), str::to_owned)
}

/// Fields one event writes
pub(crate) fn fields_of(event: Event) -> &'static [&'static str] {
    FIELDS
        .iter()
        .find(|(word, _)| *word == event.word())
        .map_or(&[], |(_, fields)| fields)
}

/// Writer settings, the shipped ones by default
#[derive(Debug, Clone)]
pub(crate) struct Settings {
    pub(crate) cap_bytes: u64,
    /// Previous files kept, at least 1
    pub(crate) kept_files: u32,
    pub(crate) queue_bound: usize,
    pub(crate) window: Duration,
    /// Writer waits on it before each batch while closed
    pub(crate) gate: Option<Arc<Gate>>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            cap_bytes: ACTION_LOG_CAP_BYTES,
            kept_files: ACTION_LOG_KEPT_FILES,
            queue_bound: ACTION_QUEUE_BOUND,
            window: REFUSAL_WINDOW,
            gate: None,
        }
    }
}

/// Hold point for the writer thread
#[derive(Debug, Default)]
pub(crate) struct Gate {
    closed: Mutex<bool>,
    changed: Condvar,
}

impl Gate {
    #[cfg(test)]
    pub(crate) fn hold(&self) {
        *self.closed.lock().unwrap_or_else(PoisonError::into_inner) = true;
    }

    #[cfg(test)]
    pub(crate) fn open(&self) {
        *self.closed.lock().unwrap_or_else(PoisonError::into_inner) = false;
        self.changed.notify_all();
    }

    fn pass(&self) {
        let mut closed = self.closed.lock().unwrap_or_else(PoisonError::into_inner);
        while *closed {
            closed = self
                .changed
                .wait(closed)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Action log handle, records nothing when off
#[derive(Clone, Default)]
pub(crate) struct ActionLog(Option<Arc<Shared>>);

impl Debug for ActionLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "ActionLog(on)"
        } else {
            "ActionLog(off)"
        })
    }
}

struct Shared {
    state: Mutex<QueueState>,
    // Line queued or end requested
    ready: Condvar,
    // Batch written or writer ended
    emptied: Condvar,
    counts: Counts,
    // Every connection passed the owner token
    principal: AtomicBool,
    path: PathBuf,
    window: Duration,
    #[cfg(test)]
    warnings: Mutex<Vec<String>>,
}

// Unwritten lines since start, first time 0 when none
#[derive(Default)]
struct Counts {
    unwritten: AtomicU64,
    first_unwritten_at_ms: AtomicU64,
}

struct QueueState {
    lines: VecDeque<(u64, ActionLine)>,
    bound: usize,
    life: Life,
    // Lines the writer holds unwritten
    busy: usize,
    no_writer: bool,
    // Lines a full queue dropped since the writer took its batch
    dropped: Option<Failing>,
    limits: HashMap<RefusalKey, Window>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Life {
    Running,
    // End once queue empty
    Ending,
    Ended,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RefusalKey {
    reason: Option<Reason>,
}

struct Window {
    start: Instant,
    start_ms: u64,
    lines: u32,
    dropped: u64,
}

// Failing write run of the writer
#[derive(Clone, Copy)]
struct Failing {
    from_ms: u64,
    count: u64,
}

impl ActionLog {
    /// Handle that records nothing
    pub(crate) const OFF: ActionLog = ActionLog(None);

    /// Start the writer on the state folder
    pub(crate) fn start(folder: PrivateFolder) -> Self {
        Self::start_with(folder, Settings::default())
    }

    /// Start the writer with its settings
    pub(crate) fn start_with(folder: PrivateFolder, settings: Settings) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(QueueState {
                lines: VecDeque::new(),
                bound: settings.queue_bound,
                life: Life::Running,
                busy: 0,
                no_writer: false,
                dropped: None,
                limits: HashMap::new(),
            }),
            ready: Condvar::new(),
            emptied: Condvar::new(),
            counts: Counts::default(),
            principal: AtomicBool::new(false),
            path: folder.path().join(ACTION_LOG_FILE),
            window: settings.window,
            #[cfg(test)]
            warnings: Mutex::default(),
        });
        let spawned = {
            let shared = Arc::clone(&shared);
            thread::Builder::new()
                .name(WRITER_THREAD.to_owned())
                .spawn(move || run(&shared, &folder, &settings))
        };
        if let Err(error) = spawned {
            shared.warn(&format!(
                "action log: cannot start the {WRITER_THREAD} thread ({error}); \
                 lines are counted, not written"
            ));
            shared.lock().no_writer = true;
        }
        Self(Some(shared))
    }

    /// Queue a line, never waits for the writer
    pub(crate) fn send(&self, mut line: ActionLine) {
        let Some(shared) = &self.0 else {
            return;
        };
        line.principal = line.path.is_some()
            && line.event != Event::Refused
            && shared.principal.load(Ordering::SeqCst);
        let (now, at_ms) = (Instant::now(), unix_time_ms());
        let mut state = shared.lock();
        shared.queue_due_drops(&mut state, now, at_ms, false);
        if line.event == Event::Refused {
            let key = RefusalKey {
                reason: line.reason.clone(),
            };
            let window = state.limits.entry(key).or_insert(Window {
                start: now,
                start_ms: at_ms,
                lines: 0,
                dropped: 0,
            });
            if window.lines >= REFUSALS_PER_WINDOW {
                window.dropped += 1;
                return;
            }
            window.lines += 1;
        }
        shared.push(&mut state, at_ms, line);
    }

    /// Mark the hub as one whose connections passed the owner token
    pub(crate) fn set_principal(&self) {
        if let Some(shared) = &self.0 {
            shared.principal.store(true, Ordering::SeqCst);
        }
    }

    /// File path, unwritten total and first unwritten time
    pub(crate) fn doctor_view(&self) -> Option<(PathBuf, u64, Option<u64>)> {
        let shared = self.0.as_ref()?;
        let first = shared.counts.first_unwritten_at_ms.load(Ordering::SeqCst);
        Some((
            shared.path.clone(),
            shared.counts.unwritten.load(Ordering::SeqCst),
            (first != 0).then_some(first),
        ))
    }

    /// Wait until deadline for the writer to write every line
    ///
    /// Lines left at the deadline are counted
    pub(crate) fn flush_until(&self, deadline: Instant) -> Flush {
        let unknown = Flush {
            ended: false,
            left: 0,
        };
        let Some(shared) = &self.0 else {
            return Flush {
                ended: true,
                left: 0,
            };
        };
        let Some(mut state) = lock_until(&shared.state, deadline) else {
            return unknown;
        };
        shared.queue_due_drops(&mut state, Instant::now(), unix_time_ms(), true);
        if state.no_writer {
            return Flush {
                ended: true,
                left: 0,
            };
        }
        if state.life == Life::Running {
            state.life = Life::Ending;
        }
        shared.ready.notify_one();
        while state.life != Life::Ended {
            let Some(wait) = deadline
                .checked_duration_since(Instant::now())
                .filter(|wait| !wait.is_zero())
            else {
                let left = state.lines.len() + state.busy;
                shared.count_unwritten(left as u64);
                return Flush { ended: false, left };
            };
            state = shared
                .emptied
                .wait_timeout(state, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        Flush {
            ended: true,
            left: 0,
        }
    }

    /// opi-hub log lines of the writer (test view)
    #[cfg(test)]
    pub(crate) fn warnings(&self) -> Vec<String> {
        self.0.as_ref().map_or_else(Vec::new, |shared| {
            shared
                .warnings
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        })
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg_attr(
        not(test),
        expect(clippy::unused_self, reason = "the test build keeps each line")
    )]
    fn warn(&self, line: &str) {
        hub_log(line);
        #[cfg(test)]
        self.warnings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line.to_owned());
    }

    fn count_unwritten(&self, lines: u64) {
        if lines == 0 {
            return;
        }
        let _ = self.counts.first_unwritten_at_ms.compare_exchange(
            0,
            unix_time_ms().max(1),
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        self.counts.unwritten.fetch_add(lines, Ordering::SeqCst);
    }

    // Queue a line, count it unwritten when full or without writer
    fn push(&self, state: &mut QueueState, at_ms: u64, line: ActionLine) {
        if state.no_writer || state.lines.len() >= state.bound {
            if !state.no_writer {
                let run = state.dropped.get_or_insert(Failing {
                    from_ms: at_ms,
                    count: 0,
                });
                run.count += 1;
            }
            self.count_unwritten(1);
            return;
        }
        state.lines.push_back((at_ms, line));
        self.ready.notify_one();
    }

    // Queue one dropped line per ended window, or every window at stop
    fn queue_due_drops(&self, state: &mut QueueState, now: Instant, at_ms: u64, all: bool) {
        let window = self.window;
        let ended: Vec<RefusalKey> = state
            .limits
            .iter()
            .filter(|(_, held)| all || held.start + window <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in ended {
            let Some(held) = state.limits.remove(&key) else {
                continue;
            };
            if held.dropped > 0 {
                let line = ActionLine {
                    reason: key.reason,
                    ..ActionLine::counted(Event::Dropped, held.dropped, held.start_ms, at_ms)
                };
                self.push(state, at_ms, line);
            }
        }
    }
}

// Writer thread, one batch at a time until ended and empty
fn run(shared: &Shared, folder: &PrivateFolder, settings: &Settings) {
    let mut failing = None;
    let mut torn = None;
    loop {
        let (batch, dropped) = {
            let mut state = shared.lock();
            loop {
                if !state.lines.is_empty() {
                    state.busy = state.lines.len();
                    break (std::mem::take(&mut state.lines), state.dropped.take());
                }
                if state.life != Life::Running {
                    state.life = Life::Ended;
                    shared.emptied.notify_all();
                    return;
                }
                state = shared
                    .ready
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        };
        if let Some(gate) = &settings.gate {
            gate.pass();
        }
        write_batch(
            shared,
            folder,
            settings.cap_bytes,
            settings.kept_files,
            batch,
            &mut failing,
            &mut torn,
        );
        if let Some(dropped) = dropped {
            fold_dropped(shared, &mut failing, dropped);
        }
        shared.lock().busy = 0;
        shared.emptied.notify_all();
    }
}

// Write a batch through one append open, count the rest on failure
fn write_batch(
    shared: &Shared,
    folder: &PrivateFolder,
    cap_bytes: u64,
    kept: u32,
    batch: VecDeque<(u64, ActionLine)>,
    failing: &mut Option<Failing>,
    torn: &mut Option<u64>,
) {
    let total = batch.len();
    let mut file = None;
    for (written, (at_ms, line)) in batch.into_iter().enumerate() {
        let mut text = String::new();
        if let Some(run) = *failing {
            text.push_str(
                &ActionLine::counted(Event::Gap, run.count, run.from_ms, unix_time_ms())
                    .rendered(unix_time_ms()),
            );
        }
        text.push_str(&line.rendered(at_ms));
        if let Err(error) = write_line(folder, &mut file, &text, cap_bytes, kept, torn) {
            drop(file);
            // Tried again before the next write when it fails here
            let _ = cut_torn(folder, torn);
            let left = (total - written) as u64;
            let run = failing.get_or_insert_with(|| {
                shared.warn(&format!(
                    "action log: cannot write {ACTION_LOG_FILE}, \
                     lines are counted until a write succeeds: {error}"
                ));
                Failing {
                    from_ms: unix_time_ms(),
                    count: 0,
                }
            });
            run.count += left;
            shared.count_unwritten(left);
            return;
        }
        *failing = None;
    }
}

// Add full-queue drops to the unwritten run (gap line after the batch)
fn fold_dropped(shared: &Shared, failing: &mut Option<Failing>, dropped: Failing) {
    if let Some(run) = failing {
        run.count += dropped.count;
    } else {
        shared.warn("action log: the queue was full; lines are counted until a write succeeds");
        *failing = Some(dropped);
    }
}

// Cut the live file back to its length before a write that failed
fn cut_torn(folder: &PrivateFolder, torn: &mut Option<u64>) -> io::Result<()> {
    if let Some(whole) = *torn {
        // The append open may not cut on Windows
        let file = folder.open_entry(ACTION_LOG_FILE, EntryOpen::Write)?;
        if file.metadata()?.len() > whole {
            file.set_len(whole)?;
        }
        *torn = None;
    }
    Ok(())
}

// Append text, a failed write keeps the length from before it
fn append(file: &mut impl Write, whole: u64, text: &str, torn: &mut Option<u64>) -> io::Result<()> {
    file.write_all(text.as_bytes())
        .inspect_err(|_| *torn = Some(whole))
}

// Append text, first shifting previous files up and a full file to .1
fn write_line(
    folder: &PrivateFolder,
    file: &mut Option<File>,
    text: &str,
    cap_bytes: u64,
    kept: u32,
    torn: &mut Option<u64>,
) -> io::Result<()> {
    cut_torn(folder, torn)?;
    let open = match file {
        Some(open) => open,
        None => file.insert(folder.open_entry(ACTION_LOG_FILE, EntryOpen::Append)?),
    };
    let size = open.metadata()?.len();
    if size > 0 && size + text.len() as u64 > cap_bytes {
        // Closed before the rename (Windows refuses to rename an open file)
        *file = None;
        shift_previous(folder, kept)?;
        let open = file.insert(folder.open_entry(ACTION_LOG_FILE, EntryOpen::Append)?);
        let rotated = ActionLine::new(Event::Rotated, Outcome::Done).reason(Reason::Previous);
        let rotated = rotated.rendered(unix_time_ms());
        append(open, 0, &rotated, torn)?;
        return append(open, rotated.len() as u64, text, torn);
    }
    append(open, size, text, torn)
}

// Previous file name n (1 newest)
fn previous_name(n: u32) -> String {
    format!("{ACTION_LOG_FILE}.{n}")
}

// Fill the lowest gap in 1..=kept, else replace .kept
// Then move each lower file up one, live file to .1
fn shift_previous(folder: &PrivateFolder, kept: u32) -> io::Result<()> {
    let mut free = kept;
    for n in 1..=kept {
        if !folder.has_entry(previous_name(n))? {
            free = n;
            break;
        }
    }
    for n in (1..free).rev() {
        folder.rename_entry(previous_name(n), previous_name(n + 1))?;
    }
    folder.rename_entry(ACTION_LOG_FILE, ACTION_LOG_PREVIOUS)
}

#[cfg(test)]
pub(crate) mod tests;
