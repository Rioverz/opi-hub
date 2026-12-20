//! Session JSON Lines files (events as sent, memory reads folded)

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use opi_protocol::{
    SESSIONS_DIR, SessionFileLine, SessionId, SessionProbe, SinkStopReason, TargetIdentity,
};
use serde::Serialize;

use super::session_reads::{self, Incoming, LineKind, SessionReads, Written};
use super::{HubLog, create_private_dir, hub_log, open_log_file};
use session_guard::{Completed, CompletedKey, Refusal, session_file};

/// Session segment roll size (8 MiB, busy session rate not measured)
pub const SESSION_LOG_SEGMENT_BYTES: u64 = 8 * 1024 * 1024;
/// Session files total size budget (2 GiB, oldest deleted past it)
///
/// Keeps hours of a busy session without filling the disk
/// Single-user rate not measured
pub const SESSION_LOG_BUDGET_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Free-space floor for deleting rolled and closed segments (1 GiB)
///
/// Room for 128 live segments of 8 MiB plus headroom, not measured
pub(crate) const SESSION_LOG_FREE_FLOOR_BYTES: u64 = 1024 * 1024 * 1024;
/// Unchanged read fold window (1 s)
pub(crate) const SESSION_LOG_FOLD_WINDOW: Duration = Duration::from_secs(1);
/// Remembered address and length pairs per session (4096)
///
/// About 4x the 1098 pairs a busy ST-LINK session read
/// Past it reads of a new pair are logged in full
pub(crate) const SESSION_LOG_READ_KEYS: usize = 4096;
/// Session-log writer queue bound (32 MiB of rendered lines)
///
/// Holds lines through a long writer stall at well over peak rate
/// Full queue drains well inside the drain cap of a stop
/// Memory held only while writer is behind
pub(crate) const SESSION_LOG_QUEUE_BYTES: usize = 32 * 1024 * 1024;
/// Queue lock retry step during exit wait (wait decides outcome)
const SESSION_LOG_EXIT_POLL: Duration = Duration::from_millis(1);
/// Dropped-lines line method (never sent on wire)
pub(super) const LOG_GAP_METHOD: &str = SessionFileLine::LogGap.name();
/// Segment header line method (never sent on wire)
pub(super) const LOG_SEGMENT_METHOD: &str = SessionFileLine::LogSegment.name();
/// RTT subscribe and summary line method (never sent on wire)
pub(super) const LOG_RTT_METHOD: &str = SessionFileLine::LogRtt.name();
const WRITER_THREAD: &str = "session-log-writer";

#[path = "session_guard.rs"]
mod session_guard;

/// Session files (sessions dir, named start-session.jsonl)
///
/// Roll at segment size to .jsonl.1, .jsonl.2 (each starts with header)
/// Past budget, then below floor, delete completed segments oldest first
/// Failed roll stops session files for the run, failed delete skips
#[derive(Debug)]
pub(crate) struct SessionLogs {
    pub(super) files: Mutex<SessionFiles>,
    // First stop reason (read without waiting on create, roll or sweep)
    stopped: OnceLock<SinkStopReason>,
}

// Each bool latches one warning or failure run (hence the allow)
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug)]
pub(super) struct SessionFiles {
    /// Live session files
    pub(super) open: HashMap<SessionId, OpenFile>,
    // Sessions without file (create failed, none for their life)
    refused: HashSet<SessionId>,
    // First stop reason (nothing written after)
    stopped: Option<SinkStopReason>,
    // Create failing (report a run of failures once)
    open_failing: bool,
    // Pending, remembered and folded reads per session
    reads: HashMap<SessionId, SessionReads>,
    // Next segment header per session
    headers: HashMap<SessionId, Header>,
    log_dir: PathBuf,
    sessions_dir: PathBuf,
    limits: Limits,
    warn: fn(&str),
    free_space: fn(&Path) -> io::Result<u64>,
    clock: fn() -> Instant,
    // Free-space read failing
    space_failing: bool,
    // Below free-space floor warned
    low_warned: bool,
    // Completed files by deletion order (listed once at first create)
    index: Option<BTreeMap<CompletedKey, Completed>>,
    // Bytes of indexed files (undeletable ones included)
    indexed_bytes: u64,
    // Over budget with nothing left to delete warned
    over_warned: bool,
}

#[derive(Debug)]
pub(super) struct OpenFile {
    // None only during rollover
    pub(super) file: Option<File>,
    // File name start (time of first session event)
    start: u64,
    size: u64,
    // Segments rolled
    rolled: u64,
    // Line written after header (segment may roll)
    lines: bool,
    // Write failing (report a run once, as opi-hub log)
    write_failing: bool,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub(super) segment_bytes: u64,
    pub(super) budget: u64,
    pub(super) free_floor: u64,
    pub(super) fold_window: Duration,
    pub(super) read_keys: usize,
}

// Segment header (latest target, probe and values flag)
#[derive(Debug, Default)]
struct Header {
    target: Option<Box<TargetIdentity>>,
    probe: Option<Box<SessionProbe>>,
    values: bool,
}

/// Writer-made line (jsonrpc, method, params)
#[derive(Serialize)]
pub(super) struct FileLine<P> {
    jsonrpc: &'static str,
    method: &'static str,
    params: P,
}

impl<P> FileLine<P> {
    pub(super) fn new(method: &'static str, params: P) -> Self {
        Self {
            jsonrpc: "2.0",
            method,
            params,
        }
    }
}

/// Session file segment roll size and total budget (set by builder)
#[derive(Debug, Clone, Copy)]
pub(crate) struct SessionSizes {
    pub(crate) segment_bytes: u64,
    pub(crate) budget: u64,
}

impl Default for SessionSizes {
    fn default() -> Self {
        Self {
            segment_bytes: SESSION_LOG_SEGMENT_BYTES,
            budget: SESSION_LOG_BUDGET_BYTES,
        }
    }
}

/// Free disk space (as OS reports)
pub(crate) fn available_space(path: &Path) -> io::Result<u64> {
    fs4::available_space(path)
}

impl SessionLogs {
    /// Session files beside opi-hub log (nothing made until first line)
    pub(crate) fn beside(log: &HubLog, free_space: fn(&Path) -> io::Result<u64>) -> Self {
        let log_dir = {
            let sink = log.sink.lock().unwrap_or_else(PoisonError::into_inner);
            sink.path.parent().map(Path::to_path_buf)
        };
        let limits = Limits {
            segment_bytes: SESSION_LOG_SEGMENT_BYTES,
            budget: SESSION_LOG_BUDGET_BYTES,
            free_floor: SESSION_LOG_FREE_FLOOR_BYTES,
            fold_window: SESSION_LOG_FOLD_WINDOW,
            read_keys: SESSION_LOG_READ_KEYS,
        };
        Self::open_with(
            &log_dir.unwrap_or_default(),
            limits,
            hub_log,
            free_space,
            Instant::now,
        )
    }

    pub(super) fn open_with(
        log_dir: &Path,
        limits: Limits,
        warn: fn(&str),
        free_space: fn(&Path) -> io::Result<u64>,
        clock: fn() -> Instant,
    ) -> Self {
        Self {
            files: Mutex::new(SessionFiles {
                open: HashMap::new(),
                refused: HashSet::new(),
                stopped: None,
                open_failing: false,
                reads: HashMap::new(),
                headers: HashMap::new(),
                log_dir: log_dir.to_path_buf(),
                sessions_dir: log_dir.join(SESSIONS_DIR),
                limits,
                warn,
                free_space,
                clock,
                space_failing: false,
                low_warned: false,
                index: None,
                indexed_bytes: 0,
                over_warned: false,
            }),
            stopped: OnceLock::new(),
        }
    }

    /// Append event line through fold to session file
    ///
    /// First line makes file time_ms-session.jsonl, rolls past segment size
    /// Ended folds of any session written first
    ///   values: memory values saved
    pub(crate) fn append(
        &self,
        session: SessionId,
        event_seq: u64,
        time_ms: u64,
        line: &str,
        kind: &LineKind,
        values: bool,
    ) {
        let mut files = self.lock();
        files.append(Incoming {
            session,
            event_seq,
            time_ms,
            line,
            kind,
            values,
        });
        self.note_stop(&files);
    }

    /// Close session file (end folds, write held read)
    pub(crate) fn close(&self, session: SessionId) {
        let mut files = self.lock();
        if let Some(mut reads) = files.reads.remove(&session) {
            for line in session_reads::finish(&mut reads) {
                files.put(session, line);
            }
        }
        files.headers.remove(&session);
        if let Some(open) = files.open.remove(&session) {
            files.index_completed(open.start, session, None, open.size);
        }
        files.refused.remove(&session);
        self.note_stop(&files);
    }

    /// Set segment roll size and total budget
    pub(crate) fn set_sizes(&self, sizes: SessionSizes) {
        let mut files = self.lock();
        files.limits.segment_bytes = sizes.segment_bytes;
        files.limits.budget = sizes.budget;
    }

    /// Time to first fold window end (any session, files clock)
    pub(crate) fn fold_due(&self) -> Option<Duration> {
        let files = self.lock();
        let due = files.reads.values().filter_map(session_reads::due).min()?;
        Some(due.saturating_duration_since((files.clock)()))
    }

    /// Write summaries of ended folds
    pub(crate) fn end_due_folds(&self) {
        let mut files = self.lock();
        let now = (files.clock)();
        files.end_due(now);
        self.note_stop(&files);
    }

    /// Write all folds and held reads on opi-hub stop (files stay open)
    pub(crate) fn finish(&self) {
        let mut files = self.lock();
        let mut ended = Vec::new();
        for (session, reads) in &mut files.reads {
            ended.push((*session, session_reads::finish(reads)));
        }
        for (session, lines) in ended {
            for line in lines {
                files.put(session, line);
            }
        }
        self.note_stop(&files);
    }

    fn note_stop(&self, files: &SessionFiles) {
        if let Some(reason) = &files.stopped {
            self.stopped.get_or_init(|| reason.clone());
        }
    }

    /// First stop reason (None while running)
    pub(crate) fn stopped(&self) -> Option<SinkStopReason> {
        self.stopped.get().cloned()
    }

    fn warn(&self, message: &str) {
        let warn = self.lock().warn;
        warn(message);
    }

    fn lock(&self) -> MutexGuard<'_, SessionFiles> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Session file writer (byte-bounded queue, one thread in order)
#[derive(Debug)]
pub(crate) struct SessionLogWriter {
    logs: Arc<SessionLogs>,
    queue: Arc<Queue>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Debug)]
struct Queue {
    state: Mutex<QueueState>,
    // Message queued or end requested
    ready: Condvar,
    // Message written
    emptied: Condvar,
}

#[derive(Debug)]
struct QueueState {
    messages: VecDeque<Message>,
    // Queued line bytes
    bytes: usize,
    bound: usize,
    // Dropped lines per session since last accepted
    dropped: HashMap<SessionId, Gap>,
    // Write on caller (thread not started or queue drained)
    inline: bool,
    life: Life,
    // Writer holds unwritten message or writes ended folds
    busy: bool,
}

/// Try lock until deadline (poisoned lock taken)
pub(crate) fn lock_until<T>(mutex: &Mutex<T>, deadline: Instant) -> Option<MutexGuard<'_, T>> {
    loop {
        match mutex.try_lock() {
            Ok(state) => return Some(state),
            Err(TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => {}
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(SESSION_LOG_EXIT_POLL);
    }
}

/// Writer flush result at stop
///
/// `left` counts queued lines plus one mid-write (0 when lock not taken)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Flush {
    /// Writer thread ended with every line written
    pub(crate) ended: bool,
    pub(crate) left: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Life {
    Running,
    // End once queue empty
    Ending,
    // Last folds and held reads written, thread ended
    Ended,
}

// Writer Next Step
enum Next {
    Message(Message),
    // Fold window ended
    Due,
    // End requested and queue empty
    End,
}

#[derive(Debug)]
struct Message {
    session: SessionId,
    // Dropped lines before this one (written first)
    gap: Option<Gap>,
    content: Content,
}

#[derive(Debug)]
enum Content {
    Line {
        event_seq: u64,
        time_ms: u64,
        line: String,
        kind: LineKind,
        values: bool,
    },
    Close,
}

#[derive(Debug, Clone, Copy)]
struct Gap {
    from_event_seq: u64,
    to_event_seq: u64,
    count: u64,
    // First dropped line time
    time_ms: u64,
    values: bool,
}

// Gap line params (in written order)
#[derive(Serialize)]
struct GapParams {
    session_id: SessionId,
    from_event_seq: u64,
    to_event_seq: u64,
    count: u64,
    time_ms: u64,
}

// RTT line params (session then line kind as its one member)
#[derive(Serialize)]
struct RttParams<'a, L> {
    session_id: SessionId,
    #[serde(flatten)]
    line: &'a L,
}

impl SessionLogWriter {
    /// Start writer thread (if it fails, warn once and write on caller)
    pub(crate) fn start(logs: Arc<SessionLogs>, bound: usize) -> Self {
        let queue = Arc::new(Queue {
            state: Mutex::new(QueueState {
                messages: VecDeque::new(),
                bytes: 0,
                bound,
                dropped: HashMap::new(),
                inline: false,
                life: Life::Running,
                busy: false,
            }),
            ready: Condvar::new(),
            emptied: Condvar::new(),
        });
        let spawned = {
            let (queue, logs) = (Arc::clone(&queue), Arc::clone(&logs));
            thread::Builder::new()
                .name(WRITER_THREAD.to_owned())
                .spawn(move || run(&queue, &logs))
        };
        let thread = match spawned {
            Ok(thread) => Some(thread),
            Err(error) => {
                logs.warn(&format!(
                    "session log: cannot start the {WRITER_THREAD} thread ({error}); \
                     session files are written on the opi-hub lock"
                ));
                queue.lock().inline = true;
                None
            }
        };
        Self {
            logs,
            queue,
            thread: Mutex::new(thread),
        }
    }

    /// Queue session line (with kind and values flag for fold)
    ///
    /// Never waits on writer, only on queue mutex
    /// Line passing bound is dropped and counted against session
    pub(crate) fn line(
        &self,
        session: SessionId,
        event_seq: u64,
        time_ms: u64,
        line: String,
        kind: LineKind,
        values: bool,
    ) {
        let mut queue = self.queue.lock();
        if !queue.inline {
            let bound = queue.bound;
            let Some(bytes) = queue
                .bytes
                .checked_add(line.len())
                .filter(|&bytes| bytes <= bound)
            else {
                queue.drop_line(session, event_seq, time_ms, values);
                return;
            };
            queue.bytes = bytes;
        }
        let gap = queue.dropped.remove(&session);
        self.send(
            queue,
            Message {
                session,
                gap,
                content: Content::Line {
                    event_seq,
                    time_ms,
                    line,
                    kind,
                    values,
                },
            },
        );
    }

    /// Queue RTT line after event seq (never target bytes)
    pub(crate) fn rtt_line<L: Serialize>(&self, session: SessionId, event_seq: u64, line: &L) {
        let time_ms = crate::unix_time_ms();
        let params = RttParams {
            session_id: session,
            line,
        };
        match serde_json::to_string(&FileLine::new(LOG_RTT_METHOD, params)) {
            Ok(rendered) => self.line(
                session,
                event_seq,
                time_ms,
                rendered,
                LineKind::Other,
                false,
            ),
            Err(error) => hub_log(&format!(
                "session log: cannot render an RTT line of {session} ({error})"
            )),
        }
    }

    /// Queue session close (one per session, never dropped or counted)
    pub(crate) fn close(&self, session: SessionId) {
        let mut queue = self.queue.lock();
        let gap = queue.dropped.remove(&session);
        self.send(
            queue,
            Message {
                session,
                gap,
                content: Content::Close,
            },
        );
    }

    /// Drain queue, folds and held reads, then join thread
    ///
    /// Second call returns at once
    /// After it line and close write on caller
    pub(crate) fn drain(&self) {
        let thread = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(thread) = thread else {
            // Not started or drained (write folds and held reads)
            self.logs.finish();
            return;
        };
        self.queue.end();
        if thread.join().is_err() {
            self.logs.warn(&format!(
                "session log: the {WRITER_THREAD} thread panicked; lines it held are lost"
            ));
        }
        // Write messages queued after the thread last looked
        let left = {
            let mut queue = self.queue.lock();
            queue.inline = true;
            std::mem::take(&mut queue.messages)
        };
        for message in left {
            message.write(&self.logs);
        }
        self.logs.finish();
    }

    /// Wait up to bound for writer to flush queue (stop or failure exit)
    ///
    /// Never joins or writes on caller, returns at once on writer thread
    /// Caller may hold any lock without deadlock
    pub(crate) fn flush_before_exit(&self, bound: Duration) -> Flush {
        let unknown = Flush {
            ended: false,
            left: 0,
        };
        if thread::current().name() == Some(WRITER_THREAD) {
            return unknown;
        }
        let Some(deadline) = Instant::now().checked_add(bound) else {
            return unknown;
        };
        let Some(mut queue) = lock_until(&self.queue.state, deadline) else {
            return unknown;
        };
        if queue.inline {
            return Flush {
                ended: true,
                left: 0,
            };
        }
        if queue.life == Life::Running {
            queue.life = Life::Ending;
        }
        self.queue.ready.notify_one();
        while queue.life != Life::Ended {
            let Some(wait) = deadline
                .checked_duration_since(Instant::now())
                .filter(|wait| !wait.is_zero())
            else {
                return Flush {
                    ended: false,
                    left: queue.messages.len() + usize::from(queue.busy),
                };
            };
            queue = self
                .queue
                .emptied
                .wait_timeout(queue, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        Flush {
            ended: true,
            left: 0,
        }
    }

    /// Hold session files lock (test stops writer mid-message)
    #[cfg(test)]
    pub(crate) fn hold_files(&self) -> impl Sized + '_ {
        self.logs.lock()
    }

    /// Stop reason (read without waiting on writer)
    pub(crate) fn stopped(&self) -> Option<SinkStopReason> {
        self.logs.stopped()
    }

    /// Set segment roll size and total budget of the files written
    pub(crate) fn set_sizes(&self, sizes: SessionSizes) {
        self.logs.set_sizes(sizes);
    }

    fn send(&self, mut queue: MutexGuard<'_, QueueState>, message: Message) {
        if queue.inline {
            drop(queue);
            message.write(&self.logs);
        } else {
            queue.messages.push_back(message);
            self.queue.ready.notify_one();
        }
    }
}

impl Drop for SessionLogWriter {
    // End thread after queue (no wait)
    fn drop(&mut self) {
        self.queue.end();
    }
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn end(&self) {
        let mut state = self.lock();
        if state.life == Life::Running {
            state.life = Life::Ending;
        }
        self.ready.notify_one();
    }

    // Next message, wait until due (writer busy until idle)
    fn next(&self, due: Option<Instant>) -> Next {
        let mut state = self.lock();
        loop {
            if let Some(message) = state.messages.pop_front() {
                state.busy = true;
                return Next::Message(message);
            }
            if state.life != Life::Running {
                state.busy = true;
                return Next::End;
            }
            let Some(due) = due else {
                state = self
                    .ready
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            let Some(left) = due
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
            else {
                state.busy = true;
                return Next::Due;
            };
            state = self
                .ready
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    // Writer done with message (free its bytes)
    fn idle(&self, bytes: usize) {
        let mut state = self.lock();
        state.bytes = state.bytes.saturating_sub(bytes);
        state.busy = false;
        self.emptied.notify_all();
    }
}

impl QueueState {
    fn drop_line(&mut self, session: SessionId, event_seq: u64, time_ms: u64, values: bool) {
        self.dropped
            .entry(session)
            .and_modify(|gap| {
                gap.to_event_seq = event_seq;
                gap.count = gap.count.saturating_add(1);
            })
            .or_insert(Gap {
                from_event_seq: event_seq,
                to_event_seq: event_seq,
                count: 1,
                time_ms,
                values,
            });
    }
}

impl Message {
    // Line bytes against bound
    fn bytes(&self) -> usize {
        match &self.content {
            Content::Line { line, .. } => line.len(),
            Content::Close => 0,
        }
    }

    // Write gap line, then line or close
    fn write(self, logs: &SessionLogs) {
        if let Some(gap) = self.gap {
            let line = FileLine::new(
                LOG_GAP_METHOD,
                GapParams {
                    session_id: self.session,
                    from_event_seq: gap.from_event_seq,
                    to_event_seq: gap.to_event_seq,
                    count: gap.count,
                    time_ms: gap.time_ms,
                },
            );
            // Reset folds (no fold against value before lost lines)
            match serde_json::to_string(&line) {
                Ok(line) => logs.append(
                    self.session,
                    gap.from_event_seq,
                    gap.time_ms,
                    &line,
                    &LineKind::Resets,
                    gap.values,
                ),
                Err(error) => logs.warn(&format!(
                    "session log: cannot render the gap line of {} ({error})",
                    self.session
                )),
            }
        }
        match self.content {
            Content::Line {
                event_seq,
                time_ms,
                line,
                kind,
                values,
            } => logs.append(self.session, event_seq, time_ms, &line, &kind, values),
            Content::Close => logs.close(self.session),
        }
    }
}

// Writer thread (messages in order, ended folds, all folds at end)
fn run(queue: &Queue, logs: &SessionLogs) {
    loop {
        let due = logs
            .fold_due()
            .and_then(|left| Instant::now().checked_add(left));
        match queue.next(due) {
            Next::Message(message) => {
                let bytes = message.bytes();
                message.write(logs);
                queue.idle(bytes);
            }
            Next::Due => {
                logs.end_due_folds();
                queue.idle(0);
            }
            Next::End => {
                logs.finish();
                queue.lock().life = Life::Ended;
                queue.idle(0);
                return;
            }
        }
    }
}

impl SessionFiles {
    fn append(&mut self, line: Incoming<'_>) {
        let session = line.session;
        if self.stopped.is_some() || self.refused.contains(&session) {
            return;
        }
        let now = (self.clock)();
        self.end_due(now);
        let header = self.headers.entry(session).or_default();
        header.values = line.values;
        if let LineKind::State { target, probe } = line.kind {
            header.target.clone_from(target);
            header.probe.clone_from(probe);
        }
        let reads = self.reads.entry(session).or_default();
        for written in session_reads::on_line(reads, line, &self.limits, now) {
            self.put(session, written);
        }
    }

    // Write summaries of folds ended by now
    fn end_due(&mut self, now: Instant) {
        let mut ended = Vec::new();
        for (session, reads) in &mut self.reads {
            if session_reads::due(reads).is_some_and(|due| due <= now) {
                ended.push((*session, session_reads::end_due(reads, now)));
            }
        }
        for (session, lines) in ended {
            for line in lines {
                self.put(session, line);
            }
        }
    }

    // Append line to session file (create or roll first)
    fn put(&mut self, session: SessionId, written: Written) {
        if self.stopped.is_some() || self.refused.contains(&session) {
            return;
        }
        let line = match written.line {
            Ok(line) => line,
            Err(error) => {
                (self.warn)(&format!(
                    "session log: cannot render a read line of {session} ({error})"
                ));
                return;
            }
        };
        let text = format!("{line}\n");
        let len = u64::try_from(text.len()).unwrap_or(u64::MAX);
        let rolls = match self.open.get(&session) {
            None => {
                if !self.create(session, written.time_ms, written.event_seq) {
                    return;
                }
                false
            }
            Some(open) => open.lines && open.size.saturating_add(len) > self.limits.segment_bytes,
        };
        if rolls && !self.roll(session, written.event_seq) {
            return;
        }
        self.write(session, text.as_bytes(), len);
        if let Some(open) = self.open.get_mut(&session) {
            open.lines = true;
        }
    }

    // Create first session file with header (false if not made)
    fn create(&mut self, session: SessionId, start: u64, first_seq: u64) -> bool {
        if let Err(error) = create_private_dir(&self.sessions_dir) {
            let path = self.sessions_dir.clone();
            self.refuse(session, "make", &path, &error);
            return false;
        }
        match self.make_room() {
            Ok(()) => {}
            Err(Refusal::Unlisted(path, error)) => {
                self.refuse(session, "list", &path, &error);
                return false;
            }
        }
        let path = session_file(&self.sessions_dir, start, session, None);
        match open_log_file(&path) {
            Ok(file) => {
                self.open_failing = false;
                self.open.insert(
                    session,
                    OpenFile {
                        file: Some(file),
                        start,
                        size: 0,
                        rolled: 0,
                        lines: false,
                        write_failing: false,
                    },
                );
                self.write_header(session, first_seq);
                true
            }
            Err(error) => {
                self.refuse(session, "make", &path, &error);
                false
            }
        }
    }

    // Roll current segment, open new one with header (deletes nothing)
    //   return: false if session has no file now
    fn roll(&mut self, session: SessionId, first_seq: u64) -> bool {
        let Some(open) = self.open.get_mut(&session) else {
            return false;
        };
        // Close first (nothing of ours holds the file during rename)
        open.file = None;
        let (start, segment, size) = (open.start, open.rolled.saturating_add(1), open.size);
        match self.make_room() {
            Ok(()) => {}
            Err(Refusal::Unlisted(path, error)) => {
                self.refuse(session, "list", &path, &error);
                return false;
            }
        }
        let path = session_file(&self.sessions_dir, start, session, None);
        let rolled = session_file(&self.sessions_dir, start, session, Some(segment));
        match fs::rename(&path, &rolled).and_then(|()| open_log_file(&path)) {
            Ok(file) => {
                if let Some(open) = self.open.get_mut(&session) {
                    open.file = Some(file);
                    open.size = 0;
                    open.rolled = segment;
                    open.lines = false;
                }
                self.index_completed(start, session, Some(segment), size);
                self.write_header(session, first_seq);
                true
            }
            Err(error) => {
                self.stop(
                    SinkStopReason::RotationFailed,
                    &format!(
                        "session log: cannot roll {} over to {} ({error})",
                        path.display(),
                        rolled.display()
                    ),
                );
                false
            }
        }
    }

    fn write(&mut self, session: SessionId, bytes: &[u8], len: u64) {
        let Some(open) = self.open.get_mut(&session) else {
            return;
        };
        let Some(file) = &mut open.file else {
            return;
        };
        // Count failed write too (as opi-hub log, file goes on)
        match file.write_all(bytes) {
            Ok(()) => open.write_failing = false,
            Err(error) if !open.write_failing => {
                open.write_failing = true;
                let path = session_file(&self.sessions_dir, open.start, session, None);
                (self.warn)(&format!(
                    "session log: cannot write to {} ({error}); \
                     lines are lost until a write succeeds",
                    path.display()
                ));
            }
            Err(_) => {}
        }
        open.size = open.size.saturating_add(len);
    }

    // Refuse session file for its life (report a run of failures once)
    fn refuse(&mut self, session: SessionId, verb: &str, path: &Path, error: &io::Error) {
        self.open.remove(&session);
        self.refused.insert(session);
        if !self.open_failing {
            self.open_failing = true;
            (self.warn)(&format!(
                "session log: cannot {verb} {} ({error}); {session} has no log file",
                path.display()
            ));
        }
    }

    // Stop all session files for the run (first reason stays)
    fn stop(&mut self, reason: SinkStopReason, why: &str) {
        if self.stopped.is_some() {
            return;
        }
        self.stopped = Some(reason);
        self.open.clear();
        self.refused.clear();
        (self.warn)(&format!(
            "{why}; the session log files are stopped for this run"
        ));
    }
}
