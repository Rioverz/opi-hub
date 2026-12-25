//! RTT under load: five flooded sessions, 25 readers, isolation rows
//!
//! Length, rate and report come from the environment (runner sets them):
//!   `OPI_RTT_LOAD_SECS`    run length in seconds (unset: 10)
//!   `OPI_RTT_LOAD_RATE`    flood bytes/s per session (unset: base rate)
//!   `OPI_RTT_LOAD_REPORT`  JSON report path (unset: none)
//! A rate above the base rate runs the overload rules

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use opi_client_test::POLL_REPORT_SLACK;
use opi_hub::{
    CatalogConfig, CommandDeadlines, EndpointConfig, HubServer, HubServerTask, HubTargetCatalog,
    OriginPolicy, RTT_DRAIN_BYTES_PER_TICK, RpcState, STATUS_POLL_INTERVAL, SupervisorConfig,
    TestHubAt, TestSocket, dial_hub_key,
};
use opi_protocol::{HubNegotiateParams, RPC_API_VERSION, RpcError, RpcResponse};
use opi_spawn::{WorkerProgram, scripted_worker};
use serde_json::{Value, json};
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::Message;

type Socket = TestSocket;

type HubAt = TestHubAt;

/// In-suite run length (the runner sets longer ones)
const DEFAULT_SECS: u64 = 10;
/// Flood line width (copy of the scripted worker value)
const LINE: u64 = 64;
/// Scripted slow poll answer (copy of the scripted worker value)
const SLOW_POLL: Duration = Duration::from_millis(600);
/// Scripted one-time poll stall (copy of the scripted worker value)
const RTT_STALL: Duration = Duration::from_millis(1500);
/// Worker command deadline (a hung `Status` stays hung this long)
const RTT_LOAD_WORKER_DEADLINE: Duration = Duration::from_secs(6);
/// Fast reader wait and slow reader period
const FAST_WAIT_MS: u32 = 100;
const SLOW_EVERY: Duration = Duration::from_secs(10);
const MAX_BYTES: usize = 65_536;
/// Start of a reader (its lines not yet counted)
const START_GRACE: Duration = Duration::from_secs(1);
/// Fast reader floor: share of the lines the rate makes
const FLOOR_PERCENT: u64 = 90;
/// Isolation row length, and the checked window of the hung row
const ISOLATION: Duration = Duration::from_secs(8);
const HUNG_WINDOW: Duration = Duration::from_secs(5);
/// Waiter row (as the in-crate 20-waiter row)
const WAITERS: usize = 50;
const WAITER_WAIT_MS: u32 = 10_000;
const POOL: usize = 4;
const NORMAL: Duration = Duration::from_secs(2);
/// Bound for one call (a waiting read included)
const CALL_BOUND: Duration = Duration::from_secs(30);
/// Control tick under a poll tick (OS sleep runs near 16 ms)
const CONTROL_TICK: Duration = Duration::from_millis(10);

/// Probe time of every scripted flood poll (caps back-to-back drains)
const RTT_POLL_COST: Duration = Duration::from_millis(20);

/// Base flood rate: half of what capped drains take at the poll cost
fn base_rate() -> u64 {
    let polls_per_second = 1000 / u64::try_from(RTT_POLL_COST.as_millis()).unwrap();
    RTT_DRAIN_BYTES_PER_TICK as u64 * polls_per_second / 2
}

fn env_number(name: &str) -> Option<u64> {
    std::env::var(name).ok().map(|value| {
        value
            .parse()
            .unwrap_or_else(|_| panic!("{name} is not a number: {value}"))
    })
}

fn grace_ms() -> u64 {
    u64::try_from(START_GRACE.as_millis()).unwrap()
}

/// Unix ms that never go back (stamped like the worker log)
fn unix_ms() -> u64 {
    static EPOCH: OnceLock<(Duration, Instant)> = OnceLock::new();
    let (wall, start) = EPOCH.get_or_init(|| {
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        (wall, Instant::now())
    });
    u64::try_from((*wall + start.elapsed()).as_millis()).unwrap()
}

fn log_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("opi-rtt-load-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("commands.log")
}

/// In-process opi-hub, one scripted probe per scenario
async fn start_hub(probes: &[&str], rate: u64, log: &Path) -> HubServerTask {
    let probes = probes.join(",");
    let rate = rate.to_string();
    let cost = RTT_POLL_COST.as_millis().to_string();
    let args = [
        "success",
        "--scripted-probes",
        &probes,
        "--rtt-rate",
        &rate,
        "--rtt-poll-ms",
        &cost,
        "--command-log",
        log.to_str().unwrap(),
        "--log-times",
    ];
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(scripted_worker(), &args),
        queue_capacity: 4,
        startup_timeout: Duration::from_secs(5),
        deadlines: CommandDeadlines::uniform(RTT_LOAD_WORKER_DEADLINE),
        max_restarts: 1,
        discovery_deadline: Duration::from_secs(5),
    };
    let catalog = Arc::new(
        HubTargetCatalog::load(&CatalogConfig {
            user_target_dir: std::env::temp_dir().join("opi-rtt-load-no-user-targets"),
        })
        .unwrap(),
    );
    HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(config, catalog),
    )
    .unwrap()
    .poll_status(STATUS_POLL_INTERVAL)
    .spawn()
    .await
    .unwrap()
}

/// One negotiated connection (a waiting read holds its connection)
struct Rpc {
    socket: Socket,
    id: u64,
}

impl Rpc {
    async fn connect(hub: &HubAt) -> Self {
        let socket = dial_hub_key(&hub.url, &hub.key_file).await.unwrap();
        let mut rpc = Self { socket, id: 0 };
        let params = serde_json::to_value(HubNegotiateParams {
            client_api_version: RPC_API_VERSION.to_owned(),
        })
        .unwrap();
        let negotiated = rpc.call("hub.negotiate", params).await.unwrap();
        assert_eq!(negotiated["accepted"], true, "{negotiated}");
        rpc
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.id += 1;
        let mut request = json!({"jsonrpc": "2.0", "id": self.id, "method": method});
        // Null means no params member (no-params methods)
        if !params.is_null() {
            request["params"] = params;
        }
        let exchange = async {
            self.socket
                .send(Message::Text(request.to_string().into()))
                .await
                .unwrap();
            loop {
                // Pings of a long wait are not replies
                let Message::Text(text) = self.socket.next().await.unwrap().unwrap() else {
                    continue;
                };
                let frame: Value = serde_json::from_str(&text).unwrap();
                if frame.get("id").is_some() {
                    let response: RpcResponse = serde_json::from_value(frame).unwrap();
                    return response
                        .error
                        .map_or_else(|| Ok(response.result.unwrap()), Err);
                }
            }
        };
        tokio::time::timeout(CALL_BOUND, exchange)
            .await
            .unwrap_or_else(|_| panic!("{method} unanswered in {CALL_BOUND:?}"))
    }
}

/// Session attached hot (core running) by its holder
struct Session {
    holder: Rpc,
    id: Value,
}

async fn open_sessions(url: &HubAt, count: usize) -> Vec<Session> {
    let mut sessions = Vec::new();
    for probe in 0..count {
        let mut holder = Rpc::connect(url).await;
        let params = json!({
            "client_id": format!("holder-{probe}"),
            "probe": format!("scripted-probe-{probe}"),
            "under_reset": false,
        });
        let attached = holder.call("session.attach", params).await.unwrap();
        let id = attached["status"]["session_id"].clone();
        sessions.push(Session { holder, id });
    }
    sessions
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Fast,
    Slow,
    Spinner,
}

/// Line rules of one reader (stream offsets)
#[derive(Debug)]
struct Reader {
    kind: Kind,
    /// Base rate: every line at `base + number * LINE`
    exact: bool,
    from: Option<u64>,
    tail: Vec<u8>,
    tail_end: u64,
    base: Option<i128>,
    last: Option<u64>,
    lines: u64,
    lost: u64,
    gaps: u64,
}

impl Reader {
    fn new(kind: Kind, exact: bool) -> Self {
        Self {
            kind,
            exact,
            from: None,
            tail: Vec::new(),
            tail_end: 0,
            base: None,
            last: None,
            lines: 0,
            lost: 0,
            gaps: 0,
        }
    }

    /// Check one read (lines it completed, or the broken rule)
    fn read(&mut self, text: &str, next: u64, lost: u64) -> Result<u64, String> {
        let start = next - text.len() as u64;
        if let Some(from) = self.from
            && from + lost != start
        {
            return Err(format!("from {from} + lost {lost} != window start {start}"));
        }
        if self.kind != Kind::Slow && lost != 0 {
            return Err(format!("{:?} reader lost {lost} bytes", self.kind));
        }
        self.from = Some(next);
        self.lost += lost;
        let joined = !self.tail.is_empty() && self.tail_end == start;
        let mut bytes = if joined {
            std::mem::take(&mut self.tail)
        } else {
            self.tail.clear();
            Vec::new()
        };
        let mut at = start - bytes.len() as u64;
        bytes.extend_from_slice(text.as_bytes());
        let mut completed = 0;
        let mut first = !joined;
        let mut rest = bytes.as_slice();
        while let Some(end) = rest.iter().position(|byte| *byte == b'\n') {
            let (segment, after) = rest.split_at(end + 1);
            if first && !whole(segment) {
                // Window start cut a line (ring or lost bytes)
                self.cut(at, segment.len() as u64)?;
            } else {
                self.line(at, segment)?;
                completed += 1;
            }
            first = false;
            at += segment.len() as u64;
            rest = after;
        }
        self.tail = rest.to_vec();
        self.tail_end = next;
        Ok(completed)
    }

    fn cut(&self, at: u64, length: u64) -> Result<(), String> {
        match self.base {
            Some(base)
                if self.exact && (i128::from(at + length) - base) % i128::from(LINE) != 0 =>
            {
                Err(format!("cut line at {at} ends off the line grid"))
            }
            _ => Ok(()),
        }
    }

    fn line(&mut self, at: u64, segment: &[u8]) -> Result<(), String> {
        if !whole(segment) || segment[10] != b' ' {
            return Err(format!(
                "not a flood line at {at}: {}",
                String::from_utf8_lossy(segment)
            ));
        }
        let number: u64 = std::str::from_utf8(&segment[..10])
            .unwrap()
            .parse()
            .unwrap();
        if self.exact {
            let base = i128::from(at) - i128::from(number) * i128::from(LINE);
            let fixed = *self.base.get_or_insert(base);
            if fixed != base {
                return Err(format!("line {number} at {at}, not on base {fixed}"));
            }
        }
        if let Some(last) = self.last {
            if number <= last {
                return Err(format!("line {number} after line {last}"));
            }
            let gap = number - last - 1;
            if gap > 0 && self.exact && self.kind != Kind::Slow {
                return Err(format!(
                    "{:?} reader missed lines {}..{number}",
                    self.kind,
                    last + 1
                ));
            }
            self.gaps += gap;
        }
        self.last = Some(number);
        self.lines += 1;
        Ok(())
    }
}

/// Flood line shape: fixed width, ten digits first
fn whole(segment: &[u8]) -> bool {
    segment.len() as u64 == LINE && segment[..10].iter().all(u8::is_ascii_digit)
}

// One flood line as the scripted worker writes it
fn flood_line(number: u64) -> String {
    let mut line = format!("{number:010} ");
    line.extend(std::iter::repeat_n(
        '.',
        usize::try_from(LINE).unwrap() - line.len() - 1,
    ));
    line.push('\n');
    line
}

// Lost bytes fail a fast reader whose window starts after them
#[test]
fn a_fast_reader_fails_on_lost_bytes_its_window_accounts_for() {
    const LOST: u64 = 3;
    let mut reader = Reader::new(Kind::Fast, true);
    let first = flood_line(1);
    assert_eq!(reader.read(&first, LINE, 0), Ok(1));
    let rest = &flood_line(2)[usize::try_from(LOST).unwrap()..];
    let next = LINE + LOST + rest.len() as u64;
    assert_eq!(
        reader.read(rest, next, LOST),
        Err(format!("Fast reader lost {LOST} bytes"))
    );
}

// A missing line on the grid fails an exact fast reader
#[test]
fn an_exact_fast_reader_fails_on_a_missed_line_after_a_cut_segment() {
    let mut reader = Reader::new(Kind::Fast, true);
    let lines = flood_line(1) + &flood_line(2);
    assert_eq!(reader.read(&lines, 2 * LINE, 0), Ok(2));
    // Not a flood line, so cut, and it ends on the grid
    let mut text = ".".repeat(usize::try_from(LINE).unwrap() - 1);
    text.push('\n');
    text.push_str(&flood_line(4));
    assert_eq!(
        reader.read(&text, 4 * LINE, 0),
        Err("Fast reader missed lines 3..4".to_string())
    );
}

/// What one reader saw
#[derive(Debug)]
struct Seen {
    session: usize,
    kind: Kind,
    reads: u64,
    lines: u64,
    /// Lines from reads that ended after the first second of the reader
    late_lines: u64,
    lost: u64,
    gaps: u64,
    subscribed_ms: u64,
    first_ms: u64,
    last_ms: u64,
    broken: Option<String>,
}

impl Seen {
    fn report(&self) -> Value {
        json!({"session": self.session, "kind": format!("{:?}", self.kind), "reads": self.reads,
            "lines": self.lines, "late_lines": self.late_lines, "lost": self.lost,
            "gaps": self.gaps, "broken": self.broken})
    }
}

async fn read_rtt(rpc: &mut Rpc, session: &Value, from: Option<u64>, wait_ms: u32) -> Value {
    let from = from.map_or_else(|| json!("oldest"), |offset| json!(offset));
    let params = json!({"session_id": session, "channel": 0, "from": from,
        "max_bytes": MAX_BYTES, "wait_ms": wait_ms});
    rpc.call("rtt.read", params).await.unwrap()
}

/// Subscribe, then read by kind until the deadline
async fn run_reader(
    url: HubAt,
    session: (usize, Value),
    kind: Kind,
    exact: bool,
    until: Instant,
) -> Seen {
    let (index, id) = session;
    let mut rpc = Rpc::connect(&url).await;
    rpc.call("rtt.subscribe", json!({"session_id": id, "channel": 0}))
        .await
        .unwrap();
    let subscribed = Instant::now();
    let mut seen = Seen {
        session: index,
        kind,
        reads: 0,
        lines: 0,
        late_lines: 0,
        lost: 0,
        gaps: 0,
        subscribed_ms: unix_ms(),
        first_ms: 0,
        last_ms: 0,
        broken: None,
    };
    let mut reader = Reader::new(kind, exact);
    loop {
        let wait_ms = if kind == Kind::Fast { FAST_WAIT_MS } else { 0 };
        let reply = read_rtt(&mut rpc, &id, reader.from, wait_ms).await;
        seen.reads += 1;
        if seen.first_ms == 0 {
            seen.first_ms = unix_ms();
        }
        seen.last_ms = unix_ms();
        let text = reply["text"].as_str().unwrap();
        let next = reply["next"].as_u64().unwrap();
        let lost = reply["lost"].as_u64().unwrap();
        match reader.read(text, next, lost) {
            Ok(lines) if subscribed.elapsed() > START_GRACE => seen.late_lines += lines,
            Ok(_) => {}
            Err(broken) => {
                seen.broken = Some(broken);
                break;
            }
        }
        let now = Instant::now();
        if now >= until {
            break;
        }
        if kind == Kind::Slow {
            tokio::time::sleep(SLOW_EVERY.min(until - now)).await;
        }
    }
    seen.lines = reader.lines;
    seen.lost = reader.lost;
    seen.gaps = reader.gaps;
    seen
}

/// Readers per session: four fast and one slow, plus extras
async fn spawn_readers(
    url: &HubAt,
    sessions: &[Session],
    extra: &[(usize, Kind)],
    exact: bool,
    until: Instant,
) -> Vec<Seen> {
    // RTT attached first (a subscribe during the attach is refused)
    let mut first = Vec::new();
    for session in sessions {
        let mut rpc = Rpc::connect(url).await;
        rpc.call(
            "rtt.subscribe",
            json!({"session_id": session.id, "channel": 0}),
        )
        .await
        .unwrap();
        first.push(rpc);
    }
    let mut readers = JoinSet::new();
    let kinds = [Kind::Fast, Kind::Fast, Kind::Fast, Kind::Fast, Kind::Slow];
    let plan = sessions
        .iter()
        .enumerate()
        .flat_map(|(index, _)| kinds.map(|kind| (index, kind)))
        .chain(extra.iter().copied());
    for (index, kind) in plan {
        let session = (index, sessions[index].id.clone());
        readers.spawn(run_reader(url.to_owned(), session, kind, exact, until));
    }
    let seen = readers.join_all().await;
    drop(first);
    seen
}

/// Stamped poll times in the log of one probe
fn poll_stamps(log: &Path, probe: usize) -> Vec<u64> {
    stamps(log, probe, "rtt_poll")
}

// Longest wait for a poll line the worker writes after its answer
// (slowest log write seen on a runner: 940 ms)
const LATE_LINE_BOUND: Duration = Duration::from_secs(5);
const LATE_LINE_POLL: Duration = Duration::from_millis(50);

// Poll stamps once the log holds one past end_ms, so no line up to it is
// still being written (lines reach the log in order); at the bound, as read
fn poll_stamps_through(log: &Path, probe: usize, end_ms: u64) -> Vec<u64> {
    let until = Instant::now() + LATE_LINE_BOUND;
    loop {
        let stamps = poll_stamps(log, probe);
        if stamps.iter().any(|stamp| *stamp > end_ms) || Instant::now() >= until {
            return stamps;
        }
        std::thread::sleep(LATE_LINE_POLL);
    }
}

fn stamps(log: &Path, probe: usize, untimed: &str) -> Vec<u64> {
    let path = PathBuf::from(format!("{}.{probe}", log.display()));
    std::fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.rsplit_once(" @"))
        .filter(|(command, _)| *command == untimed)
        .map(|(_, stamp)| stamp.parse().unwrap())
        .collect()
}

/// One tick gap: start stamp and length in ms
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Gap {
    start: u64,
    length: u64,
}

impl Gap {
    fn end(self) -> u64 {
        self.start + self.length
    }

    /// Length of this gap inside the other one
    fn overlap(self, other: Gap) -> u64 {
        self.end()
            .min(other.end())
            .saturating_sub(self.start.max(other.start))
    }
}

/// Gaps between stamps in stamp order
fn gaps(stamps: &[u64]) -> Vec<Gap> {
    stamps
        .windows(2)
        .map(|pair| Gap {
            start: pair[0],
            length: pair[1] - pair[0],
        })
        .collect()
}

/// Share of sorted gap lengths (50 is the median)
fn percentile(gaps: &[Gap], share: usize) -> Option<u64> {
    let mut lengths: Vec<u64> = gaps.iter().map(|gap| gap.length).collect();
    lengths.sort_unstable();
    let at = (lengths.len() * share / 100).min(lengths.len().saturating_sub(1));
    lengths.get(at).copied()
}

fn longest(gaps: &[Gap]) -> Option<Gap> {
    gaps.iter().copied().max_by_key(|gap| gap.length)
}

/// Tick gaps of one probe in stamp order, and their bound
#[derive(Debug, Clone)]
struct Spacing {
    probe: usize,
    ticks: usize,
    gaps: Vec<Gap>,
    bound: u64,
}

impl Spacing {
    fn median(&self) -> Option<u64> {
        percentile(&self.gaps, 50)
    }

    fn max(&self) -> Option<Gap> {
        longest(&self.gaps)
    }

    fn report(&self) -> Value {
        let max = self.max();
        json!({"probe": self.probe, "ticks": self.ticks, "median_ms": self.median(),
            "p99_ms": percentile(&self.gaps, 99), "max_ms": max.map(|gap| gap.length),
            "max_start_ms": max.map(|gap| gap.start), "bound_ms": self.bound})
    }
}

/// Tick gaps of one probe inside a window, against its bound
fn spacing(log: &Path, probe: usize, window: (u64, u64), delay: Duration) -> Spacing {
    let stamps: Vec<u64> = poll_stamps_through(log, probe, window.1)
        .into_iter()
        .filter(|stamp| (window.0..=window.1).contains(stamp))
        .collect();
    let bound =
        u64::try_from((STATUS_POLL_INTERVAL + delay + POLL_REPORT_SLACK).as_millis()).unwrap();
    Spacing {
        probe,
        ticks: stamps.len(),
        gaps: gaps(&stamps),
        bound,
    }
}

/// Test-process ticker on its own OS thread
struct Control {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Vec<u64>>>,
}

impl Control {
    /// Not a tokio task (one starves under the test load)
    /// The hub runs in this process (its stall reads as a PC stall)
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut stamps = Vec::new();
            while !stopped.load(Ordering::Relaxed) {
                stamps.push(unix_ms());
                std::thread::sleep(CONTROL_TICK);
            }
            // Last stamp closes a stall that ran up to the stop
            stamps.push(unix_ms());
            stamps
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }

    /// Control gaps that overlap the window (one running into it too)
    fn finish(mut self, window: (u64, u64)) -> Vec<Gap> {
        self.stop.store(true, Ordering::Relaxed);
        let thread = self.thread.take().expect("control already finished");
        let stamps = thread.join().expect("control thread panicked");
        gaps(&stamps)
            .into_iter()
            .filter(|gap| gap.start <= window.1 && gap.end() >= window.0)
            .collect()
    }
}

// A row that panics before finish still stops the ticker
impl Drop for Control {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn control_median(control: &[Gap]) -> u64 {
    percentile(control, 50).unwrap_or(0)
}

fn control_report(control: &[Gap]) -> Value {
    let max = longest(control);
    json!({"gaps": control.len(), "median_ms": control_median(control),
        "max_ms": max.map(|gap| gap.length), "max_start_ms": max.map(|gap| gap.start)})
}

/// How a gap over its bound is judged
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    /// The control stalled inside it for at least the excess
    PcStall {
        probe: usize,
        gap: Gap,
        bound: u64,
        control: Gap,
    },
    /// The hub or the session worker stalled while the PC ran
    SessionStall { probe: usize, gap: Gap, bound: u64 },
    /// Every probe stalled at one moment while the PC ran
    AllProbes { gaps: Vec<(usize, Gap)> },
}

/// Verdict per gap over its bound (empty when all are in bound)
fn judge(spacings: &[Spacing], control: &[Gap]) -> Vec<Verdict> {
    let median = control_median(control);
    let mut verdicts = Vec::new();
    let mut stalls = Vec::new();
    for spacing in spacings {
        let bound = spacing.bound;
        for gap in spacing
            .gaps
            .iter()
            .copied()
            .filter(|gap| gap.length > bound)
        {
            // Control stall inside the gap, less a normal control tick
            let excess = gap.length - bound;
            let excused = control
                .iter()
                .copied()
                .filter(|tick| gap.overlap(*tick).saturating_sub(median) >= excess)
                .max_by_key(|tick| gap.overlap(*tick));
            match excused {
                Some(tick) => verdicts.push(Verdict::PcStall {
                    probe: spacing.probe,
                    gap,
                    bound,
                    control: tick,
                }),
                None => stalls.push((spacing.probe, gap, bound)),
            }
        }
    }
    while let Some(common) = common_stall(spacings, &stalls) {
        let gaps = common
            .iter()
            .map(|&at| (stalls[at].0, stalls[at].1))
            .collect();
        verdicts.push(Verdict::AllProbes { gaps });
        stalls = stalls
            .into_iter()
            .enumerate()
            .filter(|(at, _)| !common.contains(at))
            .map(|(_, stall)| stall)
            .collect();
    }
    verdicts.extend(
        stalls
            .into_iter()
            .map(|(probe, gap, bound)| Verdict::SessionStall { probe, gap, bound }),
    );
    verdicts
}

/// One session stall per probe all open at one instant, by index
fn common_stall(spacings: &[Spacing], stalls: &[(usize, Gap, u64)]) -> Option<Vec<usize>> {
    if spacings.len() < 2 {
        return None;
    }
    // A shared instant exists when the latest start is inside every gap
    stalls.iter().find_map(|&(_, latest, _)| {
        spacings
            .iter()
            .map(|spacing| {
                stalls.iter().position(|&(probe, gap, _)| {
                    probe == spacing.probe && gap.start <= latest.start && latest.start < gap.end()
                })
            })
            .collect()
    })
}

/// Fail text: every probe, the control and every verdict
fn message(spacings: &[Spacing], control: &[Gap], verdicts: &[Verdict]) -> String {
    let mut lines = vec!["tick spacing judged".to_owned()];
    for spacing in spacings {
        if spacing.ticks < 2 {
            lines.push(format!(
                "probe {} has too few ticks to space",
                spacing.probe
            ));
        }
        lines.push(spacing.report().to_string());
    }
    lines.push(format!("control {}", control_report(control)));
    lines.extend(verdicts.iter().map(|verdict| format!("{verdict:?}")));
    lines.join("\n")
}

/// PC stalls print a line, any other verdict fails the row
fn assert_judged(spacings: &[Spacing], control: &[Gap]) {
    let verdicts = judge(spacings, control);
    let mut failed = spacings.iter().any(|spacing| spacing.ticks < 2);
    for verdict in &verdicts {
        match verdict {
            Verdict::PcStall {
                probe,
                gap,
                bound,
                control,
            } => eprintln!(
                "PC STALL probe={probe} gap_ms={} bound_ms={bound} at_ms={} control_ms={} \
                 control_at_ms={}",
                gap.length, gap.start, control.length, control.start
            ),
            Verdict::SessionStall { .. } | Verdict::AllProbes { .. } => failed = true,
        }
    }
    assert!(!failed, "{}", message(spacings, control, &verdicts));
}

/// Judge rows: probe bound, quiet tick and the stall gap
const ROW_BOUND: u64 = 500;
const ROW_TICK: u64 = 16;
const ROW_STALL: Gap = Gap {
    start: 1000,
    length: 900,
};

/// Probe ticks of 100 ms from 0, then the stall if any
fn row_spacing(probe: usize, stall: Option<Gap>) -> Spacing {
    let mut gaps: Vec<Gap> = (0..10)
        .map(|tick| Gap {
            start: tick * 100,
            length: 100,
        })
        .collect();
    gaps.extend(stall);
    Spacing {
        probe,
        ticks: gaps.len() + 1,
        gaps,
        bound: ROW_BOUND,
    }
}

/// Control ticks of one length from 0 to the end, plus extra gaps
fn row_control(length: u64, end: u64, extra: &[Gap]) -> Vec<Gap> {
    let mut control: Vec<Gap> = (0..end / length)
        .map(|tick| Gap {
            start: tick * length,
            length,
        })
        .collect();
    control.extend_from_slice(extra);
    control
}

fn session_stall(probe: usize, gap: Gap) -> Verdict {
    Verdict::SessionStall {
        probe,
        gap,
        bound: ROW_BOUND,
    }
}

#[test]
fn judge_finds_nothing_when_every_gap_is_in_bound() {
    let control = row_control(ROW_TICK, 3000, &[]);
    assert_eq!(judge(&[row_spacing(0, None)], &control), []);
}

#[test]
fn a_control_stall_over_the_excess_is_a_pc_stall() {
    let stalled = Gap {
        start: 1100,
        length: 600,
    };
    let control = row_control(ROW_TICK, 3000, &[stalled]);
    let verdicts = judge(&[row_spacing(0, Some(ROW_STALL))], &control);
    let expected = Verdict::PcStall {
        probe: 0,
        gap: ROW_STALL,
        bound: ROW_BOUND,
        control: stalled,
    };
    assert_eq!(verdicts, [expected]);
}

// A control gap that touches the gap by 10 ms excuses nothing
#[test]
fn a_control_gap_that_grazes_the_gap_is_a_session_stall() {
    let graze = Gap {
        start: 300,
        length: 710,
    };
    let control = row_control(ROW_TICK, 3000, &[graze]);
    let verdicts = judge(&[row_spacing(0, Some(ROW_STALL))], &control);
    assert_eq!(verdicts, [session_stall(0, ROW_STALL)]);
}

#[test]
fn a_gap_with_no_control_gap_over_it_is_a_session_stall() {
    let control = row_control(ROW_TICK, ROW_STALL.start, &[]);
    let verdicts = judge(&[row_spacing(0, Some(ROW_STALL))], &control);
    assert_eq!(verdicts, [session_stall(0, ROW_STALL)]);
}

#[test]
fn a_big_control_gap_beside_the_gap_is_a_session_stall() {
    let beside = Gap {
        start: 2000,
        length: 900,
    };
    let control = row_control(ROW_TICK, 3000, &[beside]);
    let verdicts = judge(&[row_spacing(0, Some(ROW_STALL))], &control);
    assert_eq!(verdicts, [session_stall(0, ROW_STALL)]);
}

// Median of 2 ticks: the nominal tick would excuse this stall
#[test]
fn a_control_stall_short_of_the_excess_plus_its_median_is_a_session_stall() {
    let tick = u64::try_from(CONTROL_TICK.as_millis()).unwrap();
    let median = 2 * tick;
    let excess = ROW_STALL.length - ROW_BOUND;
    let short = Gap {
        start: 1100,
        length: excess + median - tick,
    };
    let control = row_control(median, 3000, &[short]);
    assert_eq!(control_median(&control), median);
    let verdicts = judge(&[row_spacing(0, Some(ROW_STALL))], &control);
    assert_eq!(verdicts, [session_stall(0, ROW_STALL)]);
}

#[test]
fn one_probe_over_bound_is_a_session_stall_on_that_probe() {
    let spacings = [
        row_spacing(0, None),
        row_spacing(1, Some(ROW_STALL)),
        row_spacing(2, None),
    ];
    let verdicts = judge(&spacings, &row_control(ROW_TICK, 3000, &[]));
    assert_eq!(verdicts, [session_stall(1, ROW_STALL)]);
}

#[test]
fn every_probe_over_bound_at_one_moment_is_one_all_probes_stall() {
    let stalls = [
        ROW_STALL,
        Gap {
            start: 1100,
            length: 900,
        },
        Gap {
            start: 1200,
            length: 800,
        },
    ];
    let spacings: Vec<Spacing> = (0..3)
        .map(|probe| row_spacing(probe, Some(stalls[probe])))
        .collect();
    let verdicts = judge(&spacings, &row_control(ROW_TICK, 3000, &[]));
    let gaps = stalls.into_iter().enumerate().collect();
    assert_eq!(verdicts, [Verdict::AllProbes { gaps }]);
}

#[test]
fn every_probe_over_bound_at_different_moments_is_a_session_stall_each() {
    let stalls = [
        ROW_STALL,
        Gap {
            start: 2000,
            length: 900,
        },
        Gap {
            start: 3000,
            length: 900,
        },
    ];
    let spacings: Vec<Spacing> = (0..3)
        .map(|probe| row_spacing(probe, Some(stalls[probe])))
        .collect();
    let verdicts = judge(&spacings, &row_control(ROW_TICK, 4000, &[]));
    let expected: Vec<Verdict> = stalls
        .into_iter()
        .enumerate()
        .map(|(probe, gap)| session_stall(probe, gap))
        .collect();
    assert_eq!(verdicts, expected);
}

#[test]
fn the_fail_message_names_every_probe_and_the_control() {
    let spacings: Vec<Spacing> = (0..5)
        .map(|probe| row_spacing(probe, (probe == 0).then_some(ROW_STALL)))
        .collect();
    let control = row_control(ROW_TICK, 3000, &[]);
    let verdicts = judge(&spacings, &control);
    let text = message(&spacings, &control, &verdicts);
    let fields = [
        "ticks",
        "median_ms",
        "p99_ms",
        "max_ms",
        "max_start_ms",
        "bound_ms",
    ];
    for spacing in &spacings {
        let report = spacing.report();
        for field in fields {
            assert!(!report[field].is_null(), "{field} missing: {report}");
        }
        assert!(text.contains(&report.to_string()), "{text}");
    }
    let report = control_report(&control);
    for field in ["median_ms", "max_ms", "max_start_ms"] {
        assert!(!report[field].is_null(), "{field} missing: {report}");
    }
    assert!(text.contains(&report.to_string()), "{text}");
    assert!(text.contains(&format!("{:?}", verdicts[0])), "{text}");
}

#[test]
fn a_session_stall_fails_the_row_with_every_report_and_the_verdict() {
    let spacings: Vec<Spacing> = (0..5)
        .map(|probe| row_spacing(probe, (probe == 0).then_some(ROW_STALL)))
        .collect();
    let control = row_control(ROW_TICK, 3000, &[]);
    let failure = std::panic::catch_unwind(|| assert_judged(&spacings, &control))
        .expect_err("a session stall passed the row");
    let text = failure.downcast_ref::<String>().expect("fail text");
    let verdicts = judge(&spacings, &control);
    assert_eq!(verdicts, [session_stall(0, ROW_STALL)]);
    assert_eq!(*text, message(&spacings, &control, &verdicts));
}

#[test]
fn a_pc_stall_alone_does_not_fail_the_row() {
    let stalled = Gap {
        start: 1100,
        length: 600,
    };
    let spacings = [row_spacing(0, Some(ROW_STALL)), row_spacing(1, None)];
    let control = row_control(ROW_TICK, 3000, &[stalled]);
    assert!(matches!(
        judge(&spacings, &control)[..],
        [Verdict::PcStall { probe: 0, .. }]
    ));
    assert_judged(&spacings, &control);
}

/// Rules every checked reader holds (base rate)
fn assert_readers(seen: &[Seen], checked: &[usize], rate: u64) {
    for reader in seen
        .iter()
        .filter(|reader| checked.contains(&reader.session))
    {
        assert!(reader.broken.is_none(), "{reader:?}");
        assert!(reader.reads >= 2, "{reader:?}");
        if reader.kind != Kind::Slow {
            let window_ms = reader
                .last_ms
                .saturating_sub(reader.subscribed_ms + grace_ms());
            let made = rate * window_ms / 1000 / LINE;
            assert!(
                reader.late_lines * 100 >= made * FLOOR_PERCENT,
                "{} lines of {made} made: {reader:?}",
                reader.late_lines
            );
        }
    }
}

/// Overload rules: no hub loss, the drain cap reached
fn assert_overload(seen: &[Seen], log: &Path) {
    for reader in seen {
        assert!(reader.broken.is_none(), "{reader:?}");
        if reader.kind == Kind::Slow {
            continue;
        }
        let ticks = poll_stamps_through(log, reader.session, reader.last_ms)
            .into_iter()
            .filter(|stamp| (reader.first_ms..=reader.last_ms).contains(stamp))
            .count() as u64;
        let drained = RTT_DRAIN_BYTES_PER_TICK as u64 * ticks / LINE;
        assert!(
            reader.lines * 100 >= drained * FLOOR_PERCENT,
            "{} lines of {drained} drained: {reader:?}",
            reader.lines
        );
    }
}

/// Window every reader was reading in
fn reading_window(seen: &[Seen]) -> (u64, u64) {
    let from = seen
        .iter()
        .map(|reader| reader.subscribed_ms)
        .max()
        .unwrap();
    let to = seen.iter().map(|reader| reader.last_ms).min().unwrap();
    (from, to)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_flooded_sessions_lose_nothing_for_fast_readers() {
    let secs = env_number("OPI_RTT_LOAD_SECS").unwrap_or(DEFAULT_SECS);
    let rate = env_number("OPI_RTT_LOAD_RATE").unwrap_or_else(base_rate);
    let overload = rate > base_rate();
    let log = log_path("five");
    let control = Control::start();
    let hub = start_hub(&["rtt-flood"; 5], rate, &log).await;
    let url = HubAt::of(&hub).unwrap();
    let sessions = open_sessions(&url, 5).await;
    let until = Instant::now() + Duration::from_secs(secs);
    let seen = spawn_readers(&url, &sessions, &[], !overload, until).await;
    let window = reading_window(&seen);
    let control = control.finish(window);
    let spacings: Vec<Spacing> = (0..5)
        .map(|probe| spacing(&log, probe, window, Duration::ZERO))
        .collect();
    if let Ok(path) = std::env::var("OPI_RTT_LOAD_REPORT") {
        let verdicts = judge(&spacings, &control);
        let report = json!({"secs": secs, "rate": rate, "base_rate": base_rate(),
            "overload": overload, "spacing": spacings.iter().map(Spacing::report).collect::<Vec<_>>(),
            "control": control_report(&control),
            "verdicts": verdicts.iter().map(|verdict| format!("{verdict:?}")).collect::<Vec<_>>(),
            "readers": seen.iter().map(Seen::report).collect::<Vec<_>>()});
        std::fs::write(path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    }
    // Reader rules first: a broken reader also shrinks the window
    if overload {
        assert_overload(&seen, &log);
    } else {
        assert_readers(&seen, &[0, 1, 2, 3, 4], rate);
    }
    assert_judged(&spacings, &control);
    // Each poll pays the cost, so a run of drains is spaced by it
    let cost = u64::try_from(RTT_POLL_COST.as_millis()).unwrap();
    for spacing in &spacings {
        assert!(
            spacing.median() >= Some(cost),
            "poll cost not paid: {}",
            spacing.report()
        );
    }
    drop(sessions);
    hub.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_rtt_poll_on_one_session_leaves_the_others_on_time_and_whole() {
    let log = log_path("slow-poll");
    let control = Control::start();
    let hub = start_hub(
        &["rtt-flood-slow-poll", "rtt-flood", "rtt-flood"],
        base_rate(),
        &log,
    )
    .await;
    let url = HubAt::of(&hub).unwrap();
    let sessions = open_sessions(&url, 3).await;
    let seen = spawn_readers(&url, &sessions, &[], true, Instant::now() + ISOLATION).await;
    let window = reading_window(&seen);
    let control = control.finish(window);
    assert_readers(&seen, &[1, 2], base_rate());
    let spacings = [
        spacing(&log, 0, window, SLOW_POLL),
        spacing(&log, 1, window, Duration::ZERO),
        spacing(&log, 2, window, Duration::ZERO),
    ];
    assert_judged(&spacings, &control);
    // Polls of one session are in turn, so a gap holds the whole sleep
    let floor = u64::try_from(SLOW_POLL.as_millis()).unwrap();
    assert!(
        spacings[0].median() >= Some(floor),
        "poll not slow: {}",
        spacings[0].report()
    );
    drop(sessions);
    hub.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hung_session_leaves_the_others_on_time_and_whole() {
    let log = log_path("hung");
    let control = Control::start();
    let hub = start_hub(
        &["status-hang", "rtt-flood", "rtt-flood"],
        base_rate(),
        &log,
    )
    .await;
    let url = HubAt::of(&hub).unwrap();
    let mut sessions = open_sessions(&url, 3).await;
    // Status hangs once the session runs
    let stalled = &mut sessions[0];
    let id = stalled.id.clone();
    stalled
        .holder
        .call("debug.run", json!({"session_id": id}))
        .await
        .unwrap();
    let until = Instant::now() + ISOLATION;
    let seen = spawn_readers(&url, &sessions[1..], &[], true, until).await;
    // First Status after the run starts the hang
    let ran = *stamps(&log, 0, "run").first().expect("the run reached it");
    let hang_start = stamps(&log, 0, "status")
        .into_iter()
        .find(|stamp| *stamp >= ran)
        .expect("the hung probe was polled");
    let hang_end = hang_start + u64::try_from(HUNG_WINDOW.as_millis()).unwrap();
    let window = reading_window(&seen);
    assert!(hang_end <= window.1, "readers stopped inside the hang");
    // No replacement attached inside the checked window
    for stamp in stamps(&log, 0, "attach").into_iter().skip(1) {
        assert!(stamp >= hang_end, "rebuilt inside the hang at {stamp}");
    }
    let hang = (hang_start.max(window.0), hang_end);
    let control = control.finish(hang);
    // Readers of sessions[1..] report index 0 and 1
    assert_readers(&seen, &[0, 1], base_rate());
    let spacings = [1, 2].map(|probe| spacing(&log, probe, hang, Duration::ZERO));
    assert_judged(&spacings, &control);
    drop(sessions);
    hub.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_spinning_reader_leaves_every_session_on_time_and_whole() {
    let log = log_path("spinner");
    let control = Control::start();
    let hub = start_hub(&["rtt-flood"; 3], base_rate(), &log).await;
    let url = HubAt::of(&hub).unwrap();
    let sessions = open_sessions(&url, 3).await;
    let until = Instant::now() + ISOLATION;
    let seen = spawn_readers(&url, &sessions, &[(0, Kind::Spinner)], true, until).await;
    let window = reading_window(&seen);
    let control = control.finish(window);
    let spinner = seen
        .iter()
        .find(|reader| reader.kind == Kind::Spinner)
        .unwrap();
    assert!(spinner.reads > 100, "the spinner did not spin: {spinner:?}");
    assert_readers(&seen, &[0, 1, 2], base_rate());
    let spacings: Vec<Spacing> = (0..3)
        .map(|probe| spacing(&log, probe, window, Duration::ZERO))
        .collect();
    assert_judged(&spacings, &control);
    drop(sessions);
    hub.shutdown().await;
}

// The stall is not copied here (too short leaves no session stall)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_session_stall_is_judged_a_session_stall_on_that_probe() {
    let log = log_path("stall-once");
    let control = Control::start();
    let hub = start_hub(
        &["rtt-flood-stall-once", "rtt-flood", "rtt-flood"],
        base_rate(),
        &log,
    )
    .await;
    let url = HubAt::of(&hub).unwrap();
    let sessions = open_sessions(&url, 3).await;
    let seen = spawn_readers(&url, &sessions, &[], true, Instant::now() + ISOLATION).await;
    let window = reading_window(&seen);
    let control = control.finish(window);
    assert_readers(&seen, &[1, 2], base_rate());
    let spacings: Vec<Spacing> = (0..3)
        .map(|probe| spacing(&log, probe, window, Duration::ZERO))
        .collect();
    let verdicts = judge(&spacings, &control);
    let text = message(&spacings, &control, &verdicts);
    match verdicts.as_slice() {
        [Verdict::SessionStall { probe: 0, .. }] => {}
        [Verdict::PcStall { probe: 0, .. }] => {
            panic!("the control stalled over the injected stall\n{text}")
        }
        _ => panic!("not one session stall on probe 0\n{text}"),
    }
    drop(sessions);
    hub.shutdown().await;
}

// 65 536 B/s against a 32 768 B worker buffer and a stalled poll: the plain flood waits
// for room, so the reader gets every line from 0 to a fixed stop, none lost
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_flood_past_a_stalled_poll_reaches_the_reader_in_order_with_no_loss() {
    const RATE: u64 = 65_536;
    // Five seconds of lines at the rate: the worker stalls its first poll at least 4 s
    // after attach, so the last line is made after the stall began, however fast the drain
    const STOP_LINE: u64 = 5 * RATE / LINE - 1;
    let log = log_path("plain-overflow");
    let hub = start_hub(&["rtt-flood-stall-once"], RATE, &log).await;
    let url = HubAt::of(&hub).unwrap();
    let sessions = open_sessions(&url, 1).await;
    let id = &sessions[0].id;
    let mut rpc = Rpc::connect(&url).await;
    rpc.call("rtt.subscribe", json!({"session_id": id, "channel": 0}))
        .await
        .unwrap();
    let mut reader = Reader::new(Kind::Fast, true);
    let until = Instant::now() + CALL_BOUND;
    while reader.last.is_none_or(|last| last < STOP_LINE) {
        assert!(
            Instant::now() < until,
            "line {STOP_LINE} not read in {CALL_BOUND:?}: {reader:?}"
        );
        let reply = read_rtt(&mut rpc, id, reader.from, FAST_WAIT_MS).await;
        let text = reply["text"].as_str().unwrap();
        let next = reply["next"].as_u64().unwrap();
        let lost = reply["lost"].as_u64().unwrap();
        if let Err(broken) = reader.read(text, next, lost) {
            panic!("{broken}: {reader:?}");
        }
    }
    // Line 0 at offset 0 and no gap: every number up to the stop, in order
    assert_eq!(reader.base, Some(0), "{reader:?}");
    assert_eq!((reader.lost, reader.gaps), (0, 0), "{reader:?}");
    // The worker writes poll lines after it answers: wait for the stall's end line
    let stalled_long = |gap: &Gap| u128::from(gap.length) >= RTT_STALL.as_millis();
    let until = Instant::now() + LATE_LINE_BOUND;
    let stalled = loop {
        let stalled = longest(&gaps(&poll_stamps(&log, 0)));
        if stalled.as_ref().is_some_and(stalled_long) || Instant::now() >= until {
            break stalled;
        }
        tokio::time::sleep(LATE_LINE_POLL).await;
    };
    assert!(
        stalled.as_ref().is_some_and(stalled_long),
        "no poll gap of {RTT_STALL:?}: {stalled:?}"
    );
    drop(sessions);
    hub.shutdown().await;
}

// Blocking pool of 4: a wait parked on it would starve the read
#[test]
fn fifty_waiting_readers_leave_another_sessions_memory_read_on_time() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(POOL)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let log = log_path("waiters");
        let hub = start_hub(&["rtt-flood"; 3], base_rate(), &log).await;
        let url = HubAt::of(&hub).unwrap();
        let mut sessions = open_sessions(&url, 3).await;
        let waited = sessions[0].id.clone();
        let mut waiters = JoinSet::new();
        for _ in 0..WAITERS {
            let mut rpc = Rpc::connect(&url).await;
            rpc.call("rtt.subscribe", json!({"session_id": waited, "channel": 0}))
                .await
                .unwrap();
            let session = waited.clone();
            waiters.spawn(async move {
                let params = json!({"session_id": session, "channel": 0, "from": "latest",
                    "max_bytes": MAX_BYTES, "wait_ms": WAITER_WAIT_MS});
                rpc.call("rtt.read", params).await
            });
        }
        // Reads in flight before the memory read
        tokio::time::sleep(Duration::from_millis(300)).await;
        let other = &mut sessions[1];
        let params = json!({"session_id": other.id, "address": 0x2000_0000_u64, "length": 4});
        let started = Instant::now();
        other
            .holder
            .call("debug.read_memory", params)
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed <= NORMAL,
            "memory read took {elapsed:?} beside {WAITERS} waiters"
        );
        for answer in waiters.join_all().await {
            answer.unwrap();
        }
        drop(sessions);
        hub.shutdown().await;
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_scripted_probe_runs_its_own_scenario_a_rebuild_included() {
    let log = log_path("per-probe");
    let hub = start_hub(&["rtt-flood", "facts-change-on-restart"], base_rate(), &log).await;
    let url = HubAt::of(&hub).unwrap();
    let mut sessions = open_sessions(&url, 2).await;
    let list = sessions[0]
        .holder
        .call("probe.list", Value::Null)
        .await
        .unwrap();
    let mut serials: Vec<String> = list["probes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|probe| {
            format!(
                "{} {}",
                probe["selector"].as_str().unwrap(),
                probe["serial"].as_str().unwrap()
            )
        })
        .collect();
    serials.sort();
    assert_eq!(
        serials,
        ["scripted-probe-0 SCRIPTED-0", "scripted-probe-1 SCRIPTED-1"],
        "{list}"
    );
    // Entry 0 has RTT (the default scenario has none)
    let id = sessions[0].id.clone();
    sessions[0]
        .holder
        .call("rtt.subscribe", json!({"session_id": id, "channel": 0}))
        .await
        .unwrap();
    // Entry 1 rebuilt runs entry 1 again (facts change, so detached)
    let other = &mut sessions[1];
    let id = other.id.clone();
    let read = json!({"session_id": id, "address": 0x2000_0000_u64, "length": 4});
    let _ = other.holder.call("debug.read_memory", read).await;
    let started = Instant::now();
    loop {
        let status = other
            .holder
            .call("session.status", json!({"session_id": id}))
            .await
            .unwrap();
        if status["run_state"] == "detached" {
            break;
        }
        assert!(
            started.elapsed() < CALL_BOUND,
            "the rebuild kept entry 1's facts: {status}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Each probe wrote its own stamped log, the plain path none
    assert!(!log.exists(), "one log for every worker");
    for probe in 0..2 {
        let text = std::fs::read_to_string(format!("{}.{probe}", log.display())).unwrap();
        assert!(text.lines().count() > 0);
        for line in text.lines() {
            let stamped = line
                .rsplit_once(" @")
                .is_some_and(|(_, stamp)| stamp.parse::<u64>().is_ok());
            assert!(stamped, "probe {probe}: {line}");
        }
    }
    let attaches = stamps(&log, 1, "attach").len();
    assert_eq!(attaches, 2, "a replacement attached");
    drop(sessions);
    hub.shutdown().await;
}
