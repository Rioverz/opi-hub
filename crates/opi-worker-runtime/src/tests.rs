use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use opi_protocol::{FlashOutcome, IpcLineError, MAX_IPC_LINE_BYTES};

#[test]
fn worker_runtime_timing_line_splits_probe_time_from_overhead() {
    let elapsed = Duration::from_micros(1500);
    assert_eq!(
        timing_line(
            7,
            3,
            "probe-rs",
            elapsed,
            Some(Duration::from_micros(1200)),
            Some(3),
            None,
            None
        ),
        "TIMING worker at_unix_ms=7 request_id=3 engine=probe-rs elapsed_us=1500 probe_us=1200 overhead_us=300 \
         probe_scopes=3"
    );
    assert_eq!(
        timing_line(7, 3, "probe-rs", elapsed, None, None, None, None),
        "TIMING worker at_unix_ms=7 request_id=3 engine=probe-rs elapsed_us=1500 probe_us=unmeasured overhead_us=unmeasured \
         probe_scopes=unmeasured"
    );
    // Probe time over elapsed gives overhead 0 (never negative)
    assert_eq!(
        timing_line(
            7,
            3,
            "scripted",
            elapsed,
            Some(Duration::from_millis(2)),
            Some(0),
            None,
            None
        ),
        "TIMING worker at_unix_ms=7 request_id=3 engine=scripted elapsed_us=1500 probe_us=2000 overhead_us=0 \
         probe_scopes=0"
    );
    // Command that opened probe adds open time
    let open = OpenTime {
        total: Duration::from_micros(1100),
    };
    assert_eq!(
        timing_line(
            7,
            3,
            "probe-rs",
            elapsed,
            Some(Duration::from_micros(1200)),
            Some(1),
            Some(open),
            None
        ),
        "TIMING worker at_unix_ms=7 request_id=3 engine=probe-rs elapsed_us=1500 probe_us=1200 overhead_us=300 \
         probe_scopes=1 open_us=1100"
    );
}

#[test]
fn a_timing_line_ends_with_the_probe_warning_tail() {
    let tail = " probe_warns=13 warn_sites=probe_rs::probe::stlink@1862x13";
    assert_eq!(
        timing_line(
            7,
            3,
            "probe-rs",
            Duration::from_micros(1500),
            Some(Duration::from_micros(1200)),
            Some(2),
            None,
            Some(tail)
        ),
        "TIMING worker at_unix_ms=7 request_id=3 engine=probe-rs elapsed_us=1500 probe_us=1200 overhead_us=300 \
         probe_scopes=2 probe_warns=13 warn_sites=probe_rs::probe::stlink@1862x13"
    );
}

#[test]
fn the_warning_tail_comes_after_the_open_time() {
    let open = OpenTime {
        total: Duration::from_micros(1100),
    };
    assert_eq!(
        timing_line(
            7,
            3,
            "probe-rs",
            Duration::from_micros(1500),
            Some(Duration::from_micros(1200)),
            Some(2),
            Some(open),
            Some(" probe_warns=2 warn_sites=probe_rs::probe::stlink@1862x2")
        ),
        "TIMING worker at_unix_ms=7 request_id=3 engine=probe-rs elapsed_us=1500 probe_us=1200 overhead_us=300 \
         probe_scopes=2 open_us=1100 probe_warns=2 warn_sites=probe_rs::probe::stlink@1862x2"
    );
}

const WARN_TAIL: &str = " probe_warns=1 warn_sites=probe_rs::probe::stlink@1862x1";
const WARN_CHILD: &str = "OPI_WORKER_RUNTIME_WARN_CHILD";
const WARN_TEST: &str = "tests::the_loop_ends_each_timing_line_with_the_adapters_warning_tail";

// Adapter that raised one probe library warning per command
struct Warned;

impl WorkerAdapter for Warned {
    fn engine(&self) -> (&'static str, &'static str) {
        ("test", "0")
    }

    fn execute(&mut self, _command: WorkerCommand) -> WorkerReply {
        WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None,
        }
    }

    fn take_warn_tail(&mut self) -> Option<String> {
        Some(WARN_TAIL.to_owned())
    }
}

// Run in a child: timing comes from env, lines go to real stderr
// Child serves probed status and unprobed shutdown, parent reads both
#[test]
fn the_loop_ends_each_timing_line_with_the_adapters_warning_tail() {
    if std::env::var_os(WARN_CHILD).is_some() {
        let line = |request_id: u64, body: WorkerCommand| {
            serde_json::to_string(&CommandEnvelope {
                version: WORKER_IPC_VERSION,
                generation: 1,
                request_id,
                body,
            })
            .unwrap()
        };
        let lines = [
            line(1, WorkerCommand::Status),
            line(2, WorkerCommand::Shutdown),
        ];
        served_by(&mut Warned, &lines).0.unwrap();
        return;
    }
    let child = opi_spawn::rerun_test(
        WARN_TEST,
        &[
            (WARN_CHILD, std::ffi::OsStr::new("1")),
            (opi_protocol::TIMING_ENV, std::ffi::OsStr::new("1")),
        ],
    )
    .unwrap();
    let child = opi_spawn::wait_rerun(child, opi_spawn::RERUN_BOUND)
        .expect("the warning-tail child did not finish");
    let stderr = String::from_utf8_lossy(&child.stderr);
    assert!(child.status.success(), "{stderr}");
    let timing: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("TIMING worker "))
        .collect();
    assert_eq!(timing.len(), 2, "{stderr}");
    // Trait default scopes: probed status unmeasured, unprobed shutdown 0
    assert!(
        timing[0].contains(" probe_scopes=unmeasured "),
        "{}",
        timing[0]
    );
    assert!(timing[1].contains(" probe_scopes=0 "), "{}", timing[1]);
    for line in timing {
        assert!(line.ends_with(WARN_TAIL), "{line}");
    }
}

// Step Log (shared with reply writer, so Send for stdout link)
type Steps = Arc<Mutex<Vec<&'static str>>>;

// Held target that logs its drop
struct Held(Steps);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.lock().unwrap().push("drop");
    }
}

struct Releasing {
    steps: Steps,
    held: Option<Held>,
}

impl WorkerAdapter for Releasing {
    fn engine(&self) -> (&'static str, &'static str) {
        ("test", "0")
    }

    fn execute(&mut self, command: WorkerCommand) -> WorkerReply {
        panic!("only Shutdown is sent: {command:?}")
    }

    fn release(&mut self) {
        self.steps.lock().unwrap().push("release");
        self.held = None;
    }
}

// Reply writer (logs each complete line)
struct Replies(Steps);

impl Write for Replies {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.contains(&b'\n') {
            self.0.lock().unwrap().push("reply");
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn shutdown_releases_the_target_before_it_replies() {
    let steps = Steps::default();
    let mut adapter = Releasing {
        steps: Arc::clone(&steps),
        held: Some(Held(Arc::clone(&steps))),
    };
    let shutdown = serde_json::to_string(&CommandEnvelope {
        version: WORKER_IPC_VERSION,
        generation: 1,
        request_id: 1,
        body: WorkerCommand::Shutdown,
    })
    .unwrap();
    let in_flight = Arc::new(InFlight::default());
    let link = Arc::new(Link::new(Replies(Arc::clone(&steps))));
    let control = Arc::new(Control::default());
    let (commands, reader) = read_commands(
        io::Cursor::new(format!("{shutdown}\n").into_bytes()),
        Arc::clone(&in_flight),
        Arc::clone(&link),
        Arc::clone(&control),
        |code| panic!("a shutdown never exits the process: {code}"),
    );
    serve(&mut adapter, &commands, &in_flight, &link, &control).unwrap();
    joined(reader, "the stdin reader");
    assert_eq!(*steps.lock().unwrap(), ["release", "drop", "reply"]);
}

// Test wait bound (only reached on failure)
const BOUND: Duration = Duration::from_secs(10);

// Join thread (fail test if not ended within BOUND)
fn joined<T: Send + 'static>(handle: JoinHandle<T>, what: &str) -> T {
    let (done, finished) = mpsc::channel();
    thread::spawn(move || {
        let _ = done.send(handle.join());
    });
    finished
        .recv_timeout(BOUND)
        .unwrap_or_else(|_| panic!("{what} did not end within BOUND"))
        .unwrap()
}

// opi-hub side of stdin (test lines, end of input once sender drops)
struct HubPipe {
    lines: mpsc::Receiver<Vec<u8>>,
    pending: io::Cursor<Vec<u8>>,
}

impl Read for HubPipe {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let read = self.pending.read(buffer)?;
            if read > 0 {
                return Ok(read);
            }
            match self.lines.recv() {
                Ok(line) => self.pending = io::Cursor::new(line),
                Err(_) => return Ok(0),
            }
        }
    }
}

// Adapter that blocks each command until test releases it
struct Blocking {
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

impl WorkerAdapter for Blocking {
    fn engine(&self) -> (&'static str, &'static str) {
        ("test", "0")
    }

    fn execute(&mut self, _: WorkerCommand) -> WorkerReply {
        let _ = self.entered.send(());
        let _ = self.release.recv();
        WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None,
        }
    }
}

struct Worker {
    lines: mpsc::Sender<Vec<u8>>,
    entered: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
    exits: mpsc::Receiver<(i32, Instant)>,
    served: JoinHandle<Result<(), String>>,
    reader: JoinHandle<()>,
}

// Worker serving on own thread (exit only recorded)
fn worker() -> Worker {
    let (lines, input) = mpsc::channel();
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let (exit, exits) = mpsc::channel();
    let in_flight = Arc::new(stepped_in_flight());
    let pipe = HubPipe {
        lines: input,
        pending: io::Cursor::new(Vec::new()),
    };
    let link = Arc::new(Link::new(io::sink()));
    let control = Arc::new(Control::default());
    let (commands, reader) = read_commands(
        pipe,
        Arc::clone(&in_flight),
        Arc::clone(&link),
        Arc::clone(&control),
        move |code| {
            let _ = exit.send((code, Instant::now()));
        },
    );
    let served = thread::spawn(move || {
        let mut adapter = Blocking {
            entered: entered_tx,
            release: release_rx,
        };
        serve(&mut adapter, &commands, &in_flight, &link, &control)
            .map_err(|error| error.to_string())
    });
    Worker {
        lines,
        entered,
        release,
        exits,
        served,
        reader,
    }
}

fn line(body: WorkerCommand) -> Vec<u8> {
    let envelope = CommandEnvelope {
        version: WORKER_IPC_VERSION,
        generation: 1,
        request_id: 1,
        body,
    };
    format!("{}\n", serde_json::to_string(&envelope).unwrap()).into_bytes()
}

#[test]
fn a_command_past_its_deadline_ends_the_worker_once_the_hub_is_gone() {
    let worker = worker();
    let sent = Instant::now();
    worker.lines.send(line(WorkerCommand::Step)).unwrap();
    worker.entered.recv_timeout(BOUND).unwrap();
    drop(worker.lines);
    // At command deadline plus the release bound it waits for the command
    // (the release bound is the memory value, 16 s at FROZEN)
    let deadlines = CommandDeadlines::FROZEN;
    let exit = deadlines.core + deadlines.release_bound();
    assert_eq!(deadlines.release_bound(), deadlines.memory);
    let (code, at) = worker
        .exits
        .recv_timeout(exit + EXIT_MARGIN)
        .expect("the worker outlived opi-hub past its command's deadline");
    // Clean exit (opi-hub that would read the code is gone)
    assert_eq!(code, 0);
    let after = at.duration_since(sent);
    assert!(after >= exit, "{after:?}");
    assert!(after < exit + EXIT_MARGIN, "{after:?}");
    // Command still runs at exit (let it end)
    worker.release.send(()).unwrap();
    joined(worker.served, "the serve thread").unwrap();
    joined(worker.reader, "the stdin reader");
}

#[test]
fn an_idle_worker_returns_when_the_hub_is_gone() {
    let worker = worker();
    drop(worker.lines);
    joined(worker.served, "the serve thread").unwrap();
    joined(worker.reader, "the stdin reader");
    assert!(
        worker.exits.try_recv().is_err(),
        "an idle worker exited the process"
    );
}

// Finished command past its deadline leaves worker idle (no exit)
#[test]
fn a_worker_idle_after_a_command_returns_when_the_hub_is_gone() {
    let worker = worker();
    worker.lines.send(line(WorkerCommand::Step)).unwrap();
    worker.entered.recv_timeout(BOUND).unwrap();
    worker.release.send(()).unwrap();
    thread::sleep(CommandDeadlines::FROZEN.core * 2);
    drop(worker.lines);
    joined(worker.served, "the serve thread").unwrap();
    joined(worker.reader, "the stdin reader");
    assert!(
        worker.exits.try_recv().is_err(),
        "an idle worker exited the process"
    );
}

// Flash ends before its idle deadline (worker returns, no exit)
#[test]
fn a_command_that_finishes_after_the_hub_is_gone_returns_without_the_exit() {
    let worker = worker();
    worker
        .lines
        .send(line(WorkerCommand::FlashErase {
            erase_all: false,
            region: opi_protocol::FlashRegion::Option,
            authorize_destructive: true,
            range: None,
        }))
        .unwrap();
    worker.entered.recv_timeout(BOUND).unwrap();
    drop(worker.lines);
    worker.release.send(()).unwrap();
    joined(worker.served, "the serve thread").unwrap();
    joined(worker.reader, "the stdin reader");
    assert!(
        worker.exits.try_recv().is_err(),
        "a finished command exited the process"
    );
}

// Adapter that acks and records each command (what reached it)
#[derive(Default)]
struct Seen(Vec<String>);

impl WorkerAdapter for Seen {
    fn engine(&self) -> (&'static str, &'static str) {
        ("test", "0")
    }

    fn execute(&mut self, command: WorkerCommand) -> WorkerReply {
        self.0.push(format!("{command:?}"));
        WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None,
        }
    }
}

// No probe time by default (TIMING line probe_us=unmeasured)
#[test]
fn an_adapter_that_does_not_measure_probe_time_reports_none() {
    let mut adapter = Seen::default();
    assert_eq!(adapter.take_probe_time(), None);
    adapter.execute(WorkerCommand::Shutdown);
    assert_eq!(adapter.take_probe_time(), None);
}

// No probe scope count by default (TIMING probe_scopes=unmeasured)
#[test]
fn an_adapter_that_does_not_count_probe_scopes_reports_none() {
    let mut adapter = Seen::default();
    assert_eq!(adapter.take_probe_scopes(), None);
    adapter.execute(WorkerCommand::Shutdown);
    assert_eq!(adapter.take_probe_scopes(), None);
}

// One progress report per command (shows whose reports reach link)
struct Reporting;

impl WorkerAdapter for Reporting {
    fn engine(&self) -> (&'static str, &'static str) {
        ("test", "0")
    }

    fn execute(&mut self, command: WorkerCommand) -> WorkerReply {
        if command.is_flash() {
            WorkerReply::FlashResult {
                bytes_written: 2,
                outcome: opi_protocol::FlashOutcome::Programmed,
                restarted: false,
                rtt_control_block: None,
                lowest_address: None,
                warnings: Vec::new(),
                reset_halted: false,
                verify_effect: None,
            }
        } else {
            WorkerReply::Ack {
                stop_reason: None,
                watchpoints: Vec::new(),
                semihosting: None,
            }
        }
    }

    fn execute_running(&mut self, command: WorkerCommand, running: &Running<'_>) -> WorkerReply {
        running.progress(opi_protocol::FlashStage::Erase, 1, 2);
        self.execute(command)
    }
}

// Only flash progress written (before reply, flash generation and id)
#[test]
fn only_a_flash_writes_its_progress_and_before_its_reply() {
    let at = |request_id: u64, body: WorkerCommand| {
        serde_json::to_string(&CommandEnvelope {
            version: WORKER_IPC_VERSION,
            generation: 7,
            request_id,
            body,
        })
        .unwrap()
    };
    let lines = [
        at(
            21,
            WorkerCommand::FlashErase {
                erase_all: false,
                region: opi_protocol::FlashRegion::Main,
                authorize_destructive: true,
                range: None,
            },
        ),
        at(22, WorkerCommand::Status),
    ];
    let input: String = lines
        .iter()
        .flat_map(|line| [line.as_str(), "\n"])
        .collect();
    let in_flight = Arc::new(stepped_in_flight());
    let output = Captured::default();
    let link = Arc::new(Link::new(output.clone()));
    let control = Arc::new(Control::default());
    let (commands, reader) = read_commands(
        io::Cursor::new(input.into_bytes()),
        Arc::clone(&in_flight),
        Arc::clone(&link),
        Arc::clone(&control),
        |code| panic!("end of input never exits the process: {code}"),
    );
    serve(&mut Reporting, &commands, &in_flight, &link, &control).unwrap();
    joined(reader, "the stdin reader");
    let replies: Vec<(u64, u64, WorkerReply)> = output
        .text()
        .lines()
        .map(|line| {
            let reply: ReplyEnvelope = serde_json::from_str(line).unwrap();
            assert_eq!(reply.version, WORKER_IPC_VERSION, "{line}");
            (reply.generation, reply.request_id, reply.body)
        })
        .collect();
    assert_eq!(
        replies,
        [
            (
                7,
                21,
                WorkerReply::FlashProgress {
                    stage: opi_protocol::FlashStage::Erase,
                    bytes_done: 1,
                    total_bytes: 2,
                }
            ),
            (
                7,
                21,
                WorkerReply::FlashResult {
                    bytes_written: 2,
                    outcome: opi_protocol::FlashOutcome::Programmed,
                    restarted: false,
                    rtt_control_block: None,
                    lowest_address: None,
                    warnings: Vec::new(),
                    reset_halted: false,
                    verify_effect: None,
                }
            ),
            (
                7,
                22,
                WorkerReply::Ack {
                    stop_reason: None,
                    watchpoints: Vec::new(),
                    semihosting: None
                }
            ),
        ]
    );
}

// Worker stdout as test reads it back
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Step from a helper attach reply (flash idle 6 s)
const HELPER_STEP_MS: u32 = 4000;

// In-flight record that has kept an attach reply naming HELPER_STEP_MS
fn stepped_in_flight() -> InFlight {
    let in_flight = InFlight::default();
    let attached: WorkerReply = serde_json::from_value(serde_json::json!({
        "reply": "attached",
        "target": "STM32F072RB",
        "transport": "swd",
        "cortex_m": true,
        "flash_step_ms": HELPER_STEP_MS,
    }))
    .unwrap();
    in_flight.record(&attached);
    in_flight
}

// Feed lines to serve (return result, replies, adapter commands)
fn served(lines: &[String]) -> (Result<(), String>, Vec<ReplyEnvelope>, Vec<String>) {
    let mut adapter = Seen::default();
    let (result, replies) = served_by(&mut adapter, lines);
    (result, replies, adapter.0)
}

// Feed lines to serve with this adapter, return result and replies
fn served_by(
    adapter: &mut impl WorkerAdapter,
    lines: &[String],
) -> (Result<(), String>, Vec<ReplyEnvelope>) {
    served_with(adapter, lines, &Arc::new(stepped_in_flight()))
}

// Feed lines to serve on this in-flight record
fn served_with(
    adapter: &mut impl WorkerAdapter,
    lines: &[String],
    in_flight: &Arc<InFlight>,
) -> (Result<(), String>, Vec<ReplyEnvelope>) {
    let input: String = lines
        .iter()
        .flat_map(|line| [line.as_str(), "\n"])
        .collect();
    let output = Captured::default();
    let link = Arc::new(Link::new(output.clone()));
    let control = Arc::new(Control::default());
    let (commands, reader) = read_commands(
        io::Cursor::new(input.into_bytes()),
        Arc::clone(in_flight),
        Arc::clone(&link),
        Arc::clone(&control),
        |code| panic!("end of input never exits the process: {code}"),
    );
    let result = serve(adapter, &commands, in_flight, &link, &control).map_err(|e| e.to_string());
    joined(reader, "the stdin reader");
    let replies = output
        .text()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (result, replies)
}

// Other IPC version gets one error at ours with its ids (any body)
#[test]
fn a_command_at_another_ipc_version_is_answered_and_the_worker_keeps_serving() {
    let at = |version: u16, generation: u64, request_id: u64, body: serde_json::Value| {
        serde_json::json!({"version": version, "generation": generation, "request_id": request_id,
            "body": body})
        .to_string()
    };
    let lines = [
        at(1, 4, 11, serde_json::json!({"command": "status"})),
        at(
            WORKER_IPC_VERSION + 1,
            5,
            12,
            serde_json::json!({"command": "no_such_command"}),
        ),
        at(
            WORKER_IPC_VERSION,
            6,
            13,
            serde_json::json!({"command": "status"}),
        ),
    ];
    let (result, replies, seen) = served(&lines);
    result.unwrap();
    assert_eq!(replies.len(), 3, "{replies:?}");
    for (reply, (generation, request_id, theirs)) in replies
        .iter()
        .zip([(4, 11, 1), (5, 12, WORKER_IPC_VERSION + 1)])
    {
        assert_eq!(reply.version, WORKER_IPC_VERSION);
        assert_eq!(
            (reply.generation, reply.request_id),
            (generation, request_id)
        );
        assert_eq!(
            reply.body,
            WorkerReply::Error {
                code: WorkerErrorCode::UnsupportedOperation,
                message: format!(
                    "worker IPC version {WORKER_IPC_VERSION}; the command was version {theirs}"
                ),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            }
        );
    }
    assert_eq!((replies[2].generation, replies[2].request_id), (6, 13));
    assert_eq!(
        replies[2].body,
        WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None
        }
    );
    assert_eq!(
        seen,
        ["Status"],
        "only the current-version command reached the adapter"
    );
}

// Line with no envelope or ids ends worker (nothing to echo)
#[test]
fn a_line_without_an_envelope_header_still_ends_the_worker() {
    for line in [
        "not json".to_owned(),
        serde_json::json!({"version": 1, "body": {"command": "status"}}).to_string(),
    ] {
        let (result, replies, seen) = served(std::slice::from_ref(&line));
        assert!(result.is_err(), "{line}");
        assert!(replies.is_empty() && seen.is_empty(), "{line}");
    }
}

// Worker stdout to test, one line at a time
//   slow: 1 byte per write and yield (unlocked writers interleave)
struct Lines {
    pending: Vec<u8>,
    sent: mpsc::Sender<String>,
    slow: bool,
}

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let taken = if self.slow {
            bytes.len().min(1)
        } else {
            bytes.len()
        };
        for &byte in &bytes[..taken] {
            if byte == b'\n' {
                let line = String::from_utf8(std::mem::take(&mut self.pending)).unwrap();
                let _ = self.sent.send(line);
            } else {
                self.pending.push(byte);
            }
        }
        if self.slow {
            thread::yield_now();
        }
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Flash behaviour in Flashing once started
enum Plan {
    // Wait for test, check safe point, past it wait again before result
    Gated,
    // Fail before safe point (never reach it)
    FailsEarly,
    // Send this many progress lines, then pass safe point
    Reports(u64),
}

// Flash adapter driven by test (other commands acked)
struct Flashing {
    plan: Plan,
    started: mpsc::Sender<&'static str>,
    go: mpsc::Receiver<()>,
}

impl WorkerAdapter for Flashing {
    fn engine(&self) -> (&'static str, &'static str) {
        ("test", "0")
    }

    fn execute(&mut self, _: WorkerCommand) -> WorkerReply {
        WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None,
        }
    }

    fn execute_running(&mut self, command: WorkerCommand, running: &Running<'_>) -> WorkerReply {
        if !command.is_flash() {
            return self.execute(command);
        }
        let result = WorkerReply::FlashResult {
            bytes_written: 4,
            outcome: FlashOutcome::Programmed,
            restarted: false,
            rtt_control_block: None,
            lowest_address: None,
            warnings: Vec::new(),
            reset_halted: false,
            verify_effect: None,
        };
        match self.plan {
            Plan::Gated => {
                let _ = self.started.send("before");
                let _ = self.go.recv_timeout(BOUND);
                if let Some(stopped) = running.safe_point() {
                    return stopped;
                }
                let _ = self.started.send("past");
                let _ = self.go.recv_timeout(BOUND);
                result
            }
            Plan::FailsEarly => {
                let _ = self.started.send("before");
                let _ = self.go.recv_timeout(BOUND);
                WorkerReply::Error {
                    code: WorkerErrorCode::InvalidImageEncoding,
                    message: "bad image".into(),
                    target_state_uncertain: TargetStateKnowledge::Known,
                    flash_unchanged: false,
                    verify_effect: None,
                }
            }
            Plan::Reports(count) => {
                for done in 0..count {
                    running.progress(FlashStage::Program, done, count);
                }
                if let Some(stopped) = running.safe_point() {
                    return stopped;
                }
                result
            }
        }
    }
}

struct Flash {
    lines: mpsc::Sender<Vec<u8>>,
    out: mpsc::Receiver<String>,
    started: mpsc::Receiver<&'static str>,
    go: mpsc::Sender<()>,
    served: JoinHandle<Result<(), String>>,
    reader: JoinHandle<()>,
}

impl Flash {
    fn send(&self, request_id: u64, body: WorkerCommand) {
        self.send_at(WORKER_IPC_VERSION, request_id, body);
    }

    fn send_at(&self, version: u16, request_id: u64, body: WorkerCommand) {
        let envelope = CommandEnvelope {
            version,
            generation: 1,
            request_id,
            body,
        };
        let line = format!("{}\n", serde_json::to_string(&envelope).unwrap());
        self.lines.send(line.into_bytes()).unwrap();
    }

    fn reply(&self) -> ReplyEnvelope {
        let line = self.out.recv_timeout(BOUND).expect("a reply within BOUND");
        serde_json::from_str(&line).unwrap_or_else(|error| panic!("{error}: {line}"))
    }

    fn step(&self) -> &'static str {
        self.started
            .recv_timeout(BOUND)
            .expect("the flash moved within BOUND")
    }

    fn end(self) {
        drop(self.lines);
        joined(self.served, "the serve thread").unwrap();
        joined(self.reader, "the stdin reader");
    }
}

// Worker serving Flashing on own thread
fn flashing(plan: Plan, slow: bool) -> Flash {
    let (lines, input) = mpsc::channel();
    let (out_tx, out) = mpsc::channel();
    let (started_tx, started) = mpsc::channel();
    let (go, go_rx) = mpsc::channel();
    let in_flight = Arc::new(stepped_in_flight());
    let link = Arc::new(Link::new(Lines {
        pending: Vec::new(),
        sent: out_tx,
        slow,
    }));
    let control = Arc::new(Control::default());
    let pipe = HubPipe {
        lines: input,
        pending: io::Cursor::new(Vec::new()),
    };
    let (commands, reader) = read_commands(
        pipe,
        Arc::clone(&in_flight),
        Arc::clone(&link),
        Arc::clone(&control),
        |code| panic!("opi-hub stays in these tests: {code}"),
    );
    let served = thread::spawn(move || {
        let mut adapter = Flashing {
            plan,
            started: started_tx,
            go: go_rx,
        };
        serve(&mut adapter, &commands, &in_flight, &link, &control)
            .map_err(|error| error.to_string())
    });
    Flash {
        lines,
        out,
        started,
        go,
        served,
        reader,
    }
}

const FLASH_ID: u64 = 7;

fn erase() -> WorkerCommand {
    WorkerCommand::FlashErase {
        erase_all: false,
        region: opi_protocol::FlashRegion::Main,
        authorize_destructive: true,
        range: None,
    }
}

fn cancel(target_request_id: u64) -> WorkerCommand {
    WorkerCommand::Cancel { target_request_id }
}

fn ack(target_request_id: u64, will_stop: bool) -> WorkerReply {
    WorkerReply::CancelAck {
        target_request_id,
        will_stop,
    }
}

// Cancel before safe point gets will_stop true at once (repeat same)
#[test]
fn a_cancel_before_the_safe_point_is_answered_at_once_and_stops_the_flash() {
    let flash = flashing(Plan::Gated, false);
    flash.send(FLASH_ID, erase());
    assert_eq!(flash.step(), "before");
    flash.send(8, cancel(FLASH_ID));
    let answer = flash.reply();
    assert_eq!((answer.request_id, answer.body), (8, ack(FLASH_ID, true)));
    flash.send(9, cancel(FLASH_ID));
    assert_eq!(flash.reply().body, ack(FLASH_ID, true));
    flash.go.send(()).unwrap();
    let last = flash.reply();
    assert_eq!(
        (last.request_id, last.body),
        (
            FLASH_ID,
            WorkerReply::Cancelled {
                target_request_id: FLASH_ID,
                completed_bytes: 0
            }
        )
    );
    flash.end();
}

// Cancel past safe point gets will_stop false (flash returns result)
#[test]
fn a_cancel_past_the_safe_point_lets_the_flash_finish() {
    let flash = flashing(Plan::Gated, false);
    flash.send(FLASH_ID, erase());
    assert_eq!(flash.step(), "before");
    flash.go.send(()).unwrap();
    assert_eq!(flash.step(), "past");
    flash.send(8, cancel(FLASH_ID));
    assert_eq!(flash.reply().body, ack(FLASH_ID, false));
    flash.go.send(()).unwrap();
    let last = flash.reply();
    assert_eq!(last.request_id, FLASH_ID);
    assert!(
        matches!(last.body, WorkerReply::FlashResult { .. }),
        "{last:?}"
    );
    flash.end();
}

// Cancel for idle, repeated, non-flash or other id gets will_stop false
#[test]
fn a_cancel_for_anything_but_a_running_flash_changes_nothing() {
    let flash = flashing(Plan::Gated, false);
    for request_id in [8, 9] {
        flash.send(request_id, cancel(42));
        assert_eq!(flash.reply().body, ack(42, false));
    }
    flash.send(10, WorkerCommand::Status);
    assert_eq!(
        flash.reply().body,
        WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None
        }
    );
    flash.send(11, cancel(10));
    assert_eq!(flash.reply().body, ack(10, false));
    flash.send(FLASH_ID, erase());
    assert_eq!(flash.step(), "before");
    flash.send(12, cancel(42));
    assert_eq!(flash.reply().body, ack(42, false));
    flash.go.send(()).unwrap();
    assert_eq!(flash.step(), "past");
    flash.go.send(()).unwrap();
    let last = flash.reply();
    assert_eq!(last.request_id, FLASH_ID);
    assert!(
        matches!(last.body, WorkerReply::FlashResult { .. }),
        "{last:?}"
    );
    flash.end();
}

// will_stop true always ends in cancelled (even if flash fails early)
#[test]
fn will_stop_true_is_always_followed_by_cancelled() {
    let flash = flashing(Plan::FailsEarly, false);
    flash.send(FLASH_ID, erase());
    assert_eq!(flash.step(), "before");
    flash.send(8, cancel(FLASH_ID));
    assert_eq!(flash.reply().body, ack(FLASH_ID, true));
    flash.go.send(()).unwrap();
    assert_eq!(
        flash.reply().body,
        WorkerReply::Cancelled {
            target_request_id: FLASH_ID,
            completed_bytes: 0
        }
    );
    flash.end();
}

// Progress, cancel acks and reply never interleave (1-byte writes)
#[test]
fn progress_cancel_answers_and_replies_never_interleave() {
    const REPORTS: u64 = 200;
    const CANCELS: u64 = 50;
    let flash = flashing(Plan::Reports(REPORTS), true);
    flash.send(FLASH_ID, erase());
    for request_id in 0..CANCELS {
        flash.send(100 + request_id, cancel(42));
    }
    let (mut progress, mut acks, mut finals) = (0, 0, 0);
    while finals == 0 || acks < CANCELS {
        match flash.reply().body {
            WorkerReply::FlashProgress { .. } => progress += 1,
            WorkerReply::CancelAck { .. } => acks += 1,
            _ => finals += 1,
        }
    }
    assert_eq!((progress, acks, finals), (REPORTS, CANCELS, 1));
    flash.end();
}

// Other-version cancel skips stdin thread (serve refuses by version)
#[test]
fn a_cancel_at_another_version_gets_the_version_refusal() {
    let flash = flashing(Plan::Gated, false);
    flash.send_at(WORKER_IPC_VERSION + 1, 8, cancel(42));
    let refusal = flash.reply();
    assert_eq!(refusal.request_id, 8);
    assert!(
        matches!(
            refusal.body,
            WorkerReply::Error {
                code: WorkerErrorCode::UnsupportedOperation,
                ..
            }
        ),
        "{refusal:?}"
    );
    flash.end();
}

// Adapter on default execute_running (status blocks, execute recorded)
struct Plain {
    executed: Arc<Mutex<Vec<String>>>,
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

impl WorkerAdapter for Plain {
    fn engine(&self) -> (&'static str, &'static str) {
        ("test", "0")
    }

    fn execute(&mut self, command: WorkerCommand) -> WorkerReply {
        self.executed.lock().unwrap().push(format!("{command:?}"));
        if matches!(command, WorkerCommand::Status) {
            let _ = self.entered.send(());
            let _ = self.release.recv_timeout(BOUND);
        }
        WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None,
        }
    }
}

// Default execute_running stops queued cancelled flash before execute
#[test]
fn the_default_adapter_stops_a_cancelled_flash_before_it_runs() {
    let (hub, input) = mpsc::channel();
    let (out_tx, out) = mpsc::channel();
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let executed = Arc::new(Mutex::new(Vec::new()));
    let in_flight = Arc::new(stepped_in_flight());
    let link = Arc::new(Link::new(Lines {
        pending: Vec::new(),
        sent: out_tx,
        slow: false,
    }));
    let control = Arc::new(Control::default());
    let pipe = HubPipe {
        lines: input,
        pending: io::Cursor::new(Vec::new()),
    };
    let (commands, reader) = read_commands(
        pipe,
        Arc::clone(&in_flight),
        Arc::clone(&link),
        Arc::clone(&control),
        |code| panic!("opi-hub stays in this test: {code}"),
    );
    let seen = Arc::clone(&executed);
    let served = thread::spawn(move || {
        let mut adapter = Plain {
            executed: seen,
            entered: entered_tx,
            release: release_rx,
        };
        serve(&mut adapter, &commands, &in_flight, &link, &control)
            .map_err(|error| error.to_string())
    });
    let send = |request_id, body| {
        let envelope = CommandEnvelope {
            version: WORKER_IPC_VERSION,
            generation: 1,
            request_id,
            body,
        };
        let text = format!("{}\n", serde_json::to_string(&envelope).unwrap());
        hub.send(text.into_bytes()).unwrap();
    };
    let reply = || -> ReplyEnvelope {
        serde_json::from_str(&out.recv_timeout(BOUND).expect("a reply within BOUND")).unwrap()
    };
    send(6, WorkerCommand::Status);
    entered.recv_timeout(BOUND).unwrap();
    send(FLASH_ID, erase());
    send(8, cancel(FLASH_ID));
    assert_eq!(reply().body, ack(FLASH_ID, true));
    release.send(()).unwrap();
    assert_eq!(reply().request_id, 6);
    let last = reply();
    assert_eq!(
        (last.request_id, last.body),
        (
            FLASH_ID,
            WorkerReply::Cancelled {
                target_request_id: FLASH_ID,
                completed_bytes: 0
            }
        )
    );
    assert_eq!(*executed.lock().unwrap(), ["Status"]);
    drop(hub);
    joined(served, "the serve thread").unwrap();
    joined(reader, "the stdin reader");
}

// Cancel from other generation gets will_stop false (even same id)
#[test]
fn a_cancel_from_another_generation_lets_the_flash_finish() {
    let flash = flashing(Plan::Gated, false);
    flash.send(FLASH_ID, erase());
    assert_eq!(flash.step(), "before");
    let stale = CommandEnvelope {
        version: WORKER_IPC_VERSION,
        generation: 0,
        request_id: 8,
        body: cancel(FLASH_ID),
    };
    let line = format!("{}\n", serde_json::to_string(&stale).unwrap());
    flash.lines.send(line.into_bytes()).unwrap();
    let answer = flash.reply();
    assert_eq!(
        (answer.generation, answer.request_id, answer.body),
        (0, 8, ack(FLASH_ID, false))
    );
    flash.go.send(()).unwrap();
    assert_eq!(flash.step(), "past");
    flash.go.send(()).unwrap();
    let last = flash.reply();
    assert_eq!(last.request_id, FLASH_ID);
    assert!(
        matches!(last.body, WorkerReply::FlashResult { .. }),
        "{last:?}"
    );
    flash.end();
}

// Safe point passed only by own flash (pipelined second still cancels)
#[test]
fn a_pipelined_flash_keeps_its_safe_point_when_the_flash_before_it_passes() {
    const SECOND: u64 = FLASH_ID + 2;
    let flash = flashing(Plan::Gated, false);
    flash.send(FLASH_ID, erase());
    assert_eq!(flash.step(), "before");
    flash.send(SECOND, erase());
    // Answered by stdin thread after it read second flash
    flash.send(20, cancel(42));
    assert_eq!(flash.reply().body, ack(42, false));
    flash.go.send(()).unwrap();
    assert_eq!(flash.step(), "past");
    flash.send(21, cancel(SECOND));
    assert_eq!(flash.reply().body, ack(SECOND, true));
    flash.go.send(()).unwrap();
    let first = flash.reply();
    assert_eq!(first.request_id, FLASH_ID);
    assert!(
        matches!(first.body, WorkerReply::FlashResult { .. }),
        "{first:?}"
    );
    assert_eq!(flash.step(), "before");
    flash.go.send(()).unwrap();
    let second = flash.reply();
    assert_eq!(
        (second.request_id, second.body),
        (
            SECOND,
            WorkerReply::Cancelled {
                target_request_id: SECOND,
                completed_bytes: 0
            }
        )
    );
    flash.end();
}

// Orphaned flash timing (every deadline SHORT, flash class included)
const SHORT: Duration = Duration::from_secs(1);
const REPORT_EVERY: Duration = Duration::from_millis(100);
// Exit slack for loaded host (no exit timing claimed inside it)
const EXIT_MARGIN: Duration = Duration::from_secs(4);

enum Cue {
    Report(opi_protocol::FlashStage, u64),
    Release,
}

// Flash reporting on test cue (time sent before each, ends on Release)
struct Cued {
    entered: mpsc::Sender<()>,
    cues: mpsc::Receiver<Cue>,
    reported: mpsc::Sender<Instant>,
}

impl WorkerAdapter for Cued {
    fn engine(&self) -> (&'static str, &'static str) {
        ("test", "0")
    }

    fn execute(&mut self, _: WorkerCommand) -> WorkerReply {
        WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None,
        }
    }

    fn execute_running(&mut self, _: WorkerCommand, running: &Running<'_>) -> WorkerReply {
        let _ = self.entered.send(());
        while let Ok(Cue::Report(stage, bytes_done)) = self.cues.recv() {
            let _ = self.reported.send(Instant::now());
            running.progress(stage, bytes_done, bytes_done + 1);
        }
        WorkerReply::FlashResult {
            bytes_written: 0,
            outcome: FlashOutcome::Programmed,
            restarted: false,
            rtt_control_block: None,
            lowest_address: None,
            warnings: Vec::new(),
            reset_halted: false,
            verify_effect: None,
        }
    }
}

struct Orphan {
    cues: mpsc::Sender<Cue>,
    reported: mpsc::Receiver<Instant>,
    exits: mpsc::Receiver<(i32, Instant)>,
    served: JoinHandle<Result<(), String>>,
    reader: JoinHandle<()>,
}

impl Orphan {
    fn report(&self, bytes_done: u64) -> Instant {
        self.cues
            .send(Cue::Report(opi_protocol::FlashStage::Program, bytes_done))
            .unwrap();
        self.reported.recv_timeout(BOUND).unwrap()
    }

    // End flash and worker (return exits so far and any after)
    fn end(self) -> mpsc::Receiver<(i32, Instant)> {
        let _ = self.cues.send(Cue::Release);
        joined(self.served, "the serve thread").unwrap();
        joined(self.reader, "the stdin reader");
        self.exits
    }
}

// Flash on worker with all deadlines SHORT (opi-hub gone once started)
fn orphaned_flash() -> Orphan {
    let (lines, input) = mpsc::channel();
    let (entered_tx, entered) = mpsc::channel();
    let (cues, cues_rx) = mpsc::channel();
    let (reported_tx, reported) = mpsc::channel();
    let (exit, exits) = mpsc::channel();
    let in_flight = Arc::new(InFlight::new(CommandDeadlines::uniform(SHORT)));
    let pipe = HubPipe {
        lines: input,
        pending: io::Cursor::new(Vec::new()),
    };
    let link = Arc::new(Link::new(io::sink()));
    let control = Arc::new(Control::default());
    let (commands, reader) = read_commands(
        pipe,
        Arc::clone(&in_flight),
        Arc::clone(&link),
        Arc::clone(&control),
        move |code| {
            let _ = exit.send((code, Instant::now()));
        },
    );
    let served = thread::spawn(move || {
        let mut adapter = Cued {
            entered: entered_tx,
            cues: cues_rx,
            reported: reported_tx,
        };
        serve(&mut adapter, &commands, &in_flight, &link, &control)
            .map_err(|error| error.to_string())
    });
    lines
        .send(line(WorkerCommand::FlashErase {
            erase_all: false,
            region: opi_protocol::FlashRegion::Main,
            authorize_destructive: true,
            range: None,
        }))
        .unwrap();
    entered.recv_timeout(BOUND).unwrap();
    drop(lines);
    Orphan {
        cues,
        reported,
        exits,
        served,
        reader,
    }
}

// Progress keeps orphaned flash past idle and class deadline (SHORT)
#[test]
fn an_orphaned_flash_that_keeps_progressing_outlives_its_idle_deadline() {
    let orphan = orphaned_flash();
    let first = orphan.report(1);
    let mut bytes = 1;
    while first.elapsed() < SHORT * 4 {
        thread::sleep(REPORT_EVERY);
        bytes += 1;
        orphan.report(bytes);
        if let Ok((code, at)) = orphan.exits.try_recv() {
            panic!(
                "exit {code} after {:?} of progress",
                at.duration_since(first)
            );
        }
    }
    let exits = orphan.end();
    assert!(
        exits.try_recv().is_err(),
        "a progressing flash exited the process"
    );
}

// Reports stop, exit code 0 no earlier than SHORT after the last
#[test]
fn an_orphaned_flash_without_progress_exits_at_its_idle_deadline_from_the_last_report() {
    let orphan = orphaned_flash();
    let mut last = orphan.report(1);
    for bytes in 2..=4 {
        thread::sleep(SHORT / 4);
        last = orphan.report(bytes);
    }
    let (code, at) = orphan
        .exits
        .recv_timeout(BOUND)
        .expect("the orphaned flash outlived its idle deadline");
    assert_eq!(code, 0);
    let after = at.duration_since(last);
    assert!(after >= SHORT, "{after:?} after the last report");
    assert!(
        after < SHORT + EXIT_MARGIN,
        "{after:?} after the last report"
    );
    let _ = orphan.end();
}

// Repeated stage and bytes keep idle deadline (exit while repeating)
#[test]
fn a_repeated_report_does_not_move_an_orphaned_flashs_idle_deadline() {
    let orphan = orphaned_flash();
    let first = orphan.report(1);
    let exit = loop {
        assert!(
            first.elapsed() < SHORT * 4,
            "no exit while the same report repeated"
        );
        thread::sleep(SHORT / 4);
        if let Ok(exit) = orphan.exits.try_recv() {
            break exit;
        }
        orphan.report(1);
    };
    let (code, at) = exit;
    assert_eq!(code, 0);
    let after = at.duration_since(first);
    assert!(after >= SHORT, "{after:?} after the first report");
    let _ = orphan.end();
}

// Endless opi-hub input with no newline (counts bytes read from it)
struct NoNewline {
    left: usize,
    read: Arc<AtomicUsize>,
}

impl Read for NoNewline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = buf.len().min(self.left);
        buf[..count].fill(b'a');
        self.left -= count;
        self.read.fetch_add(count, Ordering::SeqCst);
        Ok(count)
    }
}

// Read buffer of one fill past the line limit
const READ_BUFFER_BYTES: usize = 8 * 1024;
const OVERSIZED_INPUT_BYTES: usize = 4 * 1024 * 1024;

// Serve loop gets the error, and the reader sends nothing after it
#[test]
fn a_command_line_over_the_cap_is_one_error_and_ends_the_reader() {
    let read = Arc::new(AtomicUsize::new(0));
    let in_flight = Arc::new(InFlight::default());
    let link = Arc::new(Link::new(io::sink()));
    let control = Arc::new(Control::default());
    let (commands, reader) = read_commands(
        NoNewline {
            left: OVERSIZED_INPUT_BYTES,
            read: Arc::clone(&read),
        },
        Arc::clone(&in_flight),
        Arc::clone(&link),
        Arc::clone(&control),
        |code| panic!("a refused line never exits the process: {code}"),
    );
    let mut adapter = Seen::default();
    let served = serve(&mut adapter, &commands, &in_flight, &link, &control);
    joined(reader, "the stdin reader");
    let failure = served.unwrap_err();
    let error = failure.downcast_ref::<io::Error>().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    assert!(
        matches!(
            error.get_ref().and_then(|inner| inner.downcast_ref()),
            Some(IpcLineError::TooLong)
        ),
        "{error:?}"
    );
    assert!(commands.try_iter().next().is_none());
    assert!(adapter.0.is_empty(), "{:?}", adapter.0);
    let bound = MAX_IPC_LINE_BYTES + 2 + READ_BUFFER_BYTES;
    let read = read.load(Ordering::SeqCst);
    assert!(read <= bound, "read {read} bytes, bound {bound}");
}

// Flash step the attach reply reports (shorter than the default idle)
const ATTACH_STEP: Duration = Duration::from_secs(2);

// Attach answers ATTACH_STEP, detach answers detached, the rest ack
struct Stepping;

impl WorkerAdapter for Stepping {
    fn engine(&self) -> (&'static str, &'static str) {
        ("test", "0")
    }

    fn execute(&mut self, command: WorkerCommand) -> WorkerReply {
        let body = match command {
            WorkerCommand::Attach { .. } => serde_json::json!({
                "reply": "attached",
                "target": "STM32F072RB",
                "transport": "swd",
                "cortex_m": true,
                "flash_step_ms": ATTACH_STEP.as_millis(),
            }),
            WorkerCommand::Detach => serde_json::json!({
                "reply": "detached",
                "initial_state": "halted",
                "resulting_state": "unknown",
                "target_state_uncertain": true,
            }),
            _ => {
                return WorkerReply::Ack {
                    stop_reason: None,
                    watchpoints: Vec::new(),
                    semihosting: None,
                };
            }
        };
        serde_json::from_value(body).unwrap()
    }
}

// Serve one command on in_flight to the end of input
fn serve_stepping(in_flight: &Arc<InFlight>, command: WorkerCommand) {
    let link = Arc::new(Link::new(io::sink()));
    let control = Arc::new(Control::default());
    let (commands, reader) = read_commands(
        io::Cursor::new(line(command)),
        Arc::clone(in_flight),
        Arc::clone(&link),
        Arc::clone(&control),
        |code| panic!("end of input never exits the process: {code}"),
    );
    serve(&mut Stepping, &commands, in_flight, &link, &control).unwrap();
    joined(reader, "the stdin reader");
}

// Overrun time of a flash started now on in_flight
fn flash_deadline(in_flight: &InFlight, taken: Instant) -> Instant {
    assert!(in_flight.start(&erase(), taken));
    let deadline = in_flight.phase.lock().unwrap().deadline().unwrap();
    in_flight.set(Phase::Idle);
    deadline
}

// A flash on in_flight starts no clock and is answered
// unsupported_operation, the adapter never sees it
fn assert_flash_refused(in_flight: &Arc<InFlight>, taken: Instant) {
    assert!(!in_flight.start(&erase(), taken));
    assert_eq!(in_flight.phase.lock().unwrap().deadline(), None);
    let mut adapter = Seen::default();
    let lines = [String::from_utf8(line(erase()))
        .unwrap()
        .trim_end()
        .to_owned()];
    let (result, replies) = served_with(&mut adapter, &lines, in_flight);
    assert_eq!(result, Ok(()));
    assert_eq!(adapter.0, Vec::<String>::new());
    assert_eq!(replies.len(), 1, "{replies:?}");
    assert!(
        matches!(
            &replies[0].body,
            WorkerReply::Error {
                code: WorkerErrorCode::UnsupportedOperation,
                target_state_uncertain: TargetStateKnowledge::Known,
                ..
            }
        ),
        "{replies:?}"
    );
}

// Served attach step sets the flash idle clock (step plus margin)
// Before it and after a served detach a flash is refused, no clock
#[test]
fn the_attach_step_sets_the_flash_idle_clock_until_a_detach() {
    let in_flight = Arc::new(InFlight::default());
    let taken = Instant::now();
    assert_flash_refused(&in_flight, taken);

    serve_stepping(
        &in_flight,
        WorkerCommand::Attach {
            target: Some("STM32F072RB".into()),
            transport: Some(opi_protocol::TargetTransport::Swd),
            under_reset: false,
            speed_khz: None,
            semihosting: false,
            client_running: false,
        },
    );
    let stepped = CommandDeadlines::FROZEN
        .flash_idle_for(Some(ATTACH_STEP))
        .unwrap();
    assert_eq!(flash_deadline(&in_flight, taken), taken + stepped);

    serve_stepping(&in_flight, WorkerCommand::Status);
    assert_eq!(flash_deadline(&in_flight, taken), taken + stepped);

    serve_stepping(&in_flight, WorkerCommand::Detach);
    assert_flash_refused(&in_flight, taken);
}

// Flash with neither step nor override is refused before the adapter
// A test override times it with no step
#[test]
fn a_flash_with_no_step_and_no_override_is_refused_before_the_adapter() {
    assert_flash_refused(&Arc::new(InFlight::default()), Instant::now());
    let fixed = Duration::from_millis(700);
    let overridden = InFlight::new(CommandDeadlines {
        flash_idle: Some(fixed),
        ..CommandDeadlines::FROZEN
    });
    let taken = Instant::now();
    assert_eq!(flash_deadline(&overridden, taken), taken + fixed);
}

// hub-gone release rows: deadline and release bound of their worker
const GONE_BOUND: Duration = Duration::from_secs(1);
// Overrun past the deadline before the command ends (inside the bound)
const GONE_OVERRUN: Duration = Duration::from_millis(300);

// Adapter that blocks each command until let go, records its release
// (a hanging release blocks until let go too)
struct Holding {
    entered: mpsc::Sender<()>,
    finish: mpsc::Receiver<()>,
    released: mpsc::Sender<Instant>,
    hang: Option<mpsc::Receiver<()>>,
}

impl WorkerAdapter for Holding {
    fn engine(&self) -> (&'static str, &'static str) {
        ("test", "0")
    }

    fn execute(&mut self, _: WorkerCommand) -> WorkerReply {
        let _ = self.entered.send(());
        let _ = self.finish.recv();
        WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None,
        }
    }

    fn release(&mut self) {
        let _ = self.released.send(Instant::now());
        if let Some(hang) = &self.hang {
            let _ = hang.recv();
        }
    }
}

struct GoneWorker {
    lines: mpsc::Sender<Vec<u8>>,
    entered: mpsc::Receiver<()>,
    finish: mpsc::Sender<()>,
    released: mpsc::Receiver<Instant>,
    let_go: mpsc::Sender<()>,
    exits: mpsc::Receiver<(i32, Instant)>,
    served: JoinHandle<Result<(), String>>,
    reader: JoinHandle<()>,
}

// Worker with GONE_BOUND deadlines serving on own thread (exit recorded)
fn gone_worker(hang: bool) -> GoneWorker {
    let (lines, input) = mpsc::channel();
    let (entered_tx, entered) = mpsc::channel();
    let (finish, finish_rx) = mpsc::channel();
    let (released_tx, released) = mpsc::channel();
    let (let_go, let_go_rx) = mpsc::channel();
    let (exit, exits) = mpsc::channel();
    let in_flight = Arc::new(InFlight::new(CommandDeadlines::uniform(GONE_BOUND)));
    let pipe = HubPipe {
        lines: input,
        pending: io::Cursor::new(Vec::new()),
    };
    let link = Arc::new(Link::new(io::sink()));
    let control = Arc::new(Control::default());
    let (commands, reader) = read_commands(
        pipe,
        Arc::clone(&in_flight),
        Arc::clone(&link),
        Arc::clone(&control),
        move |code| {
            let _ = exit.send((code, Instant::now()));
        },
    );
    let served = thread::spawn(move || {
        let mut adapter = Holding {
            entered: entered_tx,
            finish: finish_rx,
            released: released_tx,
            hang: hang.then_some(let_go_rx),
        };
        serve(&mut adapter, &commands, &in_flight, &link, &control)
            .map_err(|error| error.to_string())
    });
    GoneWorker {
        lines,
        entered,
        finish,
        released,
        let_go,
        exits,
        served,
        reader,
    }
}

// Hub gone during overrun: release once the command ends
// Worker returns inside the bound, so no exit
#[test]
fn a_worker_whose_hub_goes_during_an_overrun_releases_before_it_ends() {
    let worker = gone_worker(false);
    let sent = Instant::now();
    worker.lines.send(line(WorkerCommand::Step)).unwrap();
    worker.entered.recv_timeout(BOUND).unwrap();
    drop(worker.lines);
    thread::sleep((sent + GONE_BOUND + GONE_OVERRUN).saturating_duration_since(Instant::now()));
    worker.finish.send(()).unwrap();
    let released = worker
        .released
        .recv_timeout(BOUND)
        .expect("the worker never released its probe");
    assert!(released.duration_since(sent) >= GONE_BOUND + GONE_OVERRUN);
    joined(worker.served, "the serve thread").unwrap();
    joined(worker.reader, "the stdin reader");
    assert!(worker.released.try_recv().is_err(), "released twice");
    assert!(
        worker.exits.try_recv().is_err(),
        "a worker inside its bound exited the process"
    );
}

// Idle worker whose hub goes releases the probe and returns
#[test]
fn an_idle_worker_releases_its_probe_when_the_hub_is_gone() {
    let worker = gone_worker(false);
    drop(worker.lines);
    worker
        .released
        .recv_timeout(BOUND)
        .expect("the worker never released its probe");
    joined(worker.served, "the serve thread").unwrap();
    joined(worker.reader, "the stdin reader");
    assert!(
        worker.exits.try_recv().is_err(),
        "an idle worker exited the process"
    );
}

// Release that hangs once the hub is gone is cut at the release bound
// (idle worker, so the bound starts when the input ends)
#[test]
fn a_hanging_release_is_cut_at_the_release_bound() {
    let worker = gone_worker(true);
    let gone = Instant::now();
    drop(worker.lines);
    worker
        .released
        .recv_timeout(BOUND)
        .expect("the worker never started its release");
    let (code, at) = worker
        .exits
        .recv_timeout(BOUND)
        .expect("a hanging release was never cut");
    assert_eq!(code, 0);
    let after = at.duration_since(gone);
    assert!(after >= GONE_BOUND, "{after:?}");
    assert!(after < GONE_BOUND * 2, "{after:?}");
    worker.let_go.send(()).unwrap();
    joined(worker.served, "the serve thread").unwrap();
    joined(worker.reader, "the stdin reader");
}

// Release hanging after an overrun: cut at deadline plus bound
#[test]
fn a_hanging_release_after_an_overrun_is_cut_at_the_deadline_plus_the_bound() {
    let worker = gone_worker(true);
    let sent = Instant::now();
    worker.lines.send(line(WorkerCommand::Step)).unwrap();
    worker.entered.recv_timeout(BOUND).unwrap();
    drop(worker.lines);
    thread::sleep((sent + GONE_BOUND + GONE_OVERRUN).saturating_duration_since(Instant::now()));
    worker.finish.send(()).unwrap();
    worker
        .released
        .recv_timeout(BOUND)
        .expect("the worker never started its release");
    let (code, at) = worker
        .exits
        .recv_timeout(BOUND)
        .expect("a hanging release was never cut");
    assert_eq!(code, 0);
    let after = at.duration_since(sent);
    assert!(after >= GONE_BOUND * 2, "{after:?}");
    assert!(after < GONE_BOUND * 3, "{after:?}");
    worker.let_go.send(()).unwrap();
    joined(worker.served, "the serve thread").unwrap();
    joined(worker.reader, "the stdin reader");
}
