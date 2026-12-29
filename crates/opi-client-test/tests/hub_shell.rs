use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use opi_client_test::{POLL_REPORT_SLACK, SECOND_REGION, SECOND_REGION_NAME};
use opi_hub::{
    COLD_BUDGET, COLD_DELAY, COLD_DELAY_TIME, COLD_KILL_BY, COLD_WARM, COLD_WARM_FAIL_BY,
    CatalogConfig, CommandDeadlines, ConnectionState, DiscoveryFailure, DiscoveryRecord,
    DiscoverySource, EndpointConfig, HALTED_STATUS_POLL_INTERVAL, HUB_LOG_MIN_CAP_BYTES,
    HostPlatform, HubDirectories, HubLog, HubServer, HubServerTask, HubTargetCatalog,
    InstanceGuard, LifecycleError, Liveness, MAX_CLIENT_LABEL_BYTES, OriginPolicy, ProbeRecord,
    RpcState, STATUS_POLL_INTERVAL, ScriptedDiscoverySource, StaticTargetCatalog, SupervisorConfig,
    TargetCatalogService, TargetError, TestAccess, TestSocket, WorkerError, WorkerSupervisor,
    dial_task, dial_task_with, dial_test_hub, dial_test_hub_over, read_discovery, tls_to_task,
    unix_time_ms,
};
use opi_protocol::{
    CONNECT_BOUND, CommandEnvelope, DetachState, HubNegotiateParams, HubNegotiateResult, Method,
    OPERATION_VALUE_BYTES, OVERFLOW_LAG, ProbeListResult, ProbeTemperatureResult, ProbeVtrefResult,
    RPC_API_VERSION, ReplyEnvelope, RpcError, RpcNotification, RpcResponse, StopReason,
    TargetCatalogEntry, TargetIdentity, TargetProvenance, TargetStateKnowledge, WORKER_IPC_VERSION,
    WorkerCommand, WorkerDetachReason, WorkerErrorCode, WorkerReply, WorkerRunState,
};
use opi_spawn::{WorkerOutput, WorkerProcess, WorkerProgram, scripted_worker as worker_path};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Message, http};

#[path = "hub_shell/action_log.rs"]
mod action_log;
#[path = "hub_shell/flash_options.rs"]
mod flash_options;
#[path = "common/hub_log_child.rs"]
mod hub_log_child;
#[path = "hub_shell/rtt_channels.rs"]
mod rtt_channels;
use hub_log_child::hub_log_of_child;

fn supervisor(scenario: &str, capacity: usize) -> WorkerSupervisor {
    WorkerSupervisor::start(supervisor_config(scenario, capacity)).unwrap()
}

// Attach worker (target commands need one, as in production)
// Own attach deadline (so slow scenarios still attach)
fn attach_worker(worker: &WorkerSupervisor) {
    let attached = worker.request_with_timeout(
        WorkerCommand::Attach {
            target: Some("STM32F072RB".into()),
            transport: Some(opi_protocol::TargetTransport::Swd),
            under_reset: false,
            speed_khz: None,
            semihosting: false,
            client_running: false,
        },
        Duration::from_secs(2),
    );
    assert!(
        matches!(attached, Ok(WorkerReply::Attached { .. })),
        "{attached:?}"
    );
}

fn supervisor_config(scenario: &str, capacity: usize) -> SupervisorConfig {
    SupervisorConfig {
        program: WorkerProgram::scripted(worker_path(), &[scenario]),
        queue_capacity: capacity,
        startup_timeout: Duration::from_secs(2),
        deadlines: CommandDeadlines::uniform(Duration::from_secs(2)),
        max_restarts: 4,
        discovery_deadline: Duration::from_secs(2),
    }
}

// Set only in misspelled-scenario child process
const MISSPELLED_CHILD: &str = "OPI_HUB_TEST_MISSPELLED_CHILD";
const MISSPELLED_TEST: &str = "a_misspelled_scenario_stops_the_scripted_worker_at_start";
const MISSPELLED_CHILD_BOUND: Duration = Duration::from_mins(1);

// Misspelled scenario fails start (crash or IPC error, either is fine)
// Supervisor in child (forwarded refusal would split test result line)
#[test]
fn a_misspelled_scenario_stops_the_scripted_worker_at_start() {
    if std::env::var_os(MISSPELLED_CHILD).is_some() {
        let started = WorkerSupervisor::start(supervisor_config("crash-on-raed", 4));
        assert!(
            matches!(started, Err(WorkerError::Crashed | WorkerError::Ipc(_))),
            "{:?}",
            started.map(|_| "started")
        );
        return;
    }
    let child = opi_spawn::rerun_test(
        MISSPELLED_TEST,
        &[(MISSPELLED_CHILD, std::ffi::OsStr::new("1"))],
    )
    .unwrap();
    let output = opi_spawn::wait_rerun(child, MISSPELLED_CHILD_BOUND)
        .expect("the misspelled-scenario child did not finish");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(
        stderr.contains("unknown scripted scenario `crash-on-raed`"),
        "{stderr}"
    );
}

// Set only in crash-record child process (its crash folder)
const CRASH_RECORD_CHILD: &str = "OPI_HUB_TEST_CRASH_RECORD_DIR";
const CRASH_RECORD_TEST: &str = "a_scripted_worker_panic_writes_one_crash_record";

// Worker panic at start lands one record in the folder its entry names
// Supervisor in child (one start, worker panic text off test stderr)
#[test]
fn a_scripted_worker_panic_writes_one_crash_record() {
    if let Some(dir) = std::env::var_os(CRASH_RECORD_CHILD) {
        let mut config = supervisor_config("success", 4);
        config.program = WorkerProgram::scripted(worker_path(), &["success", "--panic-at-start"])
            .with_every_start_entry(opi_crash::CRASH_DIR_ENV, Path::new(&dir));
        config.max_restarts = 0;
        let started = WorkerSupervisor::start(config);
        assert!(
            matches!(started, Err(WorkerError::Crashed | WorkerError::Ipc(_))),
            "{:?}",
            started.map(|_| "started")
        );
        return;
    }
    let dir = scratch("crash-record");
    std::fs::create_dir_all(&dir).unwrap();
    let child =
        opi_spawn::rerun_test(CRASH_RECORD_TEST, &[(CRASH_RECORD_CHILD, dir.as_os_str())]).unwrap();
    let output = opi_spawn::wait_rerun(child, opi_spawn::RERUN_BOUND)
        .expect("the crash-record child did not finish");
    let mut records: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    records.sort();
    std::fs::remove_dir_all(&dir).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(records.len(), 1, "{records:?}\n{stderr}");
    assert!(
        records[0].contains("-opi-scripted-worker-")
            && Path::new(&records[0])
                .extension()
                .is_some_and(|extension| extension == "json"),
        "{records:?}"
    );
}

// Set only in worker-stderr child process (its opi-hub log directory)
const STDERR_LOG_CHILD: &str = "OPI_HUB_TEST_STDERR_LOG_DIR";
const STDERR_LOG_TEST: &str = "a_worker_s_stderr_reaches_the_hub_log";
const STDERR_LOG_CHILD_BOUND: Duration = Duration::from_mins(1);

// Worker stderr reaches opi-hub log as <unix ms> worker <pid> <line>
// Supervisor in child process (opi-hub log installs once per process)
#[test]
fn a_worker_s_stderr_reaches_the_hub_log() {
    if let Some(log_dir) = std::env::var_os(STDERR_LOG_CHILD) {
        opi_hub::install_hub_log(HubLog::open(Path::new(&log_dir)).unwrap());
        let _ = WorkerSupervisor::start(supervisor_config("crash-on-raed", 4));
        return;
    }
    let log_dir = command_log("worker-stderr");
    let child =
        opi_spawn::rerun_test(STDERR_LOG_TEST, &[(STDERR_LOG_CHILD, log_dir.as_os_str())]).unwrap();
    let output = opi_spawn::wait_rerun(child, STDERR_LOG_CHILD_BOUND)
        .expect("the worker-stderr child did not finish");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let log = std::fs::read_to_string(log_dir.join("hub.log")).unwrap();
    assert!(log.lines().any(is_worker_refusal), "{log}");
    let _ = std::fs::remove_dir_all(&log_dir);
}

// Whether a hub log line is <unix ms> worker <pid> with the refusal
fn is_worker_refusal(line: &str) -> bool {
    let digits = |field: &str| !field.is_empty() && field.bytes().all(|byte| byte.is_ascii_digit());
    match line.splitn(4, ' ').collect::<Vec<_>>()[..] {
        [time, "worker", pid, rest] => {
            digits(time) && digits(pid) && rest.contains("unknown scripted scenario")
        }
        _ => false,
    }
}

#[test]
fn scripted_worker_success() {
    let worker = supervisor("success", 4);
    attach_worker(&worker);
    assert_eq!(
        worker
            .request(WorkerCommand::Halt { timeout_ms: 1000 })
            .unwrap(),
        WorkerReply::Ack {
            stop_reason: Some(StopReason::UserHalt),
            watchpoints: Vec::new(),
            semihosting: None,
        }
    );
    worker.shutdown().unwrap();
}

// Cancel of idle command acknowledged, changes nothing (also twice)
#[test]
fn scripted_worker_cancellation_is_typed() {
    let worker = supervisor("success", 4);
    for _ in 0..2 {
        assert_eq!(
            worker
                .request(WorkerCommand::Cancel {
                    target_request_id: 41,
                })
                .unwrap(),
            WorkerReply::CancelAck {
                target_request_id: 41,
                will_stop: false,
            }
        );
    }
    worker.shutdown().unwrap();
}

#[test]
fn scripted_worker_typed_failure_is_deterministic() {
    let worker = supervisor("typed-failure", 4);
    let generation = worker.generation();
    assert!(matches!(
        worker.request(WorkerCommand::Halt { timeout_ms: 1000 }),
        Err(WorkerError::Typed { code: WorkerErrorCode::ReadFailed, message, .. })
            if message == "requested typed failure"
    ));
    assert_eq!(worker.generation(), generation);
    worker.shutdown().unwrap();
}

// Reply code off closed list is malformed (worker restarts)
#[test]
fn a_reply_with_an_unknown_code_is_malformed_and_restarts_generation() {
    let worker = supervisor("unknown-code", 4);
    let generation = worker.generation();
    assert!(matches!(
        worker.request(WorkerCommand::Halt { timeout_ms: 1000 }),
        Err(WorkerError::Malformed(_))
    ));
    assert!(worker.generation() > generation);
}

#[test]
fn malformed_reply_restarts_generation() {
    let worker = supervisor("malformed", 4);
    let generation = worker.generation();
    assert!(matches!(
        worker.request(WorkerCommand::Halt { timeout_ms: 1000 }),
        Err(WorkerError::Malformed(_))
    ));
    assert!(worker.generation() > generation);
}

// Serde text for stop reason halted (outside frozen vocabulary)
// Carried by scripted unknown-stop-reason and status-unknown-reason
const UNKNOWN_HALTED: &str = "unknown variant `halted`";

#[test]
fn an_ack_with_an_unknown_stop_reason_is_malformed_and_restarts_generation() {
    let worker = supervisor("unknown-stop-reason", 4);
    let generation = worker.generation();
    match worker.request(WorkerCommand::Halt { timeout_ms: 1000 }) {
        Err(WorkerError::Malformed(detail)) => {
            assert!(detail.contains(UNKNOWN_HALTED), "{detail}");
        }
        other => panic!("{other:?}"),
    }
    assert!(worker.generation() > generation);
}

#[test]
fn timeout_restarts_generation() {
    let worker = supervisor("timeout", 4);
    let generation = worker.generation();
    assert_eq!(
        worker.request_with_timeout(
            WorkerCommand::Halt { timeout_ms: 1000 },
            Duration::from_millis(80)
        ),
        Err(WorkerError::Timeout)
    );
    assert!(worker.generation() > generation);
}

// Each read fault restarts worker, replacement takes next command
// Scenarios fail only reads, so replacement answers attach and halt
fn read_restarts_and_the_replacement_answers(scenario: &str, expected: fn(&WorkerError) -> bool) {
    let worker = supervisor(scenario, 4);
    attach_worker(&worker);
    let generation = worker.generation();
    let read = worker.request_with_timeout(
        WorkerCommand::ReadMemory {
            address: 0x2000_0000,
            length: 4,
            access_width: None,
        },
        Duration::from_millis(300),
    );
    assert!(read.as_ref().is_err_and(expected), "{read:?}");
    assert!(worker.generation() > generation);
    attach_worker(&worker);
    let halted = worker.request(WorkerCommand::Halt { timeout_ms: 1000 });
    assert!(matches!(halted, Ok(WorkerReply::Ack { .. })), "{halted:?}");
    worker.shutdown().unwrap();
}

#[test]
fn malformed_read_restarts_and_the_replacement_answers() {
    read_restarts_and_the_replacement_answers("malformed-on-read", |error| {
        matches!(error, WorkerError::Malformed(_))
    });
}

#[test]
fn timed_out_read_restarts_and_the_replacement_answers() {
    read_restarts_and_the_replacement_answers("timeout-on-read", |error| {
        *error == WorkerError::Timeout
    });
}

#[test]
fn crashed_read_restarts_and_the_replacement_answers() {
    read_restarts_and_the_replacement_answers("crash-on-read", |error| {
        *error == WorkerError::Crashed
    });
}

#[test]
fn an_old_ipc_reply_restarts_and_the_replacement_answers() {
    read_restarts_and_the_replacement_answers("old-version-on-read", |error| {
        *error == WorkerError::Ipc("incompatible IPC version".into())
    });
}

// Scripted worker heartbeat period while ignoring shutdown
// Must match worker period, or the wait can miss a live worker
const SCRIPTED_HEARTBEAT: Duration = Duration::from_millis(10);

// Worker that never answers shutdown is killed (no heartbeat after)
#[test]
fn a_worker_that_ignores_shutdown_is_killed() {
    let log = command_log("ignore-shutdown");
    let worker = WorkerSupervisor::start(SupervisorConfig {
        program: WorkerProgram::scripted(
            worker_path(),
            &["ignore-shutdown", "--command-log", log.to_str().unwrap()],
        ),
        ..supervisor_config("ignore-shutdown", 4)
    })
    .unwrap();
    // Killed not stopped (caller hears it)
    assert!(worker.shutdown().is_err());
    let heartbeats = |log: &Path| {
        logged(log)
            .iter()
            .filter(|line| *line == "heartbeat")
            .count()
    };
    let before = heartbeats(&log);
    thread::sleep(SCRIPTED_HEARTBEAT * 20);
    let after = heartbeats(&log);
    assert!(before > 0, "the worker never reached the shutdown");
    // Log kept on failure, message names worker left running
    assert_eq!(after, before, "the worker still runs after shutdown");
    let _ = std::fs::remove_file(&log);
}

// Heartbeat sample gap (two equal reads mean worker stopped writing)
const HEARTBEAT_SETTLE: Duration = SCRIPTED_HEARTBEAT.saturating_mul(10);
// Max time worker may outlive its stdin (marks failure only)
const ORPHAN_BOUND: Duration = Duration::from_secs(5);
// Max stop time past blocked command deadline
const STOP_MARGIN: Duration = Duration::from_secs(3);
// Set only in orphan child (dir for worker command log and exit marker)
const ORPHAN_CHILD_DIR: &str = "OPI_HUB_TEST_ORPHAN_CHILD_DIR";
const ORPHAN_TEST: &str =
    "a_blocked_scripted_worker_ends_when_the_process_that_started_it_is_killed";
// Same for discovery test child
const ORPHAN_DISCOVERY_DIR: &str = "OPI_HUB_TEST_ORPHAN_DISCOVERY_DIR";
const ORPHAN_DISCOVERY_TEST: &str =
    "a_hanging_discovery_ends_when_the_process_that_started_it_is_killed";
// Orphan test child wait for kill
const ORPHAN_CHILD_LIFETIME: Duration = Duration::from_mins(2);
// Set only in watch test children (child role)
#[cfg(target_os = "linux")]
const WATCH_CHILD: &str = "OPI_HUB_TEST_WATCH_CHILD";
#[cfg(target_os = "linux")]
const WATCH_TEST: &str = "a_watched_rerun_child_exits_once_its_parent_is_gone";
// Watch child roles: middle started plain (leaf watched) or watched
#[cfg(target_os = "linux")]
const PLAIN_MIDDLE: &str = "plain-middle";
#[cfg(target_os = "linux")]
const WATCHED_MIDDLE: &str = "watched-middle";
#[cfg(target_os = "linux")]
const LEAF: &str = "leaf";
#[cfg(target_os = "linux")]
const PLAIN_LEAF: &str = "plain-leaf";
#[cfg(target_os = "linux")]
const LATE_MIDDLE: &str = "late-middle";
#[cfg(target_os = "linux")]
const LATE_LEAF: &str = "late-leaf";
// Line a watch test leaf prints once it watches (its pid follows)
#[cfg(target_os = "linux")]
const WATCHING_LINE: &str = "watching ";
// Set only in stdin end test child
const STDIN_END_CHILD: &str = "OPI_HUB_TEST_STDIN_END_CHILD";
const STDIN_END_TEST: &str = "a_rerun_child_exits_once_its_stdin_ends";
const READING_LINE: &str = "reading stdin";
// Poll period for a rerun child or leaf to end
const END_POLL: Duration = Duration::from_millis(10);

fn send_command(worker: &mut WorkerProcess, request_id: u64, body: WorkerCommand) {
    let envelope = CommandEnvelope {
        version: WORKER_IPC_VERSION,
        generation: 1,
        request_id,
        body,
    };
    let mut frame = serde_json::to_vec(&envelope).unwrap();
    frame.push(b'\n');
    worker.send(&frame).unwrap();
}

// Marks failure only (scripted reply comes in milliseconds)
const WORKER_REPLY_BOUND: Duration = Duration::from_secs(10);

// Next worker output line
// Fails naming awaited reply on timeout or end of output
fn next_reply(
    lines: &std::sync::mpsc::Receiver<String>,
    worker: &mut WorkerProcess,
    awaited: &str,
) -> String {
    match lines.recv_timeout(WORKER_REPLY_BOUND) {
        Ok(line) => line,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            worker.terminate().unwrap();
            panic!("no reply to {awaited} within {WORKER_REPLY_BOUND:?}");
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("the worker's output ended before the reply to {awaited}")
        }
    }
}

// Worker hello at other IPC version refused at once, not at timeout
#[test]
fn a_worker_that_answers_hello_at_another_ipc_version_is_refused_at_once() {
    let config = supervisor_config("hello-other-version", 4);
    let half_the_startup_timeout = config.startup_timeout / 2;
    let started = Instant::now();
    let refused = WorkerSupervisor::start(config);
    let elapsed = started.elapsed();
    assert!(
        matches!(&refused, Err(WorkerError::Ipc(detail)) if detail.message() == "incompatible IPC version"),
        "{:?}",
        refused.map(|_| "started")
    );
    assert!(
        elapsed < half_the_startup_timeout,
        "refused after {elapsed:?}"
    );
}

// Scripted worker refuses other IPC version command as runtime does
// Reply in own version, echoes generation and request id, serves on
#[test]
fn the_scripted_worker_answers_another_ipc_version_and_keeps_serving() {
    use std::io::BufRead;
    let (mut worker, output) =
        WorkerProcess::start(&WorkerProgram::scripted(worker_path(), &["success"])).unwrap();
    let (sender, lines) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for line in std::io::BufReader::new(output)
            .lines()
            .map_while(Result::ok)
        {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let other = serde_json::json!({"version": 1, "generation": 4, "request_id": 11,
        "body": {"command": "status"}});
    let mut frame = other.to_string().into_bytes();
    frame.push(b'\n');
    worker.send(&frame).unwrap();
    let line = next_reply(&lines, &mut worker, "the version-1 status");
    let refused: ReplyEnvelope = serde_json::from_str(&line).unwrap();
    assert_eq!(
        (refused.version, refused.generation, refused.request_id),
        (WORKER_IPC_VERSION, 4, 11),
        "{line}"
    );
    assert!(
        matches!(
            refused.body,
            WorkerReply::Error {
                code: WorkerErrorCode::UnsupportedOperation,
                ..
            }
        ),
        "{line}"
    );
    send_command(
        &mut worker,
        12,
        WorkerCommand::Hello {
            parent_pid: std::process::id(),
        },
    );
    let line = next_reply(&lines, &mut worker, "hello");
    let ready: ReplyEnvelope = serde_json::from_str(&line).unwrap();
    assert_eq!(ready.request_id, 12, "{line}");
    assert!(matches!(ready.body, WorkerReply::Ready { .. }), "{line}");
    worker.terminate().unwrap();
}

// Scripted worker blocked in first detect (heartbeats to log)
fn blocking_worker(log: &Path, marker: &Path) -> (WorkerProcess, WorkerOutput) {
    use std::io::BufRead;
    let (mut worker, output) = WorkerProcess::start(&WorkerProgram::scripted(
        worker_path(),
        &[
            "detect-block-once",
            "--command-log",
            log.to_str().unwrap(),
            "--exit-marker",
            marker.to_str().unwrap(),
        ],
    ))
    .unwrap();
    send_command(
        &mut worker,
        1,
        WorkerCommand::Hello {
            parent_pid: std::process::id(),
        },
    );
    let mut output = std::io::BufReader::new(output);
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    let ready: ReplyEnvelope = serde_json::from_str(&line).unwrap();
    assert!(matches!(ready.body, WorkerReply::Ready { .. }), "{line}");
    send_command(&mut worker, 2, blocked_detect());
    let started = Instant::now();
    while lines_of(log, "heartbeat") == 0 {
        assert!(started.elapsed() < ORPHAN_BOUND, "detect never blocked");
        thread::sleep(SCRIPTED_HEARTBEAT);
    }
    (worker, output.into_inner())
}

// Max time blocked worker may outlive stdin (marks failure only)
// Detect deadline plus release bound, as in production
fn blocked_stop_bound() -> Duration {
    let deadlines = CommandDeadlines::FROZEN;
    deadlines.for_command(&blocked_detect()) + deadlines.release_bound() + STOP_MARGIN
}

// Whether log heartbeat count stops growing within bound
fn heartbeats_stop(log: &Path, bound: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < bound {
        let before = lines_of(log, "heartbeat");
        thread::sleep(HEARTBEAT_SETTLE);
        if lines_of(log, "heartbeat") == before {
            return true;
        }
    }
    false
}

// Whether the worker writes its exit marker within bound
// The marker comes just before the exit, so a heartbeat pause is no exit
fn marker_written(marker: &Path, bound: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < bound {
        if lines_of(marker, "stopped") > 0 {
            return true;
        }
        thread::sleep(SCRIPTED_HEARTBEAT);
    }
    false
}

// Blocked worker with closed stdin ends by deadline plus release bound
// Drop of process handle closes stdin without killing worker
#[test]
fn a_blocked_scripted_worker_ends_when_its_stdin_closes() {
    let log = command_log("orphan-stdin");
    let marker = command_log("orphan-stdin-exit");
    let (worker, output) = blocking_worker(&log, &marker);
    drop(worker);
    // Logs kept on failure, message names worker left running
    assert!(
        marker_written(&marker, blocked_stop_bound()),
        "the worker still runs after its stdin closed"
    );
    assert!(
        heartbeats_stop(&log, blocked_stop_bound()),
        "heartbeats go on after the exit marker"
    );
    assert_eq!(lines_of(&marker, "stopped"), 1);
    drop(output);
    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_file(&marker);
}

// Blocked worker ends when its parent process is killed
// Stdin closes, command cut at deadline plus release bound
#[test]
fn a_blocked_scripted_worker_ends_when_the_process_that_started_it_is_killed() {
    if let Some(dir) = std::env::var_os(ORPHAN_CHILD_DIR) {
        opi_spawn::exit_at_stdin_end();
        let dir = PathBuf::from(dir);
        let _worker = blocking_worker(&dir.join("commands"), &dir.join("exit"));
        println!("blocking");
        thread::sleep(ORPHAN_CHILD_LIFETIME);
        return;
    }
    let dir = kill_a_child_that_started_a_worker(ORPHAN_TEST, ORPHAN_CHILD_DIR);
    let log = dir.join("commands");
    let marker = dir.join("exit");
    assert!(
        marker_written(&marker, blocked_stop_bound()),
        "the worker still runs after its parent was killed"
    );
    assert!(
        heartbeats_stop(&log, blocked_stop_bound()),
        "heartbeats go on after the exit marker"
    );
    assert_eq!(lines_of(&marker, "stopped"), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

// Hung discovery ends when its parent process is killed
// Stdin null, but its output pipes close with that process
#[test]
fn a_hanging_discovery_ends_when_the_process_that_started_it_is_killed() {
    if let Some(dir) = std::env::var_os(ORPHAN_DISCOVERY_DIR) {
        opi_spawn::exit_at_stdin_end();
        let log = PathBuf::from(dir).join("commands");
        let program = WorkerProgram::scripted(
            worker_path(),
            &["discover-hang", "--command-log", log.to_str().unwrap()],
        );
        thread::spawn(move || opi_spawn::discover_probes(&program, ORPHAN_CHILD_LIFETIME));
        let started = Instant::now();
        while lines_of(&log, "heartbeat") == 0 {
            assert!(started.elapsed() < ORPHAN_BOUND, "discovery never started");
            thread::sleep(SCRIPTED_HEARTBEAT);
        }
        println!("blocking");
        thread::sleep(ORPHAN_CHILD_LIFETIME);
        return;
    }
    let dir = kill_a_child_that_started_a_worker(ORPHAN_DISCOVERY_TEST, ORPHAN_DISCOVERY_DIR);
    assert!(
        heartbeats_stop(&dir.join("commands"), ORPHAN_BOUND),
        "the discovery still runs after its parent was killed"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// Read first child stdout line holding mark, cut from mark on
// Libtest may print before the mark on the same line
fn child_line(child: &mut std::process::Child, mark: &str) -> Option<String> {
    use std::io::BufRead;
    let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
    let (found, line) = std::sync::mpsc::channel();
    let wanted = mark.to_owned();
    thread::spawn(move || {
        let line = stdout
            .lines()
            .map_while(Result::ok)
            .find_map(|line| line.find(&wanted).map(|at| line[at..].to_owned()));
        if let Some(line) = line {
            let _ = found.send(line);
        }
    });
    line.recv_timeout(CHILD_READY_BOUND).ok()
}

// Run watch test child (middle starts leaf, prints its line)
#[cfg(target_os = "linux")]
fn watch_child(role: &str) {
    // Late leaf begins to watch only once its parent is gone
    if role == LATE_LEAF {
        let first = std::os::unix::process::parent_id();
        println!("{WATCHING_LINE}{}", std::process::id());
        let by = Instant::now() + ORPHAN_CHILD_LIFETIME;
        while std::os::unix::process::parent_id() == first && Instant::now() < by {
            thread::sleep(END_POLL);
        }
        opi_spawn::exit_with_parent();
        return thread::sleep(ORPHAN_CHILD_LIFETIME);
    }
    if role == PLAIN_MIDDLE || role == LATE_MIDDLE {
        opi_spawn::exit_at_stdin_end();
    } else {
        opi_spawn::exit_with_parent();
    }
    // Plain leaf ends with the stdin its middle holds
    if role == PLAIN_LEAF {
        opi_spawn::exit_at_stdin_end();
    }
    let mut leaf = None;
    let line = if role == LEAF || role == PLAIN_LEAF {
        format!("{WATCHING_LINE}{}", std::process::id())
    } else if role == PLAIN_MIDDLE || role == LATE_MIDDLE {
        let late = if role == LATE_MIDDLE { LATE_LEAF } else { LEAF };
        let named = [(WATCH_CHILD, std::ffi::OsStr::new(late))];
        let child = leaf.insert(opi_spawn::rerun_watched(WATCH_TEST, &named).unwrap());
        child_line(child, WATCHING_LINE).expect("no watching line from the leaf")
    } else if role == WATCHED_MIDDLE {
        let named = [(WATCH_CHILD, std::ffi::OsStr::new(PLAIN_LEAF))];
        let child = leaf.insert(opi_spawn::rerun_test(WATCH_TEST, &named).unwrap());
        child_line(child, WATCHING_LINE).expect("no watching line from the leaf")
    } else {
        panic!("unknown watch child role {role}")
    };
    println!("{line}");
    thread::sleep(ORPHAN_CHILD_LIFETIME);
    drop(leaf);
}

// Start a watch test middle, then read its leaf pid and start time
#[cfg(target_os = "linux")]
fn watch_middle(role: &str) -> (std::process::Child, u32, Option<u64>) {
    let named = [(WATCH_CHILD, std::ffi::OsStr::new(role))];
    let mut middle = if role == WATCHED_MIDDLE {
        opi_spawn::rerun_watched(WATCH_TEST, &named)
    } else {
        opi_spawn::rerun_test(WATCH_TEST, &named)
    }
    .unwrap();
    let line = child_line(&mut middle, WATCHING_LINE).expect("no watching line from the middle");
    let leaf: u32 = line[WATCHING_LINE.len()..].trim().parse().unwrap();
    let started = opi_spawn::process_start_times(&[leaf]).unwrap()[0];
    (middle, leaf, started)
}

// Whether the process that started then still runs
#[cfg(target_os = "linux")]
fn still_runs(pid: u32, started: Option<u64>) -> bool {
    started.is_some() && opi_spawn::process_start_times(&[pid]).unwrap()[0] == started
}

// Whether the process that started then is gone within the bound
#[cfg(target_os = "linux")]
fn ended_within(pid: u32, started: Option<u64>, bound: Duration) -> bool {
    let by = Instant::now() + bound;
    while still_runs(pid, started) && Instant::now() < by {
        thread::sleep(END_POLL);
    }
    !still_runs(pid, started)
}

// Kill a watch test middle, then whether its leaf ends within bound
#[cfg(target_os = "linux")]
fn leaf_ends_with(mut middle: std::process::Child, leaf: u32, started: Option<u64>) -> bool {
    middle.kill().unwrap();
    middle.wait().unwrap();
    ended_within(leaf, started, opi_spawn::WATCH_BOUND)
}

// Watched rerun child runs until its parent is gone, then exits
// A plain rerun child of a watched one is not handed its parent id
#[cfg(target_os = "linux")]
#[test]
fn a_watched_rerun_child_exits_once_its_parent_is_gone() {
    if let Ok(role) = std::env::var(WATCH_CHILD) {
        return watch_child(&role);
    }
    let (middle, leaf, started) = watch_middle(PLAIN_MIDDLE);
    thread::sleep(opi_spawn::WATCH_BOUND);
    let early = !still_runs(leaf, started);
    let gone = leaf_ends_with(middle, leaf, started);
    assert!(!early, "the watched leaf ended while its parent ran");
    assert!(
        gone,
        "the watched leaf still runs after its parent was killed"
    );
    let (middle, leaf, started) = watch_middle(WATCHED_MIDDLE);
    thread::sleep(opi_spawn::WATCH_BOUND);
    let kept = still_runs(leaf, started);
    let gone = leaf_ends_with(middle, leaf, started);
    assert!(kept, "a plain leaf of a watched middle ended while it ran");
    assert!(gone, "a plain leaf still runs after its stdin ended");
    // Parent that died before the watch began is still seen
    let (middle, leaf, started) = watch_middle(LATE_MIDDLE);
    let gone = leaf_ends_with(middle, leaf, started);
    assert!(
        gone,
        "a leaf that began to watch after its parent died still runs"
    );
}

// Rerun child that reads its stdin exits once it ends and not before
#[test]
fn a_rerun_child_exits_once_its_stdin_ends() {
    if std::env::var_os(STDIN_END_CHILD).is_some() {
        opi_spawn::exit_at_stdin_end();
        println!("{READING_LINE}");
        thread::sleep(ORPHAN_CHILD_LIFETIME);
        return;
    }
    let named = [(STDIN_END_CHILD, std::ffi::OsStr::new("1"))];
    let mut child = opi_spawn::rerun_test(STDIN_END_TEST, &named).unwrap();
    child_line(&mut child, READING_LINE).expect("no reading line from the child");
    thread::sleep(opi_spawn::WATCH_BOUND);
    let early = child.try_wait().unwrap();
    drop(child.stdin.take());
    let by = Instant::now() + opi_spawn::WATCH_BOUND;
    let mut ended = child.try_wait().unwrap();
    while ended.is_none() && Instant::now() < by {
        thread::sleep(END_POLL);
        ended = child.try_wait().unwrap();
    }
    if ended.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert_eq!(early, None, "the child ended while its stdin was open");
    assert!(
        ended.is_some(),
        "the child still runs after its stdin ended"
    );
}

// Session worker pids in start order once the hub log names count
async fn hub_worker_pids(hub: &StopHub, count: usize) -> Vec<u32> {
    let by = Instant::now() + STOP_STAGE_BOUND;
    loop {
        let pids: Vec<u32> = hub
            .hub_log()
            .lines()
            .filter(|line| line.contains("start: session "))
            .filter_map(|line| line.split_once("worker pid ")?.1.trim().parse().ok())
            .collect();
        if pids.len() >= count {
            assert_eq!(pids.len(), count, "{}", hub.hub_log());
            return pids;
        }
        assert!(Instant::now() < by, "{}", hub.hub_log());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Fail unless the process pid ends within bound of since
async fn gone_within(pid: u32, since: Instant, bound: Duration) {
    while !opi_spawn::process_gone(pid).expect("the process check runs") {
        assert!(
            since.elapsed() < bound,
            "process {pid} still runs {:?} after the mark",
            since.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Kill the hub hard and fail unless every pid ends within bound
async fn hub_killed_workers_gone(hub: &mut StopHub, pids: &[u32], bound: Duration) {
    let killed = Instant::now();
    hub.process.kill().unwrap();
    hub.process.wait().unwrap();
    for &pid in pids {
        gone_within(pid, killed, bound).await;
    }
}

// opi-hub killed hard with two idle sessions
// Each worker releases on its closed input and ends in time
#[tokio::test(flavor = "multi_thread")]
async fn idle_workers_let_go_and_end_when_the_hub_is_gone_by_a_hard_kill() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("hub-gone-idle");
    let log = dir.join("commands.log");
    let args = [
        "success",
        "--command-log",
        log.to_str().unwrap(),
        "--scripted-probes",
        "success,success",
    ];
    let mut hub = StopHub::start(
        "idle_workers_let_go_and_end_when_the_hub_is_gone_by_a_hard_kill",
        &dir,
        &args,
    );
    let mut clients = Vec::new();
    for probe in ["scripted-probe-0", "scripted-probe-1"] {
        let mut client = hub.client().await;
        let attached = attach(
            &mut client,
            serde_json::json!({"probe": probe, "under_reset": false}),
        )
        .await;
        assert!(attached.result.is_some(), "{attached:?}");
        clients.push(client);
    }
    let pids = hub_worker_pids(&hub, 2).await;
    // Each listed probe logs to the log path plus its index
    let logs = [0, 1].map(|index| PathBuf::from(format!("{}.{index}", log.display())));
    // Workers log their own shutdown before the kill
    let before = logs.clone().map(|log| stamped_count(&log, "shutdown"));
    hub_killed_workers_gone(&mut hub, &pids, ORPHAN_BOUND).await;
    for (log, before) in logs.iter().zip(before) {
        assert_eq!(
            stamped_count(log, "shutdown"),
            before + 1,
            "{:?}",
            logged(log)
        );
    }
    drop(clients);
    let _ = std::fs::remove_dir_all(dir);
}

// opi-hub killed hard during a stalled read of the one session
// Its worker ends the read then releases the probe and ends in time
#[tokio::test(flavor = "multi_thread")]
async fn a_worker_mid_read_finishes_it_then_lets_go_and_ends_when_the_hub_is_gone_by_a_hard_kill() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("hub-gone-read");
    let log = dir.join("commands.log");
    let hold = dir.join("hold");
    let args = [
        "stall-between-chunks",
        "--command-log",
        log.to_str().unwrap(),
        "--log-times",
        "--probe-hold",
        hold.to_str().unwrap(),
    ];
    let mut hub = StopHub::start(
        "a_worker_mid_read_finishes_it_then_lets_go_and_ends_when_the_hub_is_gone_by_a_hard_kill",
        &dir,
        &args,
    );
    let mut owner = hub.client().await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let pids = hub_worker_pids(&hub, 1).await;
    send(
        &mut owner,
        "debug.read_memory",
        stall_read(&session, STALL_READ_BYTES),
    )
    .await;
    logged_at_least(&log, "read_memory", 1).await;
    let deadlines = CommandDeadlines::FROZEN;
    let bound = deadlines.memory + deadlines.release_bound() + STOP_MARGIN;
    hub_killed_workers_gone(&mut hub, &pids, bound).await;
    assert!(!hold.exists(), "the probe hold is left: {:?}", logged(&log));
    let lines = logged(&log);
    let read = lines
        .iter()
        .find(|line| untimed(line) == "read_memory")
        .unwrap();
    let release = format!("release {}", pids[0]);
    let released = lines
        .iter()
        .find(|line| untimed(line) == release)
        .unwrap_or_else(|| panic!("no {release} line: {lines:?}"));
    // Read end mark is its start plus every chunk hold
    let chunks = u32::try_from(STALL_READ_BYTES / CHUNK_BYTES).unwrap();
    let chunk_holds = u64::try_from((STALL_CHUNK * chunks).as_millis()).unwrap();
    assert!(stamp(released) >= stamp(read) + chunk_holds, "{lines:?}");
    let _ = std::fs::remove_dir_all(dir);
}

// Rerun test as child with variable naming fresh directory
// Wait for blocking line (worker running), then kill and reap child
//   return: directory
fn kill_a_child_that_started_a_worker(test: &str, variable: &str) -> PathBuf {
    let dir = command_log("orphan-parent");
    std::fs::create_dir_all(&dir).unwrap();
    let mut child = opi_spawn::rerun_test(test, &[(variable, dir.as_os_str())]).unwrap();
    // Reader stops at the line (worker left running may hold pipes)
    let reached = child_line(&mut child, "blocking");
    child.kill().unwrap();
    child.wait().unwrap();
    reached.expect("the child never blocked its worker");
    dir
}

// Worker slow to release (over 1 s) waited for within Shutdown class
#[test]
fn a_worker_slow_to_release_is_not_killed_at_shutdown() {
    let log = command_log("slow-shutdown");
    let worker = WorkerSupervisor::start(SupervisorConfig {
        program: WorkerProgram::scripted(
            worker_path(),
            &["slow-shutdown", "--command-log", log.to_str().unwrap()],
        ),
        ..supervisor_config("slow-shutdown", 4)
    })
    .unwrap();
    assert_eq!(worker.shutdown(), Ok(()));
    assert_eq!(logged(&log), ["hello", "shutdown"]);
    let _ = std::fs::remove_file(&log);
}

#[test]
fn flash_commands_wait_for_the_flash_deadline() {
    // Scenario delayed answers each command after 250 ms
    let worker = WorkerSupervisor::start(SupervisorConfig {
        deadlines: CommandDeadlines {
            flash_idle: Some(Duration::from_secs(2)),
            ..CommandDeadlines::uniform(Duration::from_millis(50))
        },
        ..supervisor_config("delayed", 4)
    })
    .unwrap();
    attach_worker(&worker);
    assert!(matches!(
        worker.request(WorkerCommand::FlashErase {
            erase_all: false,
            region: opi_protocol::FlashRegion::Main,
            authorize_destructive: true,
            range: None,
        }),
        Ok(WorkerReply::FlashResult { .. })
    ));
    let image = one_byte_image("flash-deadline");
    let programmed = worker.request(program_image(&image, true));
    let _ = std::fs::remove_file(&image);
    assert!(
        matches!(programmed, Ok(WorkerReply::FlashResult { .. })),
        "{programmed:?}"
    );
    assert_eq!(
        worker.request(WorkerCommand::Run),
        Err(WorkerError::Timeout)
    );
    worker.shutdown().unwrap();
}

// Supervisor reads past progress reports to flash result
// Worker sends first and last report of each stage before result
#[test]
fn a_flash_read_past_its_progress_gets_the_same_result() {
    let worker = supervisor("success", 4);
    attach_worker(&worker);
    let image = one_byte_image("flash-progress");
    let program = |verify| program_image(&image, verify);
    let flashes = [
        (
            program(true),
            WorkerReply::FlashResult {
                bytes_written: 1,
                outcome: opi_protocol::FlashOutcome::Verified,
                restarted: true,
                rtt_control_block: None,
                lowest_address: Some(0x0800_0000),
                warnings: Vec::new(),
                reset_halted: false,
                verify_effect: None,
            },
        ),
        (
            program(false),
            WorkerReply::FlashResult {
                bytes_written: 1,
                outcome: opi_protocol::FlashOutcome::Programmed,
                restarted: true,
                rtt_control_block: None,
                lowest_address: Some(0x0800_0000),
                warnings: Vec::new(),
                reset_halted: false,
                verify_effect: None,
            },
        ),
        (
            WorkerCommand::FlashErase {
                erase_all: false,
                region: opi_protocol::FlashRegion::Main,
                authorize_destructive: true,
                range: None,
            },
            WorkerReply::FlashResult {
                bytes_written: 0,
                outcome: opi_protocol::FlashOutcome::Erased,
                restarted: false,
                rtt_control_block: None,
                lowest_address: None,
                warnings: Vec::new(),
                reset_halted: false,
                verify_effect: None,
            },
        ),
    ];
    for (command, result) in flashes {
        assert_eq!(worker.request(command).unwrap(), result);
        // No progress line left on link for next command
        assert_eq!(
            worker
                .request(WorkerCommand::Halt { timeout_ms: 1000 })
                .unwrap(),
            WorkerReply::Ack {
                stop_reason: Some(StopReason::UserHalt),
                watchpoints: Vec::new(),
                semihosting: None,
            }
        );
    }
    worker.shutdown().unwrap();
    let _ = std::fs::remove_file(&image);
}

// Scripted flash: first and last report per claimed stage, then result
// Reports carry flash request id, status sends none
#[test]
fn the_scripted_worker_reports_each_stage_before_a_flash_result() {
    use opi_protocol::FlashStage;
    use std::io::BufRead;
    let image = one_byte_image("flash-stages");
    let (mut worker, output) =
        WorkerProcess::start(&WorkerProgram::scripted(worker_path(), &["success"])).unwrap();
    let (sender, lines) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for line in std::io::BufReader::new(output)
            .lines()
            .map_while(Result::ok)
        {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let reply = |worker: &mut WorkerProcess, awaited: &str| {
        let line = next_reply(&lines, worker, awaited);
        let reply: ReplyEnvelope = serde_json::from_str(&line).unwrap();
        (reply.request_id, reply.body)
    };
    send_command(
        &mut worker,
        1,
        WorkerCommand::Hello {
            parent_pid: std::process::id(),
        },
    );
    assert!(matches!(
        reply(&mut worker, "hello"),
        (1, WorkerReply::Ready { .. })
    ));
    send_command(
        &mut worker,
        2,
        WorkerCommand::Attach {
            target: Some("STM32F072RB".into()),
            transport: Some(opi_protocol::TargetTransport::Swd),
            under_reset: false,
            speed_khz: None,
            semihosting: false,
            client_running: false,
        },
    );
    assert!(matches!(
        reply(&mut worker, "attach"),
        (2, WorkerReply::Attached { .. })
    ));
    send_command(&mut worker, 3, program_image(&image, true));
    let mut sent = Vec::new();
    for stage in [FlashStage::Erase, FlashStage::Program, FlashStage::Verify] {
        for bytes_done in [0, 1] {
            sent.push(reply(&mut worker, "a program's progress"));
            assert_eq!(
                sent.last().unwrap(),
                &(
                    3,
                    WorkerReply::FlashProgress {
                        stage,
                        bytes_done,
                        total_bytes: 1,
                    }
                ),
                "{sent:?}"
            );
        }
    }
    assert_eq!(
        reply(&mut worker, "the program"),
        (
            3,
            WorkerReply::FlashResult {
                bytes_written: 1,
                outcome: opi_protocol::FlashOutcome::Verified,
                restarted: true,
                rtt_control_block: None,
                lowest_address: Some(0x0800_0000),
                warnings: Vec::new(),
                reset_halted: false,
                verify_effect: None,
            }
        )
    );
    send_command(&mut worker, 4, WorkerCommand::Status);
    assert!(matches!(
        reply(&mut worker, "status"),
        (4, WorkerReply::Status { .. })
    ));
    worker.terminate().unwrap();
    let _ = std::fs::remove_file(&image);
}

#[test]
fn crash_restarts_generation() {
    let worker = supervisor("crash", 4);
    let generation = worker.generation();
    assert_eq!(
        worker.request(WorkerCommand::Halt { timeout_ms: 1000 }),
        Err(WorkerError::Crashed)
    );
    assert!(worker.generation() > generation);
}

#[test]
fn stale_generation_is_ignored_before_matching_reply() {
    let worker = supervisor("stale-generation", 4);
    attach_worker(&worker);
    let generation = worker.generation();
    assert_eq!(
        worker
            .request(WorkerCommand::Halt { timeout_ms: 1000 })
            .unwrap(),
        WorkerReply::Ack {
            stop_reason: Some(StopReason::UserHalt),
            watchpoints: Vec::new(),
            semihosting: None,
        }
    );
    assert_eq!(worker.generation(), generation);
    worker.shutdown().unwrap();
}

#[test]
fn delayed_reply_arrives_within_deadline() {
    let worker = supervisor("delayed", 4);
    attach_worker(&worker);
    assert!(matches!(
        worker.request_with_timeout(
            WorkerCommand::Halt { timeout_ms: 1000 },
            Duration::from_secs(1)
        ),
        Ok(WorkerReply::Ack {
            stop_reason: Some(StopReason::UserHalt),
            ..
        })
    ));
    worker.shutdown().unwrap();
}

// Probes into capacity 1, one detect held and one slotted, see full
// First waits for room, probes must land within about 4 s
const QUEUE_PROBES: usize = 3;
// Marks failure only (refused probe answers at once)
const QUEUE_FULL_BOUND: Duration = Duration::from_secs(10);

fn blocked_detect() -> WorkerCommand {
    WorkerCommand::Detect { transport: None }
}

#[test]
fn queue_pressure_returns_typed_full_error() {
    // No command log, so every detect blocks until deadline kill
    let worker = Arc::new(supervisor("detect-block-once", 1));
    let first = {
        let worker = Arc::clone(&worker);
        thread::spawn(move || worker.request(blocked_detect()))
    };
    let (results, answers) = std::sync::mpsc::channel();
    let probes: Vec<_> = (0..QUEUE_PROBES)
        .map(|_| {
            let (worker, results) = (Arc::clone(&worker), results.clone());
            thread::spawn(move || {
                results.send(worker.try_request(blocked_detect())).unwrap();
            })
        })
        .collect();
    let full = std::iter::from_fn(|| answers.recv_timeout(QUEUE_FULL_BOUND).ok())
        .find(|answer| *answer == Err(WorkerError::QueueFull));
    assert_eq!(full, Some(Err(WorkerError::QueueFull)));
    worker.shutdown().unwrap();
    assert!(first.join().unwrap().is_err());
    for probe in probes {
        probe.join().unwrap();
    }
}

#[test]
fn scripted_worker_rejects_target_commands_until_attached() {
    let worker = supervisor("success", 4);
    let read = || {
        worker.request(WorkerCommand::ReadMemory {
            address: 0x2000_0000,
            length: 4,
            access_width: None,
        })
    };
    let not_attached = |result: Result<WorkerReply, WorkerError>| {
        matches!(
            result,
            Err(WorkerError::Typed {
                code: WorkerErrorCode::NotAttached,
                ..
            })
        )
    };
    assert!(not_attached(read()));
    attach_worker(&worker);
    assert!(matches!(
        worker.request(WorkerCommand::Attach {
            target: Some("STM32F072RB".into()),
            transport: Some(opi_protocol::TargetTransport::Swd),
            under_reset: false,
            speed_khz: None,
            semihosting: false,
            client_running: false,
        }),
        Err(WorkerError::Typed {
            code: WorkerErrorCode::AlreadyAttached,
            ..
        })
    ));
    assert!(matches!(read(), Ok(WorkerReply::Memory { .. })));
    assert_eq!(
        worker.request(WorkerCommand::Detach),
        Ok(WorkerReply::Detached {
            initial_state: DetachState::Running,
            resulting_state: DetachState::Unknown,
            reason: Some(WorkerDetachReason::ReleaseNotObserved),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
        })
    );
    assert!(not_attached(read()));
    worker.shutdown().unwrap();
}

fn worker_status(worker: &WorkerSupervisor) -> Result<WorkerReply, WorkerError> {
    worker.request(WorkerCommand::Status)
}

fn status_running() -> WorkerReply {
    WorkerReply::Status {
        run_state: WorkerRunState::Running,
        stop_reason: None,
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }
}

fn status_halted(reason: StopReason) -> WorkerReply {
    WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(reason),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }
}

fn is_not_attached(result: &Result<WorkerReply, WorkerError>) -> bool {
    matches!(
        result,
        Err(WorkerError::Typed {
            code: WorkerErrorCode::NotAttached,
            ..
        })
    )
}

const SCRIPTED_STOP_REASONS: [(StopReason, &str); 7] = [
    (StopReason::UserHalt, "user_halt"),
    (StopReason::Breakpoint, "breakpoint"),
    (StopReason::Watchpoint, "watchpoint"),
    (StopReason::Fault, "fault"),
    (StopReason::Reset, "reset"),
    (StopReason::Step, "step"),
    (StopReason::Unknown, "unknown"),
];

// Status refused without core, then follows run state, no restart
#[test]
fn scripted_worker_status_follows_the_core_run_state() {
    let worker = supervisor("success", 4);
    let generation = worker.generation();
    assert!(is_not_attached(&worker_status(&worker)));
    attach_worker(&worker);
    assert_eq!(worker_status(&worker), Ok(status_running()));
    assert_eq!(worker_status(&worker), Ok(status_running()));
    let sequence = [
        (
            WorkerCommand::Halt { timeout_ms: 1000 },
            status_halted(StopReason::UserHalt),
        ),
        (
            WorkerCommand::Halt { timeout_ms: 1000 },
            status_halted(StopReason::UserHalt),
        ),
        (WorkerCommand::Run, status_running()),
        (
            WorkerCommand::Halt { timeout_ms: 1000 },
            status_halted(StopReason::UserHalt),
        ),
        (WorkerCommand::Step, status_halted(StopReason::Step)),
        (WorkerCommand::Run, status_running()),
        (
            WorkerCommand::ResetHalt { timeout_ms: 1000 },
            status_halted(StopReason::Reset),
        ),
        (WorkerCommand::Reset, status_running()),
        (
            WorkerCommand::Halt { timeout_ms: 1000 },
            status_halted(StopReason::UserHalt),
        ),
        (WorkerCommand::Step, status_halted(StopReason::Step)),
        (WorkerCommand::Reset, status_running()),
    ];
    for (command, expected) in sequence {
        let label = format!("{command:?}");
        assert!(worker.request(command).is_ok(), "{label}");
        assert_eq!(
            worker_status(&worker),
            Ok(expected.clone()),
            "after {label}"
        );
        assert_eq!(worker_status(&worker), Ok(expected), "again after {label}");
    }
    assert_eq!(
        worker.request(WorkerCommand::Detach),
        Ok(WorkerReply::Detached {
            initial_state: DetachState::Running,
            resulting_state: DetachState::Unknown,
            reason: Some(WorkerDetachReason::ReleaseNotObserved),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
        })
    );
    assert!(is_not_attached(&worker_status(&worker)));
    let attached = worker.request(WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: true,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    });
    assert!(
        matches!(attached, Ok(WorkerReply::Attached { .. })),
        "{attached:?}"
    );
    assert_eq!(worker_status(&worker), Ok(status_halted(StopReason::Reset)));
    assert_eq!(worker.generation(), generation);
    worker.shutdown().unwrap();
}

// With --self-halt-after-text the core runs on until an RTT read returned
// text, again after each start
#[test]
fn a_scripted_self_halt_waits_for_rtt_text_after_each_start() {
    let worker = WorkerSupervisor::start(SupervisorConfig {
        program: WorkerProgram::scripted(
            worker_path(),
            &["rtt", "--self-halt", "breakpoint", "--self-halt-after-text"],
        ),
        ..supervisor_config("rtt", 4)
    })
    .unwrap();
    attach_worker(&worker);
    let read = |channel| {
        let poll = WorkerCommand::RttPoll {
            channel,
            max_bytes: opi_protocol::RttReadBytes::new(64).unwrap(),
        };
        match worker.request(poll) {
            Ok(WorkerReply::RttData { data, .. }) => data,
            other => panic!("no RTT data: {other:?}"),
        }
    };
    let image = one_byte_image("self-halt-after-text");
    let starts = [
        WorkerCommand::Run,
        WorkerCommand::Reset,
        program_image(&image, false),
        WorkerCommand::Run,
    ];
    for (nth, start) in starts.into_iter().enumerate() {
        let label = format!("start {nth} {start:?}");
        assert!(worker.request(start).is_ok(), "{label}");
        // The attach fills channel 0 with text, channel 1 stays empty
        let scan = opi_protocol::RttScan::Ram;
        let attached = worker.request(WorkerCommand::RttAttach { scan });
        assert!(
            matches!(attached, Ok(WorkerReply::RttAttached { .. })),
            "{label} {attached:?}"
        );
        assert_eq!(read(1), b"", "{label}");
        assert_eq!(worker_status(&worker), Ok(status_running()), "{label}");
        assert_ne!(read(0), b"", "{label}");
        assert_eq!(
            worker_status(&worker),
            Ok(status_halted(StopReason::Breakpoint)),
            "{label}"
        );
    }
    let _ = std::fs::remove_file(image);
    worker.shutdown().unwrap();
}

// With --self-halt <reason> running core reads halted at next status
// Same after each run, halt by command keeps its own reason
#[test]
fn scripted_worker_status_reports_a_scripted_self_halt() {
    for (reason, wire) in SCRIPTED_STOP_REASONS {
        let worker = WorkerSupervisor::start(SupervisorConfig {
            program: WorkerProgram::scripted(worker_path(), &["success", "--self-halt", wire]),
            ..supervisor_config("success", 4)
        })
        .unwrap();
        let generation = worker.generation();
        assert!(is_not_attached(&worker_status(&worker)), "{wire}");
        attach_worker(&worker);
        assert_eq!(worker_status(&worker), Ok(status_halted(reason)), "{wire}");
        assert_eq!(worker_status(&worker), Ok(status_halted(reason)), "{wire}");
        assert!(worker.request(WorkerCommand::Run).is_ok(), "{wire}");
        assert_eq!(
            worker_status(&worker),
            Ok(status_halted(reason)),
            "{wire} after run"
        );
        assert!(
            worker
                .request(WorkerCommand::Halt { timeout_ms: 1000 })
                .is_ok(),
            "{wire}"
        );
        assert_eq!(
            worker_status(&worker),
            Ok(status_halted(reason)),
            "{wire} after halt"
        );
        assert!(worker.request(WorkerCommand::Detach).is_ok(), "{wire}");
        let attached = worker.request(WorkerCommand::Attach {
            target: Some("STM32F072RB".into()),
            transport: Some(opi_protocol::TargetTransport::Swd),
            under_reset: true,
            speed_khz: None,
            semihosting: false,
            client_running: false,
        });
        assert!(
            matches!(attached, Ok(WorkerReply::Attached { .. })),
            "{wire} {attached:?}"
        );
        assert_eq!(
            worker_status(&worker),
            Ok(status_halted(StopReason::Reset)),
            "{wire} attached under reset"
        );
        assert_eq!(worker.generation(), generation, "{wire}");
        worker.shutdown().unwrap();
    }
}

#[test]
fn shutdown_terminates_the_process_and_closes_the_supervisor() {
    let worker = supervisor("success", 1);
    worker.shutdown().unwrap();
    assert_eq!(
        worker.request(WorkerCommand::Halt { timeout_ms: 1000 }),
        Err(WorkerError::Stopped)
    );
}

// hub.status answers exactly its contract schema fields
// Each field of schema type, values of this hub
#[tokio::test]
async fn hub_status_returns_exactly_the_contract_fields() {
    let contract: serde_json::Value = serde_json::from_slice(
        &std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/openrpc.json"))
            .unwrap(),
    )
    .unwrap();
    let schema = contract["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| method["name"] == "hub.status")
        .unwrap()["result"]["schema"]
        .clone();
    let root = std::env::temp_dir().join("opi-hub-status-fields");
    let discovery_path = root.join("endpoint.json");
    let log_dir = root.join("logs");
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog())
            .with_directories(discovery_path.clone(), log_dir.clone()),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut socket = dial_task(&task).await.unwrap();
    let mut answers = Vec::new();
    for id in 1..=2 {
        socket
            .send(Message::Text(
                serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "hub.status"})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
        let response: RpcResponse = serde_json::from_str(&text).unwrap();
        answers.push(response.result.unwrap());
    }
    let status = answers[0].as_object().unwrap();
    let mut fields: Vec<&str> = status.keys().map(String::as_str).collect();
    fields.sort_unstable();
    let mut required: Vec<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    required.sort_unstable();
    let mut properties: Vec<&str> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    properties.sort_unstable();
    assert_eq!(fields, required);
    // Logging is only optional field, absent without log file
    let mut known = required.clone();
    known.push("logging");
    known.sort_unstable();
    assert_eq!(properties, known);
    assert!(!status.contains_key("logging"));
    // Parse reply as typed result
    let typed: opi_protocol::HubStatusResult = serde_json::from_value(answers[0].clone()).unwrap();
    assert_eq!(typed.logging, None);
    assert_eq!(serde_json::to_value(&typed).unwrap(), answers[0]);
    assert_eq!(schema["additionalProperties"], false);
    for (name, value) in status {
        match schema["properties"][name]["type"].as_str().unwrap() {
            "string" => assert!(value.is_string(), "{name}: {value}"),
            "integer" => assert!(value.is_u64(), "{name}: {value}"),
            other => panic!("{name}: a schema type this test does not know: {other}"),
        }
    }
    assert_eq!(status["api_version"], RPC_API_VERSION);
    assert_eq!(status["hub_version"], opi_hub::HUB_VERSION);
    assert_eq!(status["pid"], std::process::id());
    assert_eq!(status["endpoint"], format!("wss://{}", task.local_addr()));
    for (name, path) in [("discovery_path", &discovery_path), ("log_dir", &log_dir)] {
        assert_eq!(status[name], path.to_string_lossy().as_ref(), "{name}");
        assert!(
            Path::new(status[name].as_str().unwrap()).is_absolute(),
            "{name}"
        );
    }
    assert!(answers[1]["uptime_ms"].as_u64() >= status["uptime_ms"].as_u64());
    task.shutdown().await;
}

// Fallback path with port held by other listener
// Only candidate skipped, no hub port left, error has no OS code
#[tokio::test]
async fn a_held_fallback_endpoint_reports_no_hub_port() {
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let error = HubServer::for_test(
        EndpointConfig {
            endpoint: Some(held.local_addr().unwrap()),
            exact: false,
        },
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 1), shipped_catalog()),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "no opi-hub port available");
    assert_eq!(error.raw_os_error(), None, "{error}");
}

// Same held port asked exactly (bind OS error comes back)
#[tokio::test]
async fn a_held_exact_endpoint_reports_the_os_error() {
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let error = HubServer::for_test(
        EndpointConfig::exact(held.local_addr().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 1), shipped_catalog()),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse, "{error}");
    assert!(error.raw_os_error().is_some(), "{error}");
}

#[tokio::test]
async fn hub_status_reports_logging_ok_for_a_hub_with_a_log_file() {
    let contract = published_contract();
    let schema = &contract["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| method["name"] == "hub.status")
        .unwrap()["result"]["schema"];
    let health = schema["properties"]["logging"]["$ref"]
        .as_str()
        .and_then(|path| path.strip_prefix("#/components/schemas/"))
        .unwrap();
    let ok = contract["components"]["schemas"][health]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|variant| variant["properties"]["state"]["const"] == "ok")
        .unwrap();
    let run_dir = fresh_run_dir("opi-hub-status-logging");
    // Leaked to live as long as test process, as binary log does
    // Process-global log never installed here
    let log: &'static HubLog = Box::leak(Box::new(HubLog::open(&run_dir.join("logs")).unwrap()));
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog())
            .with_directories(run_dir.join("endpoint.json"), run_dir.join("logs"))
            .with_hub_log(log),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut socket = dial_task(&task).await.unwrap();
    socket
        .send(Message::Text(
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "hub.status"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
    let status = serde_json::from_str::<RpcResponse>(&text)
        .unwrap()
        .result
        .unwrap();
    for name in schema["required"].as_array().unwrap() {
        assert!(status.get(name.as_str().unwrap()).is_some(), "{name}");
    }
    let logging = status["logging"].as_object().unwrap();
    let mut fields: Vec<&str> = logging.keys().map(String::as_str).collect();
    fields.sort_unstable();
    let mut required: Vec<&str> = ok["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    required.sort_unstable();
    assert_eq!(fields, required);
    assert_eq!(logging["state"], "ok");
    assert_eq!(logging["stopped_sinks"], serde_json::json!([]));
    assert_eq!(ok["properties"]["stopped_sinks"]["maxItems"], 0);
    // Parse reply as typed result
    let typed: opi_protocol::HubStatusResult = serde_json::from_value(status.clone()).unwrap();
    assert_eq!(
        typed.logging,
        Some(opi_protocol::LogHealth::Ok {
            stopped_sinks: vec![]
        })
    );
    task.shutdown().await;
}

#[tokio::test]
async fn hub_status_reports_a_stopped_hub_log_as_degraded() {
    let contract = published_contract();
    let schema = &contract["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| method["name"] == "hub.status")
        .unwrap()["result"]["schema"];
    let health = schema["properties"]["logging"]["$ref"]
        .as_str()
        .and_then(|path| path.strip_prefix("#/components/schemas/"))
        .unwrap();
    let degraded = contract["components"]["schemas"][health]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|variant| variant["properties"]["state"]["const"] == "degraded")
        .unwrap();
    let sink = &contract["components"]["schemas"]["StoppedSink"]["properties"];
    let run_dir = fresh_run_dir("opi-hub-status-degraded");
    // Directory at rollover path hub.log.1 makes rollover fail everywhere
    std::fs::create_dir_all(run_dir.join("logs").join("hub.log.1").join("kept")).unwrap();
    let log: &'static HubLog = Box::leak(Box::new(
        HubLog::open_with_cap(&run_dir.join("logs"), HUB_LOG_MIN_CAP_BYTES).unwrap(),
    ));
    // Each line cut to cap, so second one rolls file over
    let line = "x".repeat(usize::try_from(HUB_LOG_MIN_CAP_BYTES).unwrap());
    for _ in 0..2 {
        log.write_line(&line);
    }
    assert!(log.stopped());
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog())
            .with_directories(run_dir.join("endpoint.json"), run_dir.join("logs"))
            .with_hub_log(log),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut socket = dial_task(&task).await.unwrap();
    socket
        .send(Message::Text(
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "hub.status"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
    let status = serde_json::from_str::<RpcResponse>(&text)
        .unwrap()
        .result
        .unwrap();
    let logging = status["logging"].as_object().unwrap();
    let mut fields: Vec<&str> = logging.keys().map(String::as_str).collect();
    fields.sort_unstable();
    let mut required: Vec<&str> = degraded["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    required.sort_unstable();
    assert_eq!(fields, required);
    assert_eq!(logging["state"], "degraded");
    assert_eq!(
        logging["stopped_sinks"],
        serde_json::json!([{"sink": "hub", "reason": "rotation_failed"}])
    );
    // Parse reply as typed result
    let typed: opi_protocol::HubStatusResult = serde_json::from_value(status.clone()).unwrap();
    assert_eq!(
        typed.logging,
        Some(opi_protocol::LogHealth::Degraded {
            stopped_sinks: vec![opi_protocol::StoppedSink {
                sink: opi_protocol::LogSink::Hub,
                reason: opi_protocol::SinkStopReason::RotationFailed,
            }],
        })
    );
    assert!(
        sink["sink"]["enum"]
            .as_array()
            .unwrap()
            .contains(&"hub".into())
    );
    assert!(
        sink["reason"]["enum"]
            .as_array()
            .unwrap()
            .contains(&"rotation_failed".into())
    );
    task.shutdown().await;
}

#[tokio::test]
async fn websocket_serves_status_and_enforces_negotiation() {
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog()),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut socket = dial_task(&task).await.unwrap();
    socket
        .send(Message::Text(
            r#"{"jsonrpc":"2.0","id":1,"method":"hub.status"}"#.into(),
        ))
        .await
        .unwrap();
    let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
    let response: RpcResponse = serde_json::from_str(&text).unwrap();
    assert_eq!(response.result.unwrap()["api_version"], RPC_API_VERSION);
    socket
        .send(Message::Text(
            r#"{"jsonrpc":"2.0","id":2,"method":"session.list"}"#.into(),
        ))
        .await
        .unwrap();
    let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
    let response: RpcResponse = serde_json::from_str(&text).unwrap();
    assert_eq!(response.error.unwrap().code, -32014);
    socket
        .send(Message::Text(
            r#"{"jsonrpc":"2.0","id":3,"method":"hub.negotiate","params":{"client_api_version":"0.4.0"}}"#.into(),
        ))
        .await
        .unwrap();
    let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
    let response: RpcResponse = serde_json::from_str(&text).unwrap();
    assert_eq!(response.result.unwrap()["accepted"], true);
    socket
        .send(Message::Text(
            r#"{"jsonrpc":"2.0","id":4,"method":"probe.list"}"#.into(),
        ))
        .await
        .unwrap();
    let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
    let response: RpcResponse = serde_json::from_str(&text).unwrap();
    let listed: ProbeListResult = serde_json::from_value(response.result.unwrap()).unwrap();
    assert_eq!(listed.probes[0].selector, "scripted-probe");
    socket
        .send(Message::Text(
            r#"{"jsonrpc":"2.0","id":5,"method":"session.attach","params":{"client_id":"display-only","probe":"scripted-probe","transport":"swd","under_reset":true}}"#.into(),
        ))
        .await
        .unwrap();
    let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
    let response: RpcResponse = serde_json::from_str(&text).unwrap();
    // Session ids opaque and random (only shape known)
    let session_id = response.result.unwrap()["status"]["session_id"].clone();
    let text = session_id.as_str().unwrap();
    assert_eq!(text.len(), "sess-".len() + 32, "{text}");
    assert!(text.starts_with("sess-"), "{text}");
    assert!(
        text[5..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "{text}"
    );
    socket
        .send(Message::Text(
            r#"{"jsonrpc":"2.0","id":6,"method":"session.subscribe"}"#.into(),
        ))
        .await
        .unwrap();
    let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
    let response: RpcResponse = serde_json::from_str(&text).unwrap();
    let snapshot = response.result.unwrap();
    assert_eq!(snapshot["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(snapshot["sessions"][0]["status"]["session_id"], session_id);
    assert_eq!(snapshot["event_seq"], 1);
    task.shutdown().await;
}

#[tokio::test]
async fn browser_origin_is_rejected_unless_allowlisted() {
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(
            supervisor_config("success", 4),
            Arc::new(StaticTargetCatalog::default()),
        ),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::ORIGIN,
        http::HeaderValue::from_static("https://browser.invalid"),
    );
    let error = dial_task_with(&task, headers).await.err().unwrap();
    assert!(
        matches!(error.downcast_ref(), Some(tokio_tungstenite::tungstenite::Error::Http(response)) if response.status() == http::StatusCode::FORBIDDEN)
    );
    task.shutdown().await;
}

// Slack for opi-hub close of stuck handshake to reach peer
const HANDSHAKE_CLOSE_MARGIN: Duration = Duration::from_secs(2);

// Silent TCP peer and half upgrade request after TLS each closed
// No reply within connect bound, normal client served meanwhile
#[tokio::test]
async fn a_websocket_handshake_that_never_finishes_is_closed_within_the_connect_bound() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(
            supervisor_config("success", 4),
            Arc::new(StaticTargetCatalog::default()),
        ),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let address = task.local_addr();
    let started = Instant::now();
    let mut silent = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut half = tls_to_task(&task).await.unwrap();
    half.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n")
        .await
        .unwrap();
    half.flush().await.unwrap();
    let mut client = negotiated(&task).await;
    let status = rpc(&mut client, "hub.status", serde_json::Value::Null).await;
    assert!(status.result.is_some(), "{status:?}");
    let deadline = started + CONNECT_BOUND + HANDSHAKE_CLOSE_MARGIN;
    let peers: [(&str, &mut (dyn tokio::io::AsyncRead + Unpin)); 2] =
        [("silent", &mut silent), ("half-upgrade", &mut half)];
    for (name, peer) in peers {
        let mut chunk = [0u8; 1024];
        let read = tokio::time::timeout_at(deadline.into(), peer.read(&mut chunk))
            .await
            .unwrap_or_else(|_| panic!("opi-hub kept the {name} peer open past the connect bound"));
        match read {
            Ok(count) => assert_eq!(count, 0, "{name}: {:?}", &chunk[..count]),
            Err(error) => assert!(
                // A TLS peer dropped with no close notify reads as an early end
                matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::UnexpectedEof
                ),
                "{name}: {error}"
            ),
        }
    }
    task.shutdown().await;
}

const ERROR_REPLY_BOUND: Duration = Duration::from_secs(5);

// Next frame as raw JSON (null id checked as JSON null)
async fn error_reply(socket: &mut Socket) -> serde_json::Value {
    let frame = tokio::time::timeout(ERROR_REPLY_BOUND, socket.next())
        .await
        .expect("no reply within the bound")
        .unwrap()
        .unwrap();
    let Message::Text(text) = frame else {
        panic!("not a text frame: {frame:?}");
    };
    serde_json::from_str(&text).unwrap()
}

fn assert_error(frame: &serde_json::Value, id: &serde_json::Value, code: i64, message: &str) {
    assert_eq!(frame["jsonrpc"], "2.0", "{frame}");
    assert_eq!(frame.get("id"), Some(id), "{frame}");
    assert_eq!(frame["error"]["code"], code, "{frame}");
    assert_eq!(frame["error"]["message"], message, "{frame}");
}

#[tokio::test]
async fn a_binary_frame_gets_invalid_request() {
    let task = hub_server(
        supervisor_config("success", 4),
        Arc::new(StaticTargetCatalog::default()),
    )
    .await;
    let mut socket = dial_task(&task).await.unwrap();
    socket
        .send(Message::Binary(vec![1, 2, 3].into()))
        .await
        .unwrap();
    let frame = error_reply(&mut socket).await;
    assert_error(
        &frame,
        &serde_json::Value::Null,
        -32600,
        "binary websocket frames are not supported",
    );
    task.shutdown().await;
}

#[tokio::test]
async fn text_that_is_not_json_gets_a_parse_error() {
    let task = hub_server(
        supervisor_config("success", 4),
        Arc::new(StaticTargetCatalog::default()),
    )
    .await;
    let mut socket = dial_task(&task).await.unwrap();
    socket
        .send(Message::Text("this is not json".into()))
        .await
        .unwrap();
    let frame = error_reply(&mut socket).await;
    assert_error(&frame, &serde_json::Value::Null, -32700, "parse error");
    task.shutdown().await;
}

#[tokio::test]
async fn a_wrong_jsonrpc_version_is_an_invalid_request() {
    let task = hub_server(
        supervisor_config("success", 4),
        Arc::new(StaticTargetCatalog::default()),
    )
    .await;
    let mut socket = dial_task(&task).await.unwrap();
    socket
        .send(Message::Text(
            r#"{"jsonrpc":"1.0","id":9,"method":"hub.status"}"#.into(),
        ))
        .await
        .unwrap();
    let frame = error_reply(&mut socket).await;
    assert_error(
        &frame,
        &serde_json::json!(9),
        -32600,
        "invalid JSON-RPC version",
    );
    task.shutdown().await;
}

// Session job panic (poisoned hub lock) gets internal error, not drop
#[tokio::test]
async fn a_session_job_that_panics_fails_with_an_internal_error() {
    let state = RpcState::with_supervisor(
        supervisor_config("success", 4),
        Arc::new(StaticTargetCatalog::default()),
    );
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        state.clone(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut socket = negotiated(&task).await;
    let held = state.clone();
    assert!(
        thread::spawn(move || held.panic_under_lock())
            .join()
            .is_err()
    );
    // Send uses id 7
    send(&mut socket, "session.subscribe", serde_json::Value::Null).await;
    let frame = error_reply(&mut socket).await;
    assert_error(
        &frame,
        &serde_json::json!(7),
        -32603,
        "session command failed",
    );
    // Drop, not shutdown: shutdown locks poisoned state
    // Test runtime ends its tasks when test returns
    drop(task);
}

fn shipped_catalog() -> Arc<HubTargetCatalog> {
    let config = CatalogConfig {
        user_target_dir: std::env::temp_dir().join("opi-client-test-no-user-targets"),
    };
    Arc::new(HubTargetCatalog::load(&config).unwrap())
}

// Scripted worker per resolution (all log commands to log)
async fn resolve_server(scenario: &str, log: &Path, timeout: Duration) -> HubServerTask {
    catalog_server(
        scenario,
        log,
        CommandDeadlines::uniform(timeout),
        shipped_catalog(),
    )
    .await
}

async fn catalog_server(
    scenario: &str,
    log: &Path,
    deadlines: CommandDeadlines,
    catalog: Arc<dyn TargetCatalogService>,
) -> HubServerTask {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            worker_path(),
            &[scenario, "--command-log", log.to_str().unwrap()],
        ),
        // No test here covers startup limit
        // Scenarios slow-hello and slow-recovery hold startup replies 1.5 s
        startup_timeout: SLACK_STARTUP_TIMEOUT,
        deadlines,
        discovery_deadline: deadlines.memory,
        ..supervisor_config(scenario, 4)
    };
    hub_server(config, catalog).await
}

// Worker starts also get the frozen short deadline (hello is short)
// Production 2 s, a loaded run can pass it for a fresh worker
const SLACK_STARTUP_TIMEOUT: Duration = CommandDeadlines::FROZEN.short;

// Resolve server with production bounds, for tests checking none
// Slow worker start or detect must not fail test under load
async fn slack_resolve_server(scenario: &str, log: &Path) -> HubServerTask {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            worker_path(),
            &[scenario, "--command-log", log.to_str().unwrap()],
        ),
        startup_timeout: SLACK_STARTUP_TIMEOUT,
        deadlines: CommandDeadlines::FROZEN,
        discovery_deadline: SupervisorConfig::DISCOVERY_DEADLINE,
        ..supervisor_config(scenario, 4)
    };
    hub_server(config, shipped_catalog()).await
}

async fn hub_server(
    config: SupervisorConfig,
    catalog: Arc<dyn TargetCatalogService>,
) -> HubServerTask {
    HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(config, catalog),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap()
}

fn command_log(label: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("opi-client-test-{label}-{unique}.log"))
}

// Write one-byte image for a flash program (worker reads its length)
fn one_byte_image(label: &str) -> PathBuf {
    let image = command_log(label).with_extension("hex");
    std::fs::write(&image, [0]).unwrap();
    image
}

// Flash program of an image file (client form: no runs, reset and run)
fn program_image(image: &Path, verify: bool) -> WorkerCommand {
    WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: image.to_str().unwrap().into(),
        format: opi_protocol::ImageFormat::Hex,
        base_address: None,
        verify,
        runs: Vec::new(),
        reset: opi_protocol::ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    }
}

fn logged(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

type Socket = TestSocket;

async fn negotiated(task: &HubServerTask) -> Socket {
    let mut socket = dial_task(task).await.unwrap();
    let negotiation = rpc(
        &mut socket,
        "hub.negotiate",
        serde_json::to_value(HubNegotiateParams {
            client_api_version: RPC_API_VERSION.to_owned(),
        })
        .unwrap(),
    )
    .await;
    let negotiation: HubNegotiateResult =
        serde_json::from_value(negotiation.result.unwrap()).unwrap();
    assert!(negotiation.accepted);
    socket
}

// Request (Null means no params member, for no-params methods)
fn request(id: u64, method: &str, params: serde_json::Value) -> serde_json::Value {
    let mut request = serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method});
    if !params.is_null() {
        request["params"] = params;
    }
    request
}

async fn rpc(socket: &mut Socket, method: &str, params: serde_json::Value) -> RpcResponse {
    let request = request(1, method, params);
    socket
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    reply(socket).await
}

// Params plus approval and reason each seize sends
fn interactive(params: &serde_json::Value) -> serde_json::Value {
    let mut params = params.clone();
    params["approval"] = "interactive".into();
    params["reason"] = "bench reset".into();
    params
}

// Next notification frame (reply here is test error)
async fn notification(socket: &mut Socket) -> RpcNotification {
    let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
    let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(frame.get("id").is_none(), "expected a notification: {text}");
    serde_json::from_value(frame).unwrap()
}

#[tokio::test]
async fn target_resolve_identifies_the_exact_probe_through_a_scoped_worker() {
    // Scenario detect-only fails any command but detect
    let log = command_log("resolve");
    let task = resolve_server("detect-only", &log, Duration::from_secs(2)).await;
    let mut socket = negotiated(&task).await;
    for (transport, wire) in [
        (serde_json::Value::Null, "swd"),
        ("swd".into(), "swd"),
        ("jtag".into(), "jtag"),
    ] {
        let response = rpc(
            &mut socket,
            "target.resolve",
            serde_json::json!({"probe": "scripted-probe", "transport": transport}),
        )
        .await;
        let identity: TargetIdentity = serde_json::from_value(response.result.unwrap()).unwrap();
        assert_eq!(identity.probe_rs_target, "STM32F072RB");
        assert_eq!(
            serde_json::to_value(identity.transport).unwrap(),
            serde_json::json!(wire)
        );
    }
    // Each resolution started one worker, sent one detect, shut it down
    assert_eq!(logged(&log), ["hello", "detect", "shutdown"].repeat(3));
    // Serial names same probe, worker started for canonical selector
    // Scripted worker refuses detect on any other selector
    let by_serial = rpc(
        &mut socket,
        "target.resolve",
        serde_json::json!({"probe": "SCRIPTED"}),
    )
    .await;
    assert_eq!(by_serial.result.unwrap()["probe_rs_target"], "STM32F072RB");
    assert_eq!(logged_commands(&log, "detect"), 4);
    // Probe missing from discovery starts no worker
    let other = rpc(
        &mut socket,
        "target.resolve",
        serde_json::json!({"probe": "usb:0000:0000:OTHER:-"}),
    )
    .await
    .error
    .unwrap();
    assert_eq!(other.code, -32015);
    assert_eq!(
        other.data.unwrap(),
        serde_json::json!({"code": "no_device", "action": "fix_setup", "target_state_uncertain": false})
    );
    assert_eq!(logged(&log), ["hello", "detect", "shutdown"].repeat(4));
    let sessions = rpc(&mut socket, "session.list", serde_json::Value::Null).await;
    assert_eq!(sessions.result.unwrap()["sessions"], serde_json::json!([]));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Resolve reply carries worker refusal text (none on crash)
#[tokio::test]
async fn a_resolve_reply_carries_the_worker_refusal_text() {
    for (scenario, data) in [
        (
            "typed-failure",
            serde_json::json!({"code": "read_failed", "action": "stop", "detail": "requested typed failure", "target_state_uncertain": false}),
        ),
        (
            "crash",
            serde_json::json!({"code": "worker_lost", "action": "stop", "target_state_uncertain": false}),
        ),
    ] {
        let log = command_log(scenario);
        let task = resolve_server(scenario, &log, Duration::from_secs(2)).await;
        let mut socket = negotiated(&task).await;
        let error = rpc(
            &mut socket,
            "target.resolve",
            serde_json::json!({"probe": "scripted-probe"}),
        )
        .await
        .error
        .unwrap();
        assert_eq!(error.code, -32015, "{scenario}");
        assert_eq!(error.data.unwrap(), data, "{scenario}");
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// Failed detection writes probe, code and text to hub log
#[test]
fn a_failed_detection_is_written_to_the_hub_log() {
    let log = hub_log_of_child(
        "a_failed_detection_is_written_to_the_hub_log",
        STDERR_LOG_CHILD_BOUND,
        || async {
            let log = command_log("detect-log");
            let task = resolve_server("typed-failure", &log, Duration::from_secs(2)).await;
            let mut socket = negotiated(&task).await;
            let reply = rpc(
                &mut socket,
                "target.resolve",
                serde_json::json!({"probe": "scripted-probe"}),
            )
            .await;
            assert!(reply.error.is_some());
            task.shutdown().await;
            let _ = std::fs::remove_file(log);
        },
    );
    let Some(log) = log else {
        return;
    };
    assert!(
        log.lines().any(|line| line
            .contains("detect: probe scripted-probe: read_failed: requested typed failure")),
        "{log}"
    );
}

// Unique prefix of STM32F072RBTx, then x matches of it
// A newline in the x place is logged escaped, on one line
const PICKED_NAMES: [&str; 3] = ["STM32F072RBT", "STM32F072RBT7", "STM32F072RBT\n"];

// Prefix or x pick logs one hub line, a listed or package name none
#[test]
fn a_prefix_or_x_attach_logs_its_pick_and_a_listed_or_package_name_does_not() {
    let log = hub_log_of_child(
        "a_prefix_or_x_attach_logs_its_pick_and_a_listed_or_package_name_does_not",
        STDERR_LOG_CHILD_BOUND,
        || async {
            for name in ["STM32F072RB", "stm32f072rbtx"]
                .into_iter()
                .chain(PICKED_NAMES)
            {
                let commands = command_log("attach-pick");
                let task = resolve_server("success", &commands, ATTACH_TIMEOUT).await;
                let mut socket = negotiated(&task).await;
                let attached = attach(
                    &mut socket,
                    serde_json::json!({"target": name, "transport": "swd", "under_reset": false}),
                )
                .await;
                assert_eq!(
                    attached.result.unwrap()["status"]["target"],
                    scripted_target("swd"),
                    "{name}"
                );
                task.shutdown().await;
                let _ = std::fs::remove_file(commands);
            }
        },
    );
    let Some(log) = log else {
        return;
    };
    let picks: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("probe-rs matched"))
        .collect();
    assert_eq!(picks.len(), PICKED_NAMES.len(), "{log}");
    for (line, name) in picks.iter().zip(PICKED_NAMES) {
        let name = name.escape_debug();
        let expected =
            format!("target {name}: probe-rs matched STM32F072RBTx, target.list entry STM32F072RB");
        assert!(line.contains(&expected), "{log}");
    }
}

// Worker command deadline far past bound here (only cancel stops it)
const BLOCKED_COMMAND_TIMEOUT: Duration = Duration::from_secs(20);
const CANCELLATION_BOUND: Duration = Duration::from_secs(5);
const QUIET_PERIOD: Duration = Duration::from_millis(300);
// Deadline, so release bound, of servers whose cancel stops a command
// Stop kills at the bound, a missed cancel only at twice it
const STOPPED_COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
// Kill seen past the bound: cancel seen, kill, reap, log poll
// Wide so a loaded host does not fail a stop that kills on time
const REAP_MARGIN: Duration = Duration::from_millis(750);
// Last heartbeat before the kill (10 ms apart, more under load)
const HEARTBEAT_SLACK: Duration = Duration::from_millis(250);

// Mirror of opi-hub cap on requests queued behind running resolution
const PENDING_REQUEST_LIMIT: usize = 64;

// Send resolve held by detect-block-once, wait for detect pending
async fn blocked_resolve(task: &HubServerTask, log: &Path) -> Socket {
    let mut socket = negotiated(task).await;
    let request = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "target.resolve", "params": {"probe": "scripted-probe"}});
    socket
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    let started = Instant::now();
    while !logged(log).iter().any(|line| line == "heartbeat") {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "detect never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    socket
}

async fn send_session_lists(socket: &mut Socket, count: usize) {
    for id in 2..2 + count {
        let request = serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "session.list"});
        socket
            .send(Message::Text(request.to_string().into()))
            .await
            .unwrap();
    }
}

// Release bound of a server made with STOPPED_COMMAND_TIMEOUT
fn stop_bound() -> Duration {
    CommandDeadlines::uniform(STOPPED_COMMAND_TIMEOUT).release_bound()
}

// Wait for quiet worker log, assert killed at release bound
// Gone before twice the bound, so cancel stopped it, not its deadline
async fn assert_worker_killed_at_the_bound(
    log: &Path,
    since: Instant,
    held: &[&str],
) -> Vec<String> {
    let mut length = logged(log).len();
    let mut changed = Instant::now();
    while changed.elapsed() < QUIET_PERIOD {
        assert!(
            since.elapsed() < stop_bound() + REAP_MARGIN + QUIET_PERIOD,
            "the blocked worker kept running after the client left"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        let now = logged(log).len();
        if now != length {
            length = now;
            changed = Instant::now();
        }
    }
    let stopped = changed.saturating_duration_since(since);
    println!("killed at the bound: stopped_ms={}", stopped.as_millis());
    assert!(stopped + HEARTBEAT_SLACK >= stop_bound(), "{stopped:?}");
    assert!(stopped <= stop_bound() + REAP_MARGIN, "{stopped:?}");
    // Killed not shut down (never read another command, none restarted)
    let lines = logged(log);
    assert_eq!(lines[..held.len()], *held);
    assert!(
        lines[held.len()..].iter().all(|line| line == "heartbeat"),
        "{lines:?}"
    );
    lines
}

// Assert probe held halfway to bound (freed at reap, not at cancel)
async fn assert_probe_held_through_the_stop(task: &HubServerTask, since: Instant) {
    let mut other = negotiated(task).await;
    tokio::time::sleep((since + stop_bound() / 2).saturating_duration_since(Instant::now())).await;
    let held = rpc(
        &mut other,
        "target.resolve",
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await;
    assert_eq!(held.error.unwrap().data.unwrap()["code"], "probe_reserved");
}

// Assert probe free once worker is gone (new worker resolves it)
async fn assert_probe_resolves_again(task: &HubServerTask, log: &Path, before: usize) {
    let mut next = negotiated(task).await;
    let resolved = rpc(
        &mut next,
        "target.resolve",
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await;
    let identity: TargetIdentity = serde_json::from_value(resolved.result.unwrap()).unwrap();
    assert_eq!(identity.probe_rs_target, "STM32F072RB");
    let lines = logged(log);
    assert_eq!(
        lines[before..],
        ["hello", "detect", "shutdown"],
        "worker log after {before} lines: {lines:?}"
    );
    let sessions = rpc(&mut next, "session.list", serde_json::Value::Null).await;
    assert_eq!(sessions.result.unwrap()["sessions"], serde_json::json!([]));
}

#[tokio::test]
async fn disconnecting_with_a_full_request_queue_still_cancels_detection() {
    let log = command_log("cancel-full");
    let task = resolve_server("detect-block-once", &log, STOPPED_COMMAND_TIMEOUT).await;
    let mut leaving = blocked_resolve(&task, &log).await;
    let blocked = Instant::now();
    send_session_lists(&mut leaving, PENDING_REQUEST_LIMIT).await;
    // Pong proves opi-hub read each queued request, even with full queue
    leaving
        .send(Message::Ping(b"full".to_vec().into()))
        .await
        .unwrap();
    let pong = tokio::time::timeout(CANCELLATION_BOUND, leaving.next())
        .await
        .expect("opi-hub stopped reading once its queue was full")
        .unwrap()
        .unwrap();
    assert_eq!(pong, Message::Pong(b"full".to_vec().into()));
    // Leave without close frame while detect outstanding, soon after
    // block (missed cancel ends at twice bound, past kill window)
    println!("blocked to drop: gap_ms={}", blocked.elapsed().as_millis());
    drop(leaving);
    let left = Instant::now();
    assert_probe_held_through_the_stop(&task, left).await;
    let lines = assert_worker_killed_at_the_bound(&log, left, &["hello", "detect"]).await;
    assert_probe_resolves_again(&task, &log, lines.len()).await;
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn disconnecting_a_client_that_overflows_the_request_queue_cancels_detection() {
    let log = command_log("cancel-overflow");
    let task = resolve_server("detect-block-once", &log, STOPPED_COMMAND_TIMEOUT).await;
    let mut flooding = blocked_resolve(&task, &log).await;
    send_session_lists(&mut flooding, PENDING_REQUEST_LIMIT + 1).await;
    let overflowed = Instant::now();
    // No queued request answered (connection just ends)
    let end = tokio::time::timeout(CANCELLATION_BOUND, flooding.next())
        .await
        .expect("opi-hub kept the overflowing connection open");
    assert!(
        matches!(end, None | Some(Err(_) | Ok(Message::Close(_)))),
        "{end:?}"
    );
    // Flood end is not the stop Close, hub keeps running
    assert!(
        !matches!(&end, Some(Ok(Message::Close(Some(frame))))
            if frame.code == CloseCode::Away && frame.reason.as_str() == "hub stopping"),
        "{end:?}"
    );
    let lines = assert_worker_killed_at_the_bound(&log, overflowed, &["hello", "detect"]).await;
    assert_probe_resolves_again(&task, &log, lines.len()).await;
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn disconnecting_during_detection_stops_the_worker_and_frees_the_probe() {
    let log = command_log("cancel");
    let task = resolve_server("detect-block-once", &log, STOPPED_COMMAND_TIMEOUT).await;
    let leaving = blocked_resolve(&task, &log).await;
    // Leave without close frame while detect outstanding
    drop(leaving);
    let left = Instant::now();
    assert_probe_held_through_the_stop(&task, left).await;
    let lines = assert_worker_killed_at_the_bound(&log, left, &["hello", "detect"]).await;
    assert_probe_resolves_again(&task, &log, lines.len()).await;
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Server shutdown drops connection with resolve in flight
// Resolve cancelled, blocked worker killed at the bound
#[tokio::test]
async fn server_shutdown_cancels_a_running_resolve() {
    let log = command_log("shutdown-cancel");
    let task = resolve_server("detect-block-once", &log, STOPPED_COMMAND_TIMEOUT).await;
    // Kept open (connection read never cancels resolve)
    let _client = blocked_resolve(&task, &log).await;
    let since = Instant::now();
    tokio::time::timeout(stop_bound() + REAP_MARGIN, task.shutdown())
        .await
        .expect("the server did not shut down within the bound");
    assert_worker_killed_at_the_bound(&log, since, &["hello", "detect"]).await;
    let _ = std::fs::remove_file(log);
}

// Shipped catalog with an optional provenance for every entry
#[derive(Debug)]
struct ScriptedCatalog {
    shipped: Arc<HubTargetCatalog>,
    provenance: Option<TargetProvenance>,
}

impl ScriptedCatalog {
    fn new(provenance: Option<TargetProvenance>) -> Self {
        Self {
            shipped: shipped_catalog(),
            provenance,
        }
    }
}

impl TargetCatalogService for ScriptedCatalog {
    fn list_targets(&self) -> Result<Vec<TargetCatalogEntry>, TargetError> {
        let mut entries = self.shipped.list_targets()?;
        if let Some(provenance) = &self.provenance {
            for entry in &mut entries {
                entry.provenance = provenance.clone();
            }
        }
        Ok(entries)
    }

    fn search_targets(&self, query: &str) -> Result<Vec<TargetCatalogEntry>, TargetError> {
        self.shipped.search_targets(query)
    }

    // Shipped lookup, then the provenance every entry takes
    fn find_target(&self, name: &str) -> Result<Option<(TargetCatalogEntry, String)>, TargetError> {
        let mut found = self.shipped.find_target(name)?;
        if let (Some((entry, _)), Some(provenance)) = (&mut found, &self.provenance) {
            entry.provenance = provenance.clone();
        }
        Ok(found)
    }
}

// Session target of a named STM32F072RB (built-in, so no warning)
fn scripted_target(transport: &str) -> serde_json::Value {
    serde_json::json!({
        "probe_rs_target": "STM32F072RB",
        "transport": transport,
        "provenance": "builtin",
        "identity_confidence": "explicit",
    })
}

// Session target of an unnamed attach detected as STM32F072RB
// No detection file
fn detected_target(transport: &str) -> serde_json::Value {
    serde_json::json!({
        "probe_rs_target": "STM32F072RB",
        "transport": transport,
        "provenance": "builtin",
        "identity_confidence": "resolved",
    })
}

// Target of each session in session.list and fresh session.subscribe
// As JSON text, in session order
async fn listed_targets(socket: &mut Socket) -> (Vec<String>, Vec<String>) {
    let listed = rpc(socket, "session.list", serde_json::Value::Null).await;
    let subscribed = rpc(socket, "session.subscribe", serde_json::Value::Null).await;
    let listed = listed.result.unwrap()["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|status| status["target"].to_string())
        .collect();
    let subscribed = subscribed.result.unwrap()["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|session| session["status"]["target"].to_string())
        .collect();
    (listed, subscribed)
}

const ATTACH_TIMEOUT: Duration = Duration::from_secs(2);

async fn attach(socket: &mut Socket, extra: serde_json::Value) -> RpcResponse {
    let mut params =
        serde_json::json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": true});
    params
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    rpc(socket, "session.attach", params).await
}

// Attach target of every session worker, in order
fn attached_targets(log: &Path) -> Vec<String> {
    logged(log)
        .into_iter()
        .filter(|line| line.starts_with("attach "))
        .collect()
}

fn assert_failed(response: RpcResponse, code: i32, data: serde_json::Value) {
    assert!(response.result.is_none(), "{response:?}");
    let error = response.error.unwrap();
    assert_eq!(error.code, code, "{error:?}");
    assert_eq!(error.data, Some(data));
}

// Locked chip: named attach is one worker attach, fails target_locked
// No session left
#[tokio::test]
async fn a_named_attach_on_a_locked_chip_fails_target_locked_and_leaves_no_session() {
    let log = command_log("attach-locked");
    let task = resolve_server("attach-locked", &log, ATTACH_TIMEOUT).await;
    let mut socket = negotiated(&task).await;
    assert_failed(
        attach(&mut socket, serde_json::json!({"target": "stm32f072rb"})).await,
        -32029,
        serde_json::json!({
            "code": "target_locked",
            "action": "stop",
            "origin": "target",
            "detail": "scripted target_locked",
            "target_state_uncertain": false
        }),
    );
    assert_eq!(attached_targets(&log).len(), 1, "{:?}", logged(&log));
    assert_eq!(logged_commands(&log, "detect"), 0, "{:?}", logged(&log));
    assert_eq!(listed_targets(&mut socket).await, (vec![], vec![]));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn session_attach_without_a_target_attaches_the_one_observed_target() {
    let log = command_log("attach-observed");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut socket = negotiated(&task).await;
    let attached = attach(&mut socket, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert!(status["session_id"].is_string());
    assert_eq!(status["target"], detected_target("swd"));
    // One session worker: unnamed attach (probe-rs picks target), status
    assert_eq!(
        logged(&log),
        ["hello", "attach", "attach - auto true", "status"]
    );
    // Probe has session now, so another attach refused before any worker
    let busy = attach(&mut socket, serde_json::json!({"target": "STM32F072RB"})).await;
    assert_eq!(busy.error.unwrap().code, -32012);
    assert_eq!(attached_targets(&log).len(), 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Asked speed reaches the worker on the attach
// Status gives the clock the worker reported (scripted one echoes)
#[tokio::test]
async fn session_attach_with_a_speed_sends_it_on_the_attach_command() {
    let log = command_log("attach-speed");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut socket = negotiated(&task).await;
    let attached = attach(&mut socket, serde_json::json!({"speed_khz": 4000})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["speed_khz"], 4000, "{status}");
    assert_eq!(
        logged(&log),
        ["hello", "attach", "attach - auto true speed 4000", "status"]
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Probe that refuses the asked clock fails the attach
// Nothing is held, so an attach asking no clock then succeeds
#[tokio::test]
async fn an_attach_with_a_speed_on_a_probe_that_refuses_it_fails_unsupported_speed_and_holds_nothing()
 {
    let log = command_log("refuses-speed");
    let task = resolve_server("refuses-speed", &log, ATTACH_TIMEOUT).await;
    let mut socket = negotiated(&task).await;
    let error = attach(&mut socket, serde_json::json!({"speed_khz": 4000}))
        .await
        .error
        .unwrap();
    assert_eq!(error.code, -32015, "{error:?}");
    assert_eq!(error.data.unwrap()["code"], "unsupported_speed");
    assert_eq!(
        logged(&log),
        [
            "hello",
            "attach",
            "attach - auto true speed 4000",
            "shutdown"
        ]
    );
    let attached = attach(&mut socket, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert!(status.get("speed_khz").is_none(), "{status}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Only under_reset true attaches under reset, false or absent is hot
// Resolution only detects (no under_reset on its wire)
#[tokio::test]
async fn only_an_attach_under_reset_attaches_under_reset() {
    for (params, under_reset) in [
        (
            serde_json::json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": true}),
            true,
        ),
        (
            serde_json::json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": false}),
            false,
        ),
        (
            serde_json::json!({"client_id": "cli", "probe": "scripted-probe"}),
            false,
        ),
    ] {
        let log = command_log("attach-under-reset");
        let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
        let mut socket = negotiated(&task).await;
        let attached = rpc(&mut socket, "session.attach", params.clone()).await;
        assert!(attached.result.is_some(), "{params}: {attached:?}");
        let attach_line = format!("attach - auto {under_reset}");
        assert_eq!(
            logged(&log),
            ["hello", "attach", attach_line.as_str(), "status"],
            "{params}"
        );
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
    let log = command_log("resolve-hot");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut socket = negotiated(&task).await;
    let resolved = rpc(
        &mut socket,
        "target.resolve",
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await;
    assert!(resolved.result.is_some(), "{resolved:?}");
    assert_eq!(logged(&log), ["hello", "detect", "shutdown"]);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn a_failed_session_worker_attach_by_serial_stops_the_worker_and_frees_the_probe() {
    // Scenario detect-only fails the session attach, only detects
    let log = command_log("attach-fails");
    let task = slack_resolve_server("detect-only", &log).await;
    let mut socket = negotiated(&task).await;
    let failed = attach(&mut socket, serde_json::json!({"probe": "SCRIPTED"})).await;
    assert!(failed.result.is_none(), "{failed:?}");
    let error = failed.error.unwrap();
    assert_eq!(error.code, -32015);
    let data = error.data.unwrap();
    assert_eq!(data["code"], "invalid_worker_state");
    // Scenario text proves which refusal ran
    assert_eq!(data["detail"], "scripted unexpected_command");
    let commands = logged(&log);
    assert_eq!(commands[..2], ["hello", "attach"]);
    assert_eq!(commands.last().map(String::as_str), Some("shutdown"));
    let sessions = rpc(&mut socket, "session.list", serde_json::Value::Null).await;
    assert_eq!(sessions.result.unwrap()["sessions"], serde_json::json!([]));
    // Reservation gone, whichever name asks next
    let resolved = rpc(
        &mut socket,
        "target.resolve",
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await;
    assert!(resolved.result.is_some(), "{resolved:?}");
    assert_eq!(resolved.result.unwrap()["probe_rs_target"], "STM32F072RB");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn session_attach_canonicalizes_a_named_target_and_uses_the_observed_transport() {
    for transport in ["jtag", "swd"] {
        let log = command_log("attach-named");
        let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
        let mut socket = negotiated(&task).await;
        let attached = attach(
            &mut socket,
            serde_json::json!({"target": "stm32f072rb", "transport": transport, "under_reset": false}),
        )
        .await;
        // Catalog spelling and probe reported transport
        assert_eq!(
            attached.result.unwrap()["status"]["target"],
            scripted_target(transport)
        );
        assert_eq!(
            attached_targets(&log),
            [format!("attach STM32F072RB {transport} false")]
        );
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// Package name attaches as its target.list entry
#[tokio::test]
async fn session_attach_maps_a_package_alias_to_its_canonical_target() {
    let log = command_log("attach-package");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut socket = negotiated(&task).await;
    let attached = attach(
        &mut socket,
        serde_json::json!({"target": "stm32f072rbtx", "transport": "swd", "under_reset": false}),
    )
    .await;
    assert_eq!(
        attached.result.unwrap()["status"]["target"],
        scripted_target("swd")
    );
    assert_eq!(attached_targets(&log), ["attach STM32F072RB swd false"]);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// JTAG-only non-Arm chip, no transport asked: hub sends none
// Session takes the JTAG the worker reports
#[tokio::test]
async fn an_automatic_attach_on_a_jtag_only_chip_reports_the_jtag_the_worker_used() {
    let log = command_log("attach-auto-jtag-only");
    let task = resolve_server("jtag-only", &log, ATTACH_TIMEOUT).await;
    let mut socket = negotiated(&task).await;
    let attached = attach(&mut socket, serde_json::json!({"target": "CH32V203C8T6"})).await;
    let target = attached
        .result
        .unwrap_or_else(|| panic!("{:?}", attached.error))["status"]["target"]
        .clone();
    assert_eq!(target["probe_rs_target"], "CH32V203C8T6", "{target}");
    assert_eq!(target["transport"], "jtag", "{target}");
    assert!(target.get("identity_warning").is_none(), "{target}");
    let lines = attached_targets(&log);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("attach CH32V203C8T6 auto "),
        "{lines:?}"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// SWD asked, worker reports JTAG: attach fails as malformed reply
// No session left, probe free for next attach
#[tokio::test]
async fn an_attach_the_worker_answers_on_another_transport_fails_and_leaves_no_session() {
    let log = command_log("attach-transport-mismatch");
    let task = resolve_server("jtag-only", &log, ATTACH_TIMEOUT).await;
    let mut socket = negotiated(&task).await;
    let attached = attach(
        &mut socket,
        serde_json::json!({"target": "CH32V203C8T6", "transport": "swd"}),
    )
    .await;
    assert!(attached.result.is_none(), "{attached:?}");
    let error = attached.error.unwrap();
    assert_eq!(error.data.unwrap()["code"], "malformed_reply");
    let lines = attached_targets(&log);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("attach CH32V203C8T6 swd "),
        "{lines:?}"
    );
    let sessions = rpc(&mut socket, "session.list", serde_json::Value::Null).await;
    assert_eq!(sessions.result.unwrap()["sessions"], serde_json::json!([]));
    let again = attach(&mut socket, serde_json::json!({"target": "CH32V203C8T6"})).await;
    assert!(again.result.is_some(), "{again:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn session_attach_refuses_bad_target_names_before_worker_attach() {
    let log = command_log("attach-refused");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut socket = negotiated(&task).await;
    // Names the probe-rs lookup refuses
    for name in ["auto", "STM32F0 Series", ""] {
        assert_failed(
            attach(&mut socket, serde_json::json!({"target": name})).await,
            -32013,
            serde_json::json!({"code": "unknown_target", "action": "fix_request", "origin": "request", "target_state_uncertain": false}),
        );
    }
    for params in [
        serde_json::json!({"client_id": "cli", "probe": "scripted-probe", "target": 7}),
        serde_json::json!({"client_id": "cli", "probe": "scripted-probe", "transport": "halted"}),
        serde_json::json!(["cli", "scripted-probe"]),
    ] {
        let response = rpc(&mut socket, "session.attach", params.clone()).await;
        assert_eq!(response.error.unwrap().code, -32602, "{params}");
    }
    assert!(logged(&log).is_empty());
    // Another listed target attaches by its name, unchecked (built-in)
    let named = attached_status(&mut socket, "STM32F030C8", false).await;
    assert_eq!(
        identity_of(&named),
        ("explicit".into(), serde_json::Value::Null)
    );
    detach_session(&mut socket, &named).await;
    assert_eq!(
        logged(&log),
        [
            "hello",
            "attach",
            "attach STM32F030C8 auto false",
            "status",
            "detach",
            "shutdown"
        ]
    );
    // Detached session released probe
    let attached = attach(&mut socket, serde_json::json!({})).await;
    assert!(attached.result.is_some(), "{attached:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// flash.erase reaches worker only with token naming target and region
// Target spelled as attach reports it, old bool and bad shape refused
#[tokio::test]
async fn an_erase_token_must_name_the_session_target_and_region() {
    let log = command_log("erase-token");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    // Attach over JTAG (target resolves, only token can refuse erase)
    let attached = attach(
        &mut owner,
        serde_json::json!({"target": "STM32F072RB", "transport": "jtag"}),
    )
    .await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["target"], scripted_target("jtag"), "{status}");
    let erase = |extra: serde_json::Value| {
        let mut params = serde_json::json!({"session_id": status["session_id"],
                                            "client_id": "cli", "region": "main"});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    let token = |target: &str, region: &str| serde_json::json!({"erase_token": {"target": target, "region": region}});
    let refused = [
        // Other target, or same name in other case
        (token("STM32F030C8", "main"), -32019),
        (token("stm32f072rb", "main"), -32019),
        // Region other than requested erase
        (token("STM32F072RB", "option"), -32019),
        // No token
        (serde_json::json!({}), -32019),
        // Old bool alone
        (serde_json::json!({"authorize_destructive": true}), -32602),
        // Missing member, extra member, region outside enum, null
        (
            serde_json::json!({"erase_token": {"target": "STM32F072RB"}}),
            -32602,
        ),
        (
            serde_json::json!({"erase_token": {"target": "STM32F072RB", "region": "main",
                                               "authorize_destructive": true}}),
            -32602,
        ),
        (token("STM32F072RB", "backup"), -32602),
        (serde_json::json!({"erase_token": null}), -32602),
    ];
    for (extra, code) in refused {
        let error = rpc(&mut owner, "flash.erase", erase(extra.clone()))
            .await
            .error
            .unwrap_or_else(|| panic!("{extra} was not refused"));
        assert_eq!(error.code, code, "{extra}: {error:?}");
        if extra.get("authorize_destructive").is_some() {
            assert_eq!(error.message, "unknown parameter authorize_destructive");
        } else if code == -32602 {
            assert!(
                error.message.starts_with("erase_token must be"),
                "{extra}: {error:?}"
            );
        } else {
            assert_gate_refused(&error, "erase_token_mismatch");
        }
        assert_eq!(logged_commands(&log, "flash_erase"), 0, "{extra}");
    }
    // Session target and region erase (worker still gets its bool)
    let erased = rpc(
        &mut owner,
        "flash.erase",
        erase(token("STM32F072RB", "main")),
    )
    .await;
    assert!(erased.result.is_some(), "{erased:?}");
    assert_eq!(logged_commands(&log, "flash_erase"), 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn every_session_view_reports_the_attached_target_identically() {
    let log = command_log("attach-views");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"target": "STM32F072RB"})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["target"], scripted_target("swd"));
    let target = status["target"].to_string();
    let expected = (vec![target.clone()], vec![target]);
    assert_eq!(listed_targets(&mut other).await, expected);
    // Control changes leave it unchanged
    let session = serde_json::json!({"session_id": status["session_id"]});
    let mut sockets = [owner, other];
    for (index, method, params) in [
        (0, "session.release_control", session.clone()),
        (1, "session.acquire_control", session.clone()),
        (0, "session.force_control", interactive(&session)),
    ] {
        let response = rpc(&mut sockets[index], method, params).await;
        assert!(response.result.is_some(), "{method}: {response:?}");
    }
    let [mut owner, mut other] = sockets;
    assert_eq!(listed_targets(&mut owner).await, expected);
    assert_eq!(listed_targets(&mut other).await, expected);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Session target provenance follows the catalog source of the record
#[tokio::test]
async fn attached_target_provenance_follows_the_catalog_source() {
    let cases = [
        (TargetProvenance::Builtin, "builtin"),
        (TargetProvenance::User, "user"),
        (TargetProvenance::OpiCorrection, "opi_correction"),
    ];
    for (source, provenance) in cases {
        let log = command_log("attach-status");
        let catalog = ScriptedCatalog::new(Some(source.clone()));
        let task = catalog_server(
            "success",
            &log,
            CommandDeadlines::uniform(ATTACH_TIMEOUT),
            Arc::new(catalog),
        )
        .await;
        let mut socket = negotiated(&task).await;
        let attached = attach(&mut socket, serde_json::json!({})).await;
        let target = attached.result.unwrap()["status"]["target"].clone();
        assert_eq!(target["provenance"], provenance, "{source:?}");
        assert_eq!(target.get("qualification"), None, "{target}");
        assert_eq!(
            listed_targets(&mut socket).await,
            (vec![target.to_string()], vec![target.to_string()])
        );
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

fn scratch(label: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("opi-client-test-{label}-{unique}"))
}

fn test_target_catalog(label: &str) -> Arc<HubTargetCatalog> {
    let base = scratch(label);
    Arc::new(
        HubTargetCatalog::load(&CatalogConfig {
            user_target_dir: base.join("no-user-targets"),
        })
        .unwrap(),
    )
}

// Test-target tree lists the H743 beside the F072
#[tokio::test]
async fn the_test_target_tree_lists_the_h743() {
    let log = command_log("test-target-list");
    let task = catalog_server(
        "success",
        &log,
        CommandDeadlines::uniform(ATTACH_TIMEOUT),
        test_target_catalog("test-target-list"),
    )
    .await;
    let mut socket = negotiated(&task).await;
    let listed = rpc(&mut socket, "target.list", serde_json::Value::Null).await;
    let listed = listed.result.unwrap();
    let targets: Vec<&str> = listed["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["target"].as_str().unwrap())
        .collect();
    for target in ["STM32H743VI", "STM32F072RB"] {
        assert!(targets.contains(&target), "{target} {targets:?}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Scripted probe as discovery reports it
fn scripted_probe() -> ScriptedDiscoverySource {
    ScriptedDiscoverySource::probes(vec![ProbeRecord {
        selector: "scripted-probe".into(),
        serial: Some("SCRIPTED".into()),
        firmware: Some("scripted".into()),
        capabilities: vec!["cmsis-dap".into()],
        connection_state: ConnectionState::Available,
    }])
}

// opi-hub stop tells session worker to stop (releases target before end)
// Test for every session in closing_every_session_returns_each_worker
#[tokio::test]
async fn a_hub_stop_sends_each_session_worker_shutdown() {
    let log = command_log("hub-stop");
    let task = discovery_server("success", &log, shipped_catalog(), scripted_probe()).await;
    let mut socket = negotiated(&task).await;
    let attached = attach(&mut socket, serde_json::json!({})).await;
    assert!(attached.result.is_some(), "{attached:?}");
    let shutdowns = |log: &Path| {
        logged(log)
            .iter()
            .filter(|line| *line == "shutdown")
            .count()
    };
    let before = shutdowns(&log);
    task.shutdown().await;
    assert_eq!(shutdowns(&log) - before, 1, "{:?}", logged(&log));
    let _ = std::fs::remove_file(&log);
}

async fn discovery_server(
    scenario: &str,
    log: &Path,
    catalog: Arc<dyn TargetCatalogService>,
    discovery: impl DiscoverySource + 'static,
) -> HubServerTask {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            worker_path(),
            &[scenario, "--command-log", log.to_str().unwrap()],
        ),
        deadlines: CommandDeadlines::uniform(ATTACH_TIMEOUT),
        discovery_deadline: ATTACH_TIMEOUT,
        ..supervisor_config(scenario, 4)
    };
    HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_discovery(config, catalog, Box::new(discovery)),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap()
}

fn logged_commands(log: &Path, tag: &str) -> usize {
    logged(log).iter().filter(|line| *line == tag).count()
}

// Session id and attach under way of the one listed probe
async fn listed_hold(socket: &mut Socket) -> serde_json::Value {
    let listed = rpc(socket, "probe.list", serde_json::Value::Null).await;
    let probe = listed.result.unwrap()["probes"][0].clone();
    serde_json::json!([probe["session_id"], probe["attaching"]])
}

const ATTACHED_STM32F072RB: [&str; 3] = ["hello", "attach", "attach - auto true"];

#[tokio::test]
async fn disconnecting_during_session_worker_attach_stops_it_and_leaves_no_session() {
    let log = command_log("attach-worker-cancel");
    let task = resolve_server("attach-block-once", &log, STOPPED_COMMAND_TIMEOUT).await;
    let mut leaving = negotiated(&task).await;
    let request = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "session.attach", "params": {"client_id": "cli", "probe": "scripted-probe", "under_reset": true}});
    leaving
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    let started = Instant::now();
    while !logged(&log).iter().any(|line| line == "heartbeat") {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "attach never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Session worker holds its attach command
    assert_eq!(logged(&log)[..3], ATTACHED_STM32F072RB);
    // opi-hub serves other clients meanwhile, still holds probe
    let mut other = negotiated(&task).await;
    let sessions = rpc(&mut other, "session.list", serde_json::Value::Null).await;
    assert_eq!(sessions.result.unwrap()["sessions"], serde_json::json!([]));
    let held = rpc(
        &mut other,
        "target.resolve",
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await;
    assert_eq!(held.error.unwrap().data.unwrap()["code"], "probe_reserved");
    assert_eq!(
        listed_hold(&mut other).await,
        serde_json::json!([null, true])
    );
    // Leave without close frame while attach command outstanding
    drop(leaving);
    let left = Instant::now();
    assert_probe_held_through_the_stop(&task, left).await;
    let lines = assert_worker_killed_at_the_bound(&log, left, &ATTACHED_STM32F072RB).await;
    // No session or lease left, probe free once the worker is gone
    let sessions = rpc(&mut other, "session.list", serde_json::Value::Null).await;
    assert_eq!(sessions.result.unwrap()["sessions"], serde_json::json!([]));
    let reattached = attach(&mut other, serde_json::json!({})).await;
    let session = reattached.result.unwrap()["status"]["session_id"].clone();
    assert_eq!(
        listed_hold(&mut other).await,
        serde_json::json!([session, false])
    );
    // Completed attach followed by session worker status
    assert_eq!(
        logged(&log)[lines.len()..],
        [&ATTACHED_STM32F072RB[..], &["status"]].concat()
    );
    let detached = rpc(
        &mut other,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(detached.result.is_some(), "{detached:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Client leaves during attach ending in bound: worker answers, then
// reads Shutdown and releases, probe freed after release, in bound
#[tokio::test]
async fn disconnecting_during_an_attach_that_ends_in_time_releases_its_worker() {
    let log = command_log("attach-worker-release");
    let task = resolve_server("delayed", &log, STOPPED_COMMAND_TIMEOUT).await;
    let mut leaving = negotiated(&task).await;
    send(
        &mut leaving,
        "session.attach",
        serde_json::json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": true}),
    )
    .await;
    let started = Instant::now();
    while !logged(&log).iter().any(|line| line == "attach") {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "attach never started"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // Leave without close frame while attach command outstanding
    drop(leaving);
    let left = Instant::now();
    let mut other = negotiated(&task).await;
    let resolved = loop {
        let reply = rpc(
            &mut other,
            "target.resolve",
            serde_json::json!({"probe": "scripted-probe"}),
        )
        .await;
        let Some(error) = reply.error else {
            break reply;
        };
        assert_eq!(error.data.unwrap()["code"], "probe_reserved");
        assert!(
            left.elapsed() < stop_bound(),
            "probe not freed in the bound"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let identity: TargetIdentity = serde_json::from_value(resolved.result.unwrap()).unwrap();
    assert_eq!(identity.probe_rs_target, "STM32F072RB");
    // Released (read Shutdown) before the resolving worker started
    let lines = logged(&log);
    assert_eq!(lines[..ATTACHED_STM32F072RB.len()], ATTACHED_STM32F072RB);
    let rest = &lines[ATTACHED_STM32F072RB.len()..];
    let rest = if rest.first().is_some_and(|line| line == "status") {
        &rest[1..]
    } else {
        rest
    };
    assert_eq!(
        rest,
        ["shutdown", "hello", "detect", "shutdown"],
        "{lines:?}"
    );
    let sessions = rpc(&mut other, "session.list", serde_json::Value::Null).await;
    assert_eq!(sessions.result.unwrap()["sessions"], serde_json::json!([]));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn session_detach_ends_the_session_and_frees_the_probe() {
    let log = command_log("detach");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let attached_status = attached.result.unwrap()["status"].clone();
    assert_eq!(attached_status["target"], detected_target("swd"));
    let session = attached_status["session_id"].clone();
    let params = serde_json::json!({"session_id": session});
    // Only controller can detach
    let refused = rpc(&mut other, "session.detach", params.clone()).await;
    assert!(refused.result.is_none(), "{refused:?}");
    let sessions = rpc(&mut other, "session.list", serde_json::Value::Null).await;
    assert_eq!(
        sessions.result.unwrap()["sessions"],
        serde_json::json!([attached_status])
    );
    let detached = rpc(&mut owner, "session.detach", params.clone()).await;
    assert_eq!(detached.result.unwrap()["ok"], true);
    // Worker told to detach, then shut down, before reply
    let lines = logged(&log);
    assert_eq!(lines[lines.len() - 2..], ["detach", "shutdown"]);
    let sessions = rpc(&mut other, "session.list", serde_json::Value::Null).await;
    assert_eq!(sessions.result.unwrap()["sessions"], serde_json::json!([]));
    assert_eq!(listed_targets(&mut other).await, (vec![], vec![]));
    // Closed session as unknown as one never opened
    let closed = rpc(&mut owner, "session.detach", params).await;
    let never = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": "sess-ffffffffffffffffffffffffffffffff"}),
    )
    .await;
    assert_eq!(closed.error.unwrap().code, never.error.unwrap().code);
    // Numeric id no longer a session id
    let numeric = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": 1}),
    )
    .await;
    assert_eq!(numeric.error.unwrap().code, -32602);
    // Other client attaches freed probe
    let again = attach(&mut other, serde_json::json!({})).await;
    assert!(again.result.is_some(), "{again:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Discovery that waits while closed (as a wedged USB scan would)
#[derive(Debug)]
struct GatedDiscovery {
    // Gate closed flag and count of waiting discoveries
    gate: Mutex<(bool, usize)>,
    changed: Condvar,
}

impl GatedDiscovery {
    fn open() -> Self {
        Self {
            gate: Mutex::new((false, 0)),
            changed: Condvar::new(),
        }
    }

    fn set_closed(&self, closed: bool) {
        self.gate.lock().unwrap().0 = closed;
        self.changed.notify_all();
    }

    fn waiting(&self) -> usize {
        self.gate.lock().unwrap().1
    }
}

impl DiscoverySource for GatedDiscovery {
    fn discover(&self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        let mut gate = self.gate.lock().unwrap();
        gate.1 += 1;
        while gate.0 {
            gate = self.changed.wait(gate).unwrap();
        }
        gate.1 -= 1;
        drop(gate);
        scripted_probe().discover()
    }
}

// Max time for probe-free request while discovery or startup stalls
const UNBLOCKED_BOUND: Duration = Duration::from_millis(750);

// Hung discovery overrun past deadline (covers a slow Windows spawn)
// Under hub 5 s default, so a hub ignoring the set deadline fails
const DISCOVERY_SLACK: Duration = Duration::from_secs(3);

async fn send(socket: &mut Socket, method: &str, params: serde_json::Value) {
    send_numbered(socket, 7, method, params).await;
}

// Send one request with this id, read nothing
async fn send_numbered(socket: &mut Socket, id: u64, method: &str, params: serde_json::Value) {
    let request = request(id, method, params);
    socket
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
}

// Rounds of a two-connection race (each round one interleaving)
const CONTROL_RACE_ROUNDS: usize = 32;

// One call on each socket, each on its own task, released together
//   return: each socket with its reply (multi-thread runtime only)
async fn rpc_at_once(
    a: Socket,
    b: Socket,
    method: &str,
    params_a: serde_json::Value,
    params_b: serde_json::Value,
) -> ((Socket, RpcResponse), (Socket, RpcResponse)) {
    let start = Arc::new(tokio::sync::Barrier::new(2));
    let call = |mut socket: Socket, params: serde_json::Value| {
        let start = Arc::clone(&start);
        let method = method.to_owned();
        tokio::spawn(async move {
            start.wait().await;
            let response = rpc(&mut socket, &method, params).await;
            (socket, response)
        })
    };
    let first = call(a, params_a);
    let second = call(b, params_b);
    (first.await.unwrap(), second.await.unwrap())
}

// Next reply (skips notifications to subscribed connection)
async fn reply(socket: &mut Socket) -> RpcResponse {
    loop {
        let message = socket.next().await.unwrap().unwrap();
        // opi-hub liveness pings come between replies on a long call
        if message.is_ping() || message.is_pong() {
            continue;
        }
        let text = message.into_text().unwrap();
        let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
        if frame.get("id").is_some() {
            return serde_json::from_value(frame).unwrap();
        }
    }
}

async fn promptly(socket: &mut Socket, method: &str, params: serde_json::Value) -> RpcResponse {
    let response = tokio::time::timeout(UNBLOCKED_BOUND, rpc(socket, method, params))
        .await
        .unwrap_or_else(|_| panic!("{method} waited on another request's probe work"));
    assert!(response.result.is_some(), "{method}: {response:?}");
    response
}

// Hang guard for probe-free request while other worker start is held
// Under held startup bound: a hub waiting on that start cannot pass
const HOLD_GUARD: Duration = Duration::from_secs(5);
// Startup bound of test-held start
const HELD_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

async fn within_hold(socket: &mut Socket, method: &str, params: serde_json::Value) -> RpcResponse {
    tokio::time::timeout(HOLD_GUARD, rpc(socket, method, params))
        .await
        .unwrap_or_else(|_| panic!("{method} waited on another request's held worker start"))
}

// Request with held worker start has had nothing back yet
async fn assert_no_reply_yet(socket: &mut Socket, what: &str) {
    let early = tokio::time::timeout(Duration::ZERO, socket.next()).await;
    assert!(
        early.is_err(),
        "{what} finished while its worker start was held: {early:?}"
    );
}

#[tokio::test]
async fn a_hung_discovery_answers_driver_at_its_deadline() {
    let deadline = Duration::from_secs(1);
    let mut config = supervisor_config("discover-hang", 4);
    config.deadlines = CommandDeadlines::uniform(deadline);
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(config, shipped_catalog()),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut client = negotiated(&task).await;
    let started = Instant::now();
    let listed = tokio::time::timeout(
        deadline + DISCOVERY_SLACK,
        rpc(&mut client, "probe.list", serde_json::Value::Null),
    )
    .await
    .expect("probe.list outlived the discovery deadline");
    let error = listed.error.unwrap();
    assert_eq!(error.code, -32010);
    assert_eq!(error.data.unwrap()["code"], "driver");
    assert!(started.elapsed() < deadline + DISCOVERY_SLACK);
    promptly(&mut client, "hub.status", serde_json::Value::Null).await;
    task.shutdown().await;
}

// Failed discovery process is driver fault whatever it printed
// Text kept, a permission word in it is not a kind
#[tokio::test]
async fn a_failed_discovery_process_answers_driver_whatever_it_prints() {
    let mut config = supervisor_config("discover-fail", 4);
    config.program =
        WorkerProgram::scripted(worker_path(), &["discover-fail", "permission denied"]);
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(config, shipped_catalog()),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut client = negotiated(&task).await;
    let listed = rpc(&mut client, "probe.list", serde_json::Value::Null).await;
    let error = listed.error.unwrap();
    assert_eq!(error.code, -32010, "{error:?}");
    assert!(
        format!("{error:?}").contains("permission denied"),
        "{error:?}"
    );
    assert_eq!(error.data.unwrap()["code"], "driver");
    task.shutdown().await;
}

// Every probe-discovering method shares one deadline
// Timed-out discovery leaves nothing to slow the next
#[tokio::test]
async fn every_discovery_caller_answers_driver_at_the_deadline() {
    let deadline = Duration::from_secs(1);
    let mut config = supervisor_config("discover-hang", 4);
    config.deadlines = CommandDeadlines::uniform(deadline);
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(config, shipped_catalog()),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut client = negotiated(&task).await;
    // hub.doctor takes no params member (each request written whole)
    let calls = [
        ("probe.list", None),
        ("hub.doctor", None),
        (
            "probe.vtref",
            Some(serde_json::json!({"probe": "scripted-probe"})),
        ),
        (
            "session.attach",
            Some(serde_json::json!({"client_id": "cli", "probe": "scripted-probe"})),
        ),
        ("probe.list", None),
    ];
    for (method, params) in calls {
        let mut request = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method});
        if let Some(params) = params {
            request["params"] = params;
        }
        client
            .send(Message::Text(request.to_string().into()))
            .await
            .unwrap();
        let response = tokio::time::timeout(deadline + DISCOVERY_SLACK, reply(&mut client))
            .await
            .unwrap_or_else(|_| panic!("{method} outlived the discovery deadline"));
        let kind = if let Some(result) = response.result {
            result["findings"][0]["kind"].clone()
        } else {
            let error = response.error.unwrap();
            assert_eq!(error.code, -32010, "{method}: {error:?}");
            error.data.unwrap()["code"].clone()
        };
        assert_eq!(kind, "driver", "{method}");
    }
    promptly(&mut client, "hub.status", serde_json::Value::Null).await;
    task.shutdown().await;
}

// Hung discovery leaves the only runtime thread to other clients
// Single-thread runtime, no time bound, the order shows it
#[tokio::test]
async fn a_hung_discovery_holds_only_its_own_caller() {
    let deadline = Duration::from_secs(1);
    let mut config = supervisor_config("discover-hang", 4);
    config.deadlines = CommandDeadlines::uniform(deadline);
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(config, shipped_catalog()),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut discovering = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    // hub.doctor takes no params member (each request written whole)
    let calls = [
        ("probe.list", None),
        ("hub.doctor", None),
        (
            "probe.vtref",
            Some(serde_json::json!({"probe": "scripted-probe"})),
        ),
    ];
    for (method, params) in calls {
        let mut request = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method});
        if let Some(params) = params {
            request["params"] = params;
        }
        discovering
            .send(Message::Text(request.to_string().into()))
            .await
            .unwrap();
        let status = rpc(&mut other, "hub.status", serde_json::Value::Null).await;
        assert!(status.result.is_some(), "{method}: {status:?}");
        assert_no_reply_yet(&mut discovering, method).await;
        let response = reply(&mut discovering).await;
        let kind = if let Some(result) = response.result {
            result["findings"][0]["kind"].clone()
        } else {
            response.error.unwrap().data.unwrap()["code"].clone()
        };
        assert_eq!(kind, "driver", "{method}");
    }
    task.shutdown().await;
}

// Marks failure only (gated step that never ends fails, no hang)
const GATED_STEP_BOUND: Duration = Duration::from_secs(10);

async fn within_gated_bound<T>(step: &str, future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(GATED_STEP_BOUND, future)
        .await
        .unwrap_or_else(|_| panic!("{step} did not finish within {GATED_STEP_BOUND:?}"))
}

// Reopen gate on drop so a failure leaves no blocked discovery
// Runtime drop would wait forever for its blocking pool
struct ReopenOnDrop(Arc<GatedDiscovery>);

impl Drop for ReopenOnDrop {
    fn drop(&mut self) {
        self.0.set_closed(false);
    }
}

#[tokio::test]
async fn a_blocked_discovery_does_not_hold_up_sessions_or_their_operations() {
    let gate = Arc::new(GatedDiscovery::open());
    let log = command_log("blocked-discovery");
    let task = discovery_server("success", &log, shipped_catalog(), Arc::clone(&gate)).await;
    let mut owner = within_gated_bound("negotiate", negotiated(&task)).await;
    let attached = within_gated_bound("attach", attach(&mut owner, serde_json::json!({}))).await;
    let session =
        serde_json::json!({"session_id": attached.result.unwrap()["status"]["session_id"]});
    gate.set_closed(true);
    let _reopen = ReopenOnDrop(Arc::clone(&gate));
    let mut stuck = within_gated_bound("negotiate", negotiated(&task)).await;
    send(
        &mut stuck,
        "target.resolve",
        serde_json::json!({"probe": "SCRIPTED"}),
    )
    .await;
    let started = Instant::now();
    while gate.waiting() == 0 {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "discovery never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Listing, subscribing and session operations go on
    promptly(&mut owner, "session.list", serde_json::Value::Null).await;
    promptly(&mut owner, "session.subscribe", serde_json::Value::Null).await;
    promptly(&mut owner, "debug.halt", session.clone()).await;
    let mut read = session.clone();
    read["address"] = 0x2000_0000_u32.into();
    read["length"] = 4.into();
    promptly(&mut owner, "debug.read_memory", read).await;
    gate.set_closed(false);
    // Stalled request probe belongs to session
    let refused = within_gated_bound("the stalled target.resolve's reply", reply(&mut stuck))
        .await
        .error
        .unwrap();
    assert_eq!(refused.data.unwrap()["code"], "probe_in_session");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn a_slow_session_worker_startup_holds_no_hub_lock() {
    let log = command_log("slow-hello");
    let release = log.with_extension("release");
    // First start (session worker) waits for release
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            worker_path(),
            &[
                "slow-hello",
                "--command-log",
                log.to_str().unwrap(),
                "--hold-hello",
                release.to_str().unwrap(),
                "--hold-hello-start",
                "1",
            ],
        ),
        startup_timeout: HELD_STARTUP_TIMEOUT,
        ..supervisor_config("slow-hello", 4)
    };
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(config, shipped_catalog()),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    send(
        &mut owner,
        "session.attach",
        serde_json::json!({"client_id": "cli", "probe": "scripted-probe"}),
    )
    .await;
    // Session worker sent hello, holds reply until release file exists
    let started = Instant::now();
    while logged(&log).is_empty() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the session worker never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(logged(&log), ["hello"]);
    let listed = within_hold(&mut other, "session.list", serde_json::Value::Null).await;
    assert_eq!(listed.result.unwrap()["sessions"], serde_json::json!([]));
    // Probe stays reserved for attach meanwhile
    let held = within_hold(
        &mut other,
        "target.resolve",
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await;
    assert_eq!(held.error.unwrap().data.unwrap()["code"], "probe_reserved");
    assert_eq!(logged(&log).len(), 1);
    // Both answered while start held (attach finishes after release)
    assert_no_reply_yet(&mut owner, "the attach").await;
    std::fs::write(&release, "").unwrap();
    let attached = reply(&mut owner).await;
    assert!(attached.result.is_some(), "{attached:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
}

#[tokio::test]
async fn a_missed_command_deadline_is_an_operation_timeout() {
    // Scenario slow-read answers read_memory after 1.5 s, past deadline
    let log = command_log("deadline");
    let deadlines = CommandDeadlines {
        memory: Duration::from_millis(500),
        ..CommandDeadlines::uniform(ATTACH_TIMEOUT)
    };
    let task = catalog_server("slow-read", &log, deadlines, shipped_catalog()).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let failed = rpc(
        &mut owner,
        "debug.read_memory",
        serde_json::json!({
            "session_id": session,
            "address": 0x2000_0000_u32,
            "length": 4,
        }),
    )
    .await;
    assert_eq!(failed.error.unwrap().code, -32023);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_session_operation_holds_no_hub_lock() {
    let log = command_log("slow-read");
    let task = resolve_server("slow-read", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    send(
        &mut owner,
        "debug.read_memory",
        serde_json::json!({
            "session_id": session,
            "address": 0x2000_0000_u32,
            "length": 4,
        }),
    )
    .await;
    let started = Instant::now();
    while !logged(&log).iter().any(|line| line == "read_memory") {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "the session operation never blocked"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let list_started = Instant::now();
    let listed = promptly(&mut other, "session.list", serde_json::Value::Null).await;
    assert!(
        list_started.elapsed() < UNBLOCKED_BOUND,
        "session.list waited on another session's worker"
    );
    assert_eq!(
        listed.result.unwrap()["sessions"].as_array().unwrap().len(),
        1
    );
    drop(owner);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

async fn read_memory(socket: &mut Socket, session: &serde_json::Value) -> RpcResponse {
    rpc(
        socket,
        "debug.read_memory",
        serde_json::json!({"session_id": session, "address": 0x2000_0000_u32, "length": 4}),
    )
    .await
}

async fn run_state(socket: &mut Socket) -> String {
    listed_status(socket).await["run_state"]
        .as_str()
        .unwrap()
        .to_owned()
}

// Status of single listed session
async fn listed_status(socket: &mut Socket) -> serde_json::Value {
    let listed = rpc(socket, "session.list", serde_json::Value::Null).await;
    let sessions = listed.result.unwrap()["sessions"].clone();
    assert_eq!(sessions.as_array().unwrap().len(), 1, "{sessions}");
    sessions[0].clone()
}

#[tokio::test]
async fn execution_commands_derive_the_run_state_and_stop_reason() {
    let log = command_log("run-state");
    let task = resolve_server("success", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    // Helper attaches under reset (halted at reset vector)
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    assert_eq!(status["run_state"], "halted");
    assert_eq!(status["stop_reason"], "reset");
    notification(&mut watcher).await; // control_changed
    let params = |extra: serde_json::Value| {
        let mut params = serde_json::json!({"session_id": session});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    for (method, extra, run_state, stop_reason, changes) in [
        (
            "debug.run",
            serde_json::json!({}),
            "running",
            serde_json::Value::Null,
            true,
        ),
        (
            "debug.run",
            serde_json::json!({}),
            "running",
            serde_json::Value::Null,
            false,
        ),
        (
            "debug.halt",
            serde_json::json!({"timeout_ms": 100}),
            "halted",
            "user_halt".into(),
            true,
        ),
        (
            "debug.write_register",
            serde_json::json!({"name": "pc", "value": 0}),
            "halted",
            "user_halt".into(),
            false,
        ),
        (
            "debug.step",
            serde_json::json!({}),
            "halted",
            "step".into(),
            true,
        ),
        (
            "debug.reset",
            serde_json::json!({}),
            "running",
            serde_json::Value::Null,
            true,
        ),
        (
            "debug.reset_halt",
            serde_json::json!({"timeout_ms": 100}),
            "halted",
            "reset".into(),
            true,
        ),
    ] {
        let response = rpc(&mut owner, method, params(extra)).await;
        assert!(response.result.is_some(), "{method}: {response:?}");
        let issued = notification(&mut watcher).await;
        assert_eq!(issued.params.unwrap()["phase"], "issued", "{method}");
        let result = notification(&mut watcher).await;
        assert_eq!(result.params.unwrap()["phase"], "result", "{method}");
        if changes {
            // One ordered state event after result, carrying state
            let changed = notification(&mut watcher).await;
            assert_eq!(changed.method, "session.state_changed", "{method}");
            let status = changed.params.unwrap()["status"].clone();
            assert_eq!(status["run_state"], run_state, "{method}");
            assert_eq!(status["stop_reason"], stop_reason, "{method}");
        }
        let listed = listed_status(&mut owner).await;
        assert_eq!(listed["run_state"], run_state, "{method}");
        assert_eq!(listed["stop_reason"], stop_reason, "{method}");
    }
    // Nothing else announced (next event is detach issued)
    let detached = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(detached.result.is_some(), "{detached:?}");
    let issued = notification(&mut watcher).await;
    assert_eq!(issued.params.unwrap()["phase"], "issued");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn breakpoints_beyond_the_comparator_count_are_refused_before_the_worker() {
    let log = command_log("breakpoint-units");
    let task = resolve_server("pinned-breakpoints", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    notification(&mut watcher).await; // control_changed
    let set = |address: u32| {
        serde_json::json!({
            "session_id": session, "client_id": "cli", "address": address, "kind": "hardware"
        })
    };
    let clear = |address: u32| serde_json::json!({"session_id": session, "client_id": "cli", "address": address});
    // Nothing set, so clear refused without reaching worker
    let refused = rpc(&mut owner, "debug.clear_breakpoint", clear(0x0800_0000)).await;
    assert_failed(
        refused,
        -32012,
        serde_json::json!({"code": "breakpoint_not_set", "action": "fix_request", "origin": "hub", "target_state_uncertain": false}),
    );
    // Scripted core reports four comparators (four sets succeed)
    for unit in 0..4u32 {
        let set = rpc(
            &mut owner,
            "debug.set_breakpoint",
            set(0x0800_0000 + 4 * unit),
        )
        .await;
        assert!(set.result.is_some(), "{set:?}");
        notification(&mut watcher).await; // issued
        notification(&mut watcher).await; // result
    }
    let refused = rpc(&mut owner, "debug.set_breakpoint", set(0x0800_0010)).await;
    assert_failed(
        refused,
        -32031,
        serde_json::json!({
            "code": "breakpoint_units_exhausted", "action": "fix_request", "limit": 4, "target_state_uncertain": false
        }),
    );
    // Setting same address is idempotent and uses no comparator
    let again = rpc(&mut owner, "debug.set_breakpoint", set(0x0800_0000)).await;
    assert!(again.result.is_some(), "{again:?}");
    notification(&mut watcher).await;
    notification(&mut watcher).await;
    let cleared = rpc(&mut owner, "debug.clear_breakpoint", clear(0x0800_0000)).await;
    assert!(cleared.result.is_some(), "{cleared:?}");
    notification(&mut watcher).await;
    notification(&mut watcher).await;
    let set_again = rpc(&mut owner, "debug.set_breakpoint", set(0x0800_0010)).await;
    assert!(set_again.result.is_some(), "{set_again:?}");
    // Only accepted requests reached worker
    // Refusals issued no operation, session unchanged
    assert_eq!(logged_commands(&log, "breakpoint_set"), 6);
    assert_eq!(logged_commands(&log, "breakpoint_clear"), 1);
    let issued = notification(&mut watcher).await;
    assert_eq!(issued.params.unwrap()["phase"], "issued");
    assert_eq!(run_state(&mut owner).await, "halted");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Breakpoint issued event names address sent to worker, result follows
async fn breakpoint_issued_at(watcher: &mut Socket, address: u32) {
    let issued = notification(watcher).await.params.unwrap();
    assert_eq!(issued["phase"], "issued", "{issued}");
    assert_eq!(issued["summary"]["address"], address, "{issued}");
    notification(watcher).await;
}

// Bit 0 (Thumb bit) of breakpoint address cleared at set and clear
// Odd address and even twin are one breakpoint
#[tokio::test]
async fn an_odd_breakpoint_address_is_set_and_cleared_at_its_half_word() {
    let log = command_log("breakpoint-thumb");
    let task = resolve_server("pinned-breakpoints", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    notification(&mut watcher).await; // control_changed
    let set = |address: u32| {
        serde_json::json!({
            "session_id": session, "client_id": "cli", "address": address, "kind": "hardware"
        })
    };
    let clear = |address: u32| serde_json::json!({"session_id": session, "client_id": "cli", "address": address});
    // Set at, clear at, address both reach worker as
    for (set_at, clear_at, even) in [
        (0x0800_0001, 0x0800_0000, 0x0800_0000),
        (0x0800_0000, 0x0800_0001, 0x0800_0000),
        (0x0800_0001, 0x0800_0001, 0x0800_0000),
    ] {
        let set = rpc(&mut owner, "debug.set_breakpoint", set(set_at)).await;
        assert!(set.result.is_some(), "{set_at:#x}: {set:?}");
        breakpoint_issued_at(&mut watcher, even).await;
        let cleared = rpc(&mut owner, "debug.clear_breakpoint", clear(clear_at)).await;
        assert!(
            cleared.result.is_some(),
            "{set_at:#x} then {clear_at:#x}: {cleared:?}"
        );
        breakpoint_issued_at(&mut watcher, even).await;
    }
    // Only bit 0 cleared (odd address half-word up is own breakpoint)
    let set_high = rpc(&mut owner, "debug.set_breakpoint", set(0x0800_0003)).await;
    assert!(set_high.result.is_some(), "{set_high:?}");
    breakpoint_issued_at(&mut watcher, 0x0800_0002).await;
    let refused = rpc(&mut owner, "debug.clear_breakpoint", clear(0x0800_0000)).await;
    assert_failed(
        refused,
        -32012,
        serde_json::json!({"code": "breakpoint_not_set", "action": "fix_request", "origin": "hub", "target_state_uncertain": false}),
    );
    assert_eq!(logged_commands(&log, "breakpoint_set"), 4);
    assert_eq!(logged_commands(&log, "breakpoint_clear"), 3);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Odd twin of set breakpoint already owned, takes no second comparator
// Scenario pinned-breakpoints reports 4
#[tokio::test]
async fn an_odd_twin_of_a_set_breakpoint_uses_no_second_unit() {
    let log = command_log("breakpoint-thumb-units");
    let task = resolve_server("pinned-breakpoints", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let set = |address: u32| {
        serde_json::json!({
            "session_id": session, "client_id": "cli", "address": address, "kind": "hardware"
        })
    };
    for unit in 0..4u32 {
        let set = rpc(
            &mut owner,
            "debug.set_breakpoint",
            set(0x0800_0000 + 4 * unit),
        )
        .await;
        assert!(set.result.is_some(), "{set:?}");
    }
    let twin = rpc(&mut owner, "debug.set_breakpoint", set(0x0800_0005)).await;
    assert!(twin.result.is_some(), "{twin:?}");
    let refused = rpc(&mut owner, "debug.set_breakpoint", set(0x0800_0010)).await;
    assert_failed(
        refused,
        -32031,
        serde_json::json!({
            "code": "breakpoint_units_exhausted", "action": "fix_request", "limit": 4, "target_state_uncertain": false
        }),
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Cortex-M: odd set and clear reach worker at even address
// Same commands as an even set and clear
#[tokio::test]
async fn an_odd_breakpoint_on_cortex_m_logs_the_even_address_and_the_same_commands() {
    let log = command_log("breakpoint-thumb-log");
    let task = resolve_server("pinned-breakpoints", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let commands = || -> Vec<String> {
        logged(&log)
            .into_iter()
            .filter(|line| line.starts_with("breakpoint_"))
            .collect()
    };
    let mut rounds = Vec::new();
    for address in [0x0800_0001u32, 0x0800_0000] {
        let before = commands().len();
        let set = rpc(
            &mut owner,
            "debug.set_breakpoint",
            serde_json::json!({
                "session_id": session, "client_id": "cli", "address": address, "kind": "hardware"
            }),
        )
        .await;
        assert!(set.result.is_some(), "{address:#x}: {set:?}");
        let cleared = rpc(
            &mut owner,
            "debug.clear_breakpoint",
            serde_json::json!({"session_id": session, "client_id": "cli", "address": address}),
        )
        .await;
        assert!(cleared.result.is_some(), "{address:#x}: {cleared:?}");
        rounds.push(commands().split_off(before));
    }
    assert_eq!(
        rounds[0],
        [
            "breakpoint_set",
            "breakpoint_set 134217728",
            "breakpoint_clear"
        ]
    );
    assert_eq!(rounds[0], rounds[1]);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Other core: address reaches worker as given
// Odd address and even twin are two breakpoints, each cleared alone
#[tokio::test]
async fn an_odd_breakpoint_address_off_cortex_m_reaches_the_worker_as_given() {
    let log = command_log("breakpoint-other-core");
    let task = scripted_server("pinned-breakpoints", &["--other-core"], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    notification(&mut watcher).await; // control_changed
    let set = |address: u32| {
        serde_json::json!({
            "session_id": session, "client_id": "cli", "address": address, "kind": "hardware"
        })
    };
    let clear = |address: u32| serde_json::json!({"session_id": session, "client_id": "cli", "address": address});
    for address in [0x0800_0001, 0x0800_0000] {
        let set = rpc(&mut owner, "debug.set_breakpoint", set(address)).await;
        assert!(set.result.is_some(), "{address:#x}: {set:?}");
        breakpoint_issued_at(&mut watcher, address).await;
    }
    // Odd address one half-word up was never set (no even twin owns it)
    let refused = rpc(&mut owner, "debug.clear_breakpoint", clear(0x0800_0003)).await;
    assert_failed(
        refused,
        -32012,
        serde_json::json!({"code": "breakpoint_not_set", "action": "fix_request", "origin": "hub", "target_state_uncertain": false}),
    );
    for address in [0x0800_0001, 0x0800_0000] {
        let cleared = rpc(&mut owner, "debug.clear_breakpoint", clear(address)).await;
        assert!(cleared.result.is_some(), "{address:#x}: {cleared:?}");
        breakpoint_issued_at(&mut watcher, address).await;
    }
    assert_eq!(logged_commands(&log, "breakpoint_set"), 2);
    assert_eq!(logged_commands(&log, "breakpoint_clear"), 2);
    assert_eq!(logged_commands(&log, "breakpoint_set 134217729"), 1);
    assert_eq!(logged_commands(&log, "breakpoint_set 134217728"), 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Scenario pinned-comparators reports 2 watchpoint units
#[tokio::test]
async fn watchpoints_are_limited_to_the_session_units() {
    let log = command_log("watchpoint-units");
    let task = resolve_server("pinned-comparators", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let set = |address: u32| {
        serde_json::json!({
            "session_id": session, "client_id": "cli", "address": address, "access": "write"
        })
    };
    let clear = |address: u32| serde_json::json!({"session_id": session, "client_id": "cli", "address": address});
    // Nothing set, so clear refused without reaching worker
    let refused = rpc(&mut owner, "debug.clear_watchpoint", clear(0x2000_0000)).await;
    assert_failed(
        refused,
        -32012,
        serde_json::json!({"code": "watchpoint_not_set", "action": "fix_request", "origin": "hub", "target_state_uncertain": false}),
    );
    assert_eq!(logged_commands(&log, "watchpoint_clear"), 0);
    for address in [0x2000_0000, 0x2000_0004] {
        let set = rpc(&mut owner, "debug.set_watchpoint", set(address)).await;
        assert!(set.result.is_some(), "{set:?}");
    }
    let refused = rpc(&mut owner, "debug.set_watchpoint", set(0x2000_0008)).await;
    assert_failed(
        refused,
        -32031,
        serde_json::json!({
            "code": "watchpoint_units_exhausted", "action": "fix_request", "limit": 2, "target_state_uncertain": false
        }),
    );
    assert_eq!(logged_commands(&log, "watchpoint_set"), 2);
    // Clear frees unit for another address
    let cleared = rpc(&mut owner, "debug.clear_watchpoint", clear(0x2000_0000)).await;
    assert!(cleared.result.is_some(), "{cleared:?}");
    let set_again = rpc(&mut owner, "debug.set_watchpoint", set(0x2000_0008)).await;
    assert!(set_again.result.is_some(), "{set_again:?}");
    assert_eq!(logged_commands(&log, "watchpoint_set"), 3);
    assert_eq!(logged_commands(&log, "watchpoint_clear"), 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Missing address refused before worker
// Address or value 0 is real and reaches worker
#[tokio::test]
async fn zero_addresses_and_values_still_reach_the_worker() {
    let log = command_log("zero-params");
    let task = resolve_server("pinned-breakpoints", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let with = |method: &str, extra: serde_json::Value| session_params(method, &session, &extra);
    let missing = rpc(
        &mut owner,
        "debug.read_memory",
        with("debug.read_memory", serde_json::json!({"length": 4})),
    )
    .await;
    assert!(missing.result.is_none(), "{missing:?}");
    assert_eq!(missing.error.unwrap().code, -32602);
    assert_eq!(logged_commands(&log, "read_memory"), 0);
    // Clear needs session-set breakpoint, so set first
    for (method, extra, tag) in [
        (
            "debug.read_memory",
            serde_json::json!({"address": 0, "length": 4}),
            "read_memory",
        ),
        (
            "debug.write_memory",
            serde_json::json!({"address": 0, "data": "AAAAAA=="}),
            "write_memory",
        ),
        (
            "debug.write_register",
            serde_json::json!({"name": "pc", "value": 0}),
            "write_register",
        ),
        (
            "debug.set_breakpoint",
            serde_json::json!({"address": 0, "kind": "hardware"}),
            "breakpoint_set",
        ),
        (
            "debug.clear_breakpoint",
            serde_json::json!({"address": 0}),
            "breakpoint_clear",
        ),
    ] {
        let before = logged_commands(&log, tag);
        let reply = rpc(&mut owner, method, with(method, extra)).await;
        assert!(reply.result.is_some(), "{method}: {reply:?}");
        assert_eq!(logged_commands(&log, tag), before + 1, "{method}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// JSON values that are not an integer fitting u64
fn non_integer_values() -> Vec<serde_json::Value> {
    vec![
        serde_json::json!("0x20000000"),
        serde_json::json!("20000000"),
        serde_json::json!("0"),
        serde_json::json!(""),
        serde_json::json!(-1),
        serde_json::json!(-4_294_967_296_i64),
        serde_json::json!(1.5),
        serde_json::json!(18_446_744_073_709_551_616.0),
        serde_json::Value::Null,
        serde_json::json!(true),
        serde_json::json!(false),
        serde_json::json!([]),
        serde_json::json!([0]),
        serde_json::json!({}),
    ]
}

// Whether method params in published contract list client_id
fn lists_client_id(method: &str) -> bool {
    static LISTING: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    LISTING
        .get_or_init(|| {
            published_contract()["methods"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|entry| entry["params"][0]["schema"]["properties"]["client_id"].is_object())
                .map(|entry| entry["name"].as_str().unwrap().to_owned())
                .collect()
        })
        .iter()
        .any(|name| name == method)
}

// Request params for method with session
// Plus client where method contract lists one
fn session_params(
    method: &str,
    session: &serde_json::Value,
    extra: &serde_json::Value,
) -> serde_json::Value {
    let mut params = serde_json::json!({"session_id": session});
    if lists_client_id(method) {
        params["client_id"] = "cli".into();
    }
    params
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    params
}

// Present non-integer base_address refused with own message
// Raw image with null or absent base refused for missing base address
async fn flash_base_address_is_strict(owner: &mut Socket, session: &serde_json::Value, log: &Path) {
    let image = serde_json::json!({"image": "AAAAAA==", "format": "raw", "verify": false});
    let before = logged(log);
    for value in non_integer_values() {
        if value.is_null() {
            continue;
        }
        let mut params = image.clone();
        params["base_address"] = value.clone();
        let reply = rpc(
            owner,
            "flash.program",
            session_params("flash.program", session, &params),
        )
        .await;
        let error = reply
            .error
            .expect("an invalid base_address must be refused");
        assert_eq!(error.code, -32602, "base_address={value}: {error:?}");
        assert_eq!(
            error.message, "base_address must be a non-negative integer or null",
            "base_address={value}"
        );
    }
    assert_eq!(
        logged(log),
        before,
        "a refused flash.program reached the worker"
    );
    let mut null = image.clone();
    null["base_address"] = serde_json::Value::Null;
    for params in [image, null] {
        let error = rpc(
            owner,
            "flash.program",
            session_params("flash.program", session, &params),
        )
        .await
        .error
        .unwrap_or_else(|| panic!("{params}: a raw image with no base address was taken"));
        assert_eq!(error.code, -32602, "{params}: {error:?}");
        assert_eq!(
            error.message, "base_address is required for format raw",
            "{params}"
        );
    }
}

// Format or region outside contract enum is param error before worker
// Bad base_address still judged first
async fn flash_format_and_region_are_typed(
    owner: &mut Socket,
    session: &serde_json::Value,
    log: &Path,
) {
    let before = logged(log);
    for format in ["bin", "ihex"] {
        for base in [Some(serde_json::json!(0x0800_0000_u32)), None] {
            let mut params =
                serde_json::json!({"image": "AAAAAA==", "format": format, "verify": false});
            if let Some(base) = &base {
                params["base_address"] = base.clone();
            }
            let error = rpc(
                owner,
                "flash.program",
                session_params("flash.program", session, &params),
            )
            .await
            .error
            .expect("a format outside the enum must be refused");
            assert_eq!(error.code, -32602, "{format} {base:?}");
            assert_eq!(
                error.message, "format must be \"elf\", \"hex\" or \"raw\"",
                "{format} {base:?}"
            );
        }
    }
    let error = rpc(
        owner,
        "flash.program",
        session_params(
            "flash.program",
            session,
            &serde_json::json!({"image": "AAAAAA==", "format": "bin", "base_address": "x"}),
        ),
    )
    .await
    .error
    .unwrap();
    assert_eq!(
        error.message,
        "base_address must be a non-negative integer or null"
    );
    let error = rpc(
        owner,
        "flash.erase",
        session_params(
            "flash.erase",
            session,
            &serde_json::json!({"region": "backup",
                                "erase_token": {"target": "STM32F072RB", "region": "main"}}),
        ),
    )
    .await
    .error
    .expect("a region outside the enum must be refused");
    assert_eq!(error.code, -32602);
    assert_eq!(
        error.message,
        "region must be \"main\", \"option\", \"otp\" or \"external\""
    );
    assert_eq!(
        logged(log),
        before,
        "a refused flash request reached the worker"
    );
}

// Raw image without base (absent or null) refused -32602 before worker
// Raw with base (0 too) and elf or hex without base not refused
#[tokio::test]
async fn a_raw_image_without_a_base_address_is_refused_before_the_worker() {
    let log = command_log("raw-without-base");
    let task = resolve_server("pinned-breakpoints", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let raw = serde_json::json!({"image": "AAAAAA==", "format": "raw", "verify": false});
    let mut null = raw.clone();
    null["base_address"] = serde_json::Value::Null;
    let before = logged(&log);
    for params in [&raw, &null] {
        let error = rpc(
            &mut owner,
            "flash.program",
            session_params("flash.program", &session, params),
        )
        .await
        .error
        .unwrap_or_else(|| panic!("{params}: a raw image with no base address was taken"));
        assert_eq!(error.code, -32602, "{params}: {error:?}");
        assert_eq!(error.message, "base_address is required for format raw");
        assert_eq!(
            error.data,
            Some(
                serde_json::json!({"code": "invalid_params", "action": "fix_request", "origin": "request", "target_state_uncertain": false})
            ),
            "{error:?}"
        );
    }
    assert_eq!(
        logged(&log),
        before,
        "a raw image with no base address reached the worker"
    );
    let mut controls = Vec::new();
    for base in [0_u32, 0x0800_0000] {
        let mut params = raw.clone();
        params["base_address"] = base.into();
        controls.push(params);
    }
    for format in ["elf", "hex"] {
        let mut params = raw.clone();
        params["format"] = format.into();
        controls.push(params);
    }
    for params in &controls {
        let reply = rpc(
            &mut owner,
            "flash.program",
            session_params("flash.program", &session, params),
        )
        .await;
        if let Some(error) = reply.error {
            assert!(
                !error.message.contains("base_address"),
                "{params}: {error:?}"
            );
        }
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Integer param missing or not fitting u64 refused -32602, own message
// Before worker and capability refusal, session stays usable
#[tokio::test]
async fn every_non_integer_param_is_refused_before_the_worker_and_the_capability_check() {
    let log = command_log("strict-integer-params");
    let task = resolve_server("pinned-breakpoints", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let sites = [
        (
            "debug.read_memory",
            "address",
            serde_json::json!({"length": 4}),
        ),
        (
            "debug.write_memory",
            "address",
            serde_json::json!({"data": "AAAAAA=="}),
        ),
        (
            "debug.write_register",
            "value",
            serde_json::json!({"name": "pc"}),
        ),
        (
            "debug.set_breakpoint",
            "address",
            serde_json::json!({"kind": "hardware"}),
        ),
        (
            "debug.set_breakpoint",
            "address",
            serde_json::json!({"kind": "software"}),
        ),
        ("debug.clear_breakpoint", "address", serde_json::json!({})),
        (
            "debug.set_watchpoint",
            "address",
            serde_json::json!({"access": "write"}),
        ),
        ("debug.clear_watchpoint", "address", serde_json::json!({})),
    ];
    let before = logged(&log);
    for (method, name, base) in &sites {
        let mut cases = vec![(String::from("missing"), base.clone())];
        for value in non_integer_values() {
            let mut params = base.clone();
            params[*name] = value.clone();
            cases.push((value.to_string(), params));
        }
        for (label, params) in cases {
            let reply = rpc(
                &mut owner,
                method,
                session_params(method, &session, &params),
            )
            .await;
            assert!(reply.result.is_none(), "{method} {name}={label}: {reply:?}");
            let error = reply.error.unwrap();
            assert_eq!(error.code, -32602, "{method} {name}={label}: {error:?}");
            assert_eq!(
                error.message,
                format!("{name} must be a non-negative integer"),
                "{method} {name}={label}"
            );
        }
    }
    // Hex-string length not read as hex
    let length = serde_json::json!({"address": 0, "length": "0x10"});
    let reply = rpc(
        &mut owner,
        "debug.read_memory",
        session_params("debug.read_memory", &session, &length),
    )
    .await;
    assert_eq!(reply.error.unwrap().code, -32602);
    assert_eq!(logged(&log), before, "a refused request reached the worker");
    flash_base_address_is_strict(&mut owner, &session, &log).await;
    flash_format_and_region_are_typed(&mut owner, &session, &log).await;
    // Valid 0 gets capability refusal instead
    for (method, extra) in [
        (
            "debug.set_breakpoint",
            serde_json::json!({"address": 0, "kind": "software"}),
        ),
        (
            "debug.set_watchpoint",
            serde_json::json!({"address": 0, "access": "write"}),
        ),
        ("debug.clear_watchpoint", serde_json::json!({"address": 0})),
    ] {
        let reply = rpc(&mut owner, method, session_params(method, &session, &extra)).await;
        assert_eq!(reply.error.unwrap().code, -32021, "{method}");
    }
    // Refusals left session usable
    let address = serde_json::json!({"address": 4, "length": 4});
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        session_params("debug.read_memory", &session, &address),
    )
    .await;
    assert!(read.result.is_some(), "{read:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Memory command lines of worker command log (each tag and fields line)
fn memory_lines(log: &Path) -> Vec<String> {
    logged(log)
        .into_iter()
        .filter(|line| line.starts_with("read_memory") || line.starts_with("write_memory"))
        .collect()
}

// Read or write with access width reaches worker with it, else none
// Width 8 takes any address and length
#[tokio::test]
async fn a_memory_command_reaches_the_worker_with_its_access_width() {
    let log = command_log("access-width");
    let task = resolve_server("pinned-breakpoints", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let before = memory_lines(&log).len();
    let ram = 0x2000_0000_u64;
    let mut expected = Vec::new();
    for width in [
        serde_json::json!(8),
        serde_json::json!(16),
        serde_json::json!(32),
        serde_json::Value::Null,
    ] {
        let mut read = serde_json::json!({"address": ram, "length": 8});
        let mut write = serde_json::json!({"address": ram, "data": "AQIDBAUGBwg="});
        if !width.is_null() {
            read["access_width"] = width.clone();
            write["access_width"] = width.clone();
        }
        let field = if width.is_null() {
            "none".to_owned()
        } else {
            width.to_string()
        };
        for (method, params, line) in [
            (
                "debug.read_memory",
                read,
                format!("read_memory {ram} 8 {field}"),
            ),
            (
                "debug.write_memory",
                write,
                format!("write_memory {ram} 8 {field}"),
            ),
        ] {
            let reply = rpc(
                &mut owner,
                method,
                session_params(method, &session, &params),
            )
            .await;
            assert!(reply.result.is_some(), "{method} {width}: {reply:?}");
            expected.push(method.trim_start_matches("debug.").to_owned());
            expected.push(line);
        }
    }
    let odd = serde_json::json!({"address": ram + 1, "length": 3, "access_width": 8});
    let reply = rpc(
        &mut owner,
        "debug.read_memory",
        session_params("debug.read_memory", &session, &odd),
    )
    .await;
    assert!(reply.result.is_some(), "{reply:?}");
    expected.push("read_memory".to_owned());
    expected.push(format!("read_memory {} 3 8", ram + 1));
    assert_eq!(memory_lines(&log)[before..], expected[..]);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Access width other than 8, 16 or 32 (null too) refused -32602
// Also unaligned address or length, refused by rule before worker
#[tokio::test]
async fn a_bad_or_misaligned_access_width_is_refused_before_the_worker() {
    let log = command_log("access-width-refused");
    let task = resolve_server("pinned-breakpoints", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let ram = 0x2000_0000_u64;
    let read = |address: u64, length: u64, width: serde_json::Value| {
        (
            "debug.read_memory",
            serde_json::json!({"address": address, "length": length, "access_width": width}),
        )
    };
    let write = |address: u64, data: &str, width: serde_json::Value| {
        (
            "debug.write_memory",
            serde_json::json!({"address": address, "data": data, "access_width": width}),
        )
    };
    let aligned = |what: &str, bytes: u64, bits: u64| {
        format!("address and {what} must be multiples of {bytes} bytes for access_width {bits}")
    };
    let unknown = "access_width must be 8, 16 or 32".to_owned();
    let mut cases = vec![
        (read(ram + 1, 4, 16.into()), aligned("length", 2, 16)),
        (read(ram + 2, 4, 32.into()), aligned("length", 4, 32)),
        (read(ram, 3, 16.into()), aligned("length", 2, 16)),
        (read(ram, 6, 32.into()), aligned("length", 4, 32)),
        (
            write(ram + 1, "AQID", 16.into()),
            aligned("data length", 2, 16),
        ),
        (
            write(ram + 2, "AQIDBA==", 32.into()),
            aligned("data length", 4, 32),
        ),
        (write(ram, "AQID", 16.into()), aligned("data length", 2, 16)),
        (
            write(ram, "AQIDBAUG", 32.into()),
            aligned("data length", 4, 32),
        ),
    ];
    for width in [
        serde_json::json!(7),
        serde_json::json!(64),
        serde_json::json!(0),
        serde_json::Value::Null,
        serde_json::json!("16"),
        serde_json::json!(16.0),
        serde_json::json!(-16),
    ] {
        cases.push((read(ram, 4, width.clone()), unknown.clone()));
        cases.push((write(ram, "AQIDBA==", width), unknown.clone()));
    }
    let before = logged(&log);
    for ((method, params), message) in cases {
        let reply = rpc(
            &mut owner,
            method,
            session_params(method, &session, &params),
        )
        .await;
        assert!(reply.result.is_none(), "{method} {params}: {reply:?}");
        let error = reply.error.unwrap();
        assert_eq!(error.code, -32602, "{method} {params}: {error:?}");
        assert_eq!(error.message, message, "{method} {params}");
    }
    assert_eq!(logged(&log), before, "a refused request reached the worker");
    // Refusals left session usable
    let (method, params) = read(ram, 4, 32.into());
    let reply = rpc(
        &mut owner,
        method,
        session_params(method, &session, &params),
    )
    .await;
    assert!(reply.result.is_some(), "{reply:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn software_breakpoints_and_watchpoints_are_refused_as_unavailable() {
    let log = command_log("capability-refusal");
    let task = resolve_server("pinned-breakpoints", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    notification(&mut watcher).await; // control_changed
    let capabilities = rpc(
        &mut owner,
        "session.capabilities",
        serde_json::json!({"session_id": session}),
    )
    .await
    .result
    .unwrap();
    assert_eq!(capabilities["software_breakpoints"], false);
    assert_eq!(capabilities["watchpoints"], false);
    for (method, extra, code) in [
        (
            "debug.set_breakpoint",
            serde_json::json!({"address": 0x0800_0000_u32, "kind": "software"}),
            "software_breakpoints",
        ),
        (
            "debug.set_watchpoint",
            serde_json::json!({"address": 0x2000_0000_u32, "access": "write"}),
            "watchpoints",
        ),
        (
            "debug.clear_watchpoint",
            serde_json::json!({"address": 0x2000_0000_u32}),
            "watchpoints",
        ),
    ] {
        let mut params = serde_json::json!({"session_id": session, "client_id": "cli"});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let refused = rpc(&mut owner, method, params).await;
        assert_failed(
            refused,
            -32021,
            serde_json::json!({"code": code, "action": "stop", "target_state_uncertain": false}),
        );
    }
    // Observer refused as observer before any capability judged
    let mut observer = negotiated(&task).await;
    let refused = rpc(
        &mut observer,
        "debug.set_watchpoint",
        serde_json::json!({
            "session_id": session, "client_id": "obs", "address": 0x2000_0000_u32, "access": "write"
        }),
    )
    .await;
    assert_eq!(refused.error.unwrap().code, -32011);
    let refused = notification(&mut watcher).await.params.unwrap();
    assert_eq!(refused["phase"], "refused", "{refused}");
    assert_eq!(
        refused["operation"]["kind"], "debug.set_watchpoint",
        "{refused}"
    );
    assert!(refused["operation"]["operation_id"].is_null(), "{refused}");
    assert_eq!(logged_commands(&log, "breakpoint_set"), 0);
    assert_eq!(logged_commands(&log, "watchpoint_set"), 0);
    assert_eq!(logged_commands(&log, "watchpoint_clear"), 0);
    // Hardware breakpoint still goes through (next thing issued)
    let set = rpc(
        &mut owner,
        "debug.set_breakpoint",
        serde_json::json!({
            "session_id": session, "client_id": "cli", "address": 0x0800_0000_u32, "kind": "hardware"
        }),
    )
    .await;
    assert!(set.result.is_some(), "{set:?}");
    let issued = notification(&mut watcher).await;
    assert_eq!(issued.params.unwrap()["phase"], "issued");
    assert_eq!(run_state(&mut owner).await, "halted");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn breakpoint_and_watchpoint_parameter_errors_never_reach_the_worker() {
    let log = command_log("capability-params");
    let task = resolve_server("pinned-breakpoints", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    // Kind outside contract enum is param error, not capability refusal
    let before = logged(&log);
    for kind in [
        serde_json::json!("firmware"),
        serde_json::json!("soft"),
        serde_json::json!(5),
        serde_json::Value::Null,
    ] {
        let mut params = serde_json::json!({
            "session_id": session, "client_id": "cli", "address": 0x0800_0000_u32
        });
        if !kind.is_null() {
            params["kind"] = kind.clone();
        }
        let refused = rpc(&mut owner, "debug.set_breakpoint", params).await;
        assert_eq!(refused.error.unwrap().code, -32602, "{kind}");
    }
    // Same for access, and missing region on live session
    for access in [
        serde_json::json!("readwrite"),
        serde_json::json!(5),
        serde_json::Value::Null,
    ] {
        let mut params = serde_json::json!({
            "session_id": session, "client_id": "cli", "address": 0x2000_0000_u32
        });
        if !access.is_null() {
            params["access"] = access.clone();
        }
        let refused = rpc(&mut owner, "debug.set_watchpoint", params).await;
        assert_eq!(refused.error.unwrap().code, -32602, "{access}");
    }
    // Watched bytes must end below 2^32 (the length rule is the worker's)
    // Param error, judged before session units
    let refused = rpc(
        &mut owner,
        "debug.set_watchpoint",
        serde_json::json!({"session_id": session, "client_id": "cli",
                           "address": 0xffff_fffc_u32, "length": 8, "access": "write"}),
    )
    .await;
    let error = refused.error.unwrap();
    assert_eq!(error.code, -32602);
    assert_eq!(error.message, "the watched bytes must end below 2^32");
    let refused = rpc(
        &mut owner,
        "flash.erase",
        serde_json::json!({"session_id": session, "client_id": "cli",
                           "erase_token": {"target": "STM32F072RB", "region": "main"}}),
    )
    .await;
    assert_eq!(refused.error.unwrap().code, -32602);
    assert_eq!(logged(&log), before, "a parameter error reached the worker");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn a_hot_attach_reports_the_core_running() {
    let log = command_log("hot-attach");
    let task = resolve_server("success", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["run_state"], "running");
    assert_eq!(status["stop_reason"], serde_json::Value::Null);
    let listed = listed_status(&mut owner).await;
    assert_eq!(listed["run_state"], "running");
    assert_eq!(listed["stop_reason"], serde_json::Value::Null);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// No under_reset member (worker attaches hot, core runs)
// As probe-rs and OpenOCD attach, raw call since helper sends one
#[tokio::test]
async fn an_attach_without_under_reset_attaches_hot() {
    let log = command_log("default-attach");
    let task = resolve_server("success", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = rpc(
        &mut owner,
        "session.attach",
        serde_json::json!({"client_id": "cli", "probe": "scripted-probe"}),
    )
    .await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["run_state"], "running", "{status}");
    assert_eq!(status["stop_reason"], serde_json::Value::Null);
    let listed = listed_status(&mut owner).await;
    assert_eq!(listed["run_state"], "running");
    assert_eq!(listed["stop_reason"], serde_json::Value::Null);
    let worker_lines = attached_targets(&log);
    assert_eq!(worker_lines.len(), 1, "{worker_lines:?}");
    assert!(worker_lines[0].ends_with(" auto false"), "{worker_lines:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// opi-hub whose scripted workers run scenario with extra options
async fn scripted_server(scenario: &str, extra: &[&str], log: &Path) -> HubServerTask {
    scripted_hub(scenario, extra, log).spawn().await.unwrap()
}

// As scripted_server, polling running sessions as shipped hub does
async fn polled_server(scenario: &str, extra: &[&str], log: &Path) -> HubServerTask {
    scripted_hub(scenario, extra, log)
        .poll_status(STATUS_POLL_INTERVAL)
        .spawn()
        .await
        .unwrap()
}

fn scripted_hub(scenario: &str, extra: &[&str], log: &Path) -> HubServer {
    let mut args = vec![scenario, "--command-log", log.to_str().unwrap()];
    args.extend_from_slice(extra);
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(worker_path(), &args),
        deadlines: CommandDeadlines::uniform(BLOCKED_COMMAND_TIMEOUT),
        discovery_deadline: BLOCKED_COMMAND_TIMEOUT,
        ..supervisor_config(scenario, 4)
    };
    HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(config, shipped_catalog()),
    )
    .unwrap()
}

// Attach asks worker for status
// Hot attach to self-halted core reports halted with reason
#[tokio::test]
async fn a_hot_attach_reports_a_core_the_worker_finds_halted() {
    let log = command_log("hot-attach-halted");
    let task = scripted_server("success", &["--self-halt", "breakpoint"], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["run_state"], "halted");
    assert_eq!(status["stop_reason"], "breakpoint");
    let listed = listed_status(&mut owner).await;
    assert_eq!(listed["run_state"], "halted");
    assert_eq!(listed["stop_reason"], "breakpoint");
    // One status at attach, one for controller session.list
    assert_eq!(logged_commands(&log, "status"), 2);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Next session.state_changed notification
async fn next_state_change(socket: &mut Socket) -> serde_json::Value {
    loop {
        let notification = notification(socket).await;
        if notification.method == "session.state_changed" {
            return notification.params.unwrap();
        }
    }
}

// No notification for a while
async fn quiet(socket: &mut Socket) {
    let next = tokio::time::timeout(Duration::from_millis(300), notification(socket)).await;
    assert!(next.is_err(), "{next:?}");
}

// Controller status asks worker: found halt is one change, reason kept
// No news emits nothing, observer request asks nothing
#[tokio::test]
async fn a_status_request_finds_a_self_halt_once_and_keeps_its_first_reason() {
    let log = command_log("status-request");
    let task = scripted_server("status-reason-clears", &["--self-halt", "breakpoint"], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let named = serde_json::json!({"session_id": session});
    let ran = rpc(
        &mut owner,
        "debug.run",
        serde_json::json!({"session_id": session, "client_id": "cli"}),
    )
    .await;
    assert!(ran.result.is_some(), "{ran:?}");
    assert_eq!(
        next_state_change(&mut watcher).await["status"]["run_state"],
        "running"
    );
    let found = rpc(&mut owner, "session.status", named.clone())
        .await
        .result
        .unwrap();
    assert_eq!(found["run_state"], "halted");
    assert_eq!(found["stop_reason"], "breakpoint");
    let changed = next_state_change(&mut watcher).await;
    assert_eq!(changed["status"]["run_state"], "halted");
    assert_eq!(changed["status"]["stop_reason"], "breakpoint");
    for _ in 0..2 {
        let again = rpc(&mut owner, "session.status", named.clone())
            .await
            .result
            .unwrap();
        assert_eq!(again["stop_reason"], "breakpoint");
    }
    quiet(&mut watcher).await;
    let asked = logged_commands(&log, "status");
    let observed = rpc(&mut watcher, "session.status", named)
        .await
        .result
        .unwrap();
    assert_eq!(observed["stop_reason"], "breakpoint");
    assert_eq!(logged_commands(&log, "status"), asked);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Controller list and subscribe ask worker, self-halt is one change
// Snapshot repeats no event, client controlling nothing asks nothing
#[tokio::test]
async fn a_list_or_subscribe_by_the_controller_finds_a_self_halt_once_and_others_ask_nothing() {
    let log = command_log("status-list-subscribe");
    let task = scripted_server("status-reason-clears", &["--self-halt", "breakpoint"], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let command = serde_json::json!({"session_id": session, "client_id": "cli"});
    let ran = rpc(&mut owner, "debug.run", command).await;
    assert!(ran.result.is_some(), "{ran:?}");
    let running = next_state_change(&mut watcher).await;
    assert_eq!(running["status"]["run_state"], "running");
    let asked = logged_commands(&log, "status");
    assert_eq!(run_state(&mut other).await, "running");
    let subscribed = rpc(&mut other, "session.subscribe", serde_json::Value::Null).await;
    assert_eq!(
        subscribed.result.unwrap()["sessions"][0]["status"]["run_state"],
        "running"
    );
    assert_eq!(logged_commands(&log, "status"), asked);
    let listed = listed_status(&mut owner).await;
    assert_eq!(listed["run_state"], "halted");
    assert_eq!(listed["stop_reason"], "breakpoint");
    let changed = next_state_change(&mut watcher).await;
    assert_eq!(changed["status"]["run_state"], "halted");
    assert_eq!(changed["status"]["stop_reason"], "breakpoint");
    assert_eq!(logged_commands(&log, "status"), asked + 1);
    // Subscription asks again, keeps first reason, no event follows
    let subscribed = rpc(&mut owner, "session.subscribe", serde_json::Value::Null).await;
    let snapshot = subscribed.result.unwrap()["sessions"][0]["status"].clone();
    assert_eq!(snapshot["run_state"], "halted");
    assert_eq!(snapshot["stop_reason"], "breakpoint");
    assert_eq!(logged_commands(&log, "status"), asked + 2);
    quiet(&mut watcher).await;
    assert_eq!(listed_status(&mut other).await["stop_reason"], "breakpoint");
    assert_eq!(logged_commands(&log, "status"), asked + 2);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// While command holds worker, controller status and list answer at once
// From last known state, no status sent, asks again once slot free
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_status_request_while_a_command_holds_the_worker_answers_at_once_without_asking() {
    let log = command_log("status-busy-skip");
    let task = resolve_server("slow-read", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut taker = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let named = serde_json::json!({"session_id": status["session_id"]});
    send(
        &mut owner,
        "debug.read_memory",
        serde_json::json!({
            "session_id": status["session_id"],
            "address": 0x2000_0000_u32,
            "length": 4,
        }),
    )
    .await;
    let started = Instant::now();
    while !logged(&log).iter().any(|line| line == "read_memory") {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "the read never reached the worker"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let forced = rpc(&mut taker, "session.force_control", interactive(&named)).await;
    assert!(forced.result.is_some(), "{forced:?}");
    let asked = logged_commands(&log, "status");
    let answered = promptly(&mut taker, "session.status", named.clone()).await;
    assert_eq!(answered.result.unwrap()["run_state"], status["run_state"]);
    promptly(&mut taker, "session.list", serde_json::Value::Null).await;
    assert_eq!(logged_commands(&log, "status"), asked);
    reply(&mut owner).await;
    let answered = rpc(&mut taker, "session.status", named).await;
    assert!(answered.result.is_some(), "{answered:?}");
    assert_eq!(logged_commands(&log, "status"), asked + 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Command meeting status exchange waits (status takes no operation id)
#[tokio::test]
async fn a_command_during_a_status_exchange_waits_and_takes_the_next_operation_id() {
    let log = command_log("status-busy");
    let task = scripted_server("slow-status", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut taker = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let command = serde_json::json!({"session_id": session, "client_id": "cli"});
    let ran = rpc(&mut owner, "debug.run", command.clone()).await;
    let previous = ran.result.unwrap()["operation_id"].as_u64().unwrap();
    let (status, halted) = tokio::join!(
        rpc(
            &mut owner,
            "session.status",
            serde_json::json!({"session_id": session})
        ),
        async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let forced = rpc(
                &mut taker,
                "session.force_control",
                serde_json::json!({"session_id": session, "approval": "interactive", "reason": "bench reset"}),
            )
            .await;
            assert!(forced.result.is_some(), "{forced:?}");
            rpc(&mut taker, "debug.halt", command.clone()).await
        }
    );
    assert!(status.result.is_some(), "{status:?}");
    let halted = halted.result.unwrap();
    assert_eq!(halted["operation_id"], previous + 1);
    let order = logged(&log);
    let last_status = order.iter().rposition(|tag| tag == "status").unwrap();
    let halt = order.iter().position(|tag| tag == "halt").unwrap();
    assert!(last_status < halt, "{order:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Scripted slow-read memory read hold time
const SLOW_READ: Duration = Duration::from_millis(1500);

// Notifications before next session.state_changed, and its params
async fn up_to_state_change(socket: &mut Socket) -> (Vec<RpcNotification>, serde_json::Value) {
    let mut before = Vec::new();
    loop {
        let notification = notification(socket).await;
        if notification.method == "session.state_changed" {
            return (before, notification.params.unwrap());
        }
        before.push(notification);
    }
}

// Wait until worker asked for status more than asked times
async fn next_status(log: &Path, asked: usize) {
    let started = Instant::now();
    while logged_commands(log, "status") <= asked {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "no status reached the worker"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

// Running self-halt reaches subscribers once by poll, no client call
// Halted core unasked within halted interval, run or reset repolls
#[tokio::test]
async fn a_running_session_reports_a_self_halt_with_no_client_call() {
    let log = command_log("poll-self-halt");
    let task = polled_server("success", &["--self-halt", "breakpoint"], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let asked = logged_commands(&log, "status");
    tokio::time::sleep(STATUS_POLL_INTERVAL * 3).await;
    assert_eq!(logged_commands(&log, "status"), asked);
    for method in ["debug.run", "debug.reset"] {
        let resumed = rpc(
            &mut owner,
            method,
            serde_json::json!({"session_id": session}),
        )
        .await;
        let started = Instant::now();
        let operation_id = resumed.result.unwrap()["operation_id"].clone();
        let (_, running) = up_to_state_change(&mut watcher).await;
        assert_eq!(running["status"]["run_state"], "running", "{method}");
        let (between, halted) =
            tokio::time::timeout(CANCELLATION_BOUND, up_to_state_change(&mut watcher))
                .await
                .unwrap_or_else(|_| panic!("{method}: no self-halt was reported"));
        let elapsed = started.elapsed();
        assert!(
            elapsed <= STATUS_POLL_INTERVAL + POLL_REPORT_SLACK,
            "{method}: reported after {elapsed:?}"
        );
        assert_eq!(halted["status"]["run_state"], "halted", "{method}");
        assert_eq!(halted["status"]["stop_reason"], "breakpoint", "{method}");
        // Poll is no operation, only the command events come between
        assert!(
            between
                .iter()
                .all(|notification| notification.method == "session.operation"
                    && notification.params.as_ref().unwrap()["operation_id"] == operation_id),
            "{method}: {between:?}"
        );
        let asked = logged_commands(&log, "status");
        quiet(&mut watcher).await;
        assert_eq!(logged_commands(&log, "status"), asked, "{method}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Hot attach to locked-up core reports lockup with no stop reason
// Same for controller status, list and snapshot, none says running
#[tokio::test]
async fn a_core_in_lockup_is_reported_locked_up_never_running() {
    let log = command_log("lockup-status");
    let task = scripted_server("success", &["--lock-up"], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let status = attached.result.unwrap()["status"].clone();
    let named = serde_json::json!({"session_id": status["session_id"]});
    let asked = rpc(&mut owner, "session.status", named)
        .await
        .result
        .unwrap();
    let listed = listed_status(&mut owner).await;
    let subscribed = rpc(&mut owner, "session.subscribe", serde_json::Value::Null).await;
    let snapshot = subscribed.result.unwrap()["sessions"][0]["status"].clone();
    for (label, reported) in [
        ("attach", status),
        ("status", asked),
        ("list", listed),
        ("snapshot", snapshot),
    ] {
        assert_eq!(reported["run_state"], "locked_up", "{label}");
        assert_eq!(reported["stop_reason"], serde_json::Value::Null, "{label}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Lockup after run reaches subscribers once by poll, no stop reason
// Locked core still polled, halt clears lockup with frozen reason
#[tokio::test]
async fn a_lockup_after_a_run_is_reported_once_by_the_hub_poll() {
    let log = command_log("poll-lockup");
    let task = polled_server("success", &["--lock-up"], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let named = serde_json::json!({"session_id": session});
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let resumed = rpc(&mut owner, "debug.run", named.clone()).await;
    let started = Instant::now();
    let operation_id = resumed.result.unwrap()["operation_id"].clone();
    let (_, running) = up_to_state_change(&mut watcher).await;
    assert_eq!(running["status"]["run_state"], "running");
    let (between, locked) =
        tokio::time::timeout(CANCELLATION_BOUND, up_to_state_change(&mut watcher))
            .await
            .expect("no lockup was reported");
    let elapsed = started.elapsed();
    assert!(
        elapsed <= STATUS_POLL_INTERVAL + POLL_REPORT_SLACK,
        "reported after {elapsed:?}"
    );
    assert_eq!(locked["status"]["run_state"], "locked_up");
    assert_eq!(locked["status"]["stop_reason"], serde_json::Value::Null);
    assert!(
        between
            .iter()
            .all(|notification| notification.method == "session.operation"
                && notification.params.as_ref().unwrap()["operation_id"] == operation_id),
        "{between:?}"
    );
    next_status(&log, logged_commands(&log, "status")).await;
    quiet(&mut watcher).await;
    let halted = rpc(&mut owner, "debug.halt", named).await;
    assert!(halted.result.is_some(), "{halted:?}");
    let (_, halted) = up_to_state_change(&mut watcher).await;
    assert_eq!(halted["status"]["run_state"], "halted");
    assert_eq!(halted["status"]["stop_reason"], "user_halt");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Reads an observer may send, with params on session
fn observer_reads(session: &serde_json::Value) -> [(&'static str, serde_json::Value); 3] {
    [
        (
            "debug.read_memory",
            serde_json::json!({"session_id": session, "address": 0x2000_0000_u32, "length": 4}),
        ),
        (
            "debug.read_register",
            serde_json::json!({"session_id": session, "name": "pc"}),
        ),
        (
            "debug.list_registers",
            serde_json::json!({"session_id": session}),
        ),
    ]
}

// Every other session method (observer may not send)
fn controller_only(session: &serde_json::Value) -> Vec<(&'static str, serde_json::Value)> {
    let named = |extra: serde_json::Value| {
        let mut params = serde_json::json!({"session_id": session, "client_id": "watcher"});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    vec![
        (
            "debug.write_memory",
            named(serde_json::json!({"address": 0x2000_0000_u32, "data": "AA=="})),
        ),
        (
            "debug.write_register",
            named(serde_json::json!({"name": "r0", "value": 1})),
        ),
        ("debug.halt", named(serde_json::json!({"timeout_ms": 100}))),
        ("debug.run", named(serde_json::json!({}))),
        ("debug.step", named(serde_json::json!({}))),
        ("debug.reset", named(serde_json::json!({}))),
        (
            "debug.reset_halt",
            named(serde_json::json!({"timeout_ms": 100})),
        ),
        (
            "debug.set_breakpoint",
            named(serde_json::json!({"address": 0x0800_0000_u32, "kind": "hardware"})),
        ),
        (
            "debug.clear_breakpoint",
            named(serde_json::json!({"address": 0x0800_0000_u32})),
        ),
    ]
}

// Observer reads memory and registers on halted core (events name each)
// Rest refused for observer and seized owner, whose reads still work
#[tokio::test]
async fn an_observer_reads_a_halted_core_and_is_refused_everything_else() {
    let log = command_log("observer-reads");
    let task = scripted_server("success", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut observer = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    rpc(&mut owner, "session.subscribe", serde_json::Value::Null).await;
    for (method, params) in observer_reads(&session) {
        let read = rpc(&mut observer, method, params).await;
        assert!(read.result.is_some(), "{method}: {read:?}");
        let issued = loop {
            let notification = notification(&mut owner).await;
            let params = notification.params.unwrap();
            if notification.method == "session.operation"
                && params["phase"] == "issued"
                && params["operation"]["kind"] == method
            {
                break params;
            }
        };
        assert!(
            issued["origin"]["client_id"].is_null(),
            "{method}: {issued}"
        );
    }
    let observer_codes: Vec<_> = {
        let mut codes = Vec::new();
        for (method, params) in controller_only(&session) {
            let refused = rpc(&mut observer, method, params).await;
            codes.push((method, refused.error.map(|error| error.code)));
        }
        codes
    };
    for (method, code) in &observer_codes {
        assert_eq!(*code, Some(-32011), "{method}");
    }
    // Seize demotes owner (reads still succeed, all else refused)
    let seized = rpc(
        &mut observer,
        "session.force_control",
        serde_json::json!({"session_id": session, "client_id": "watcher", "approval": "interactive", "reason": "bench reset"}),
    )
    .await;
    assert!(seized.result.is_some(), "{seized:?}");
    for (method, params) in observer_reads(&session) {
        let read = rpc(&mut owner, method, params).await;
        assert!(read.result.is_some(), "demoted {method}: {read:?}");
    }
    for (method, params) in controller_only(&session) {
        let refused = rpc(&mut owner, method, params).await;
        assert!(refused.error.is_some(), "demoted {method}: {refused:?}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Running core: observer memory read works, register read refused
// Outside resume refused the same, never read (status shows running)
#[tokio::test]
async fn a_register_read_of_a_core_that_runs_is_refused_never_read() {
    let log = command_log("observer-running");
    let task = scripted_server("external-resume", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut observer = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let [memory, register, _] = observer_reads(&session);
    let read = rpc(&mut observer, memory.0, memory.1).await;
    assert!(read.result.is_some(), "{read:?}");
    let refused_register = |response: RpcResponse| {
        let error = response.error.expect("a register read of a running core");
        assert_eq!(error.code, -32012);
        assert_eq!(error.data.unwrap()["code"], "core_not_halted");
    };
    refused_register(rpc(&mut observer, register.0, register.1.clone()).await);
    let named = serde_json::json!({"session_id": session});
    let halted = rpc(&mut owner, "debug.halt", named.clone()).await;
    assert!(halted.result.is_some(), "{halted:?}");
    assert_eq!(run_state(&mut owner).await, "halted");
    refused_register(rpc(&mut owner, register.0, register.1).await);
    let status = rpc(&mut owner, "session.status", named)
        .await
        .result
        .unwrap();
    assert_eq!(status["run_state"], "running");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Controller command meeting slow observer read waits, then runs
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_observer_read_flood_never_fails_a_controller_command() {
    let log = command_log("observer-flood");
    let task = scripted_server("slow-read", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut observer = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let [memory, _, _] = observer_reads(&session);
    send(&mut observer, memory.0, memory.1.clone()).await;
    let started = Instant::now();
    while logged_commands(&log, "read_memory") == 0 {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "no read reached the worker"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let halting = Instant::now();
    let halted = rpc(
        &mut owner,
        "debug.halt",
        serde_json::json!({"session_id": session, "timeout_ms": 100}),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    assert!(
        halting.elapsed() < SLOW_READ + CANCELLATION_BOUND,
        "the halt waited {:?}",
        halting.elapsed()
    );
    // First read finished, halt ran after it
    let order = logged(&log);
    let read = order.iter().position(|tag| tag == "read_memory").unwrap();
    let halt = order.iter().position(|tag| tag == "halt").unwrap();
    assert!(read < halt, "{order:?}");
    let first = reply(&mut observer).await;
    assert!(first.result.is_some(), "{first:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Queued call test deadlines: short far below memory
// Call margin (longest class) covers the queue wait
const QUEUED_SHORT: Duration = Duration::from_millis(500);
const QUEUED_MEMORY: Duration = Duration::from_secs(3);
// Observer read released past short plus the slack, before memory
const QUEUED_HOLD: Duration = Duration::from_secs(2);

// Controller halt queued behind observer read held near memory deadline
// Answered after the read, inside its bound
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_queued_behind_an_observer_read_is_answered_inside_its_bound() {
    assert!(QUEUED_HOLD > QUEUED_SHORT + opi_protocol::HubBounds::transport_slack());
    assert!(QUEUED_HOLD < QUEUED_MEMORY);
    let log = command_log("observer-queued");
    let release = log.with_extension("release");
    let deadlines = CommandDeadlines {
        core: QUEUED_SHORT,
        attach: QUEUED_MEMORY,
        memory: QUEUED_MEMORY,
        short: QUEUED_SHORT,
        flash_idle: None,
    };
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            worker_path(),
            &[
                "slow-read",
                "--command-log",
                log.to_str().unwrap(),
                "--hold-read",
                release.to_str().unwrap(),
            ],
        ),
        deadlines,
        discovery_deadline: QUEUED_MEMORY,
        ..supervisor_config("slow-read", 4)
    };
    let task = hub_server(config, shipped_catalog()).await;
    let mut owner = negotiated(&task).await;
    let mut observer = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let [memory, _, _] = observer_reads(&session);
    send(&mut observer, memory.0, memory.1.clone()).await;
    let started = Instant::now();
    while logged_commands(&log, "read_memory") == 0 {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "no read reached the worker"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let held = Instant::now();
    let releaser = {
        let release = release.clone();
        tokio::spawn(async move {
            tokio::time::sleep(QUEUED_HOLD).await;
            std::fs::write(&release, b"go").unwrap();
            Instant::now()
        })
    };
    let sent = Instant::now();
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let halted = rpc(
        &mut owner,
        "debug.halt",
        serde_json::json!({"session_id": session, "timeout_ms": 100}),
    )
    .await;
    let answered = Instant::now();
    assert!(halted.result.is_some(), "{halted:?}");
    let let_go = releaser.await.unwrap();
    // Waited for the read: answered after release
    assert!(answered >= let_go, "{:?}", answered - held);
    let order = logged(&log);
    let read = order.iter().position(|tag| tag == "read_memory").unwrap();
    let queued = order.iter().position(|tag| tag == "halt").unwrap();
    assert!(read < queued, "{order:?}");
    // Queue wait plus its own exchange fit its deadline plus the margin
    let bounds = opi_protocol::HubBounds {
        deadlines,
        ..opi_protocol::HubBounds::FROZEN
    };
    assert_eq!(bounds.call_margin(), QUEUED_MEMORY + Duration::from_secs(1));
    let took = answered - sent;
    let own = deadlines.for_command(&halt);
    assert!(took < own + bounds.call_margin(), "{took:?} {own:?}");
    let limit = bounds
        .call_bound(opi_protocol::Method::DebugHalt)
        .unwrap()
        .limit;
    assert!(took < limit, "{took:?} {limit:?}");
    let first = reply(&mut observer).await;
    assert!(first.result.is_some(), "{first:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
}

// Observer read meeting status exchange waits and runs as command does
// Never refused by its own wait
#[tokio::test]
async fn an_observer_read_waits_for_a_poll_and_succeeds() {
    let log = command_log("observer-poll");
    let task = polled_server("slow-status", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut observer = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let [memory, _, _] = observer_reads(&session);
    for _ in 0..3 {
        next_status(&log, logged_commands(&log, "status")).await;
        let read = rpc(&mut observer, memory.0, memory.1.clone()).await;
        assert!(read.result.is_some(), "{read:?}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Back-to-back observer reads never starve poll
// Self-halt still reported within one read, poll interval and slack
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_observer_read_flood_never_hides_a_self_halt() {
    let log = command_log("observer-starve");
    let task = polled_server("slow-read", &["--self-halt", "breakpoint"], &log).await;
    let mut owner = negotiated(&task).await;
    let mut observer = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let [memory, _, _] = observer_reads(&session);
    let read = rpc(&mut observer, memory.0, memory.1.clone()).await;
    assert!(read.result.is_some(), "{read:?}");
    let ran = rpc(
        &mut owner,
        "debug.run",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(ran.result.is_some(), "{ran:?}");
    // Flood starts at once (read holds slot at first poll)
    // Each read sent as soon as last one answered
    let started = Instant::now();
    let flood = tokio::spawn(async move {
        for _ in 0..20 {
            rpc(&mut observer, memory.0, memory.1.clone()).await;
        }
    });
    let (_, running) = up_to_state_change(&mut watcher).await;
    assert_eq!(running["status"]["run_state"], "running");
    let (_, halted) = tokio::time::timeout(CANCELLATION_BOUND, up_to_state_change(&mut watcher))
        .await
        .expect("no self-halt was reported during the flood");
    let elapsed = started.elapsed();
    assert!(
        elapsed <= SLOW_READ + STATUS_POLL_INTERVAL + POLL_REPORT_SLACK,
        "reported after {elapsed:?}"
    );
    assert_eq!(halted["status"]["run_state"], "halted");
    assert_eq!(halted["status"]["stop_reason"], "breakpoint");
    flood.abort();
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Reads in a row by one observer both succeed while the core runs
#[tokio::test]
async fn two_observer_reads_in_a_row_both_succeed_while_the_core_runs() {
    let log = command_log("observer-in-a-row");
    let task = polled_server("slow-read", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut observer = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let ran = rpc(
        &mut owner,
        "debug.run",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(ran.result.is_some(), "{ran:?}");
    let [memory, _, _] = observer_reads(&session);
    // First read holds the slot past a poll tick
    let first = rpc(&mut observer, memory.0, memory.1.clone()).await;
    assert!(first.result.is_some(), "{first:?}");
    let second = rpc(&mut observer, memory.0, memory.1.clone()).await;
    assert!(second.result.is_some(), "{second:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Command meeting poll waits and succeeds
// Polls take no operation id, stop while halted, resume after run
#[tokio::test]
async fn a_command_during_a_hub_poll_waits_and_succeeds() {
    let log = command_log("poll-busy");
    let task = polled_server("slow-status", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let named = serde_json::json!({"session_id": session});
    next_status(&log, logged_commands(&log, "status")).await;
    let halted = rpc(&mut owner, "debug.halt", named.clone()).await;
    let halt_id = halted.result.unwrap()["operation_id"].as_u64().unwrap();
    let order = logged(&log);
    let last_status = order.iter().rposition(|tag| tag == "status").unwrap();
    let halt = order.iter().position(|tag| tag == "halt").unwrap();
    assert!(last_status < halt, "{order:?}");
    let asked = logged_commands(&log, "status");
    tokio::time::sleep(STATUS_POLL_INTERVAL * 3).await;
    assert_eq!(logged_commands(&log, "status"), asked);
    let ran = rpc(&mut owner, "debug.run", named.clone()).await;
    assert_eq!(ran.result.unwrap()["operation_id"], halt_id + 1);
    next_status(&log, asked).await;
    let detached = rpc(&mut owner, "session.detach", named).await;
    assert!(detached.result.is_some(), "{detached:?}");
    let asked = logged_commands(&log, "status");
    tokio::time::sleep(STATUS_POLL_INTERVAL * 3).await;
    assert_eq!(logged_commands(&log, "status"), asked);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Worker lost on poll rebuilt as after command loss, no client call
// Replacement attaches without reset and runs on, nothing queued to cancel
#[tokio::test]
async fn a_worker_lost_during_a_hub_poll_is_rebuilt_like_a_command_loss() {
    let log = command_log("poll-loss");
    let task = polled_server("crash-on-running-status", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let ran = rpc(
        &mut owner,
        "debug.run",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(ran.result.is_some(), "{ran:?}");
    // Loss announced first, rebuild ends in change out of recovering
    let (recovered, rebuilt) = tokio::time::timeout(CANCELLATION_BOUND, async {
        let mut recovered = None;
        loop {
            let notification = notification(&mut watcher).await;
            let params = notification.params.unwrap();
            assert!(
                !(notification.method == "session.operation" && params["phase"] == "cancelled"),
                "{params}"
            );
            match notification.method.as_str() {
                "session.target_recovered" => recovered = Some(params),
                "session.state_changed"
                    if recovered.is_some() && params["status"]["run_state"] != "recovering" =>
                {
                    return (recovered.unwrap(), params);
                }
                _ => {}
            }
        }
    })
    .await
    .expect("a lost worker found by a poll was not rebuilt");
    assert_eq!(recovered["reason"], "worker_crashed");
    assert_eq!(rebuilt["status"]["run_state"], "running");
    assert_eq!(rebuilt["status"]["stop_reason"], serde_json::Value::Null);
    assert_eq!(
        attach_lines(&log),
        ["attach - auto true", "attach STM32F072RB auto false"]
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Running session with released owner still polled, quiet if no news
// Hub shutdown stops poller busy with running session
#[tokio::test]
async fn a_running_session_nobody_controls_is_polled_without_events() {
    let log = command_log("poll-no-lease");
    let task = polled_server("success", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["run_state"], "running", "{status}");
    let released = rpc(
        &mut owner,
        "session.release_control",
        serde_json::json!({"session_id": status["session_id"]}),
    )
    .await;
    assert!(released.result.is_some(), "{released:?}");
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let asked = logged_commands(&log, "status");
    next_status(&log, asked).await;
    next_status(&log, asked + 1).await;
    let asked = logged_commands(&log, "status");
    quiet(&mut watcher).await;
    assert!(logged_commands(&log, "status") > asked, "polling stopped");
    tokio::time::timeout(CANCELLATION_BOUND, task.shutdown())
        .await
        .expect("shutdown waited on the poller");
    let _ = std::fs::remove_file(log);
}

// Session detached by loss not polled (though core ran at loss)
#[tokio::test]
async fn a_session_left_detached_by_a_loss_is_not_polled() {
    // Scenario probe-swapped-on-restart loses target on read_memory
    // Each replacement opens other probe, so rebuild detaches
    let log = command_log("poll-detached");
    let task = polled_server("probe-swapped-on-restart", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    next_status(&log, logged_commands(&log, "status")).await;
    let lost = read_memory(&mut owner, &session).await;
    assert_eq!(lost.error.unwrap().code, -32010);
    assert_eq!(run_state(&mut owner).await, "detached");
    let asked = logged_commands(&log, "status");
    tokio::time::sleep(STATUS_POLL_INTERVAL * 3).await;
    assert_eq!(logged_commands(&log, "status"), asked);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Each faulted write answers -32030, own address and count (0 too)
// No fault restarts or re-attaches worker, session reads after
#[tokio::test]
async fn every_write_fault_answers_its_own_address_and_count_and_keeps_the_worker() {
    use base64::Engine as _;
    let log = command_log("write-fault-sizes");
    let task = scripted_server("write-fault", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let attach_count = attached_targets(&log).len();
    // Address, length, failing chunk start, bytes accepted
    // Scripted target accepts 4 bytes of every 8
    let cases: [(u64, usize, u64, u64); 4] = [
        (0x2000_0000, 4, 0x2000_0000, 0),
        (0x2000_0100, 8, 0x2000_0104, 4),
        (0x2000_0200, 12, 0x2000_0204, 4),
        (0x2000_0400, 64, 0x2000_0420, 32),
    ];
    for (address, length, at, completed) in cases {
        let data = base64::engine::general_purpose::STANDARD.encode(vec![0x5a_u8; length]);
        let written = rpc(
            &mut owner,
            "debug.write_memory",
            serde_json::json!({
                "session_id": session, "client_id": "cli", "address": address, "data": data
            }),
        )
        .await;
        assert_failed(
            written,
            -32030,
            serde_json::json!({
                "code": "access_fault", "action": "fix_request", "origin": "target", "detail": "scripted write fault",
                "target_state_uncertain": false,
                "address": at, "completed_bytes": completed
            }),
        );
    }
    assert_eq!(logged_commands(&log, "write_memory"), cases.len());
    assert_eq!(attached_targets(&log).len(), attach_count);
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        serde_json::json!({"session_id": session, "address": 0x2000_0000_u32, "length": 4}),
    )
    .await;
    assert!(read.result.is_some(), "{read:?}");
    assert_eq!(attached_targets(&log).len(), attach_count);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Write fault answering read is malformed: loss error, no fault numbers
// Session takes loss path (replacement worker re-attaches)
#[tokio::test]
async fn a_write_fault_answering_a_read_takes_the_loss_path_without_fault_numbers() {
    let log = command_log("write-fault-on-read-loss");
    let task = scripted_server("write-fault-on-read", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let attach_count = attached_targets(&log).len();
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        serde_json::json!({"session_id": session, "address": 0x2000_0000_u32, "length": 4}),
    )
    .await;
    assert!(read.result.is_none(), "{read:?}");
    let error = read.error.unwrap();
    assert_eq!(error.code, -32025, "{error:?}");
    let data = error.data.unwrap();
    let mut keys: Vec<&String> = data.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "action",
            "code",
            "detail",
            "origin",
            "target_state_uncertain"
        ],
        "{data}"
    );
    assert_eq!(data["code"], "malformed_reply");
    assert_eq!(attached_targets(&log).len(), attach_count + 1);
    let listed = rpc(&mut owner, "session.list", serde_json::Value::Null).await;
    assert_eq!(
        listed.result.unwrap()["sessions"].as_array().unwrap().len(),
        1
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Partly faulted write refused with failing chunk start, bytes taken
// Session, controller and worker unchanged
#[tokio::test]
async fn a_write_fault_reports_where_and_how_much_and_keeps_the_session() {
    let log = command_log("write-fault");
    let task = scripted_server("write-fault", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let before = attached.result.unwrap()["status"].clone();
    let session = before["session_id"].clone();
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    // 16 bytes at 0x2000_0000 (scripted target accepts first 8)
    let written = rpc(
        &mut owner,
        "debug.write_memory",
        serde_json::json!({
            "session_id": session, "client_id": "cli",
            "address": 0x2000_0000_u32, "data": "AAAAAAAAAAAAAAAAAAAAAA=="
        }),
    )
    .await;
    assert_failed(
        written,
        -32030,
        serde_json::json!({
            "code": "access_fault", "action": "fix_request", "origin": "target", "detail": "scripted write fault",
            "target_state_uncertain": false,
            "address": 0x2000_0008_u32, "completed_bytes": 8
        }),
    );
    // Only write operation events, no loss, no control change
    assert_eq!(
        notification(&mut watcher).await.params.unwrap()["phase"],
        "issued"
    );
    assert_eq!(
        notification(&mut watcher).await.params.unwrap()["phase"],
        "result"
    );
    quiet(&mut watcher).await;
    let after = rpc(
        &mut owner,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await
    .result
    .unwrap();
    for field in ["controller", "target_epoch", "run_state", "stop_reason"] {
        assert!(!after[field].is_null() || field == "stop_reason", "{field}");
        assert_eq!(after[field], before[field], "{field}");
    }
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        serde_json::json!({"session_id": session, "address": 0x2000_0000_u32, "length": 4}),
    )
    .await;
    assert!(read.result.is_some(), "{read:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Write fault answering anything but memory write is malformed
// Reported as such, no fault address or count
#[tokio::test]
async fn a_write_fault_answering_a_read_is_a_malformed_reply() {
    let log = command_log("write-fault-on-read");
    let task = scripted_server("write-fault-on-read", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        serde_json::json!({"session_id": session, "address": 0x2000_0000_u32, "length": 4}),
    )
    .await;
    assert!(read.result.is_none(), "{read:?}");
    let data = read.error.unwrap().data.unwrap();
    assert_eq!(data["code"], "malformed_reply");
    assert_eq!(data["target_state_uncertain"], true);
    assert!(
        data.get("address").is_none() && data.get("completed_bytes").is_none(),
        "{data}"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Faulted read answers -32030 with failing chunk start, no data
// No restart or re-attach, session writes and keeps controller after
#[tokio::test]
async fn a_read_fault_reports_where_and_keeps_the_session_and_the_worker() {
    let log = command_log("read-fault");
    let task = scripted_server("read-fault", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let before = attached.result.unwrap()["status"].clone();
    let session = before["session_id"].clone();
    let attach_count = attached_targets(&log).len();
    // Address, length, failing chunk start
    // Scripted target faults half way into range, in whole words
    let cases: [(u64, usize, u64); 3] = [
        (0x2000_0000, 4, 0x2000_0000),
        (0x2000_0100, 64, 0x2000_0120),
        (0x2000_0400, 1024, 0x2000_0600),
    ];
    for (address, length, at) in cases {
        let read = rpc(
            &mut owner,
            "debug.read_memory",
            serde_json::json!({"session_id": session, "address": address, "length": length}),
        )
        .await;
        assert_failed(
            read,
            -32030,
            serde_json::json!({
                "code": "access_fault", "action": "fix_request", "origin": "target", "detail": "scripted read fault",
                "target_state_uncertain": false, "address": at
            }),
        );
    }
    assert_eq!(logged_commands(&log, "read_memory"), cases.len());
    assert_eq!(attached_targets(&log).len(), attach_count);
    let written = rpc(
        &mut owner,
        "debug.write_memory",
        serde_json::json!({
            "session_id": session, "client_id": "cli",
            "address": 0x2000_0000_u32, "data": "AAAAAA=="
        }),
    )
    .await;
    assert!(written.result.is_some(), "{written:?}");
    let after = rpc(
        &mut owner,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await
    .result
    .unwrap();
    for field in ["controller", "target_epoch", "run_state"] {
        assert_eq!(after[field], before[field], "{field}");
    }
    assert_eq!(attached_targets(&log).len(), attach_count);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Read fault answering write is malformed (no fault address)
#[tokio::test]
async fn a_read_fault_answering_a_write_is_a_malformed_reply() {
    let log = command_log("read-fault-on-write");
    let task = scripted_server("read-fault-on-write", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let written = rpc(
        &mut owner,
        "debug.write_memory",
        serde_json::json!({
            "session_id": session, "client_id": "cli",
            "address": 0x2000_0000_u32, "data": "AAAAAA=="
        }),
    )
    .await;
    assert!(written.result.is_none(), "{written:?}");
    let error = written.error.unwrap();
    assert_eq!(error.code, -32025, "{error:?}");
    let data = error.data.unwrap();
    let mut keys: Vec<&String> = data.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "action",
            "code",
            "detail",
            "origin",
            "target_state_uncertain"
        ],
        "{data}"
    );
    assert_eq!(data["code"], "malformed_reply");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Attach with status outside vocabulary fails as malformed reply
// Detail carries worker reason, no session left
#[tokio::test]
async fn an_attach_whose_status_is_malformed_fails_and_leaves_no_session() {
    let log = command_log("attach-status-malformed");
    let task = scripted_server("status-unknown-reason", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    assert!(attached.result.is_none(), "{attached:?}");
    let error = attached.error.unwrap();
    assert_eq!(error.code, -32025, "{error:?}");
    let data = error.data.unwrap();
    assert_eq!(data["code"], "malformed_reply");
    let detail = data["detail"].as_str().unwrap_or_default();
    assert!(detail.contains(UNKNOWN_HALTED), "{data}");
    let sessions = rpc(&mut owner, "session.list", serde_json::Value::Null).await;
    assert_eq!(sessions.result.unwrap()["sessions"], serde_json::json!([]));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Under reset, status self-halt keeps reset
// Malformed status fails each attach alike, first left nothing behind
#[tokio::test]
async fn an_attach_under_reset_keeps_reset_and_a_failed_status_leaves_nothing_behind() {
    let log = command_log("attach-status-reset");
    let task = scripted_server("success", &["--self-halt", "breakpoint"], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["run_state"], "halted");
    assert_eq!(status["stop_reason"], "reset");
    let listed = listed_status(&mut owner).await;
    assert_eq!(listed["run_state"], "halted");
    assert_eq!(listed["stop_reason"], "reset");
    // One status at attach, one for controller session.list
    assert_eq!(logged_commands(&log, "status"), 2);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);

    let log = command_log("attach-status-malformed-twice");
    let task = scripted_server("status-unknown-reason", &[], &log).await;
    let mut owner = negotiated(&task).await;
    for round in 0..2 {
        let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
        assert!(attached.result.is_none(), "{round}: {attached:?}");
        let error = attached.error.unwrap();
        assert_eq!(error.code, -32025, "{round}: {error:?}");
        let data = error.data.unwrap();
        assert_eq!(data["code"], "malformed_reply", "{round}");
        let detail = data["detail"].as_str().unwrap_or_default();
        assert!(detail.contains(UNKNOWN_HALTED), "{round}: {data}");
        let sessions = rpc(&mut owner, "session.list", serde_json::Value::Null).await;
        assert_eq!(
            sessions.result.unwrap()["sessions"],
            serde_json::json!([]),
            "{round}"
        );
    }
    assert_eq!(logged_commands(&log, "status"), 2);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Every attach line worker logged, in order, replacement ones too
fn attach_lines(log: &Path) -> Vec<String> {
    logged(log)
        .into_iter()
        .filter(|line| line.starts_with("attach "))
        .collect()
}

// Expect method at next event_seq, then advance it
async fn expect(socket: &mut Socket, method: &str, next_seq: &mut u64) -> serde_json::Value {
    let notification = notification(socket).await;
    assert_eq!(notification.method, method);
    let params = notification.params.unwrap();
    assert_eq!(params["event_seq"], *next_seq, "{params}");
    *next_seq += 1;
    params
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn subscribers_receive_every_session_event_in_order() {
    // Scenario slow-recovery fails each read_memory as target loss
    let log = command_log("notifications");
    let task = resolve_server("slow-recovery", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let subscribed = subscribed.result.unwrap();
    assert!(subscribed["sessions"].as_array().unwrap().is_empty());
    let mut next_seq = subscribed["event_seq"].as_u64().unwrap() + 1;

    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let controller = status["controller"].clone();
    let seized = expect(&mut watcher, "session.control_changed", &mut next_seq).await;
    assert_eq!(seized["session_id"], session);
    assert!(seized["from"].is_null());
    assert_eq!(seized["to"], controller);

    let halted = rpc(
        &mut owner,
        "debug.halt",
        serde_json::json!({"session_id": session, "timeout_ms": 100}),
    )
    .await;
    let operation_id = halted.result.unwrap()["operation_id"].clone();
    let issued = expect(&mut watcher, "session.operation", &mut next_seq).await;
    assert_eq!(issued["phase"], "issued");
    assert_eq!(issued["operation"]["operation_id"], operation_id);
    let result = expect(&mut watcher, "session.operation", &mut next_seq).await;
    assert_eq!(result["phase"], "result");
    assert_eq!(result["operation"], issued["operation"]);
    let changed = expect(&mut watcher, "session.state_changed", &mut next_seq).await;
    assert_eq!(changed["status"]["stop_reason"], "user_halt");

    // Owner subscribes too (gets own request events before or after reply)
    let own = rpc(&mut owner, "session.subscribe", serde_json::Value::Null).await;
    assert_eq!(own.result.unwrap()["event_seq"], next_seq - 1);
    owner
        .send(Message::Text(
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "debug.read_memory",
                "params": {"session_id": session, "address": 0x2000_0000_u32, "length": 4},
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let mut own_events = Vec::new();
    let mut reply_frame = None;
    while reply_frame.is_none() || own_events.len() < 6 {
        let text = owner.next().await.unwrap().unwrap().into_text().unwrap();
        let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
        if frame.get("id").is_some() {
            reply_frame = Some(serde_json::from_value::<RpcResponse>(frame).unwrap());
        } else {
            own_events.push(serde_json::from_value::<RpcNotification>(frame).unwrap());
        }
    }
    assert_eq!(reply_frame.unwrap().error.unwrap().code, -32010);
    let loss: Vec<(String, serde_json::Value)> = {
        let mut seen = Vec::new();
        for _ in 0..6 {
            let notification = notification(&mut watcher).await;
            seen.push((notification.method, notification.params.unwrap()));
        }
        seen
    };
    let methods: Vec<&str> = loss.iter().map(|(method, _)| method.as_str()).collect();
    assert_eq!(
        methods,
        [
            "session.operation",
            "session.operation",
            "session.control_changed",
            "session.target_recovered",
            "session.state_changed",
            "session.state_changed",
        ],
        "{loss:?}"
    );
    assert_eq!(loss[0].1["phase"], "issued");
    assert_eq!(loss[1].1["phase"], "cancelled");
    assert_eq!(loss[1].1["operation"], loss[0].1["operation"]);
    // Loss cancel has no stop error, so no error_code
    assert!(loss[1].1.get("error").is_none(), "{loss:?}");
    assert!(loss[1].1.get("error_code").is_none(), "{loss:?}");
    assert_eq!(loss[2].1["from"], controller);
    assert!(loss[2].1["to"].is_null());
    assert_eq!(loss[3].1["reason"], "target_lost");
    assert_eq!(loss[4].1["status"]["run_state"], "recovering");
    assert_eq!(loss[5].1["status"]["run_state"], "running");
    assert_eq!(
        loss[5].1["status"]["target_epoch"].as_u64().unwrap(),
        loss[3].1["target_epoch"].as_u64().unwrap() + 1
    );
    for (index, (_, params)) in loss.iter().enumerate() {
        assert_eq!(
            params["event_seq"].as_u64().unwrap(),
            next_seq + index as u64
        );
    }
    // Owner saw same six
    for ((method, params), own) in loss.iter().zip(own_events) {
        assert_eq!(&own.method, method);
        assert_eq!(own.params.unwrap()["event_seq"], params["event_seq"]);
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Requests queued behind running session operation
// Events of each go out before the next reply
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_s_events_go_out_before_the_next_reply() {
    let log = command_log("events-before-reply");
    let task = resolve_server("slow-read", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let controller = status["controller"].clone();
    let subscribed = rpc(&mut owner, "session.subscribe", serde_json::Value::Null).await;
    assert!(subscribed.result.is_some(), "{subscribed:?}");
    // 1.5 s read holds connection, so 2 and 3 queue behind it
    for (id, method, extra) in [
        (
            1,
            "debug.read_memory",
            serde_json::json!({"address": 0x2000_0000_u32, "length": 4}),
        ),
        (2, "session.release_control", serde_json::json!({})),
        (3, "session.capabilities", serde_json::json!({})),
    ] {
        let request = serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method,
            "params": session_params(method, &session, &extra)});
        owner
            .send(Message::Text(request.to_string().into()))
            .await
            .unwrap();
    }
    let frames = tokio::time::timeout(CANCELLATION_BOUND + SLOW_READ, async {
        let mut frames = Vec::new();
        loop {
            let text = owner.next().await.unwrap().unwrap().into_text().unwrap();
            let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
            let last = frame["id"] == 3;
            frames.push(frame);
            if last {
                return frames;
            }
        }
    })
    .await
    .expect("no reply to request 3 within the bound");
    let reply_to = |id: i64| {
        frames
            .iter()
            .position(|frame| frame["id"] == id && frame.get("method").is_none())
            .unwrap_or_else(|| panic!("no reply to {id}: {frames:?}"))
    };
    let seized = frames
        .iter()
        .position(|frame| {
            frame["method"] == "session.control_changed"
                && frame["params"]["to"].is_null()
                && frame["params"]["from"] == controller
        })
        .unwrap_or_else(|| panic!("no release event: {frames:?}"));
    assert_eq!(
        frames[reply_to(2)]["result"]["released"],
        true,
        "{frames:?}"
    );
    assert!(frames[reply_to(3)].get("result").is_some(), "{frames:?}");
    assert!(reply_to(2) < seized && seized < reply_to(3), "{frames:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn control_changes_by_other_connections_wake_an_idle_subscriber() {
    let log = command_log("notify-control");
    let task = resolve_server("success", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let mut taker = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let mut next_seq = subscribed.result.unwrap()["event_seq"].as_u64().unwrap() + 1;
    // Watcher sends nothing more (each control change must arrive promptly)
    let forced = rpc(
        &mut taker,
        "session.force_control",
        serde_json::json!({"session_id": session, "approval": "interactive", "reason": "bench reset"}),
    )
    .await;
    assert!(forced.result.is_some(), "{forced:?}");
    let seized = tokio::time::timeout(
        UNBLOCKED_BOUND,
        expect(&mut watcher, "session.control_changed", &mut next_seq),
    )
    .await
    .expect("a forced control change never reached the idle subscriber");
    assert_eq!(seized["from"], status["controller"]);
    assert_eq!(seized["to"]["role"], "controller");
    let released = rpc(
        &mut taker,
        "session.release_control",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(released.result.is_some(), "{released:?}");
    let released = tokio::time::timeout(
        UNBLOCKED_BOUND,
        expect(&mut watcher, "session.control_changed", &mut next_seq),
    )
    .await
    .expect("a release never reached the idle subscriber");
    assert_eq!(released["from"], seized["to"]);
    assert!(released["to"].is_null());
    let acquired = rpc(
        &mut owner,
        "session.acquire_control",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    let acquired = tokio::time::timeout(
        UNBLOCKED_BOUND,
        expect(&mut watcher, "session.control_changed", &mut next_seq),
    )
    .await
    .expect("an acquisition never reached the idle subscriber");
    assert!(acquired["from"].is_null());
    assert_eq!(acquired["to"], status["controller"]);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Missing or other approval refused before lease, unattended too
// without operator opt-in (with it, unattended seizes as interactive)
#[tokio::test]
async fn force_control_reads_its_approval() {
    let log = command_log("force-approval");
    let task = resolve_server("success", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let mut taker = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let mut next_seq = subscribed.result.unwrap()["event_seq"].as_u64().unwrap() + 1;
    let named = serde_json::json!({"session_id": session});
    for (approval, message) in [
        (serde_json::Value::Null, "approval must be a string"),
        ("unattended".into(), UNATTENDED_REFUSAL),
        (
            "other".into(),
            "approval must be \"interactive\" or \"unattended\"",
        ),
    ] {
        let mut params = named.clone();
        if !approval.is_null() {
            params["approval"] = approval;
        }
        let refused = rpc(&mut taker, "session.force_control", params).await;
        let error = refused
            .error
            .expect("a seize without an interactive approval succeeded");
        assert_eq!(error.code, -32602, "{error:?}");
        assert_eq!(error.message, message);
        let now = rpc(&mut watcher, "session.status", named.clone()).await;
        assert_eq!(now.result.unwrap()["controller"], status["controller"]);
        quiet(&mut watcher).await;
    }
    // Good reason does not let unattended past hub with no opt-in
    let mut params = named.clone();
    params["approval"] = "unattended".into();
    params["reason"] = "ci job".into();
    let refused = rpc(&mut taker, "session.force_control", params).await;
    let error = refused.error.expect("unattended seized with no opt-in");
    assert_eq!(
        (error.code, error.message.as_str()),
        (-32602, UNATTENDED_REFUSAL)
    );
    let now = rpc(&mut watcher, "session.status", named.clone()).await;
    assert_eq!(now.result.unwrap()["controller"], status["controller"]);
    quiet(&mut watcher).await;
    // Interactive with bad reason refused the same (approval judged first)
    // Missing, not string, or not 1 to 200 UTF-8 bytes once trimmed
    let not_a_string = "reason must be a string";
    let out_of_bounds = "reason must be 1 to 200 UTF-8 bytes after trimming";
    let one_over = format!("{}x", "é".repeat(100));
    for (reason, message) in [
        (None, not_a_string),
        (Some(serde_json::Value::Null), not_a_string),
        (Some(7.into()), not_a_string),
        (Some("".into()), out_of_bounds),
        (Some("   ".into()), out_of_bounds),
        (Some("\t\n".into()), out_of_bounds),
        (Some(one_over.into()), out_of_bounds),
    ] {
        let mut params = named.clone();
        params["approval"] = "interactive".into();
        if let Some(reason) = reason {
            params["reason"] = reason;
        }
        let refused = rpc(&mut taker, "session.force_control", params.clone()).await;
        let error = refused
            .error
            .unwrap_or_else(|| panic!("a seize with a bad reason succeeded: {params}"));
        assert_eq!(error.code, -32602, "{params}: {error:?}");
        assert_eq!(error.message, message, "{params}");
        let now = rpc(&mut watcher, "session.status", named.clone()).await;
        assert_eq!(now.result.unwrap()["controller"], status["controller"]);
        quiet(&mut watcher).await;
    }
    // 200 bytes of two-byte characters, padded, is longest reason
    let longest = "é".repeat(100);
    let mut params = named.clone();
    params["approval"] = "interactive".into();
    params["reason"] = format!("  {longest}\t").into();
    let forced = rpc(&mut taker, "session.force_control", params).await;
    assert!(forced.result.is_some(), "{forced:?}");
    let seized = expect(&mut watcher, "session.control_changed", &mut next_seq).await;
    assert_eq!(seized["from"], status["controller"]);
    assert_eq!(seized["to"]["role"], "controller");
    assert_ne!(seized["to"], status["controller"]);
    assert_eq!(seized["reason"], longest.as_str());
    quiet(&mut watcher).await;
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Refusal of unattended on a hub started without the opt-in flag
const UNATTENDED_REFUSAL: &str =
    "unattended force_control needs a host opt-in: start opi-hub with --allow-unattended-takeover";

// Opted-in opi-hub: unattended keeps the reason check, then seizes
// Interactive still seizes there
#[tokio::test]
async fn unattended_force_control_seizes_on_an_opted_in_hub() {
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog())
            .with_unattended_takeover(true),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let mut taker = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let mut next_seq = subscribed.result.unwrap()["event_seq"].as_u64().unwrap() + 1;
    let named = serde_json::json!({"session_id": session});
    for (reason, message) in [
        (None, "reason must be a string"),
        (
            Some("  "),
            "reason must be 1 to 200 UTF-8 bytes after trimming",
        ),
    ] {
        let mut params = named.clone();
        params["approval"] = "unattended".into();
        if let Some(reason) = reason {
            params["reason"] = reason.into();
        }
        let refused = rpc(&mut taker, "session.force_control", params.clone()).await;
        let error = refused
            .error
            .unwrap_or_else(|| panic!("an unattended seize with a bad reason succeeded: {params}"));
        assert_eq!(
            (error.code, error.message.as_str()),
            (-32602, message),
            "{params}"
        );
        let now = rpc(&mut watcher, "session.status", named.clone()).await;
        assert_eq!(now.result.unwrap()["controller"], status["controller"]);
        quiet(&mut watcher).await;
    }
    let mut params = named.clone();
    params["approval"] = "unattended".into();
    params["reason"] = "ci job".into();
    let forced = rpc(&mut taker, "session.force_control", params).await;
    assert!(forced.result.is_some(), "{forced:?}");
    let seized = expect(&mut watcher, "session.control_changed", &mut next_seq).await;
    assert_eq!(seized["from"], status["controller"]);
    assert_eq!(seized["to"]["role"], "controller");
    assert_ne!(seized["to"], status["controller"]);
    assert_eq!(seized["reason"], "ci job");
    let now = rpc(&mut watcher, "session.status", named.clone()).await;
    assert_eq!(now.result.unwrap()["controller"], seized["to"]);
    quiet(&mut watcher).await;
    // Old holder takes it back with interactive on the same hub
    let mut params = named.clone();
    params["approval"] = "interactive".into();
    params["reason"] = "bench back".into();
    let forced = rpc(&mut owner, "session.force_control", params).await;
    assert!(forced.result.is_some(), "{forced:?}");
    let back = expect(&mut watcher, "session.control_changed", &mut next_seq).await;
    assert_eq!(back["from"], seized["to"]);
    assert_eq!(back["reason"], "bench back");
    quiet(&mut watcher).await;
    task.shutdown().await;
}

// Data of -32011 refusing method on socket
async fn no_controller_data(
    socket: &mut Socket,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let refused = rpc(socket, method, params).await;
    let error = refused
        .error
        .unwrap_or_else(|| panic!("{method} ran: {:?}", refused.result));
    assert_eq!(error.code, -32011, "{error:?}");
    error.data.expect("a -32011 with no data")
}

// Next session.control_changed of every watcher (same on each)
async fn seized_on_all(watchers: &mut [Socket]) -> serde_json::Value {
    let mut seen = Vec::new();
    for watcher in watchers.iter_mut() {
        seen.push(
            tokio::time::timeout(
                CANCELLATION_BOUND,
                next_named(watcher, "session.control_changed"),
            )
            .await
            .expect("no control_changed"),
        );
    }
    assert!(seen.windows(2).all(|pair| pair[0] == pair[1]), "{seen:#?}");
    seen.remove(0)
}

// Force tells subscribers taker, old holder, trimmed reason, others null
// Refusals name holder, whose since time moves on force and acquire
#[tokio::test]
async fn a_force_carries_its_reason_and_every_other_change_none() {
    let log = command_log("force-reason");
    let task = resolve_server("success", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut taker = negotiated(&task).await;
    let mut watchers = [negotiated(&task).await, negotiated(&task).await];
    for watcher in &mut watchers {
        let subscribed = rpc(watcher, "session.subscribe", serde_json::Value::Null).await;
        assert!(subscribed.result.is_some(), "{subscribed:?}");
    }
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let alpha = status["controller"].clone();
    let named = serde_json::json!({"session_id": status["session_id"]});
    let seized = seized_on_all(&mut watchers).await;
    assert!(seized["from"].is_null(), "{seized}");
    assert_eq!(seized["to"], alpha);
    assert_eq!(seized.get("reason"), Some(&serde_json::Value::Null));
    let held = no_controller_data(&mut taker, "debug.halt", named.clone()).await;
    assert_eq!(held["holder"], alpha);
    let attach_since = held["since_ms"].as_u64().unwrap();

    tokio::time::sleep(Duration::from_millis(5)).await;
    let force_sent = unix_time_ms();
    let mut params = interactive(&named);
    params["reason"] = " \tbench reset \n".into();
    let forced = rpc(&mut taker, "session.force_control", params).await;
    let beta = serde_json::to_value(forced.result.expect("the force failed")).unwrap();
    let seized = seized_on_all(&mut watchers).await;
    assert_eq!(seized["from"], alpha);
    assert_eq!(seized["to"], beta);
    assert_eq!(seized["reason"], "bench reset");
    let held = no_controller_data(&mut owner, "debug.halt", named.clone()).await;
    assert_eq!(held["holder"], beta);
    assert_eq!(held["hold"], "explicit");
    let force_since = held["since_ms"].as_u64().unwrap();
    assert!(
        force_since >= force_sent && force_since > attach_since,
        "{held}"
    );

    let released = rpc(&mut taker, "session.release_control", named.clone()).await;
    assert!(released.result.is_some(), "{released:?}");
    let seized = seized_on_all(&mut watchers).await;
    assert_eq!(seized["from"], beta);
    assert!(seized["to"].is_null(), "{seized}");
    assert_eq!(seized.get("reason"), Some(&serde_json::Value::Null));
    tokio::time::sleep(Duration::from_millis(5)).await;
    let acquire_sent = unix_time_ms();
    let acquired = rpc(&mut owner, "session.acquire_control", named.clone()).await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    let seized = seized_on_all(&mut watchers).await;
    assert!(seized["from"].is_null(), "{seized}");
    assert_eq!(seized["to"], alpha);
    assert_eq!(seized.get("reason"), Some(&serde_json::Value::Null));
    let held = no_controller_data(&mut taker, "debug.halt", named).await;
    assert_eq!(held["holder"], alpha);
    let acquire_since = held["since_ms"].as_u64().unwrap();
    assert!(
        acquire_since >= acquire_sent && acquire_since > force_since,
        "{held}"
    );

    owner.close(None).await.unwrap();
    let seized = seized_on_all(&mut watchers).await;
    assert_eq!(seized["from"], alpha);
    assert!(seized["to"].is_null(), "{seized}");
    assert_eq!(seized.get("reason"), Some(&serde_json::Value::Null));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn memory_reads_are_capped_at_the_contract_maximum() {
    let log = command_log("memory-cap");
    let task = resolve_server("success", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let with = |extra: serde_json::Value| {
        let mut params = serde_json::json!({"session_id": session});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    // Largest contract block read whole, one byte more refused (no cut)
    let full = rpc(
        &mut owner,
        "debug.read_memory",
        with(serde_json::json!({"address": 0x2000_0000_u32, "length": 16384})),
    )
    .await;
    let full = full.result.unwrap();
    assert_eq!(full["truncated"], false);
    assert_eq!(full["data"].as_str().unwrap().len(), 21848);
    let over = rpc(
        &mut owner,
        "debug.read_memory",
        with(serde_json::json!({"address": 0x2000_0000_u32, "length": 16385})),
    )
    .await;
    assert_eq!(over.error.unwrap().code, -32602);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn memory_writes_are_capped_at_the_contract_maximum() {
    use base64::Engine as _;
    let log = command_log("memory-write-cap");
    let task = resolve_server("success", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let with = |extra: serde_json::Value| {
        let mut params = serde_json::json!({"session_id": session, "client_id": "cli"});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    let encoded = |length: usize| {
        let block: Vec<u8> = (0..=250u8).cycle().take(length).collect();
        base64::engine::general_purpose::STANDARD.encode(block)
    };
    let write = |data: serde_json::Value| {
        with(serde_json::json!({"address": 0x2000_0000_u32, "data": data}))
    };
    // Largest contract block reaches worker
    let before = logged_commands(&log, "write_memory");
    let full = rpc(
        &mut owner,
        "debug.write_memory",
        write(encoded(16384).into()),
    )
    .await;
    assert_eq!(full.result.unwrap()["ok"], true);
    assert_eq!(logged_commands(&log, "write_memory"), before + 1);
    // One byte more, or far more, refused before any worker command
    for length in [16385, 16386, 16387, 65536] {
        let over = rpc(
            &mut owner,
            "debug.write_memory",
            write(encoded(length).into()),
        )
        .await;
        let error = over.error.expect("oversized write must fail");
        assert_eq!(error.code, -32602, "length {length}");
        assert_eq!(
            error.message, "data must be at most 16384 bytes",
            "length {length}"
        );
        assert_eq!(
            logged_commands(&log, "write_memory"),
            before + 1,
            "length {length}"
        );
    }
    // Non-base64 data keeps its message, even when long
    for data in ["!!", "@@@@", &"!".repeat(30000)] {
        let bad = rpc(&mut owner, "debug.write_memory", write(data.into())).await;
        let error = bad.error.expect("non-base64 write must fail");
        assert_eq!(error.code, -32602);
        assert_eq!(error.message, "data must be base64");
    }
    assert_eq!(logged_commands(&log, "write_memory"), before + 1);
    // Refusal leaves session usable (boundary write still goes through)
    let again = rpc(
        &mut owner,
        "debug.write_memory",
        write(encoded(16384).into()),
    )
    .await;
    assert_eq!(again.result.unwrap()["ok"], true);
    assert_eq!(logged_commands(&log, "write_memory"), before + 2);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn an_empty_memory_write_is_refused_before_any_worker_command() {
    let log = command_log("memory-write-empty");
    let (task, mut owner, mut watcher, session) = memory_session("success", &log).await;
    let write =
        |length: usize| memory_params(&session, serde_json::json!({"data": encoded_block(length)}));
    let before = logged_commands(&log, "write_memory");
    let _ = notifications_within(&mut watcher, Duration::from_millis(300)).await;
    // Empty write refused, no worker command and no operation
    let empty = rpc(&mut owner, "debug.write_memory", write(0)).await;
    assert_invalid_params(empty, "data must be at least 1 byte");
    assert_eq!(logged_commands(&log, "write_memory"), before);
    assert_no_operation(&mut watcher).await;
    // One byte still reaches worker
    let one = rpc(&mut owner, "debug.write_memory", write(1)).await;
    assert_eq!(one.result.unwrap()["ok"], true);
    assert_eq!(logged_commands(&log, "write_memory"), before + 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn debug_results_use_their_frozen_shapes() {
    let log = command_log("frozen-results");
    let task = resolve_server("success", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let with = |method: &str, extra: serde_json::Value| session_params(method, &session, &extra);
    notification(&mut watcher).await; // attach control_changed
    let halted = rpc(
        &mut owner,
        "debug.halt",
        with("debug.halt", serde_json::json!({"timeout_ms": 100})),
    )
    .await;
    let halted = halted.result.unwrap();
    assert_eq!(
        halted,
        serde_json::json!({"ok": true, "operation_id": halted["operation_id"]})
    );
    // Subscriber operation kind is method name
    let issued = notification(&mut watcher).await;
    assert_eq!(issued.params.unwrap()["operation"]["kind"], "debug.halt");
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        with(
            "debug.read_memory",
            serde_json::json!({"address": 0x2000_0000_u32, "length": 4}),
        ),
    )
    .await;
    assert_eq!(
        read.result.unwrap(),
        serde_json::json!({"address": 0x2000_0000_u32, "data": "AAAAAA==", "truncated": false})
    );
    for length in [serde_json::json!(0), serde_json::Value::Null] {
        let empty = rpc(
            &mut owner,
            "debug.read_memory",
            with(
                "debug.read_memory",
                serde_json::json!({"address": 0x2000_0000_u32, "length": length}),
            ),
        )
        .await;
        assert_eq!(empty.error.unwrap().code, -32602, "length {length}");
    }
    let written = rpc(
        &mut owner,
        "debug.write_memory",
        with(
            "debug.write_memory",
            serde_json::json!({"address": 0x2000_0000_u32, "data": "AQID"}),
        ),
    )
    .await;
    assert_eq!(written.result.unwrap()["ok"], true);
    let refused = rpc(
        &mut owner,
        "debug.write_memory",
        with(
            "debug.write_memory",
            serde_json::json!({"address": 0x2000_0000_u32, "data": [1, 2, 3]}),
        ),
    )
    .await;
    assert_eq!(refused.error.unwrap().code, -32602);
    let register = rpc(
        &mut owner,
        "debug.read_register",
        with("debug.read_register", serde_json::json!({"name": "pc"})),
    )
    .await;
    assert_eq!(
        register.result.unwrap(),
        serde_json::json!({"name": "pc", "value": 0, "available": true})
    );
    let listed = rpc(
        &mut owner,
        "debug.list_registers",
        with("debug.list_registers", serde_json::json!({})),
    )
    .await;
    assert_eq!(
        listed.result.unwrap(),
        serde_json::json!({"registers": [
            {"name": "pc", "value": 0, "available": true},
            {"name": "sp", "value": 0, "available": true},
        ]})
    );
    let detached = rpc(
        &mut owner,
        "session.detach",
        with("session.detach", serde_json::json!({})),
    )
    .await;
    let detached = detached.result.unwrap();
    // Core halted above, nothing observes release yet
    let expected = serde_json::json!({"ok": true, "operation_id": detached["operation_id"],
        "initial_state": "halted", "resulting_state": "unknown", "outcome": "released_unknown",
        "reason": "release_not_observed", "target_state_uncertain": true});
    assert_eq!(detached, expected);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn a_register_the_core_refuses_is_listed_unavailable_without_losing_the_session() {
    let log = command_log("register-refused");
    let task = resolve_server("register-refused", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let listed = rpc(
        &mut owner,
        "debug.list_registers",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert_eq!(
        listed.result.unwrap(),
        serde_json::json!({"registers": [
            {"name": "pc", "value": 0, "available": true},
            {"name": "sp", "value": 0, "available": false},
        ]})
    );
    // Listing kept session (no rebuild, one attach only)
    assert_eq!(attach_lines(&log).len(), 1);
    let refused = rpc(
        &mut owner,
        "debug.read_register",
        serde_json::json!({"session_id": session, "name": "sp"}),
    )
    .await;
    // Direct request refusal is worker typed error (no session rebuild)
    assert_eq!(refused.error.unwrap().code, -32012);
    assert_eq!(attach_lines(&log).len(), 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Worker lost on register read fails listing with loss
// Not a list of unavailable registers, session rebuilt
#[tokio::test]
async fn a_lost_worker_fails_a_register_listing() {
    let log = command_log("crash-on-read-register");
    let task = resolve_server("crash-on-read-register", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let listed = rpc(
        &mut owner,
        "debug.list_registers",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(listed.result.is_none(), "{listed:?}");
    let error = listed.error.unwrap();
    assert_eq!(error.code, -32025, "{error:?}");
    let data = error.data.unwrap();
    assert_eq!(data["code"], "worker_crashed");
    assert_eq!(data["target_state_uncertain"], true);
    // Rebuilt, re-attached and usable again
    assert_eq!(attach_lines(&log).len(), 2);
    assert_eq!(run_state(&mut owner).await, "running");
    let acquired = rpc(
        &mut owner,
        "session.acquire_control",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    let halted = rpc(
        &mut owner,
        "debug.halt",
        serde_json::json!({"session_id": session, "timeout_ms": 100}),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn a_refused_read_fails_the_command_and_keeps_the_session() {
    let log = command_log("read-refused");
    let task = resolve_server("read-refused", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    notification(&mut watcher).await; // control_changed
    for (method, params) in [
        (
            "debug.read_register",
            serde_json::json!({"session_id": session, "name": "pc"}),
        ),
        (
            "debug.list_registers",
            serde_json::json!({"session_id": session}),
        ),
        (
            "debug.read_memory",
            serde_json::json!({"session_id": session, "address": 0x2000_0000_u32, "length": 4}),
        ),
    ] {
        let refused = rpc(&mut owner, method, params).await;
        let error = refused.error.unwrap();
        assert_eq!(error.code, -32012, "{method}: {error:?}");
        let data = error.data.unwrap();
        assert_eq!(data["code"], "core_not_halted", "{method}");
        assert_eq!(data["target_state_uncertain"], false, "{method}");
        // Operation issued and ended (nothing lost or rebuilt)
        let issued = notification(&mut watcher).await;
        assert_eq!(issued.params.unwrap()["phase"], "issued", "{method}");
        let result = notification(&mut watcher).await;
        assert_eq!(result.params.unwrap()["phase"], "result", "{method}");
    }
    assert_eq!(attach_lines(&log).len(), 1);
    assert_eq!(run_state(&mut owner).await, "halted");
    // Lease and worker untouched (next command runs)
    let halted = rpc(
        &mut owner,
        "debug.halt",
        serde_json::json!({"session_id": session, "timeout_ms": 100}),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Result for scripted-probe, after checking nope is refused as no_device
async fn probe_answer(owner: &mut Socket, method: &str) -> serde_json::Value {
    let answered = rpc(
        owner,
        method,
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await;
    let unknown = rpc(owner, method, serde_json::json!({"probe": "nope"})).await;
    let error = unknown.error.unwrap();
    assert_eq!(error.code, -32010, "{method}");
    assert_eq!(error.data.unwrap()["code"], "no_device", "{method}");
    answered.result.unwrap()
}

#[tokio::test]
async fn every_frozen_method_answers_without_a_null_success() {
    let log = command_log("frozen-methods");
    let task = resolve_server("success", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    // hub.doctor declares no params (member absent, as target.list)
    owner
        .send(Message::Text(
            r#"{"jsonrpc":"2.0","id":1,"method":"hub.doctor"}"#.into(),
        ))
        .await
        .unwrap();
    let doctor = reply(&mut owner).await;
    let findings = doctor.result.unwrap()["findings"].clone();
    let with_params = rpc(&mut owner, "hub.doctor", serde_json::json!({})).await;
    assert_eq!(with_params.error.unwrap().code, -32602);
    assert_eq!(findings[0]["kind"], "ok", "{findings}");
    assert!(
        findings[0]["message"]
            .as_str()
            .unwrap()
            .contains("scripted-probe")
    );
    let vtref: ProbeVtrefResult =
        serde_json::from_value(probe_answer(&mut owner, "probe.vtref").await).unwrap();
    assert_eq!(vtref.target_voltage_mv, None);
    let temperature: ProbeTemperatureResult =
        serde_json::from_value(probe_answer(&mut owner, "probe.temperature").await).unwrap();
    assert_eq!(temperature.millicelsius, None);
    assert_eq!(temperature.peak_millicelsius, None);
    // probe.reboot_dfu is not in the contract (unknown method)
    let dfu = rpc(
        &mut owner,
        "probe.reboot_dfu",
        serde_json::json!({"probe": "scripted-probe", "client_id": "cli"}),
    )
    .await;
    assert_eq!(dfu.error.unwrap().code, -32601);

    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = serde_json::json!({"session_id": status["session_id"]});
    let listed = rpc(&mut owner, "session.list", serde_json::Value::Null).await;
    let current = rpc(&mut owner, "session.status", session.clone()).await;
    assert_eq!(
        current.result.unwrap(),
        listed.result.unwrap()["sessions"][0]
    );
    let capabilities = rpc(&mut owner, "session.capabilities", session.clone()).await;
    let capabilities = capabilities.result.unwrap();
    for key in [
        "debug",
        "flash",
        "swd",
        "jtag",
        "hardware_breakpoints",
        "attach_under_reset",
    ] {
        assert!(capabilities[key].is_boolean(), "{key}: {capabilities}");
    }
    let gdb = rpc(&mut owner, "gdb.info", session.clone()).await;
    let gdb = gdb.result.unwrap();
    assert_eq!(gdb["enabled"], true);
    assert!(
        gdb["connection_string"]
            .as_str()
            .is_some_and(|address| address.starts_with("127.0.0.1:")),
        "{gdb}"
    );
    for method in ["session.status", "session.capabilities", "gdb.info"] {
        let gone = rpc(
            &mut owner,
            method,
            serde_json::json!({"session_id": "sess-ffffffffffffffffffffffffffffffff"}),
        )
        .await;
        assert_eq!(gone.error.unwrap().code, -32012, "{method}");
        let missing = rpc(&mut owner, method, serde_json::json!({})).await;
        assert_eq!(missing.error.unwrap().code, -32602, "{method}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Action of a read fault on its contract row (others not checked)
fn read_fault_action(scenario: &str) -> Option<&'static str> {
    match scenario {
        "crash-on-read" => Some("reattach"),
        "timeout-on-read" => Some("check_target"),
        _ => None,
    }
}

#[tokio::test]
async fn worker_faults_surface_their_frozen_codes_and_rebuild_the_session() {
    for (scenario, code, reason, uncertain) in [
        ("crash-on-read", -32025, "worker_crashed", true),
        ("timeout-on-read", -32023, "deadline_exceeded", true),
        ("uncertain-on-read", -32016, "target_operation_failed", true),
        ("lost-on-read", -32010, "target_lost", true),
        ("slow-recovery", -32010, "target_lost", false),
        ("idle-exit-once", -32025, "worker_ipc", true),
    ] {
        let log = command_log(scenario);
        let release = command_log(&format!("{scenario}-release"));
        let task = if scenario == "idle-exit-once" {
            progress_server(
                scenario,
                &["--release", release.to_str().unwrap()],
                &log,
                CommandDeadlines::uniform(Duration::from_secs(1)),
            )
            .await
        } else {
            resolve_server(scenario, &log, Duration::from_secs(1)).await
        };
        let mut owner = negotiated(&task).await;
        let attached = attach(&mut owner, serde_json::json!({})).await;
        let session = attached
            .result
            .unwrap_or_else(|| panic!("{scenario}: attach failed: {:?}", attached.error))["status"]
            ["session_id"]
            .clone();
        if scenario == "idle-exit-once" {
            // Worker exits while idle (read meets closed pipe)
            std::fs::write(&release, b"").unwrap();
            appears(&log, "idle-exit", 0, Instant::now() + ORPHAN_BOUND).await;
            // Line written before exit (read waits until process gone)
            let pid: u32 = logged(&log)
                .iter()
                .find_map(|line| line.strip_prefix("pid "))
                .expect("the idle-exit-once worker logs its pid")
                .parse()
                .unwrap();
            gone_within(pid, Instant::now(), ORPHAN_BOUND).await;
        }
        let lost = read_memory(&mut owner, &session).await;
        let error = lost.error.unwrap();
        assert_eq!(error.code, code, "{scenario}: {error:?}");
        if scenario == "idle-exit-once" {
            assert!(
                error.message.starts_with("worker IPC failed: "),
                "{error:?}"
            );
        }
        let data = error.data.unwrap();
        assert_eq!(data["code"], reason, "{scenario}");
        assert_eq!(data["target_state_uncertain"], uncertain, "{scenario}");
        if let Some(action) = read_fault_action(scenario) {
            assert_eq!(data["action"], action, "{scenario}");
        }
        if scenario == "uncertain-on-read" {
            assert_eq!(data["detail"], "scripted uncertain outcome");
        }
        if scenario == "idle-exit-once" {
            assert!(
                data["detail"]
                    .as_str()
                    .is_some_and(|detail| !detail.is_empty()),
                "{data}"
            );
        }
        // Every fault rebuilt and re-attached session
        assert_eq!(attach_lines(&log).len(), 2, "{scenario}");
        assert_eq!(run_state(&mut owner).await, "running", "{scenario}");
        let acquired = rpc(
            &mut owner,
            "session.acquire_control",
            serde_json::json!({"session_id": session}),
        )
        .await;
        assert!(acquired.result.is_some(), "{scenario}: {acquired:?}");
        let halted = rpc(
            &mut owner,
            "debug.halt",
            serde_json::json!({"session_id": session, "timeout_ms": 100}),
        )
        .await;
        assert!(halted.result.is_some(), "{scenario}: {halted:?}");
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
        let _ = std::fs::remove_file(release);
    }
}

// Known read loss rebuilds target_lost, uncertain one outcome_uncertain
// Both answer -32010 with worker flag, known loss reads again
#[tokio::test]
async fn a_known_read_loss_rebuilds_as_target_lost_and_an_uncertain_one_as_outcome_uncertain() {
    for (scenario, uncertain, reason) in [
        ("known-loss-on-read", false, "target_lost"),
        ("lost-on-read", true, "outcome_uncertain"),
    ] {
        let log = command_log(&format!("{scenario}-reason"));
        let task = resolve_server(scenario, &log, Duration::from_secs(1)).await;
        let mut owner = negotiated(&task).await;
        let attached = attach(&mut owner, serde_json::json!({})).await;
        let session = attached
            .result
            .unwrap_or_else(|| panic!("{scenario}: attach failed: {:?}", attached.error))["status"]
            ["session_id"]
            .clone();
        let mut watcher = negotiated(&task).await;
        let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
        assert!(subscribed.result.is_some(), "{scenario}: {subscribed:?}");
        let lost = read_memory(&mut owner, &session).await;
        let error = lost.error.unwrap();
        assert_eq!(error.code, -32010, "{scenario}: {error:?}");
        let data = error.data.unwrap();
        assert_eq!(data["code"], "target_lost", "{scenario}");
        assert_eq!(data["target_state_uncertain"], uncertain, "{scenario}");
        let mut recovered = None;
        for _ in 0..8 {
            let event = notification(&mut watcher).await;
            if event.method == "session.target_recovered" {
                recovered = event.params;
                break;
            }
        }
        let recovered = recovered.unwrap_or_else(|| panic!("{scenario}: no target_recovered"));
        assert_eq!(recovered["reason"], reason, "{scenario}: {recovered}");
        assert_eq!(attach_lines(&log).len(), 2, "{scenario}");
        assert_eq!(run_state(&mut owner).await, "running", "{scenario}");
        if scenario == "known-loss-on-read" {
            let again = read_memory(&mut owner, &session).await;
            assert!(again.result.is_some(), "{scenario}: {again:?}");
        }
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// opi-hub binary restart budget (main.rs, harness default 4)
const PRODUCTION_RESTART_BUDGET: u32 = 2;

// Resolve server with production restart budget
async fn budget_server(scenario: &str, log: &Path) -> HubServerTask {
    let deadlines = CommandDeadlines::uniform(Duration::from_secs(1));
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            worker_path(),
            &[scenario, "--command-log", log.to_str().unwrap()],
        ),
        startup_timeout: SLACK_STARTUP_TIMEOUT,
        deadlines,
        discovery_deadline: deadlines.memory,
        max_restarts: PRODUCTION_RESTART_BUDGET,
        ..supervisor_config(scenario, 4)
    };
    hub_server(config, shipped_catalog()).await
}

#[tokio::test]
async fn a_session_whose_worker_keeps_crashing_is_detached_past_the_restart_budget() {
    let log = command_log("crash-budget");
    let task = budget_server("crash-on-read", &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let mut epoch = 0;
    for crash in 1..=PRODUCTION_RESTART_BUDGET + 1 {
        let lost = read_memory(&mut owner, &session).await;
        let error = lost.error.unwrap();
        assert_eq!(error.code, -32025, "crash {crash}: {error:?}");
        assert_eq!(
            error.data.unwrap()["code"],
            "worker_crashed",
            "crash {crash}"
        );
        let status = status_of(&mut owner, &session).await;
        if crash <= PRODUCTION_RESTART_BUDGET {
            assert_eq!(status["run_state"], "running", "crash {crash}: {status}");
            epoch = status["target_epoch"].as_u64().unwrap();
        } else {
            assert_eq!(status["run_state"], "detached", "{status}");
            assert_eq!(status["detached_reason"], "worker_start_failed", "{status}");
            assert!(
                status["target_epoch"].as_u64().unwrap() > epoch,
                "the budget detach bumps the generation: {status}"
            );
        }
    }
    // First attach plus one per rebuild (third crash started none)
    assert_eq!(
        attach_lines(&log).len(),
        1 + PRODUCTION_RESTART_BUDGET as usize
    );

    // Count belongs to session (new one starts at zero)
    let detached = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(detached.result.is_some(), "{detached:?}");
    let again = attach(&mut owner, serde_json::json!({})).await;
    let fresh = again
        .result
        .unwrap_or_else(|| panic!("re-attach: {:?}", again.error))["status"]["session_id"]
        .clone();
    let lost = read_memory(&mut owner, &fresh).await;
    assert_eq!(lost.error.unwrap().code, -32025);
    assert_eq!(status_of(&mut owner, &fresh).await["run_state"], "running");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn losses_other_than_a_crash_are_rebuilt_past_the_restart_budget() {
    for (scenario, code) in [
        ("lost-on-read", -32010),
        ("timeout-on-read", -32023),
        ("uncertain-on-read", -32016),
    ] {
        let log = command_log(&format!("{scenario}-budget"));
        let task = budget_server(scenario, &log).await;
        let mut owner = negotiated(&task).await;
        let attached = attach(&mut owner, serde_json::json!({})).await;
        let session = attached.result.unwrap()["status"]["session_id"].clone();
        for loss in 1..=PRODUCTION_RESTART_BUDGET + 1 {
            let lost = read_memory(&mut owner, &session).await;
            assert_eq!(lost.error.unwrap().code, code, "{scenario} loss {loss}");
            let status = status_of(&mut owner, &session).await;
            assert_eq!(
                status["run_state"], "running",
                "{scenario} loss {loss}: {status}"
            );
        }
        assert_eq!(
            attach_lines(&log).len(),
            2 + PRODUCTION_RESTART_BUDGET as usize,
            "{scenario}"
        );
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// Only restore_unwritten true reaches the worker (absent, null and false keep nothing)
// A non-boolean is refused before the worker, never read as absent
#[tokio::test]
async fn restore_unwritten_reaches_the_worker_only_when_true_and_a_non_boolean_is_refused() {
    let log = command_log("restore-unwritten");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let program =
        serde_json::json!({"format": "raw", "image": "AA==", "base_address": 0x0800_0000_u32});
    let before = logged(&log);
    for value in [
        serde_json::json!("true"),
        serde_json::json!(1),
        serde_json::json!(0),
        serde_json::json!({}),
        serde_json::json!([true]),
    ] {
        let mut params = program.clone();
        params["restore_unwritten"] = value.clone();
        let error = rpc(
            &mut owner,
            "flash.program",
            session_params("flash.program", &session, &params),
        )
        .await
        .error
        .unwrap_or_else(|| panic!("restore_unwritten={value} was taken"));
        assert_eq!(error.code, -32602, "{value}: {error:?}");
        assert_eq!(
            error.message, "restore_unwritten must be a boolean",
            "{value}"
        );
    }
    assert_eq!(
        logged(&log),
        before,
        "a refused flash.program reached the worker"
    );
    for (value, kept) in [
        (Some(serde_json::json!(true)), true),
        (Some(serde_json::json!(false)), false),
        (Some(serde_json::Value::Null), false),
        (None, false),
    ] {
        let mut params = program.clone();
        if let Some(value) = &value {
            params["restore_unwritten"] = value.clone();
        }
        let start = logged(&log).len();
        let reply = rpc(
            &mut owner,
            "flash.program",
            session_params("flash.program", &session, &params),
        )
        .await;
        assert!(reply.result.is_some(), "{value:?}: {:?}", reply.error);
        let lines = logged(&log)[start..].to_vec();
        assert_eq!(
            lines.iter().filter(|line| *line == "flash_program").count(),
            1,
            "{value:?}: {lines:?}"
        );
        assert_eq!(
            lines.contains(&"restore_unwritten".to_owned()),
            kept,
            "{value:?}: {lines:?}"
        );
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Readback mismatch is verify_failed result with region, not loss
// Session kept, observer sees issued, progress, result only
#[tokio::test]
async fn a_program_whose_readback_differs_answers_verify_failed_and_keeps_the_session() {
    let log = command_log("verify-failed-on-program");
    let task = resolve_server("verify-failed-on-program", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"target": "stm32f030c8"})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let mut watcher = negotiated(&task).await;
    let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let next_seq = subscribed.result.unwrap()["event_seq"].as_u64().unwrap() + 1;
    let program =
        serde_json::json!({"format": "raw", "image": "AA==", "base_address": 0x0800_0000_u32});
    let reply = rpc(
        &mut owner,
        "flash.program",
        session_params("flash.program", &session, &program),
    )
    .await;
    let result = reply
        .result
        .unwrap_or_else(|| panic!("a verify failure is a result: {:?}", reply.error));
    assert_eq!(result["outcome"], "verify_failed", "{result}");
    assert_eq!(result["affected_region"], "main", "{result}");
    assert_eq!(result["bytes_written"], 1, "{result}");
    let operation_id = result["operation_id"].clone();
    assert!(operation_id.is_u64(), "{result}");
    assert_eq!(attach_lines(&log).len(), 1);
    assert_eq!(logged_commands(&log, "flash_program"), 1);
    let status = rpc(
        &mut owner,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(status.result.is_some(), "{status:?}");
    let issued = notification(&mut watcher).await;
    let mut progress = Vec::new();
    let resulted = loop {
        let event = notification(&mut watcher).await;
        if event.method != "flash.progress" {
            break event;
        }
        progress.push(event);
    };
    for (index, event) in progress.iter().enumerate() {
        let params = event.params.as_ref().unwrap();
        assert_eq!(params["operation_id"], operation_id, "{params}");
        assert_eq!(params["event_seq"], next_seq + 1 + index as u64, "{params}");
    }
    let result_seq = next_seq + 1 + progress.len() as u64;
    for (event, phase, seq) in [
        (&issued, "issued", next_seq),
        (&resulted, "result", result_seq),
    ] {
        let params = event.params.as_ref().unwrap();
        assert_eq!(event.method, "session.operation", "{params}");
        assert_eq!(params["phase"], phase, "{params}");
        assert_eq!(
            params["operation"]["operation_id"], operation_id,
            "{params}"
        );
        assert_eq!(params["event_seq"], seq, "{params}");
    }
    // The program ran the flash algorithm and the core stayed halted at the same stop: one state event follows the result
    let changed = notification(&mut watcher).await;
    let params = changed.params.as_ref().unwrap();
    assert_eq!(changed.method, "session.state_changed", "{params}");
    assert_eq!(params["event_seq"], result_seq + 1, "{params}");
    assert_eq!(params["status"]["run_state"], "halted", "{params}");
    // Nothing else announced (probe answers with the state event's sequence)
    let probe = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    assert_eq!(probe.result.unwrap()["event_seq"], result_seq + 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Flash failing uncertain, crashing or timing out answers uncertain
// Rebuilt, sent to worker once, uncertain detail has probe-rs address
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_flash_that_fails_or_dies_is_reported_uncertain_rebuilt_and_never_retried() {
    let program =
        serde_json::json!({"format": "raw", "image": "AA==", "base_address": 0x0800_0000_u32});
    let erase = f030_erase();
    for (scenario, method, params, code, reason, detail) in [
        (
            "uncertain-on-flash",
            "flash.program",
            &program,
            -32016,
            "flash_failed",
            Some("0x08000400"),
        ),
        (
            "uncertain-on-flash",
            "flash.erase",
            &erase,
            -32016,
            "flash_erase_failed",
            Some("0x08000000"),
        ),
        (
            "crash-on-flash",
            "flash.program",
            &program,
            -32025,
            "worker_crashed",
            None,
        ),
        (
            "crash-on-flash",
            "flash.erase",
            &erase,
            -32025,
            "worker_crashed",
            None,
        ),
        (
            "timeout-on-flash",
            "flash.program",
            &program,
            -32023,
            "deadline_exceeded",
            None,
        ),
        (
            "timeout-on-flash",
            "flash.erase",
            &erase,
            -32023,
            "deadline_exceeded",
            None,
        ),
    ] {
        let tag = method.replace('.', "_");
        let log = command_log(&format!("{scenario}-{tag}"));
        let task = resolve_server(scenario, &log, Duration::from_secs(1)).await;
        let mut owner = negotiated(&task).await;
        let attached = attach(&mut owner, serde_json::json!({"target": "stm32f030c8"})).await;
        let session = attached.result.unwrap()["status"]["session_id"].clone();
        let lost = rpc(&mut owner, method, session_params(method, &session, params)).await;
        let error = lost
            .error
            .unwrap_or_else(|| panic!("{scenario} {method}: the flash was not lost"));
        assert_eq!(error.code, code, "{scenario} {method}: {error:?}");
        let data = error.data.unwrap();
        assert_eq!(data["code"], reason, "{scenario} {method}");
        assert_eq!(data["target_state_uncertain"], true, "{scenario} {method}");
        assert_eq!(data["action"], "check_target", "{scenario} {method}");
        assert_eq!(data["next_step"], method, "{scenario} {method}: {data}");
        assert!(data.get("last_progress").is_none(), "{data}");
        if let Some(address) = detail {
            let text = data["detail"].as_str().unwrap();
            assert!(text.contains(address), "{scenario} {method}: {text}");
        }
        assert_eq!(attach_lines(&log).len(), 2, "{scenario} {method}");
        assert_eq!(logged_commands(&log, &tag), 1, "{scenario} {method}");
        assert_eq!(
            run_state(&mut owner).await,
            "running",
            "{scenario} {method}"
        );
        let mark = status_of(&mut owner, &session).await["flash_uncertain_since_ms"].clone();
        assert!(mark.is_u64(), "{scenario} {method}: {mark}");
        let acquired = rpc(
            &mut owner,
            "session.acquire_control",
            serde_json::json!({"session_id": session}),
        )
        .await;
        assert!(
            acquired.result.is_some(),
            "{scenario} {method}: {acquired:?}"
        );
        let halted = rpc(
            &mut owner,
            "debug.halt",
            serde_json::json!({"session_id": session, "timeout_ms": 100}),
        )
        .await;
        assert!(halted.result.is_some(), "{scenario} {method}: {halted:?}");
        assert_eq!(logged_commands(&log, &tag), 1, "{scenario} {method}");
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// Flash lost after progress names last flash.progress and next step
// Sent to worker once
#[tokio::test]
async fn an_uncertain_flash_after_progress_names_its_last_progress_and_next_step() {
    for (scenario, code) in [
        ("crash-after-progress", -32025),
        ("stall-after-progress", -32023),
        ("uncertain-after-progress", -32016),
    ] {
        let log = command_log(&format!("{scenario}-last-progress"));
        let task = progress_server(scenario, &[], &log, SHORT_IDLE_DEADLINES).await;
        let mut owner = negotiated(&task).await;
        let session = flash_session(&mut owner).await;
        let mut watcher = negotiated(&task).await;
        subscribed_from(&mut watcher).await;
        let lost = tokio::time::timeout(
            STALLED_FLASH_BOUND,
            rpc(&mut owner, "flash.program", one_byte_program(&session)),
        )
        .await
        .unwrap_or_else(|_| panic!("{scenario}: the flash was not answered"));
        let error = lost
            .error
            .unwrap_or_else(|| panic!("{scenario}: the flash was not lost"));
        assert_eq!(error.code, code, "{scenario}: {error:?}");
        let data = error.data.unwrap();
        assert_eq!(data["target_state_uncertain"], true, "{scenario}: {data}");
        assert_eq!(data["next_step"], "flash.program", "{scenario}: {data}");
        let seen = notifications_until(&mut watcher, "the lost flash's end", |frame| {
            frame["method"] == "session.operation" && frame["params"]["phase"] == "cancelled"
        })
        .await;
        let final_report = seen
            .iter()
            .rfind(|frame| frame["method"] == "flash.progress")
            .unwrap_or_else(|| panic!("{scenario}: no flash.progress: {seen:#?}"));
        let reported = &final_report["params"];
        assert_eq!(
            data["last_progress"],
            serde_json::json!({
                "stage": reported["stage"],
                "bytes_done": reported["bytes_done"],
                "total_bytes": reported["total_bytes"],
            }),
            "{scenario}: {seen:#?}"
        );
        assert_eq!(logged_commands(&log, "flash_program"), 1, "{scenario}");
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// Results and errors leaving target known carry no flash members
// Error data unchanged, session gets no flash mark
#[tokio::test]
async fn a_flash_or_command_that_leaves_the_target_known_carries_no_flash_members() {
    // Verify failure is a result with its usual members only
    let log = command_log("known-verify-failed");
    let task = resolve_server("verify-failed-on-program", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let reply = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    let mut result = reply
        .result
        .unwrap_or_else(|| panic!("a verify failure is a result: {:?}", reply.error));
    assert!(result["operation_id"].is_u64(), "{result}");
    result.as_object_mut().unwrap().remove("operation_id");
    assert_eq!(
        result,
        serde_json::json!({"affected_address": 0x0800_0000_u32, "affected_region": "main",
                           "bytes_written": 1, "outcome": "verify_failed"})
    );
    let status = status_of(&mut owner, &session).await;
    assert!(status.get("flash_uncertain_since_ms").is_none(), "{status}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    // Typed refusal (target known) and uncertain non-flash command
    for (scenario, code, data) in [
        (
            "read-refused",
            -32012,
            serde_json::json!({"code": "core_not_halted", "action": "fix_request", "detail": "scripted running core",
                               "target_state_uncertain": false}),
        ),
        (
            "uncertain-on-read",
            -32016,
            serde_json::json!({"code": "target_operation_failed", "action": "check_target",
                               "detail": "scripted uncertain outcome",
                               "target_state_uncertain": true}),
        ),
    ] {
        let log = command_log(&format!("known-{scenario}"));
        let task = resolve_server(scenario, &log, BLOCKED_COMMAND_TIMEOUT).await;
        let mut owner = negotiated(&task).await;
        let attached = attach(&mut owner, serde_json::json!({})).await;
        let session = attached.result.unwrap()["status"]["session_id"].clone();
        let failed = read_memory(&mut owner, &session).await;
        let error = failed
            .error
            .unwrap_or_else(|| panic!("{scenario}: the read did not fail"));
        assert_eq!(error.code, code, "{scenario}: {error:?}");
        assert_eq!(error.data.unwrap(), data, "{scenario}");
        let status = status_of(&mut owner, &session).await;
        assert!(
            status.get("flash_uncertain_since_ms").is_none(),
            "{scenario}: {status}"
        );
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
    // Flash cancelled at its safe point (controller leaves)
    let log = command_log("known-safe-cancel");
    let release = command_log("known-safe-cancel-release");
    let task = progress_server(
        "hold-before-safe-point",
        &["--release", release.to_str().unwrap()],
        &log,
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    send(&mut owner, "flash.program", one_byte_program(&session)).await;
    let issued = notification(&mut watcher).await.params.unwrap();
    assert_eq!(issued["phase"], "issued", "{issued}");
    drop(owner);
    let operation_id = &issued["operation"]["operation_id"];
    let seen = up_to_operation_end(&mut watcher, operation_id, CANCELLATION_BOUND).await;
    let ended = seen.last().unwrap().params.clone().unwrap();
    assert_eq!(ended["phase"], "cancelled", "{seen:?}");
    let status = status_of(&mut watcher, &session).await;
    assert!(status.get("flash_uncertain_since_ms").is_none(), "{status}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
}

// Latest session.state_changed status a subscriber has seen so far
// Reads up to subscribe probe sequence, latest kept between calls
async fn latest_state_status(
    watcher: &mut Socket,
    owner: &mut Socket,
    latest: &mut Option<serde_json::Value>,
) -> serde_json::Value {
    let probe = rpc(owner, "session.subscribe", serde_json::Value::Null).await;
    let last_seq = probe.result.unwrap()["event_seq"].as_u64().unwrap();
    loop {
        let event = notification(watcher).await;
        let params = event.params.unwrap();
        if event.method == "session.state_changed" {
            *latest = Some(params["status"].clone());
        }
        if params["event_seq"].as_u64() == Some(last_seq) {
            break;
        }
    }
    latest.clone().expect("no session.state_changed")
}

// Uncertain flash marks session from start, status and event agree
// Second uncertain flash moves mark forward
#[tokio::test]
async fn an_uncertain_flash_marks_the_session_and_a_second_one_moves_the_mark() {
    let log = command_log("flash-mark-set");
    let task = resolve_server("crash-on-flash", &log, Duration::from_secs(1)).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    let mut seen = None;
    let mut marks = Vec::new();
    for round in 0..2 {
        if round > 0 {
            let acquired = rpc(
                &mut owner,
                "session.acquire_control",
                serde_json::json!({"session_id": session}),
            )
            .await;
            assert!(acquired.result.is_some(), "{acquired:?}");
        }
        let started = unix_ms();
        let lost = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
        assert_eq!(lost.error.unwrap().code, -32025, "round {round}");
        let status = status_of(&mut owner, &session).await;
        let mark = status["flash_uncertain_since_ms"]
            .as_u64()
            .unwrap_or_else(|| panic!("round {round}: no mark: {status}"));
        assert!(mark >= started, "round {round}: {mark} < {started}");
        let latest = latest_state_status(&mut watcher, &mut owner, &mut seen).await;
        assert_eq!(latest["run_state"], "running", "round {round}: {latest}");
        assert_eq!(
            latest["flash_uncertain_since_ms"], mark,
            "round {round}: {latest}"
        );
        marks.push(mark);
    }
    assert!(marks[1] > marks[0], "{marks:?}");
    assert_eq!(logged_commands(&log, "flash_program"), 2);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Notifications of one verified program on unmarked session
const VERIFIED_PROGRAM_EVENTS: [&str; 9] = [
    "session.operation",
    "flash.progress",
    "flash.progress",
    "flash.progress",
    "flash.progress",
    "flash.progress",
    "flash.progress",
    "session.operation",
    "session.state_changed",
];

// Verified program on unmarked session emits the usual events
// No extra session.state_changed, status has no mark
#[tokio::test]
async fn a_verified_program_without_a_mark_emits_todays_events() {
    let log = command_log("verified-no-mark");
    let task = progress_server("fill-progress", &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    let first_seq = subscribed_from(&mut watcher).await;
    let flashed = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    let result = flashed
        .result
        .unwrap_or_else(|| panic!("the flash failed: {:?}", flashed.error));
    assert_eq!(result["outcome"], "verified", "{result}");
    let probe = rpc(&mut owner, "session.subscribe", serde_json::Value::Null).await;
    let last_seq = probe.result.unwrap()["event_seq"].as_u64().unwrap();
    let mut methods = Vec::new();
    for _ in first_seq..=last_seq {
        methods.push(notification(&mut watcher).await.method);
    }
    assert_eq!(methods, VERIFIED_PROGRAM_EVENTS, "{methods:?}");
    let status = status_of(&mut owner, &session).await;
    assert!(status.get("flash_uncertain_since_ms").is_none(), "{status}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Mark kept by programmed (verify off) program and good erase
// Cleared by verified program, events agree at each step
#[tokio::test]
async fn the_flash_mark_is_kept_by_a_programmed_flash_and_an_erase_and_cleared_by_a_verified_one() {
    let log = command_log("flash-mark-kept-cleared");
    let task = resolve_server("crash-on-first-flash", &log, Duration::from_secs(1)).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    let mut seen = None;
    let started = unix_ms();
    let lost = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    let error = lost.error.expect("the first flash was not lost");
    assert_eq!(error.code, -32025, "{error:?}");
    assert_eq!(error.data.unwrap()["next_step"], "flash.program");
    let status = status_of(&mut owner, &session).await;
    let mark = status["flash_uncertain_since_ms"]
        .as_u64()
        .unwrap_or_else(|| panic!("no mark: {status}"));
    assert!(mark >= started, "{mark} < {started}");
    let latest = latest_state_status(&mut watcher, &mut owner, &mut seen).await;
    assert_eq!(latest["flash_uncertain_since_ms"], mark, "{latest}");
    let acquired = rpc(
        &mut owner,
        "session.acquire_control",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    let unverified = serde_json::json!({"format": "raw", "image": "AA==", "base_address": 0x0800_0000_u32,
                           "verify": false});
    let erase = f030_erase();
    for (method, params, outcome) in [
        ("flash.program", &unverified, Some("programmed")),
        ("flash.erase", &erase, None),
    ] {
        let reply = rpc(&mut owner, method, session_params(method, &session, params)).await;
        let result = reply
            .result
            .unwrap_or_else(|| panic!("{method} failed: {:?}", reply.error));
        if let Some(outcome) = outcome {
            assert_eq!(result["outcome"], outcome, "{method}: {result}");
        }
        let status = status_of(&mut owner, &session).await;
        assert_eq!(
            status["flash_uncertain_since_ms"], mark,
            "{method}: {status}"
        );
        let latest = latest_state_status(&mut watcher, &mut owner, &mut seen).await;
        assert_eq!(
            latest["flash_uncertain_since_ms"], mark,
            "{method}: {latest}"
        );
    }
    let verified = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    let result = verified
        .result
        .unwrap_or_else(|| panic!("the verified program failed: {:?}", verified.error));
    assert_eq!(result["outcome"], "verified", "{result}");
    let status = status_of(&mut owner, &session).await;
    assert!(status.get("flash_uncertain_since_ms").is_none(), "{status}");
    let latest = latest_state_status(&mut watcher, &mut owner, &mut seen).await;
    assert!(latest.get("flash_uncertain_since_ms").is_none(), "{latest}");
    assert_eq!(logged_commands(&log, "flash_program"), 3);
    assert_eq!(logged_commands(&log, "flash_erase"), 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Subscriber sees lost flash issued then cancelled, never resulted
// Then control dropped, target recovered, recovering, halted again
#[tokio::test]
async fn an_observer_sees_a_lost_flash_cancelled_then_the_recovery() {
    let log = command_log("observed-flash-events");
    let task = resolve_server("uncertain-on-flash", &log, Duration::from_secs(1)).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"target": "stm32f030c8"})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let controller = status["controller"].clone();
    let mut watcher = negotiated(&task).await;
    let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let next_seq = subscribed.result.unwrap()["event_seq"].as_u64().unwrap() + 1;
    let program =
        serde_json::json!({"format": "raw", "image": "AA==", "base_address": 0x0800_0000_u32});
    let lost = rpc(
        &mut owner,
        "flash.program",
        session_params("flash.program", &session, &program),
    )
    .await;
    assert_eq!(lost.error.unwrap().code, -32016);
    let mut events = Vec::new();
    for _ in 0..6 {
        let notification = notification(&mut watcher).await;
        events.push((notification.method, notification.params.unwrap()));
    }
    let methods: Vec<&str> = events.iter().map(|(method, _)| method.as_str()).collect();
    assert_eq!(
        methods,
        [
            "session.operation",
            "session.operation",
            "session.control_changed",
            "session.target_recovered",
            "session.state_changed",
            "session.state_changed",
        ],
        "{events:?}"
    );
    assert_eq!(events[0].1["phase"], "issued");
    assert_eq!(events[0].1["operation"]["kind"], "flash.program");
    assert_eq!(events[1].1["phase"], "cancelled");
    assert_eq!(events[1].1["operation"], events[0].1["operation"]);
    assert_eq!(events[2].1["from"], controller);
    assert!(events[2].1["to"].is_null());
    assert_eq!(events[3].1["reason"], "outcome_uncertain");
    assert_eq!(events[4].1["status"]["run_state"], "recovering");
    assert_eq!(events[5].1["status"]["run_state"], "running");
    assert_eq!(
        events[5].1["status"]["target_epoch"].as_u64().unwrap(),
        events[3].1["target_epoch"].as_u64().unwrap() + 1
    );
    for (index, (_, params)) in events.iter().enumerate() {
        assert_eq!(
            params["event_seq"].as_u64().unwrap(),
            next_seq + index as u64
        );
    }
    assert_eq!(logged_commands(&log, "flash_program"), 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// opi-hub over scenario with deadlines (extra goes to scripted worker)
async fn progress_server(
    scenario: &str,
    extra: &[&str],
    log: &Path,
    deadlines: CommandDeadlines,
) -> HubServerTask {
    let mut args = vec![scenario, "--command-log", log.to_str().unwrap()];
    args.extend_from_slice(extra);
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(worker_path(), &args),
        startup_timeout: SLACK_STARTUP_TIMEOUT,
        deadlines,
        discovery_deadline: SupervisorConfig::DISCOVERY_DEADLINE,
        ..supervisor_config(scenario, 4)
    };
    hub_server(config, shipped_catalog()).await
}

// Short idle value (progress-past-idle reports for several)
const SHORT_FLASH_IDLE: Duration = Duration::from_millis(300);

// Frozen, short idle, attach and memory 5 s (frozen 16 s tested apart)
// Release bound is memory, so a stalled flash stops in its bound
const SHORT_IDLE_DEADLINES: CommandDeadlines = CommandDeadlines {
    attach: Duration::from_secs(5),
    memory: Duration::from_secs(5),
    flash_idle: Some(SHORT_FLASH_IDLE),
    ..CommandDeadlines::FROZEN
};

// Max answer time for stalled flash (well above short idle plus status)
const STALLED_FLASH_BOUND: Duration = Duration::from_millis(7500);

// Observer wait for held flash progress (under worker 2 s hold)
// So progress arriving only with answer fails
const HELD_PROGRESS_BOUND: Duration = Duration::from_millis(1500);

const PROGRAM_STAGES: [&str; 3] = ["erase", "program", "verify"];

fn one_byte_program(session: &serde_json::Value) -> serde_json::Value {
    let program =
        serde_json::json!({"format": "raw", "image": "AA==", "base_address": 0x0800_0000_u32});
    session_params("flash.program", session, &program)
}

// Attach to F030, return session id
async fn flash_session(owner: &mut Socket) -> serde_json::Value {
    let attached = attach(owner, serde_json::json!({"target": "stm32f030c8"})).await;
    attached.result.unwrap()["status"]["session_id"].clone()
}

// As flash_session, but the attach leaves the core running
async fn running_flash_session(owner: &mut Socket) -> serde_json::Value {
    let running = serde_json::json!({"target": "stm32f030c8", "under_reset": false});
    let attached = attach(owner, running).await;
    attached.result.unwrap()["status"]["session_id"].clone()
}

// Subscribe, return first event_seq subscriber gets
async fn subscribed_from(socket: &mut Socket) -> u64 {
    let subscribed = rpc(socket, "session.subscribe", serde_json::Value::Null).await;
    subscribed.result.unwrap()["event_seq"].as_u64().unwrap() + 1
}

fn is_operation_end(frame: &serde_json::Value) -> bool {
    frame["method"] == "session.operation" && frame["params"]["phase"] == "result"
}

// Subscriber notifications up to and including operation result
async fn up_to_operation_result(socket: &mut Socket) -> Vec<serde_json::Value> {
    let mut frames = Vec::new();
    while frames.last().is_none_or(|frame| !is_operation_end(frame)) {
        let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
        let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(frame.get("id").is_none(), "expected a notification: {text}");
        frames.push(frame);
    }
    frames
}

// Event error code equals the reply code, a code the hub knows
fn assert_event_code(event: &serde_json::Value, reply_code: i64) {
    let code = event["error_code"].as_i64().expect("an error_code");
    assert_eq!(code, reply_code, "{event}");
    let known = opi_protocol::ErrorCode::from(i32::try_from(code).unwrap());
    assert!(
        !matches!(known, opi_protocol::ErrorCode::Unknown(_)),
        "{event}"
    );
}

// Send flash from subscribed connection
//   return: reply and notifications up to result (later ones dropped)
async fn subscribed_flash(
    socket: &mut Socket,
    params: serde_json::Value,
) -> (RpcResponse, Vec<serde_json::Value>) {
    let request = request(1, "flash.program", params);
    socket
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    let mut reply = None;
    let mut frames = Vec::new();
    let mut ended = false;
    while reply.is_none() || !ended {
        let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
        let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
        if frame.get("id").is_some() {
            reply = Some(serde_json::from_value(frame).unwrap());
        } else if !ended {
            ended = is_operation_end(&frame);
            frames.push(frame);
        }
    }
    (reply.unwrap(), frames)
}

// Check frames: flash issued, client-stage flash.progress, then result
// Consecutive event_seq from first_seq
fn assert_progress_between(frames: &[serde_json::Value], operation_id: u64, first_seq: u64) {
    let (issued, rest) = frames.split_first().unwrap();
    let (resulted, progress) = rest.split_last().unwrap();
    assert_eq!(issued["method"], "session.operation", "{frames:?}");
    assert_eq!(issued["params"]["phase"], "issued", "{frames:?}");
    assert_eq!(
        issued["params"]["operation"]["operation_id"], operation_id,
        "{frames:?}"
    );
    assert!(is_operation_end(resulted), "{frames:?}");
    assert_eq!(
        resulted["params"]["operation"]["operation_id"], operation_id,
        "{frames:?}"
    );
    assert!(!progress.is_empty(), "no flash.progress: {frames:?}");
    for frame in progress {
        let params = &frame["params"];
        assert_eq!(frame["method"], "flash.progress", "{frames:?}");
        assert_eq!(params["operation_id"], operation_id, "{params}");
        let stage = params["stage"].as_str().unwrap();
        assert!(PROGRAM_STAGES.contains(&stage), "{params}");
        assert!(
            params["bytes_done"].as_u64().unwrap() <= params["total_bytes"].as_u64().unwrap(),
            "{params}"
        );
    }
    for (index, frame) in frames.iter().enumerate() {
        assert_eq!(
            frame["params"]["event_seq"],
            first_seq + index as u64,
            "{frames:?}"
        );
    }
}

// Flash progress reaches each subscriber between issued and result
// In event_seq order, worker fill reports reach no one
#[tokio::test]
async fn every_subscriber_sees_a_flashs_progress_between_issued_and_result_without_fill() {
    let log = command_log("fill-progress");
    let task = progress_server("fill-progress", &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let first_seq = subscribed_from(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    assert_eq!(subscribed_from(&mut watcher).await, first_seq);
    let (reply, controller_saw) = subscribed_flash(&mut owner, one_byte_program(&session)).await;
    let result = reply
        .result
        .unwrap_or_else(|| panic!("the flash failed: {:?}", reply.error));
    let operation_id = result["operation_id"].as_u64().unwrap();
    let watcher_saw = up_to_operation_result(&mut watcher).await;
    assert_progress_between(&controller_saw, operation_id, first_seq);
    assert_progress_between(&watcher_saw, operation_id, first_seq);
    assert_eq!(controller_saw, watcher_saw);
    for frame in controller_saw
        .iter()
        .filter(|frame| frame["method"] == "flash.progress")
    {
        assert_eq!(frame["params"]["session_id"], session, "{frame}");
    }
    // Worker reports fill 0 and 1 of 1, then each stage 0 and 1 of 1
    // Only stages reach clients, fill under no other name either
    let reports: Vec<(&str, u64, u64)> = controller_saw
        .iter()
        .filter(|frame| frame["method"] == "flash.progress")
        .map(|frame| {
            let params = &frame["params"];
            (
                params["stage"].as_str().unwrap(),
                params["bytes_done"].as_u64().unwrap(),
                params["total_bytes"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        reports,
        [
            ("erase", 0, 1),
            ("erase", 1, 1),
            ("program", 0, 1),
            ("program", 1, 1),
            ("verify", 0, 1),
            ("verify", 1, 1),
        ]
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Progress reaches observer while worker holds flash after first report
// Controller call answers once worker is let go
#[tokio::test]
async fn an_observer_reads_a_flashs_progress_before_the_flash_answers() {
    let log = command_log("hold-progress");
    let release = command_log("hold-progress-release");
    let task = progress_server(
        "hold-progress",
        &["--release", release.to_str().unwrap()],
        &log,
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    let first_seq = subscribed_from(&mut watcher).await;
    send(&mut owner, "flash.program", one_byte_program(&session)).await;
    let issued = notification(&mut watcher).await;
    let held = tokio::time::timeout(HELD_PROGRESS_BOUND, notification(&mut watcher))
        .await
        .unwrap_or_else(|_| {
            panic!("no flash.progress reached the observer while the flash was held")
        });
    assert!(
        tokio::time::timeout(Duration::ZERO, owner.next())
            .await
            .is_err(),
        "the flash answered before the worker was let go"
    );
    let issued = issued.params.unwrap();
    assert_eq!(issued["phase"], "issued", "{issued}");
    assert_eq!(issued["event_seq"], first_seq, "{issued}");
    assert_eq!(held.method, "flash.progress");
    let held = held.params.unwrap();
    assert_eq!(
        held["operation_id"], issued["operation"]["operation_id"],
        "{held}"
    );
    assert_eq!(held["event_seq"], first_seq + 1, "{held}");
    assert_eq!(held["stage"], "erase", "{held}");
    assert_eq!(held["bytes_done"], 0, "{held}");
    std::fs::write(&release, b"").unwrap();
    let answered = tokio::time::timeout(CANCELLATION_BOUND, reply(&mut owner))
        .await
        .unwrap_or_else(|_| panic!("the flash did not answer after the worker was let go"));
    assert!(answered.result.is_some(), "{answered:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
}

// Notifications to end (result or cancel) of operation, each in bound
async fn up_to_operation_end(
    socket: &mut Socket,
    operation_id: &serde_json::Value,
    bound: Duration,
) -> Vec<RpcNotification> {
    let mut seen = Vec::new();
    loop {
        let next = tokio::time::timeout(bound, notification(socket))
            .await
            .unwrap_or_else(|_| panic!("operation {operation_id} did not end: {seen:?}"));
        let params = next.params.clone().unwrap_or_default();
        let ended = next.method == "session.operation"
            && params["operation"]["operation_id"] == *operation_id
            && params["phase"] != "issued";
        seen.push(next);
        if ended {
            return seen;
        }
    }
}

// Session target epoch once opi-hub has gone quiet
async fn settled_epoch(socket: &mut Socket, named: &serde_json::Value) -> serde_json::Value {
    quiet_notifications(socket).await;
    let status = rpc(socket, "session.status", named.clone()).await;
    status.result.unwrap()["target_epoch"].clone()
}

// Controller leaving before flash safe point cancels it, no rebuild
// Worker never let go, its 2 s hold ends before safe point
#[tokio::test]
async fn disconnecting_before_a_flashs_safe_point_cancels_it_without_a_rebuild() {
    let log = command_log("cancel-before-safe-point");
    let release = command_log("cancel-before-safe-point-release");
    let task = progress_server(
        "hold-before-safe-point",
        &["--release", release.to_str().unwrap()],
        &log,
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let named = serde_json::json!({"session_id": session});
    let mut watcher = negotiated(&task).await;
    let epoch = settled_epoch(&mut watcher, &named).await;
    subscribed_from(&mut watcher).await;
    send(&mut owner, "flash.program", one_byte_program(&session)).await;
    let issued = notification(&mut watcher).await.params.unwrap();
    assert_eq!(issued["phase"], "issued", "{issued}");
    // Leave without close frame while flash held
    drop(owner);
    let operation_id = &issued["operation"]["operation_id"];
    let seen = up_to_operation_end(&mut watcher, operation_id, CANCELLATION_BOUND).await;
    let ended = seen.last().unwrap().params.clone().unwrap();
    assert_eq!(ended["phase"], "cancelled", "{seen:?}");
    assert_eq!(settled_epoch(&mut watcher, &named).await, epoch);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Seize never cancels: held flash answers old owner once let go
// New holder busy until then, old holder then refused no_controller
#[tokio::test]
async fn a_seize_during_a_flash_before_its_safe_point_lets_it_finish() {
    let log = command_log("seize-before-safe-point");
    let release = command_log("seize-before-safe-point-release");
    let task = progress_server(
        "hold-before-safe-point",
        &["--release", release.to_str().unwrap()],
        &log,
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let named = serde_json::json!({"session_id": session});
    let mut taker = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    send(&mut owner, "flash.program", one_byte_program(&session)).await;
    let issued = notification(&mut watcher).await.params.unwrap();
    assert_eq!(issued["phase"], "issued", "{issued}");
    let forced = rpc(&mut taker, "session.force_control", interactive(&named)).await;
    assert!(forced.result.is_some(), "{forced:?}");
    let seized = forced.result.as_ref().unwrap();
    let in_flight = &seized["in_flight"];
    assert_eq!(
        in_flight["operation_id"], issued["operation"]["operation_id"],
        "{seized}"
    );
    assert_eq!(in_flight["kind"], "flash.program", "{seized}");
    assert_eq!(in_flight["origin"], issued["origin"], "{seized}");
    assert_ne!(
        seized["connection_id"], issued["origin"]["connection_id"],
        "{seized}"
    );
    let halt = serde_json::json!({"timeout_ms": 100});
    assert_state_refusal(
        rpc(
            &mut taker,
            "debug.halt",
            session_params("debug.halt", &session, &halt),
        )
        .await,
        "operation_in_flight",
        "an operation is already in flight",
    );
    // Force by the holder itself names the same running command
    let again = rpc(&mut taker, "session.force_control", interactive(&named)).await;
    assert_eq!(
        again.result.as_ref().unwrap()["in_flight"],
        *in_flight,
        "{again:?}"
    );
    std::fs::write(&release, b"").unwrap();
    let flashed = tokio::time::timeout(CANCELLATION_BOUND, reply(&mut owner))
        .await
        .unwrap_or_else(|_| panic!("the flash did not answer after the worker was let go"));
    assert!(flashed.result.is_some(), "{flashed:?}");
    let refused = rpc(
        &mut owner,
        "debug.halt",
        session_params("debug.halt", &session, &halt),
    )
    .await;
    failure_row(&refused, -32011, "no_controller", "acquire_control", false);
    let halted = rpc(
        &mut taker,
        "debug.halt",
        session_params("debug.halt", &session, &halt),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    let operation_id = &issued["operation"]["operation_id"];
    let seen = up_to_operation_end(&mut watcher, operation_id, CANCELLATION_BOUND).await;
    let ended = seen.last().unwrap().params.clone().unwrap();
    assert_eq!(ended["phase"], "result", "{seen:?}");
    let commands = logged(&log);
    let flash_at = commands.iter().position(|line| line == "flash_program");
    let halt_at = commands.iter().position(|line| line == "halt");
    assert!(flash_at.is_some() && halt_at > flash_at, "{commands:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
}

// Controller leaving past flash safe point changes nothing
// Flash finishes, epoch kept (hold-progress passes safe point first)
#[tokio::test]
async fn disconnecting_past_a_flashs_safe_point_lets_it_finish() {
    let log = command_log("disconnect-past-safe-point");
    let release = command_log("disconnect-past-safe-point-release");
    let task = progress_server(
        "hold-progress",
        &["--release", release.to_str().unwrap()],
        &log,
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let named = serde_json::json!({"session_id": session});
    let mut watcher = negotiated(&task).await;
    let epoch = settled_epoch(&mut watcher, &named).await;
    subscribed_from(&mut watcher).await;
    send(&mut owner, "flash.program", one_byte_program(&session)).await;
    let issued = notification(&mut watcher).await.params.unwrap();
    assert_eq!(issued["phase"], "issued", "{issued}");
    let held = notification(&mut watcher).await;
    assert_eq!(held.method, "flash.progress", "{held:?}");
    drop(owner);
    let operation_id = &issued["operation"]["operation_id"];
    let seen = up_to_operation_end(&mut watcher, operation_id, CANCELLATION_BOUND).await;
    let ended = seen.last().unwrap().params.clone().unwrap();
    assert_eq!(ended["phase"], "result", "{seen:?}");
    assert_eq!(settled_epoch(&mut watcher, &named).await, epoch);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Only flash reports progress (halt gives none, later flash does)
#[tokio::test]
async fn a_command_other_than_a_flash_gives_no_flash_progress() {
    let log = command_log("halt-no-progress");
    let task = progress_server("fill-progress", &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    let halted = rpc(
        &mut owner,
        "debug.halt",
        session_params(
            "debug.halt",
            &session,
            &serde_json::json!({"timeout_ms": 100}),
        ),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    let seen = quiet_notifications(&mut watcher).await;
    assert!(
        seen.iter().all(|text| !text.contains("flash.progress")),
        "{seen:?}"
    );
    let flashed = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    assert!(flashed.result.is_some(), "{flashed:?}");
    let seen = quiet_notifications(&mut watcher).await;
    assert!(
        seen.iter().any(|text| text.contains("flash.progress")),
        "{seen:?}"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Progress not replayed (late subscriber gets none of ended flash)
#[tokio::test]
async fn a_subscriber_after_a_flash_gets_none_of_its_progress() {
    let log = command_log("late-progress");
    let task = progress_server("fill-progress", &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let flashed = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    assert!(flashed.result.is_some(), "{flashed:?}");
    let mut late = negotiated(&task).await;
    subscribed_from(&mut late).await;
    let seen = quiet_notifications(&mut late).await;
    assert!(
        seen.iter().all(|text| !text.contains("flash.progress")),
        "{seen:?}"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Image size for summary tests (not multiple of 3, so text padded)
const SUMMARY_IMAGE_BYTES: usize = 1000;

// Members of session.operation, flash.progress and operation summary
const OPERATION_MEMBERS: [&str; 9] = [
    "event_seq",
    "time_ms",
    "session_id",
    "operation",
    "phase",
    "origin",
    "error",
    "summary",
    "duration_ms",
];
const PROGRESS_MEMBERS: [&str; 7] = [
    "event_seq",
    "time_ms",
    "session_id",
    "operation_id",
    "stage",
    "bytes_done",
    "total_bytes",
];
const SUMMARY_MEMBERS: [&str; 14] = [
    "image_bytes",
    "base_address",
    "format",
    "region",
    "address",
    "length",
    "data",
    "outcome",
    "bytes_written",
    "register",
    "value",
    "breakpoint_kind",
    "access",
    "stop_reason",
];

fn summary_image() -> String {
    use base64::Engine as _;
    let image: Vec<u8> = (0..SUMMARY_IMAGE_BYTES)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    base64::engine::general_purpose::STANDARD.encode(image)
}

// session.operation params of operation_id among seen, in order
fn operation_events(
    seen: &[RpcNotification],
    operation_id: &serde_json::Value,
) -> Vec<serde_json::Value> {
    seen.iter()
        .filter(|next| next.method == "session.operation")
        .filter_map(|next| next.params.clone())
        .filter(|params| params["operation"]["operation_id"] == *operation_id)
        .collect()
}

// The issued event has a base address only when the image goes there
#[tokio::test]
async fn a_flash_event_has_the_base_address_of_a_raw_image_only() {
    let log = command_log("base-in-events");
    let task = progress_server("success", &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    for method in ["flash.program", "flash.verify"] {
        for (format, image, bytes, base) in [
            ("elf", ELF_HEADER, ELF_HEADER_BYTES, None),
            ("hex", "OjAwMDAwMDAxRkYK", 12, None),
            ("raw", "AQID", 3, Some(0x0800_4000_u32)),
        ] {
            let asked = serde_json::json!({"format": format, "image": image,
                                           "base_address": 0x0800_4000_u32});
            let flashed = rpc(&mut owner, method, session_params(method, &session, &asked)).await;
            assert!(flashed.result.is_some(), "{method} {format}: {flashed:?}");
            let events = next_operation(&mut watcher).await;
            let mut summary = serde_json::json!({"image_bytes": bytes, "format": format});
            if let Some(base) = base {
                summary["base_address"] = base.into();
            }
            assert_eq!(events[0]["summary"], summary, "{method}: {events:?}");
        }
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Flash and erase events alone say what ran, under one operation id
// Issued names image size, base, format or region, result outcome
#[tokio::test]
async fn a_flash_and_an_erase_say_in_their_events_what_they_did() {
    let log = command_log("operation-summaries");
    let task = progress_server("fill-progress", &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let named = serde_json::json!({"session_id": session});
    let status = rpc(&mut owner, "session.status", named)
        .await
        .result
        .unwrap();
    let first_seq = subscribed_from(&mut owner).await;
    let program = serde_json::json!({
        "format": "raw", "image": summary_image(), "base_address": 0x0800_0000_u32
    });
    let (reply, frames) = subscribed_flash(
        &mut owner,
        session_params("flash.program", &session, &program),
    )
    .await;
    let flashed = reply
        .result
        .unwrap_or_else(|| panic!("the flash failed: {:?}", reply.error));
    let operation_id = flashed["operation_id"].as_u64().unwrap();
    assert_progress_between(&frames, operation_id, first_seq);
    let issued = &frames[0]["params"];
    assert_eq!(
        issued["summary"],
        serde_json::json!({
            "image_bytes": SUMMARY_IMAGE_BYTES, "base_address": 0x0800_0000_u32, "format": "raw"
        }),
        "{issued}"
    );
    assert!(issued.get("duration_ms").is_none(), "{issued}");
    let resulted = &frames[frames.len() - 1]["params"];
    assert!(flashed["outcome"].is_string(), "{flashed}");
    assert!(flashed["bytes_written"].is_u64(), "{flashed}");
    assert_eq!(
        resulted["summary"],
        serde_json::json!({"outcome": flashed["outcome"], "bytes_written": flashed["bytes_written"]}),
        "{resulted}"
    );
    assert!(resulted["duration_ms"].is_u64(), "{resulted}");

    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    // Token built from status as a client does (flags unverified identity)
    let unverified = status["target"]["identity_warning"] == "identity_unverified";
    let erase = serde_json::json!({"region": "main",
        "erase_token": {"target": status["target"]["probe_rs_target"], "region": "main",
                        "identity_unverified": unverified}});
    let erased = rpc(
        &mut owner,
        "flash.erase",
        session_params("flash.erase", &session, &erase),
    )
    .await;
    let erased = erased
        .result
        .unwrap_or_else(|| panic!("the erase failed: {:?}", erased.error));
    let erase_id = &erased["operation_id"];
    let seen = up_to_operation_end(&mut watcher, erase_id, CANCELLATION_BOUND).await;
    let events = operation_events(&seen, erase_id);
    let phases: Vec<&serde_json::Value> = events.iter().map(|params| &params["phase"]).collect();
    assert_eq!(phases, ["issued", "result"], "{seen:?}");
    assert_eq!(
        events[0]["summary"],
        serde_json::json!({"region": "main"}),
        "{seen:?}"
    );
    assert!(erased["bytes_written"].is_u64(), "{erased}");
    assert_eq!(erased["outcome"], "erased", "{erased}");
    assert_eq!(
        events[1]["summary"],
        serde_json::json!({"outcome": erased["outcome"], "bytes_written": erased["bytes_written"]}),
        "{seen:?}"
    );
    assert!(events[1]["duration_ms"].is_u64(), "{seen:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Memory values reach feed up to OPERATION_VALUE_BYTES, no further
// Read data in result, write data in issued, no data past the cap
#[tokio::test]
async fn memory_values_reach_the_feed_up_to_the_cap_and_no_further() {
    use base64::Engine as _;
    let log = command_log("operation-value-cap");
    let task = progress_server("fill-progress", &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    let address = 0x2000_0000_u64;
    for length in [OPERATION_VALUE_BYTES, OPERATION_VALUE_BYTES + 1] {
        let read = serde_json::json!({"address": address, "length": length});
        let replied = rpc(
            &mut owner,
            "debug.read_memory",
            session_params("debug.read_memory", &session, &read),
        )
        .await;
        let replied = replied
            .result
            .unwrap_or_else(|| panic!("the read failed: {:?}", replied.error));
        let events = next_operation(&mut watcher).await;
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(
            events[0]["summary"],
            serde_json::json!({"address": address, "length": length}),
            "{length}: {events:?}"
        );
        let expected = if length <= OPERATION_VALUE_BYTES {
            assert!(replied["data"].is_string(), "{replied}");
            serde_json::json!({"data": replied["data"]})
        } else {
            serde_json::Value::Null
        };
        assert_eq!(events[1]["summary"], expected, "{length}: {events:?}");
    }
    for length in [OPERATION_VALUE_BYTES, OPERATION_VALUE_BYTES + 1] {
        let data = base64::engine::general_purpose::STANDARD.encode(vec![0x5a_u8; length]);
        let write = serde_json::json!({"address": address, "data": data});
        let written = rpc(
            &mut owner,
            "debug.write_memory",
            session_params("debug.write_memory", &session, &write),
        )
        .await;
        assert!(written.result.is_some(), "the write failed: {written:?}");
        let events = next_operation(&mut watcher).await;
        assert_eq!(events.len(), 2, "{events:?}");
        let mut expected = serde_json::json!({"address": address, "length": length});
        if length <= OPERATION_VALUE_BYTES {
            expected["data"] = data.into();
        }
        assert_eq!(events[0]["summary"], expected, "{length}: {events:?}");
        assert!(events[1].get("summary").is_none(), "{length}: {events:?}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Worker line of a flash program holds a path, never the image
// Line this long or more would mean image bytes on it
const PATH_LINE_BOUND: usize = 4096;

// Hub staging images in <state_dir>/images as main does
// Extra goes to scripted worker
async fn image_server(
    scenario: &str,
    extra: &[&str],
    log: &Path,
    state_dir: &Path,
) -> HubServerTask {
    let mut args = vec![scenario, "--command-log", log.to_str().unwrap()];
    args.extend_from_slice(extra);
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(worker_path(), &args),
        startup_timeout: SLACK_STARTUP_TIMEOUT,
        deadlines: CommandDeadlines::FROZEN,
        discovery_deadline: SupervisorConfig::DISCOVERY_DEADLINE,
        ..supervisor_config(scenario, 4)
    };
    HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(config, shipped_catalog()).with_image_dir(state_dir),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap()
}

// Files in hub image folder (none for a missing folder)
fn image_files(state_dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(state_dir.join("images")).map_or_else(
        |_| Vec::new(),
        |entries| entries.flatten().map(|entry| entry.path()).collect(),
    )
}

// Logged worker line sizes of flash programs
fn line_bytes(log: &Path) -> Vec<usize> {
    logged(log)
        .iter()
        .filter_map(|line| line.strip_prefix("line_bytes ")?.parse().ok())
        .collect()
}

fn raw_program(session: &serde_json::Value, image: &str) -> serde_json::Value {
    raw_program_at(session, image, 0x0800_0000)
}

// Raw program params with the image at a given base address
fn raw_program_at(session: &serde_json::Value, image: &str, base: u64) -> serde_json::Value {
    let program = serde_json::json!({"format": "raw", "image": image, "base_address": base});
    session_params("flash.program", session, &program)
}

// Machine reason of a refusal (data.code)
fn refusal_code(response: &RpcResponse) -> serde_json::Value {
    let error = response
        .error
        .as_ref()
        .unwrap_or_else(|| panic!("not refused: {:?}", response.result));
    serde_json::to_value(error).unwrap()["data"]["code"].clone()
}

// 8 MiB raw image in one WebSocket frame programs (no image line cap)
// Worker line holds a path, summary has decoded length, folder emptied
#[tokio::test]
async fn an_eight_mib_raw_image_programs_with_no_image_on_the_worker_line() {
    use base64::Engine as _;
    const IMAGE_BYTES: usize = 8 << 20;
    let log = command_log("eight-mib-image");
    let state_dir = scratch("eight-mib-image");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    let image = base64::engine::general_purpose::STANDARD.encode(vec![0x5a_u8; IMAGE_BYTES]);
    let programmed = rpc(&mut owner, "flash.program", raw_program(&session, &image)).await;
    let result = programmed
        .result
        .unwrap_or_else(|| panic!("the program failed: {:?}", programmed.error));
    assert_eq!(result["bytes_written"], IMAGE_BYTES, "{result}");
    let events = next_operation(&mut watcher).await;
    assert_eq!(
        events[0]["summary"],
        serde_json::json!({"base_address": 0x0800_0000_u32, "format": "raw", "image_bytes": IMAGE_BYTES}),
        "{events:?}"
    );
    assert_eq!(logged_commands(&log, "flash_program"), 1);
    assert_eq!(logged_commands(&log, "reset run"), 1);
    let lines = line_bytes(&log);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0] < PATH_LINE_BOUND, "{lines:?}");
    assert_eq!(image_files(&state_dir), Vec::<PathBuf>::new());
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Image that is not base64 refused before issue (a params refusal)
// No issued or failed event, nothing to the worker, no file staged
#[tokio::test]
async fn an_image_that_is_not_base64_is_refused_before_issue_and_never_sent() {
    let log = command_log("operation-summary-bad-image");
    let state_dir = scratch("bad-image");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    let refused = rpc(&mut owner, "flash.program", raw_program(&session, "AA!A")).await;
    assert_eq!(
        refusal_code(&refused),
        "invalid_image_encoding",
        "{refused:?}"
    );
    quiet(&mut watcher).await;
    assert_eq!(logged_commands(&log, "flash_program"), 0);
    assert_eq!(image_files(&state_dir), Vec::<PathBuf>::new());
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Image folder path taken by a file: flash fails image_staging_failed
// Caller checks run first: unknown session, observer get usual errors
#[tokio::test]
async fn caller_checks_answer_before_staging_and_a_folder_that_cannot_be_made_fails_staging() {
    let log = command_log("image-folder-taken");
    let state_dir = scratch("image-folder-taken");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(state_dir.join("images"), b"not a folder").unwrap();
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let staged = rpc(&mut owner, "flash.program", raw_program(&session, "AA==")).await;
    assert_eq!(refusal_code(&staged), "image_staging_failed", "{staged:?}");
    assert_eq!(logged_commands(&log, "flash_program"), 0);

    let unknown = serde_json::json!("sess-00000000000000000000000000000099");
    let refused = rpc(&mut owner, "flash.program", raw_program(&unknown, "AA==")).await;
    assert_eq!(refusal_code(&refused), "unknown_session", "{refused:?}");

    let mut observer = negotiated(&task).await;
    let joined = rpc(
        &mut observer,
        "session.attach",
        serde_json::json!({"client_id": "watch", "probe": "scripted-probe", "hold": false}),
    )
    .await;
    assert!(joined.result.is_some(), "{joined:?}");
    let mut program = raw_program(&session, "AA==");
    program["client_id"] = "watch".into();
    let refusal = rpc(&mut observer, "flash.program", program).await;
    let code = refusal_code(&refusal);
    assert_ne!(code, "image_staging_failed", "{refusal:?}");
    assert!(refusal.error.is_some(), "{refusal:?}");
    assert_eq!(logged_commands(&log, "flash_program"), 0);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Image folder empty after success, refusal, crash or timeout
// File left before start is gone
#[tokio::test]
async fn the_image_folder_is_empty_after_every_flash_end() {
    for scenario in [
        "fill-progress",
        "verify-failed-on-program",
        "crash-on-flash",
        "timeout-on-flash",
    ] {
        let log = command_log(scenario);
        let state_dir = scratch(&format!("image-folder-{scenario}"));
        std::fs::create_dir_all(state_dir.join("images")).unwrap();
        let left = state_dir.join("images").join("left-by-a-crashed-hub");
        std::fs::write(&left, b"old image").unwrap();
        let task = image_server(scenario, &[], &log, &state_dir).await;
        assert!(!left.exists(), "{scenario}: the start left an old image");
        let mut owner = negotiated(&task).await;
        let session = flash_session(&mut owner).await;
        let programmed = rpc(&mut owner, "flash.program", raw_program(&session, "AAAA")).await;
        assert_eq!(logged_commands(&log, "flash_program"), 1, "{scenario}");
        assert_eq!(
            image_files(&state_dir),
            Vec::<PathBuf>::new(),
            "{scenario}: {programmed:?}"
        );
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
        let _ = std::fs::remove_dir_all(state_dir);
    }
}

// Client leaving mid flash: flash runs to end, then image file goes
#[tokio::test]
async fn the_image_folder_is_empty_after_the_client_leaves_mid_flash() {
    let log = command_log("image-folder-leave");
    let state_dir = scratch("image-folder-leave");
    let release = command_log("image-folder-leave-release");
    let task = image_server(
        "hold-progress",
        &["--release", release.to_str().unwrap()],
        &log,
        &state_dir,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    send(&mut owner, "flash.program", raw_program(&session, "AAAA")).await;
    next_named(&mut watcher, "flash.progress").await;
    assert_eq!(image_files(&state_dir).len(), 1);
    drop(owner);
    let by = Instant::now() + LIVENESS_BOUND;
    while !status_of(&mut watcher, &session).await["controller"].is_null() {
        assert!(Instant::now() < by, "the leave was never handled");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        image_files(&state_dir).len(),
        1,
        "the image went before the flash ended"
    );
    std::fs::write(&release, b"").unwrap();
    let by = Instant::now() + LIVENESS_BOUND;
    while !image_files(&state_dir).is_empty() {
        assert!(Instant::now() < by, "{:?}", image_files(&state_dir));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Controller leaving before safe point cancels flash, image file goes
#[tokio::test]
async fn the_image_folder_is_empty_after_a_cancelled_flash() {
    let log = command_log("image-folder-cancel");
    let state_dir = scratch("image-folder-cancel");
    let release = command_log("image-folder-cancel-release");
    let task = image_server(
        "hold-before-safe-point",
        &["--release", release.to_str().unwrap()],
        &log,
        &state_dir,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    send(&mut owner, "flash.program", raw_program(&session, "AAAA")).await;
    let issued = notification(&mut watcher).await.params.unwrap();
    assert_eq!(issued["phase"], "issued", "{issued}");
    assert_eq!(image_files(&state_dir).len(), 1);
    drop(owner);
    let operation_id = &issued["operation"]["operation_id"];
    let seen = up_to_operation_end(&mut watcher, operation_id, CANCELLATION_BOUND).await;
    let ended = seen.last().unwrap().params.clone().unwrap();
    assert_eq!(ended["phase"], "cancelled", "{seen:?}");
    let by = Instant::now() + LIVENESS_BOUND;
    while !image_files(&state_dir).is_empty() {
        assert!(Instant::now() < by, "{:?}", image_files(&state_dir));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Code of a refusal (no result)
fn refused_code(response: &RpcResponse) -> i32 {
    response
        .error
        .as_ref()
        .unwrap_or_else(|| panic!("not refused: {:?}", response.result))
        .code
}

// Flash refused for other client flash in flight (its lease)
// Answers as a plain command does and stages nothing more
#[tokio::test]
async fn a_flash_refused_by_a_caller_check_stages_no_image() {
    let log = command_log("caller-check-lease");
    let state_dir = scratch("caller-check-lease");
    let release = command_log("caller-check-lease-release");
    let task = image_server(
        "hold-before-safe-point",
        &["--release", release.to_str().unwrap()],
        &log,
        &state_dir,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = free_session(&mut owner, Some("stm32f030c8")).await;
    let mut writer = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    let image =
        serde_json::json!({"format": "raw", "image": "AA==", "base_address": 0x0800_0000_u32});
    send(
        &mut writer,
        "flash.program",
        as_client(&session, "writer", image.clone()),
    )
    .await;
    let issued = notification(&mut watcher).await.params.unwrap();
    assert_eq!(issued["phase"], "issued", "{issued}");
    let held = image_files(&state_dir);
    assert_eq!(held.len(), 1);
    let plain = rpc(
        &mut other,
        "debug.halt",
        as_client(&session, "other", serde_json::json!({})),
    )
    .await;
    let flash = rpc(
        &mut other,
        "flash.program",
        as_client(&session, "other", image),
    )
    .await;
    assert_eq!(refused_code(&flash), refused_code(&plain), "{flash:?}");
    assert_eq!(image_files(&state_dir), held);
    std::fs::write(&release, b"").unwrap();
    let operation_id = &issued["operation"]["operation_id"];
    up_to_operation_end(&mut watcher, operation_id, LIVENESS_BOUND).await;
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Observer flash gets plain observer refusal, stages no image
#[tokio::test]
async fn a_flash_from_an_observer_stages_no_image() {
    let log = command_log("caller-check-observer");
    let state_dir = scratch("caller-check-observer");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"target": "stm32f030c8"})).await;
    let session = attached
        .result
        .unwrap_or_else(|| panic!("{:?}", attached.error))["status"]["session_id"]
        .clone();
    let mut observer = negotiated(&task).await;
    let joined = rpc(
        &mut observer,
        "session.attach",
        serde_json::json!({"client_id": "watch", "probe": "scripted-probe", "hold": false}),
    )
    .await;
    assert!(joined.result.is_some(), "{joined:?}");
    let image =
        serde_json::json!({"format": "raw", "image": "AA==", "base_address": 0x0800_0000_u32});
    let flash = rpc(
        &mut observer,
        "flash.program",
        as_client(&session, "watch", image),
    )
    .await;
    let plain = rpc(
        &mut observer,
        "debug.halt",
        as_client(&session, "watch", serde_json::json!({})),
    )
    .await;
    assert_eq!(refused_code(&flash), refused_code(&plain), "{flash:?}");
    assert_eq!(logged_commands(&log, "flash_program"), 0);
    assert_eq!(image_files(&state_dir), Vec::<PathBuf>::new());
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Step the scripted worker reports when given none (its idle is 6 s)
const MOCK_DEFAULT_STEP: Duration = Duration::from_secs(4);

// Reported flash step sets idle: silent flash lost at step + 2 s
// 500 ms step: 2.5 s, mock default 6 s, answered past release bound
#[tokio::test]
async fn a_reported_flash_step_sets_when_a_silent_flash_is_lost() {
    const STEP_MS: &str = "500";
    // Lost flash ends at idle plus cancel wait plus release bound
    // Probe lists as CMSIS-DAP, so CMSIS-DAP deadlines, not FROZEN core
    let session = opi_protocol::HubBounds {
        deadlines: CommandDeadlines::for_driver(Some(opi_protocol::ProbeProtocol::CmsisDap)),
        ..opi_protocol::HubBounds::FROZEN
    };
    let release = session.cancel_wait() + session.deadlines.release_bound();
    let stepped_idle = Duration::from_millis(2500) + release;
    let frozen_idle = CommandDeadlines::FROZEN
        .flash_idle_for(Some(MOCK_DEFAULT_STEP))
        .unwrap()
        + release;
    for (label, extra) in [
        ("stepped", vec!["--flash-step-ms", STEP_MS]),
        ("mock-default", vec![]),
    ] {
        let log = command_log(&format!("flash-step-{label}"));
        let state_dir = scratch(&format!("flash-step-{label}"));
        let task = image_server("timeout-on-flash", &extra, &log, &state_dir).await;
        let mut owner = negotiated(&task).await;
        let session = flash_session(&mut owner).await;
        let started = Instant::now();
        let lost = rpc(&mut owner, "flash.program", raw_program(&session, "AAAA")).await;
        let elapsed = started.elapsed();
        assert_eq!(
            refusal_code(&lost),
            "deadline_exceeded",
            "{label}: {lost:?}"
        );
        if label == "stepped" {
            assert!(elapsed >= stepped_idle, "{label}: {elapsed:?}");
            assert!(elapsed < stepped_idle + STOP_MARGIN, "{label}: {elapsed:?}");
            assert!(elapsed < frozen_idle, "{label}: {elapsed:?}");
        } else {
            assert!(elapsed >= frozen_idle, "{label}: {elapsed:?}");
        }
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
        let _ = std::fs::remove_dir_all(state_dir);
    }
}

// Worker reporting no flash step: program and erase refused -32021
// no_flash_step before worker, no step in status, mock default erases
#[tokio::test]
async fn a_session_with_no_flash_step_refuses_flash_before_the_worker() {
    for (label, extra) in [
        ("none", vec!["--flash-step-ms", "none"]),
        ("mock-default", vec![]),
    ] {
        let log = command_log(&format!("no-flash-step-{label}"));
        let state_dir = scratch(&format!("no-flash-step-{label}"));
        let task = image_server("fill-progress", &extra, &log, &state_dir).await;
        let mut owner = negotiated(&task).await;
        let session = flash_session(&mut owner).await;
        let status = rpc(
            &mut owner,
            "session.status",
            serde_json::json!({"session_id": session}),
        )
        .await
        .result
        .unwrap();
        let target = &status["target"];
        let unverified = target["identity_warning"] == "identity_unverified";
        let token = serde_json::json!({
            "target": target["probe_rs_target"],
            "region": "main",
            "identity_unverified": unverified,
        });
        let erase = serde_json::json!({"session_id": session, "client_id": "cli", "region": "main", "erase_token": token});
        let programmed = rpc(&mut owner, "flash.program", raw_program(&session, "AAAA")).await;
        let erased = rpc(&mut owner, "flash.erase", erase).await;
        if label == "none" {
            assert!(status.get("flash_step_ms").is_none(), "{status}");
            for refused in [&programmed, &erased] {
                assert_eq!(refused_code(refused), -32021, "{refused:?}");
                assert_eq!(refusal_code(refused), "no_flash_step", "{refused:?}");
                let data = &serde_json::to_value(refused.error.as_ref().unwrap()).unwrap()["data"];
                assert_eq!(data["target_state_uncertain"], false, "{refused:?}");
            }
            assert_eq!(logged_commands(&log, "flash_program"), 0);
            assert_eq!(logged_commands(&log, "flash_erase"), 0);
        } else {
            let step = u64::try_from(MOCK_DEFAULT_STEP.as_millis()).unwrap();
            assert_eq!(status["flash_step_ms"], step, "{status}");
            assert!(programmed.result.is_some(), "{programmed:?}");
            assert!(erased.result.is_some(), "{erased:?}");
            assert_eq!(logged_commands(&log, "flash_program"), 1);
            assert_eq!(logged_commands(&log, "flash_erase"), 1);
        }
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
        let _ = std::fs::remove_dir_all(state_dir);
    }
}

// No summary on halt issued or refusal, flash events known members only
// No event holds image text, largest fits MAX_EVENT_BYTES
#[tokio::test]
async fn the_feed_adds_only_known_members_and_never_the_image() {
    let log = command_log("operation-summary-members");
    let task = progress_server("fill-progress", &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let session = running_flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    let halt = session_params(
        "debug.halt",
        &session,
        &serde_json::json!({"timeout_ms": 100}),
    );
    let halted = rpc(&mut owner, "debug.halt", halt.clone()).await;
    let halted = halted
        .result
        .unwrap_or_else(|| panic!("the halt failed: {:?}", halted.error));
    let operation_id = &halted["operation_id"];
    let seen = up_to_operation_end(&mut watcher, operation_id, CANCELLATION_BOUND).await;
    let events = operation_events(&seen, operation_id);
    assert_eq!(events.len(), 2, "{seen:?}");
    assert!(events[0].get("summary").is_none(), "{seen:?}");
    assert!(events[0].get("duration_ms").is_none(), "{seen:?}");
    assert_eq!(
        events[1]["summary"],
        serde_json::json!({"stop_reason": "user_halt"}),
        "{seen:?}"
    );
    assert!(events[1]["duration_ms"].is_u64(), "{seen:?}");
    let mut intruder = negotiated(&task).await;
    let refused = rpc(&mut intruder, "debug.halt", halt).await;
    assert_eq!(refused.error.unwrap().code, -32011);
    // Halt state change comes first
    let refused = loop {
        let next = tokio::time::timeout(CANCELLATION_BOUND, notification(&mut watcher))
            .await
            .expect("no refused event");
        let params = next.params.unwrap();
        if next.method == "session.operation" && params["phase"] == "refused" {
            break params;
        }
    };
    assert!(refused.get("summary").is_none(), "{refused}");
    assert!(refused.get("duration_ms").is_none(), "{refused}");

    let first_seq = subscribed_from(&mut owner).await;
    let image = summary_image();
    let label = "f".repeat(MAX_CLIENT_LABEL_BYTES);
    let program = serde_json::json!({
        "client_id": label, "format": "raw", "image": image, "base_address": 0x0800_0000_u32
    });
    let (reply, frames) = subscribed_flash(
        &mut owner,
        session_params("flash.program", &session, &program),
    )
    .await;
    let operation_id = reply.result.unwrap()["operation_id"].as_u64().unwrap();
    assert_progress_between(&frames, operation_id, first_seq);
    for frame in &frames {
        let params = frame["params"].as_object().unwrap();
        let known: &[&str] = if frame["method"] == "flash.progress" {
            &PROGRESS_MEMBERS
        } else {
            &OPERATION_MEMBERS
        };
        assert!(
            params.keys().all(|member| known.contains(&member.as_str())),
            "{frame}"
        );
        if let Some(summary) = params.get("summary") {
            let summary = summary.as_object().unwrap();
            assert!(
                summary
                    .keys()
                    .all(|member| SUMMARY_MEMBERS.contains(&member.as_str())),
                "{frame}"
            );
        }
        assert!(!frame.to_string().contains(&image), "{frame}");
    }
    let resulted = &frames[frames.len() - 1];
    assert_eq!(
        resulted["params"]["origin"]["client_id"], label,
        "{resulted}"
    );
    assert!(resulted["params"]["summary"].is_object(), "{resulted}");
    assert!(resulted["params"]["duration_ms"].is_u64(), "{resulted}");
    let size = resulted.to_string().len();
    assert!(size <= MAX_EVENT_BYTES, "{size} bytes: {resulted}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Register write issued gives name and value, read result value if any
// Reset-halt result says why core stopped, plain reset says nothing
#[tokio::test]
async fn register_and_reset_events_say_what_was_written_read_and_why_the_core_stopped() {
    let log = command_log("register-and-reset-summaries");
    let task = resolve_server("unavailable-register", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    let value = 0x1234_5678_u32;
    for (method, extra, issued, result) in [
        (
            "debug.write_register",
            serde_json::json!({"name": "r0", "value": value}),
            Some(serde_json::json!({"register": "r0", "value": value})),
            None,
        ),
        (
            "debug.read_register",
            serde_json::json!({"name": "r0"}),
            Some(serde_json::json!({"register": "r0"})),
            Some(serde_json::json!({"value": value})),
        ),
        (
            "debug.read_register",
            serde_json::json!({"name": "R7"}),
            Some(serde_json::json!({"register": "R7"})),
            None,
        ),
        (
            "debug.reset_halt",
            serde_json::json!({"timeout_ms": 100}),
            None,
            Some(serde_json::json!({"stop_reason": "reset"})),
        ),
        ("debug.reset", serde_json::json!({}), None, None),
    ] {
        let reply = rpc(&mut owner, method, session_params(method, &session, &extra)).await;
        assert!(reply.result.is_some(), "{method}: {reply:?}");
        let mut events: Vec<serde_json::Value> = Vec::new();
        while events.last().is_none_or(|event| event["phase"] == "issued") {
            let next = tokio::time::timeout(CANCELLATION_BOUND, notification(&mut watcher))
                .await
                .unwrap_or_else(|_| panic!("{method} did not end: {events:?}"));
            let params = next.params.unwrap_or_default();
            if next.method == "session.operation" && params["operation"]["kind"] == method {
                events.push(params);
            }
        }
        let phases: Vec<&serde_json::Value> =
            events.iter().map(|params| &params["phase"]).collect();
        assert_eq!(phases, ["issued", "result"], "{method}: {events:?}");
        assert_eq!(
            events[0].get("summary"),
            issued.as_ref(),
            "{method}: {events:?}"
        );
        assert_eq!(
            events[1].get("summary"),
            result.as_ref(),
            "{method}: {events:?}"
        );
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Verify with rising counts keeps flash alive past idle deadline
#[tokio::test]
async fn a_flash_whose_verify_keeps_progressing_outlives_the_idle_deadline() {
    let log = command_log("verify-progress-past-idle");
    let task = progress_server("verify-progress-past-idle", &[], &log, SHORT_IDLE_DEADLINES).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let started = Instant::now();
    let flashed = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    let elapsed = started.elapsed();
    let result = flashed
        .result
        .unwrap_or_else(|| panic!("{:?}", flashed.error));
    assert_eq!(result["outcome"], "verified", "{result}");
    assert!(elapsed > SHORT_FLASH_IDLE * 2, "{elapsed:?}");
    assert_eq!(attach_lines(&log).len(), 1);
    assert_eq!(logged_commands(&log, "flash_program"), 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Forward progress keeps flash alive past idle deadline (no total limit)
// Rising counts over several idle periods succeed on first worker
#[tokio::test]
async fn a_flash_that_keeps_progressing_outlives_the_idle_deadline() {
    let log = command_log("progress-past-idle");
    let task = progress_server("progress-past-idle", &[], &log, SHORT_IDLE_DEADLINES).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let started = Instant::now();
    let flashed = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    let elapsed = started.elapsed();
    assert!(flashed.result.is_some(), "{flashed:?}");
    assert!(
        elapsed > SHORT_FLASH_IDLE * 2,
        "the flash did not outlast the idle deadline and the flash class: {elapsed:?}"
    );
    assert_eq!(attach_lines(&log).len(), 1);
    assert_eq!(logged_commands(&log, "flash_program"), 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Flash without forward progress (silent, repeating, verify stall)
// Answers uncertain deadline_exceeded at idle, rebuilt, sent once
#[tokio::test]
async fn a_flash_without_forward_progress_times_out_rebuilt_and_never_retried() {
    for scenario in [
        "stall-after-progress",
        "repeated-progress",
        "stall-in-verify",
    ] {
        let log = command_log(scenario);
        let task = progress_server(scenario, &[], &log, SHORT_IDLE_DEADLINES).await;
        let mut owner = negotiated(&task).await;
        let session = flash_session(&mut owner).await;
        let lost = tokio::time::timeout(
            STALLED_FLASH_BOUND,
            rpc(&mut owner, "flash.program", one_byte_program(&session)),
        )
        .await
        .unwrap_or_else(|_| panic!("{scenario}: the flash was not stopped at its idle deadline"));
        let error = lost
            .error
            .unwrap_or_else(|| panic!("{scenario}: the flash was not lost"));
        assert_eq!(error.code, -32023, "{scenario}: {error:?}");
        let data = error.data.unwrap();
        assert_eq!(data["code"], "deadline_exceeded", "{scenario}");
        assert_eq!(data["target_state_uncertain"], true, "{scenario}");
        assert_eq!(attach_lines(&log).len(), 2, "{scenario}");
        assert_eq!(logged_commands(&log, "flash_program"), 1, "{scenario}");
        assert_eq!(run_state(&mut owner).await, "running", "{scenario}");
        let acquired = rpc(
            &mut owner,
            "session.acquire_control",
            serde_json::json!({"session_id": session}),
        )
        .await;
        assert!(acquired.result.is_some(), "{scenario}: {acquired:?}");
        let halted = rpc(
            &mut owner,
            "debug.halt",
            serde_json::json!({"session_id": session, "timeout_ms": 100}),
        )
        .await;
        assert!(halted.result.is_some(), "{scenario}: {halted:?}");
        assert_eq!(logged_commands(&log, "flash_program"), 1, "{scenario}");
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

#[tokio::test]
async fn a_target_loss_rebuilds_the_worker_and_repeats_the_attach() {
    // Scenario slow-recovery fails each read_memory as target loss
    let log = command_log("rebuild-reattach");
    let task = resolve_server("slow-recovery", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let lost = read_memory(&mut owner, &session).await;
    assert_eq!(lost.error.unwrap().code, -32010);
    // Replacement repeated the first worker attach with the detected name
    // Session connected again, lease released by loss
    let repeated = attach_lines(&log);
    assert_eq!(
        repeated,
        ["attach - auto true", "attach STM32F072RB auto false"],
        "{repeated:?}"
    );
    assert_eq!(run_state(&mut owner).await, "running");
    // Loss freed key (halt runs on one-shot key, no controller after)
    let one_shot = rpc(
        &mut owner,
        "debug.halt",
        serde_json::json!({"session_id": session, "timeout_ms": 100}),
    )
    .await;
    assert!(one_shot.result.is_some(), "{one_shot:?}");
    assert!(
        status_of(&mut owner, &session).await["controller"].is_null(),
        "the loss left a controller"
    );
    let acquired = rpc(
        &mut owner,
        "session.acquire_control",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    let halted = rpc(
        &mut owner,
        "debug.halt",
        serde_json::json!({"session_id": session, "timeout_ms": 100}),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn session_capabilities_derive_from_the_attaching_workers_facts() {
    let log = command_log("facts");
    let task = resolve_server("pinned-breakpoints", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["probe"]["serial"], "SCRIPTED");
    let session = serde_json::json!({"session_id": status["session_id"]});
    let capabilities = rpc(&mut owner, "session.capabilities", session).await;
    let capabilities = capabilities.result.unwrap();
    assert_eq!(capabilities["hardware_breakpoints"], true, "{capabilities}");
    assert_eq!(capabilities["hardware_breakpoint_count"], 4);
    assert_eq!(capabilities["watchpoints"], false);
    assert_eq!(capabilities["watchpoint_count"], 0);
    assert_eq!(capabilities["max_memory_block_bytes"], 16384);
    assert_eq!(capabilities["swd"], true);
    assert_eq!(capabilities["jtag"], false);
    assert_eq!(capabilities["debug"], true);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn a_rebuilt_worker_with_other_facts_leaves_the_session_detached() {
    // facts-change-on-restart fails read_memory like slow-recovery
    // Each replacement reports two breakpoint units, first reported none
    let log = command_log("rebuild-facts");
    let task = resolve_server("facts-change-on-restart", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let lost = read_memory(&mut owner, &session).await;
    assert_eq!(lost.error.unwrap().code, -32010);
    assert_eq!(run_state(&mut owner).await, "detached");
    let status = rpc(
        &mut owner,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert_eq!(
        status.result.unwrap()["detached_reason"],
        "capability_mismatch"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn a_rebuilt_worker_on_another_probe_leaves_the_session_detached() {
    // probe-swapped-on-restart fails read_memory like slow-recovery
    // Each replacement reports it opened other probe
    let log = command_log("rebuild-detached");
    let task = resolve_server("probe-swapped-on-restart", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let attached = attached.result.unwrap();
    assert!(attached["status"]["detached_reason"].is_null());
    let session = attached["status"]["session_id"].clone();
    let lost = read_memory(&mut owner, &session).await;
    assert_eq!(lost.error.unwrap().code, -32010);
    assert_eq!(attach_lines(&log).len(), 2);
    assert_eq!(run_state(&mut owner).await, "detached");
    // Reason on wire as stable code (replacement opened other probe)
    let status = rpc(
        &mut owner,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert_eq!(
        status.result.unwrap()["detached_reason"],
        "identity_mismatch"
    );
    // Nothing reaches target through detached session, even controller
    // Detach is only thing it accepts
    let acquired = rpc(
        &mut owner,
        "session.acquire_control",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    let refused = rpc(
        &mut owner,
        "debug.halt",
        serde_json::json!({"session_id": session, "timeout_ms": 100}),
    )
    .await;
    assert_eq!(refused.error.unwrap().code, -32012);
    let detached = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    let result = detached.result.unwrap();
    assert!(result["operation_id"].as_u64().unwrap() > 0, "{result}");
    assert_eq!(result["ok"], true);
    // No third attach sent (replacement never attached, nothing to detach)
    assert_eq!(attach_lines(&log).len(), 2);
    assert_eq!(logged_commands(&log, "detach"), 0);
    let listed = rpc(&mut owner, "session.list", serde_json::Value::Null).await;
    assert!(
        listed.result.unwrap()["sessions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_recovery_worker_startup_holds_no_hub_lock() {
    let log = command_log("slow-recovery");
    let release = log.with_extension("release");
    // Second start (recovery worker) waits for release
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            worker_path(),
            &[
                "slow-recovery",
                "--command-log",
                log.to_str().unwrap(),
                "--hold-hello",
                release.to_str().unwrap(),
                "--hold-hello-start",
                "2",
            ],
        ),
        startup_timeout: HELD_STARTUP_TIMEOUT,
        deadlines: CommandDeadlines::uniform(BLOCKED_COMMAND_TIMEOUT),
        discovery_deadline: BLOCKED_COMMAND_TIMEOUT,
        ..supervisor_config("slow-recovery", 4)
    };
    let task = hub_server(config, shipped_catalog()).await;
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    send(
        &mut owner,
        "debug.read_memory",
        serde_json::json!({
            "session_id": session,
            "address": 0x2000_0000_u32,
            "length": 4,
        }),
    )
    .await;
    let started = Instant::now();
    while logged(&log).iter().filter(|line| *line == "hello").count() < 2 {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "the recovery worker never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let listed = within_hold(&mut other, "session.list", serde_json::Value::Null).await;
    assert_eq!(
        listed.result.unwrap()["sessions"].as_array().unwrap().len(),
        1
    );
    // Read fails either way (opi-hub waiting on start fails guard above)
    // Read must still be unanswered here
    assert_no_reply_yet(&mut owner, "the read").await;
    std::fs::write(&release, "").unwrap();
    let failed = reply(&mut owner).await;
    assert!(failed.error.is_some(), "{failed:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
}

#[tokio::test]
async fn a_probe_gone_or_replaced_at_worker_open_leaves_nothing_behind() {
    // probe-gone cannot open probe at session attach (as production does)
    // other-probe opens one with other serial
    for (scenario, code) in [
        ("probe-gone", "probe_selection_required"),
        ("other-probe", "probe_mismatch"),
        ("missing-serial", "probe_mismatch"),
    ] {
        let log = command_log(scenario);
        let task = resolve_server(scenario, &log, ATTACH_TIMEOUT).await;
        let mut socket = negotiated(&task).await;
        let failed = attach(&mut socket, serde_json::json!({})).await;
        let error = failed.error.unwrap();
        assert_eq!(error.code, -32015, "{scenario}");
        assert_eq!(error.data.unwrap()["code"], code, "{scenario}");
        assert_eq!(&logged(&log)[..2], ["hello", "attach"], "{scenario}");
        assert_eq!(logged(&log).last().map(String::as_str), Some("shutdown"));
        assert_eq!(listed_targets(&mut socket).await, (vec![], vec![]));
        // Reservation gone (next request reaches new worker)
        let resolved = rpc(
            &mut socket,
            "target.resolve",
            serde_json::json!({"probe": "SCRIPTED"}),
        )
        .await;
        assert_eq!(resolved.result.unwrap()["probe_rs_target"], "STM32F072RB");
        assert_eq!(logged_commands(&log, "detect"), 1, "{scenario}");
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// A verified session takes the normal program and erase path
// An erase needs a plain token for its target, reads too
#[tokio::test]
async fn a_verified_session_erases_only_with_a_plain_token_for_its_target() {
    let log = command_log("verified-erase");
    let task = discovery_server("pinned", &log, shipped_catalog(), scripted_probe()).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(
        status["target"]["identity_confidence"], "resolved",
        "{status}"
    );
    assert_eq!(status["target"].get("identity_warning"), None, "{status}");
    let session = serde_json::json!({"session_id": status["session_id"]});
    let with = |extra: serde_json::Value| {
        let mut params = session.clone();
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    let target = status["target"]["probe_rs_target"].clone();
    // No token, other target, or unverified claim on verified session
    // Never reaches worker
    let other = serde_json::json!({"target": "STM32F030C8", "region": "main"});
    let unverified =
        serde_json::json!({"target": target, "region": "main", "identity_unverified": true});
    assert_erase_tokens_refused(
        &mut owner,
        &status["session_id"],
        [None, Some(other), Some(unverified)],
    )
    .await;
    assert_eq!(logged_commands(&log, "flash_erase"), 0);
    let erase = with(serde_json::json!({
        "client_id": "cli", "region": "main",
        "erase_token": {"target": target, "region": "main"}
    }));
    let erased = rpc(&mut owner, "flash.erase", erase).await;
    let erased = erased
        .result
        .unwrap_or_else(|| panic!("{:?}", erased.error));
    assert_eq!(erased["affected_region"], "main", "{erased}");
    assert_eq!(erased["outcome"], "erased", "{erased}");
    assert_eq!(erased["bytes_written"], 0, "{erased}");
    let program = with(serde_json::json!({
        "client_id": "cli", "image": "AA==", "format": "raw",
        "base_address": 0x0800_0000_u32, "verify": true
    }));
    let programmed = rpc(&mut owner, "flash.program", program).await;
    let programmed = programmed
        .result
        .unwrap_or_else(|| panic!("{:?}", programmed.error));
    assert_eq!(programmed["outcome"], "verified", "{programmed}");
    assert_eq!(logged_commands(&log, "flash_erase"), 1);
    assert_eq!(logged_commands(&log, "flash_program"), 1);
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        with(serde_json::json!({"address": 0x2000_0000_u32, "length": 4})),
    )
    .await;
    assert!(read.result.is_some(), "{read:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// With no live session subscribe event_seq still marks start, not 0
#[tokio::test]
async fn a_subscribe_after_the_last_session_closed_starts_at_the_last_event() {
    let log = command_log("subscribe-after-close");
    let task = resolve_server("slow-recovery", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session =
        serde_json::json!({"session_id": attached.result.unwrap()["status"]["session_id"]});
    let detached = rpc(&mut owner, "session.detach", session).await;
    assert!(detached.result.is_some(), "{detached:?}");

    let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let subscribed = subscribed.result.unwrap();
    assert!(subscribed["sessions"].as_array().unwrap().is_empty());
    let start = subscribed["event_seq"].as_u64().unwrap();
    // First session attach and detach left events behind
    assert!(start > 0, "{subscribed}");
    let mut next_seq = start + 1;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    assert!(attached.result.is_some(), "{attached:?}");
    expect(&mut watcher, "session.control_changed", &mut next_seq).await;
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Unpinged: no ping before timeout, only client frames count
// Pinged: several pings per read timeout
const UNPINGED: Liveness = Liveness {
    ping_interval: Duration::from_mins(1),
    read_timeout: Duration::from_millis(300),
    close_bound: Duration::from_millis(200),
};
const PINGED: Liveness = Liveness {
    ping_interval: Duration::from_millis(50),
    ..UNPINGED
};
const LIVENESS_BOUND: Duration = Duration::from_secs(10);
const READ_TIMEOUTS_KEPT: u32 = 5;

async fn liveness_server(liveness: Liveness) -> HubServerTask {
    HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog()),
    )
    .unwrap()
    .liveness(liveness)
    .spawn()
    .await
    .unwrap()
}

// Reading but silent client closed after read timeout, frame says why
#[tokio::test]
async fn a_silent_client_is_closed_with_the_reason() {
    let task = liveness_server(UNPINGED).await;
    let before_last_frame = Instant::now();
    let mut socket = negotiated(&task).await;
    let frame = tokio::time::timeout(LIVENESS_BOUND, socket.next())
        .await
        .expect("opi-hub kept a silent client")
        .unwrap()
        .unwrap();
    let Message::Close(Some(close)) = frame else {
        panic!("expected a close frame, got {frame:?}");
    };
    assert_eq!(close.code, CloseCode::Policy);
    assert_eq!(close.reason.as_str(), "no frame received for 0.3 s");
    assert!(before_last_frame.elapsed() >= UNPINGED.read_timeout);
    task.shutdown().await;
}

// Silent client answering pings stays several read timeouts, served
#[tokio::test]
async fn a_client_that_answers_pings_stays_connected() {
    let task = liveness_server(PINGED).await;
    let mut socket = negotiated(&task).await;
    let mut pings = 0;
    let _ = tokio::time::timeout(PINGED.read_timeout * READ_TIMEOUTS_KEPT, async {
        loop {
            match socket.next().await {
                Some(Ok(Message::Ping(_))) => pings += 1,
                other => panic!("expected only pings, got {other:?}"),
            }
        }
    })
    .await;
    assert!(pings >= READ_TIMEOUTS_KEPT, "{pings} pings");
    socket
        .send(Message::Text(
            r#"{"jsonrpc":"2.0","id":1,"method":"hub.status"}"#.into(),
        ))
        .await
        .unwrap();
    // Pings keep coming while reply awaited
    let text = loop {
        match socket.next().await {
            Some(Ok(Message::Ping(_))) => {}
            Some(Ok(Message::Text(text))) => break text,
            other => panic!("expected the reply, got {other:?}"),
        }
    };
    let status: RpcResponse = serde_json::from_str(&text).unwrap();
    assert_eq!(status.result.unwrap()["api_version"], RPC_API_VERSION);
    task.shutdown().await;
}

// Liveness tests (Liveness type, HubServer liveness)
// opi-hub pings each connection, closes one silent for read timeout

type RawSocket = TestSocket;
type WsError = tokio_tungstenite::tungstenite::Error;

// Times for ping-answering clients
// Read timeout leaves setup room under load, several pings in it
const LIVE: Liveness = Liveness {
    ping_interval: Duration::from_millis(100),
    read_timeout: Duration::from_secs(1),
    close_bound: Duration::from_millis(200),
};
// Full-socket case: controller makes STUFFED_BYTES in 3/4 read timeout
// At half slowest rate, about 65 events per s, close bound well apart
const STUFFED: Liveness = Liveness {
    ping_interval: Duration::from_millis(100),
    read_timeout: Duration::from_secs(8),
    close_bound: Duration::from_millis(1500),
};
// Receive buffer of client that must fill early
const SMALL_WINDOW: u32 = 4096;
// opi-hub send buffer toward client that must fill early
// (Linux doubles a given buffer size, Windows does not)
const SEND_WINDOW: u32 = 4096;
// Events per client before writing, hub MAX_EVENTS_PER_POLL (private)
const EVENTS_TAKEN_AHEAD: usize = 64;
// Over one event frame (largest seen 737 bytes)
const MAX_EVENT_BYTES: usize = 768;
// Stalled client bytes: both buffers doubled (send blocks near 12 KiB)
// Plus events taken ahead and one frame, under lag limit in events
const STUFFED_BYTES: usize =
    2 * (SEND_WINDOW + SMALL_WINDOW) as usize + (EVENTS_TAKEN_AHEAD + 1) * MAX_EVENT_BYTES;
const MAX_STUFFED_EVENTS: u64 = 3500;
// Scheduling slack on timing bound
const TIMING_SLACK: Duration = Duration::from_secs(1);
// Read timeout of polling, in steps pinged client survives
const POLL_STEP: Duration = Duration::from_millis(20);
const PING_EVERY: Duration = Duration::from_millis(50);
// Events past lag limit, so overflow is due
// Twice hub send-block count (about 30 events) plus events taken ahead
const OVERFLOW_MARGIN: u64 = 256;

// Next text frame (skips pings and pongs, reading answers ping)
// Close is test error
async fn next_text<S>(socket: &mut S) -> String
where
    S: futures_util::Stream<Item = Result<Message, WsError>> + Unpin,
{
    loop {
        match socket.next().await {
            Some(Ok(Message::Text(text))) => return text.to_string(),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            other => panic!("expected a text frame, got {other:?}"),
        }
    }
}

// Request and reply, skipping notifications, pings and pongs
async fn call<S>(socket: &mut S, method: &str, params: serde_json::Value) -> RpcResponse
where
    S: futures_util::Stream<Item = Result<Message, WsError>>
        + futures_util::Sink<Message, Error = WsError>
        + Unpin,
{
    let request = request(1, method, params);
    socket
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    loop {
        let frame: serde_json::Value = serde_json::from_str(&next_text(socket).await).unwrap();
        if frame.get("id").is_some() {
            return serde_json::from_value(frame).unwrap();
        }
    }
}

// Next notification named method (others skipped)
async fn next_named<S>(socket: &mut S, method: &str) -> serde_json::Value
where
    S: futures_util::Stream<Item = Result<Message, WsError>> + Unpin,
{
    loop {
        let frame: serde_json::Value = serde_json::from_str(&next_text(socket).await).unwrap();
        if frame.get("id").is_none() && frame["method"] == method {
            return frame["params"].clone();
        }
    }
}

async fn ping_negotiated(task: &HubServerTask) -> Socket {
    let mut socket = dial_task(task).await.unwrap();
    let negotiation = call(
        &mut socket,
        "hub.negotiate",
        serde_json::to_value(HubNegotiateParams {
            client_api_version: RPC_API_VERSION.to_owned(),
        })
        .unwrap(),
    )
    .await;
    let negotiation: HubNegotiateResult =
        serde_json::from_value(negotiation.result.unwrap()).unwrap();
    assert!(negotiation.accepted);
    socket
}

// Negotiated client with SMALL_WINDOW receive buffer
async fn small_window_client(task: &HubServerTask) -> RawSocket {
    small_window_client_at(task.local_addr(), task.test_run_dir().unwrap()).await
}

async fn small_window_client_at(addr: std::net::SocketAddr, run_dir: &Path) -> RawSocket {
    let tcp = tokio::net::TcpSocket::new_v4().unwrap();
    tcp.set_recv_buffer_size(SMALL_WINDOW).unwrap();
    let stream = tcp.connect(addr).await.unwrap();
    let mut socket = dial_test_hub_over(stream, &format!("wss://{addr}"), run_dir)
        .await
        .unwrap();
    let negotiation = call(
        &mut socket,
        "hub.negotiate",
        serde_json::to_value(HubNegotiateParams {
            client_api_version: RPC_API_VERSION.to_owned(),
        })
        .unwrap(),
    )
    .await;
    let negotiation: HubNegotiateResult =
        serde_json::from_value(negotiation.result.unwrap()).unwrap();
    assert!(negotiation.accepted);
    socket
}

type RawRead = futures_util::stream::SplitStream<RawSocket>;
type RawWrite = futures_util::stream::SplitSink<RawSocket, Message>;

// Next reply (skips notifications, pings and pongs)
async fn reply_on<S>(read: &mut S) -> RpcResponse
where
    S: futures_util::Stream<Item = Result<Message, WsError>> + Unpin,
{
    loop {
        let frame: serde_json::Value = serde_json::from_str(&next_text(read).await).unwrap();
        if frame.get("id").is_some() {
            return serde_json::from_value(frame).unwrap();
        }
    }
}

// Subscribe small-window client pinging each interval (never silent)
//   return: read, sender (drop to get write half back), first seq
async fn pinging_subscriber(
    task: &HubServerTask,
    every: Duration,
) -> (
    RawRead,
    tokio::sync::mpsc::UnboundedSender<Message>,
    tokio::task::JoinHandle<RawWrite>,
    u64,
) {
    let (mut write, mut read) = small_window_client(task).await.split();
    let (request_tx, mut request_rx) = tokio::sync::mpsc::unbounded_channel::<Message>();
    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                request = request_rx.recv() => match request {
                    Some(request) => write
                        .send(request)
                        .await
                        .unwrap_or_else(|error| panic!("subscriber: send failed: {error}")),
                    None => return write,
                },
                () = tokio::time::sleep(every) => {
                    write
                        .send(Message::Ping(Vec::new().into()))
                        .await
                        .unwrap_or_else(|error| panic!("subscriber: ping failed: {error}"));
                }
            }
        }
    });
    request_tx
        .send(Message::Text(
            r#"{"jsonrpc":"2.0","id":1,"method":"session.subscribe"}"#.into(),
        ))
        .unwrap();
    let subscribed = reply_on(&mut read).await;
    let first = subscribed.result.unwrap()["event_seq"].as_u64().unwrap();
    (read, request_tx, writer, first)
}

async fn liveness_hub(scenario: &str, liveness: Liveness, log: &Path) -> HubServerTask {
    scripted_hub(scenario, &[], log)
        .liveness(liveness)
        .spawn()
        .await
        .unwrap()
}

// Liveness hub with SEND_WINDOW send buffer to each client
// Stalled client fills socket in dozens of events (Linux default: 3900)
async fn small_buffer_hub(scenario: &str, liveness: Liveness, log: &Path) -> HubServerTask {
    scripted_hub(scenario, &[], log)
        .liveness(liveness)
        .send_buffer(SEND_WINDOW)
        .spawn()
        .await
        .unwrap()
}

// Supervisor-attached session starts at generation 1 in reply and status
#[tokio::test]
async fn a_supervised_session_reports_target_epoch_one_at_attach() {
    let task = hub_server(supervisor_config("success", 4), shipped_catalog()).await;
    let mut owner = negotiated(&task).await;
    let (session, status) = attached_session(&mut owner).await;
    assert_eq!(status["target_epoch"], 1, "{status}");
    let current = rpc(
        &mut owner,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await
    .result
    .unwrap();
    assert_eq!(current["target_epoch"], 1, "{current}");
}

// Controller attach (session id and status)
async fn attached_session(owner: &mut Socket) -> (serde_json::Value, serde_json::Value) {
    let attached = call(
        owner,
        "session.attach",
        serde_json::json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": true}),
    )
    .await;
    let status = attached.result.expect("attach")["status"].clone();
    (status["session_id"].clone(), status)
}

async fn observers(owner: &mut Socket) -> u64 {
    let listed = call(owner, "session.list", serde_json::Value::Null).await;
    listed.result.unwrap()["sessions"][0]["observers"]
        .as_u64()
        .unwrap()
}

// One controller run or halt, so session records events
async fn toggle(owner: &mut Socket, session: &serde_json::Value, halt: bool) {
    let method = if halt { "debug.halt" } else { "debug.run" };
    let done = call(owner, method, serde_json::json!({"session_id": session})).await;
    assert!(done.result.is_some(), "{method}: {done:?}");
}

// As toggle, for subscribed controller
//   return: notification bytes before reply, last event_seq
async fn toggle_counted(
    owner: &mut Socket,
    session: &serde_json::Value,
    halt: bool,
    last: &mut u64,
) -> usize {
    let method = if halt { "debug.halt" } else { "debug.run" };
    let request = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method,
        "params": {"session_id": session}});
    owner
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    let mut bytes = 0;
    loop {
        let text = next_text(owner).await;
        let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
        if frame.get("id").is_some() {
            assert!(frame.get("result").is_some(), "{method}: {frame}");
            return bytes;
        }
        bytes += text.len();
        *last = frame["params"]["event_seq"].as_u64().unwrap_or(*last);
    }
}

// Keep pinged client alive for period with cheap requests
async fn busy_for(owner: &mut Socket, period: Duration) {
    let started = Instant::now();
    while started.elapsed() < period {
        let listed = call(owner, "session.list", serde_json::Value::Null).await;
        assert!(listed.result.is_some(), "{listed:?}");
        tokio::time::sleep(PING_EVERY).await;
    }
}

// Poll observer count until below from, return time taken
async fn observers_drop(owner: &mut Socket, from: u64, since: Instant) -> Duration {
    tokio::time::timeout(LIVENESS_BOUND, async {
        loop {
            if observers(owner).await < from {
                return since.elapsed();
            }
            tokio::time::sleep(POLL_STEP).await;
        }
    })
    .await
    .expect("the silent client was never cleaned up")
}

// Read every frame of subscribed client in background (answers pings)
//   return: event_seqs seen at until or close or end, and closed flag
fn collect_events(
    mut socket: Socket,
    until: Arc<std::sync::atomic::AtomicU64>,
) -> tokio::task::JoinHandle<(Vec<u64>, bool)> {
    tokio::spawn(async move {
        let mut seqs = Vec::new();
        loop {
            let frame = tokio::time::timeout(POLL_STEP, socket.next()).await;
            let wanted = until.load(std::sync::atomic::Ordering::SeqCst);
            match frame {
                Err(_) | Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
                Ok(Some(Ok(Message::Text(text)))) => {
                    let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
                    if let Some(seq) = frame["params"]["event_seq"].as_u64() {
                        seqs.push(seq);
                    }
                }
                Ok(_) => return (seqs, true),
            }
            if wanted > 0 && seqs.last().is_some_and(|last| *last >= wanted) {
                return (seqs, false);
            }
        }
    })
}

// Controller silent both ways (no close) closed within read bound
// Lease released, observer sees disconnect, another client takes control
#[tokio::test]
async fn a_silent_controller_is_closed_and_its_lease_released_within_the_bound() {
    let log = command_log("liveness-silent-controller");
    let task = liveness_hub("success", LIVE, &log).await;
    let mut silent = ping_negotiated(&task).await;
    let before_last_frame = Instant::now();
    let (session, status) = attached_session(&mut silent).await;
    let after_last_frame = Instant::now();
    // Controller socket neither read nor written from here
    let mut watcher = ping_negotiated(&task).await;
    let subscribed = call(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    assert!(subscribed.result.is_some(), "{subscribed:?}");
    let seized = tokio::time::timeout(
        LIVENESS_BOUND,
        next_named(&mut watcher, "session.control_changed"),
    )
    .await
    .expect("the silent controller was never released");
    assert_eq!(seized["from"], status["controller"], "{seized}");
    assert!(seized["to"].is_null(), "{seized}");
    assert!(before_last_frame.elapsed() >= LIVE.read_timeout);
    assert!(
        after_last_frame.elapsed() <= LIVE.read_timeout + LIVE.close_bound + TIMING_SLACK,
        "{:?}",
        after_last_frame.elapsed()
    );
    let mut taker = ping_negotiated(&task).await;
    let acquired = call(
        &mut taker,
        "session.acquire_control",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    drop(silent);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Silent subscriber with stuffed small socket still closed in bound
// Close frame cannot enter full socket, cleanup a close bound later
#[tokio::test]
async fn a_silent_client_with_a_full_socket_is_closed_and_its_close_send_bounded() {
    let log = command_log("liveness-full-socket");
    let task = small_buffer_hub("success", STUFFED, &log).await;
    let mut owner = ping_negotiated(&task).await;
    let (session, _) = attached_session(&mut owner).await;
    let subscribed = call(&mut owner, "session.subscribe", serde_json::Value::Null).await;
    let first = subscribed.result.unwrap()["event_seq"].as_u64().unwrap();
    let mut silent = small_window_client(&task).await;
    let before = observers(&mut owner).await;
    let silence_from = Instant::now();
    let joined = call(&mut silent, "session.subscribe", serde_json::Value::Null).await;
    assert!(joined.result.is_some(), "{joined:?}");
    assert_eq!(observers(&mut owner).await, before + 1);

    // Stuff silent client socket with events owner also gets
    let mut bytes = 0;
    let mut last = first;
    let mut halt = false;
    while bytes < STUFFED_BYTES
        && last - first < MAX_STUFFED_EVENTS
        && silence_from.elapsed() < STUFFED.read_timeout * 3 / 4
    {
        bytes += toggle_counted(&mut owner, &session, halt, &mut last).await;
        halt = !halt;
    }
    assert!(
        bytes >= STUFFED_BYTES,
        "only {bytes} event bytes ({} events) in {:?}",
        last - first,
        silence_from.elapsed()
    );

    let cleaned = observers_drop(&mut owner, before + 1, silence_from).await;
    assert!(
        cleaned + TIMING_SLACK / 4 >= STUFFED.read_timeout + STUFFED.close_bound,
        "cleanup after {cleaned:?}: the close frame went into a full socket"
    );
    assert!(
        cleaned <= STUFFED.read_timeout + STUFFED.close_bound + TIMING_SLACK,
        "cleanup after {cleaned:?}"
    );
    drop(silent);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Pinging subscriber not reading kept past overflow and read timeouts
// Reading again finds overflow notice, no close frame, still served
#[tokio::test]
async fn a_client_that_stops_reading_but_still_sends_is_kept_past_its_overflow() {
    let log = command_log("liveness-still-sending");
    let task = small_buffer_hub("success", LIVE, &log).await;
    // Pinging subscriber first (so controller never waits idle)
    let (mut read, request_tx, writer, first) = pinging_subscriber(&task, PING_EVERY).await;
    let mut owner = ping_negotiated(&task).await;
    let (session, _) = attached_session(&mut owner).await;

    let subscribed = call(&mut owner, "session.subscribe", serde_json::Value::Null).await;
    let mut last = subscribed.result.unwrap()["event_seq"].as_u64().unwrap();
    let mut halt = false;
    while last - first <= OVERFLOW_LAG + OVERFLOW_MARGIN {
        toggle_counted(&mut owner, &session, halt, &mut last).await;
        halt = !halt;
    }
    // Several more read timeouts (client still sends only pings)
    busy_for(&mut owner, LIVE.read_timeout * READ_TIMEOUTS_KEPT).await;

    let mut overflowed = false;
    while !overflowed {
        let text = tokio::time::timeout(LIVENESS_BOUND, next_text(&mut read))
            .await
            .expect("the overflow notice never came");
        let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
        overflowed = frame["method"] == "session.subscription_overflowed";
        if overflowed {
            assert!(frame["params"].get("time_ms").is_none(), "{frame}");
        }
    }
    request_tx
        .send(Message::Text(
            r#"{"jsonrpc":"2.0","id":9,"method":"hub.status"}"#.into(),
        ))
        .unwrap();
    let status = reply_on(&mut read).await;
    assert_eq!(status.result.unwrap()["api_version"], RPC_API_VERSION);
    drop(request_tx);
    drop(writer.await.unwrap().reunite(read));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Slow reader backlog (well under lag limit)
const SLOW_BACKLOG: u64 = 3000;
// Slow reader pace (pause every so many frames, drain spans timeouts)
const SLOW_BURST: usize = 100;
const SLOW_PAUSE: Duration = Duration::from_millis(150);

// Lagging pinging reader draining slowly kept while hub send progresses
// Gets every event gap-free, still served
#[tokio::test]
async fn a_slow_reader_that_still_sends_is_kept_while_its_backlog_drains() {
    let log = command_log("liveness-slow-reader");
    let task = liveness_hub("success", LIVE, &log).await;
    // Pinging subscriber first (so controller never waits idle)
    let (mut read, request_tx, writer, first) = pinging_subscriber(&task, PING_EVERY).await;
    let mut owner = ping_negotiated(&task).await;
    let (session, _) = attached_session(&mut owner).await;

    let subscribed = call(&mut owner, "session.subscribe", serde_json::Value::Null).await;
    let mut last = subscribed.result.unwrap()["event_seq"].as_u64().unwrap();
    let mut halt = false;
    while last - first < SLOW_BACKLOG {
        toggle_counted(&mut owner, &session, halt, &mut last).await;
        halt = !halt;
    }
    // Owner leaves, reader stays only live connection
    drop(owner);

    let started = Instant::now();
    let mut seqs = Vec::new();
    while seqs.last().is_none_or(|seq| *seq < last) {
        let text = tokio::time::timeout(LIVENESS_BOUND, next_text(&mut read))
            .await
            .unwrap_or_else(|_| panic!("events stopped at {:?} of {last}", seqs.last()));
        let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
        if let Some(seq) = frame["params"]["event_seq"].as_u64() {
            seqs.push(seq);
            if seqs.len().is_multiple_of(SLOW_BURST) {
                tokio::time::sleep(SLOW_PAUSE).await;
            }
        }
    }
    assert!(
        started.elapsed() > LIVE.read_timeout * 3,
        "the backlog drained in {:?}",
        started.elapsed()
    );
    assert_eq!(
        seqs[..usize::try_from(last - first).unwrap()],
        (first + 1..=last).collect::<Vec<_>>()
    );
    request_tx
        .send(Message::Text(
            r#"{"jsonrpc":"2.0","id":9,"method":"hub.status"}"#.into(),
        ))
        .unwrap();
    let status = reply_on(&mut read).await;
    assert_eq!(status.result.unwrap()["api_version"], RPC_API_VERSION);
    drop(request_tx);
    drop(writer.await.unwrap().reunite(read));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Read timeout under hub send time of FAST_BACKLOG to fast reader
// Wide enough for a round to drain beside a release build
const FAST_DRAIN: Liveness = Liveness {
    ping_interval: Duration::from_millis(50),
    read_timeout: Duration::from_millis(300),
    close_bound: Duration::from_millis(100),
};
// Under lag limit (refill keeps reader at most this far behind)
const FAST_BACKLOG: u64 = 3800;
// Round production time while reader drains, twice read timeout
// Drain outlasts timeout anywhere (fixed backlog alone 212-241 ms)
const DRAIN_PAST: Duration = FAST_DRAIN.read_timeout.saturating_mul(2);
const FAST_ROUNDS: usize = 4;
const FAST_PING_EVERY: Duration = Duration::from_millis(20);

// Run step naming who in any panic (original panic prints first)
async fn labelled<T>(who: &str, step: impl std::future::Future<Output = T>) -> T {
    use futures_util::FutureExt as _;
    match std::panic::AssertUnwindSafe(step).catch_unwind().await {
        Ok(value) => value,
        Err(payload) => {
            let message = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or("a panic without a message");
            panic!("{who}: {message}")
        }
    }
}

// Keep controller busy in background (toggle while produce, else list)
// Never times out itself, last follows its subscription
fn busy_owner(
    mut owner: Socket,
    session: serde_json::Value,
    produce: Arc<std::sync::atomic::AtomicBool>,
    last: Arc<std::sync::atomic::AtomicU64>,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> tokio::task::JoinHandle<Socket> {
    use std::sync::atomic::Ordering::SeqCst;
    tokio::spawn(async move {
        let subscribed = labelled(
            "controller",
            call(&mut owner, "session.subscribe", serde_json::Value::Null),
        )
        .await;
        let mut seen = subscribed.result.unwrap()["event_seq"].as_u64().unwrap();
        last.store(seen, SeqCst);
        let mut halt = false;
        while !stop.load(SeqCst) {
            if produce.load(SeqCst) {
                labelled(
                    "controller",
                    toggle_counted(&mut owner, &session, halt, &mut seen),
                )
                .await;
                halt = !halt;
                last.store(seen, SeqCst);
            } else {
                labelled("controller", busy_for(&mut owner, FAST_PING_EVERY)).await;
            }
        }
        owner
    })
}

// Client frames count while hub sends backlog, even instant ones
// Fast-draining pinging reader never cut, gets every event each round
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinging_reader_is_kept_while_the_hub_sends_its_backlog() {
    use futures_util::FutureExt as _;
    use std::sync::atomic::Ordering::SeqCst;
    let log = command_log("liveness-fast-drain");
    let task = liveness_hub("success", FAST_DRAIN, &log).await;
    let mut owner = ping_negotiated(&task).await;
    let (session, _) = attached_session(&mut owner).await;
    // Controller kept busy from here (short read timeout never cuts it)
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let produce = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let last = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let owner = busy_owner(owner, session, produce.clone(), last.clone(), stop.clone());
    let (mut read, request_tx, writer, first) = pinging_subscriber(&task, FAST_PING_EVERY).await;
    let mut next = first + 1;
    let mut drains = Vec::with_capacity(FAST_ROUNDS);

    for round in 0..FAST_ROUNDS {
        // Fall behind by FAST_BACKLOG events, reading nothing
        let target = next - 1 + FAST_BACKLOG;
        produce.store(true, SeqCst);
        // Bound progress, not total: only a stalled controller fails here
        let mut seen = last.load(SeqCst);
        let mut moved = Instant::now();
        while seen < target {
            assert!(
                moved.elapsed() < LIVENESS_BOUND,
                "round {round}: no new event for {LIVENESS_BOUND:?} at {seen}"
            );
            tokio::time::sleep(FAST_PING_EVERY).await;
            let now = last.load(SeqCst);
            if now > seen {
                seen = now;
                moved = Instant::now();
            }
        }
        // Read all at full speed, controller refills for DRAIN_PAST
        // Longest reader gap goes into failures (quiet client vs hub cut)
        let gap = |longest: Duration| {
            format!(
                "the client's longest quiet gap this round was {longest:?} against a {:?} \
                 read timeout (a gap at or over it means the client went quiet, not opi-hub)",
                FAST_DRAIN.read_timeout
            )
        };
        let drain_started = Instant::now();
        let mut last_frame = drain_started;
        let mut longest_gap = Duration::ZERO;
        let mut behind = None;
        while behind.is_none_or(|behind| next <= behind) {
            if behind.is_none() {
                if drain_started.elapsed() < DRAIN_PAST {
                    produce.store(
                        (last.load(SeqCst) + 1).saturating_sub(next) < FAST_BACKLOG,
                        SeqCst,
                    );
                } else {
                    produce.store(false, SeqCst);
                    behind = Some(last.load(SeqCst));
                    continue;
                }
            }
            assert!(
                drain_started.elapsed() < DRAIN_PAST + LIVENESS_BOUND,
                "round {round}: the drain did not end within {:?}; {}",
                DRAIN_PAST + LIVENESS_BOUND,
                gap(longest_gap)
            );
            let reading = std::panic::AssertUnwindSafe(next_text(&mut read)).catch_unwind();
            let read_next = tokio::time::timeout(LIVENESS_BOUND, reading).await;
            longest_gap = longest_gap.max(last_frame.elapsed());
            last_frame = Instant::now();
            let text = match read_next {
                Ok(Ok(text)) => text,
                Ok(Err(payload)) => {
                    let message = payload
                        .downcast_ref::<String>()
                        .map(String::as_str)
                        .or_else(|| payload.downcast_ref::<&str>().copied())
                        .unwrap_or("a panic without a message");
                    panic!("round {round}: subscriber: {message}; {}", gap(longest_gap))
                }
                Err(elapsed) => panic!(
                    "round {round}: events stopped before {next} ({elapsed}); {}",
                    gap(longest_gap)
                ),
            };
            let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
            if let Some(seq) = frame["params"]["event_seq"].as_u64() {
                assert_eq!(seq, next, "round {round}");
                next += 1;
            }
        }
        drains.push(drain_started.elapsed());
    }
    // First round may drain just past timeout on fast host, longest shows it
    assert!(
        drains.iter().max().unwrap() > &FAST_DRAIN.read_timeout,
        "every round's backlog drained inside the read timeout ({drains:?}); the test proves nothing"
    );
    stop.store(true, SeqCst);
    let owner = tokio::time::timeout(LIVENESS_BOUND, owner)
        .await
        .unwrap_or_else(|_| {
            panic!("teardown: the controller task did not end within {LIVENESS_BOUND:?}")
        });
    drop(owner.unwrap());
    drop(request_tx);
    let writer = tokio::time::timeout(LIVENESS_BOUND, writer)
        .await
        .unwrap_or_else(|_| {
            panic!("teardown: the subscriber's writer did not end within {LIVENESS_BOUND:?}")
        });
    drop(writer.unwrap().reunite(read));
    tokio::time::timeout(LIVENESS_BOUND, task.shutdown())
        .await
        .unwrap_or_else(|_| {
            panic!("teardown: opi-hub did not shut down within {LIVENESS_BOUND:?}")
        });
    let _ = std::fs::remove_file(log);
}

// Ping-answering subscriber sending no request stays connected
// Several read timeouts, every event, gap-free
#[tokio::test]
async fn a_pinged_subscriber_gets_every_event_through_several_read_timeouts() {
    let log = command_log("liveness-pinged-subscriber");
    let task = liveness_hub("success", LIVE, &log).await;
    let mut owner = ping_negotiated(&task).await;
    let (session, _) = attached_session(&mut owner).await;
    let mut listener = ping_negotiated(&task).await;
    let subscribed = call(&mut listener, "session.subscribe", serde_json::Value::Null).await;
    let first = subscribed.result.unwrap()["event_seq"].as_u64().unwrap();
    let until = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let collected = collect_events(listener, until.clone());
    let started = Instant::now();
    let mut halt = true;
    while started.elapsed() < LIVE.read_timeout * READ_TIMEOUTS_KEPT {
        toggle(&mut owner, &session, halt).await;
        halt = !halt;
        tokio::time::sleep(PING_EVERY).await;
    }
    let last = call(&mut owner, "session.subscribe", serde_json::Value::Null)
        .await
        .result
        .unwrap()["event_seq"]
        .as_u64()
        .unwrap();
    until.store(last, std::sync::atomic::Ordering::SeqCst);
    let (seqs, closed) = tokio::time::timeout(LIVENESS_BOUND, collected)
        .await
        .expect("the subscriber stopped receiving")
        .unwrap();
    assert!(
        !closed,
        "the subscriber was closed after {:?}",
        started.elapsed()
    );
    assert!(last > first + 2, "{first}..{last}");
    assert_eq!(seqs, (first + 1..=last).collect::<Vec<_>>());
    tokio::time::timeout(LIVENESS_BOUND, task.shutdown())
        .await
        .expect("the server did not shut down within the bound");
    let _ = std::fs::remove_file(log);
}

// Live controller with command over read timeout is not cut
// Reads, so answers pings, gets reply and keeps lease
#[tokio::test]
async fn a_live_controller_in_a_command_longer_than_the_read_timeout_gets_its_reply() {
    let log = command_log("liveness-long-command");
    let task = liveness_hub("slow-read", LIVE, &log).await;
    let mut owner = ping_negotiated(&task).await;
    let (session, status) = attached_session(&mut owner).await;
    let started = Instant::now();
    let read = call(
        &mut owner,
        "debug.read_memory",
        serde_json::json!({"session_id": session, "address": 0x2000_0000_u32, "length": 4}),
    )
    .await;
    assert!(read.result.is_some(), "{read:?}");
    assert!(
        started.elapsed() > LIVE.read_timeout,
        "the command took only {:?}",
        started.elapsed()
    );
    let listed = call(&mut owner, "session.list", serde_json::Value::Null).await;
    assert_eq!(
        listed.result.unwrap()["sessions"][0]["controller"],
        status["controller"]
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// One subscriber read timeout leaves controller and others unchanged
#[tokio::test]
async fn a_read_timeout_touches_no_other_connection() {
    let log = command_log("liveness-others-untouched");
    let task = liveness_hub("success", LIVE, &log).await;
    let mut owner = ping_negotiated(&task).await;
    let (session, status) = attached_session(&mut owner).await;
    let mut silent = ping_negotiated(&task).await;
    let mut listener = ping_negotiated(&task).await;
    let subscribed = call(&mut listener, "session.subscribe", serde_json::Value::Null).await;
    let first = subscribed.result.unwrap()["event_seq"].as_u64().unwrap();
    let until = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let collected = collect_events(listener, until.clone());
    let before = observers(&mut owner).await;
    let silence_from = Instant::now();
    let joined = call(&mut silent, "session.subscribe", serde_json::Value::Null).await;
    assert!(joined.result.is_some(), "{joined:?}");
    toggle(&mut owner, &session, true).await;
    observers_drop(&mut owner, before + 1, silence_from).await;
    assert_eq!(observers(&mut owner).await, before);
    toggle(&mut owner, &session, false).await;
    let listed = call(&mut owner, "session.list", serde_json::Value::Null).await;
    assert_eq!(
        listed.result.unwrap()["sessions"][0]["controller"],
        status["controller"]
    );
    let last = call(&mut owner, "session.subscribe", serde_json::Value::Null)
        .await
        .result
        .unwrap()["event_seq"]
        .as_u64()
        .unwrap();
    until.store(last, std::sync::atomic::Ordering::SeqCst);
    let (seqs, closed) = tokio::time::timeout(LIVENESS_BOUND, collected)
        .await
        .expect("the other subscriber stopped receiving")
        .unwrap();
    assert!(!closed);
    assert_eq!(seqs, (first + 1..=last).collect::<Vec<_>>());
    drop(silent);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Events name causing client: attacher and seizer in control_changed
// Sender in each operation phase, read without client_id too
#[tokio::test]
async fn events_name_the_client_that_caused_them() {
    let log = command_log("event-origin");
    let task = scripted_server("success", &[], &log).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let mut a = negotiated(&task).await;
    let mut b = negotiated(&task).await;
    let attached = attach(&mut a, serde_json::json!({"client_id": "a"})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["controller"]["client_id"], "a");
    let a_id = status["controller"]["connection_id"].clone();
    let session = status["session_id"].clone();
    let forced = rpc(
        &mut b,
        "session.force_control",
        serde_json::json!({"session_id": session, "client_id": "b", "approval": "interactive", "reason": "bench reset"}),
    )
    .await
    .result
    .unwrap();
    assert_eq!(forced["client_id"], "b");
    let b_id = forced["connection_id"].clone();
    assert_ne!(a_id, b_id);
    let halted = rpc(
        &mut b,
        "debug.halt",
        serde_json::json!({"session_id": session, "client_id": "b"}),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    let read = rpc(
        &mut b,
        "debug.read_register",
        serde_json::json!({"session_id": session, "name": "pc"}),
    )
    .await;
    assert!(read.result.is_some(), "{read:?}");

    let mut controls = Vec::new();
    let mut operations = Vec::new();
    tokio::time::timeout(LIVENESS_BOUND, async {
        while operations
            .iter()
            .filter(|params: &&serde_json::Value| params["phase"] == "result")
            .count()
            < 2
        {
            let notification = notification(&mut watcher).await;
            let params = notification.params.unwrap();
            match notification.method.as_str() {
                "session.control_changed" => controls.push(params),
                "session.operation" => operations.push(params),
                _ => {}
            }
        }
    })
    .await
    .expect("both operations reached the subscriber");
    let party =
        |owner: &serde_json::Value| (owner["connection_id"].clone(), owner["client_id"].clone());
    assert_eq!(controls.len(), 2, "{controls:#?}");
    assert!(controls[0]["from"].is_null());
    assert_eq!(party(&controls[0]["to"]), (a_id.clone(), "a".into()));
    assert_eq!(party(&controls[1]["from"]), (a_id, "a".into()));
    assert_eq!(party(&controls[1]["to"]), (b_id.clone(), "b".into()));
    let phases: Vec<_> = operations
        .iter()
        .map(|params| params["phase"].as_str().unwrap())
        .collect();
    assert_eq!(phases, ["issued", "result", "issued", "result"]);
    for params in &operations {
        assert_eq!(
            params["origin"],
            serde_json::json!({"connection_id": b_id, "client_id": "b", "kind": "rpc"}),
            "{params}"
        );
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Wall clock in Unix ms, as opi-hub reads it
fn unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

// Each event_seq notification carries hub wall clock at store
// Subscribe reply its make time, all within test clock reads
#[tokio::test]
async fn every_event_and_the_subscribe_reply_carry_the_hubs_time() {
    let log = command_log("event-time");
    let task = scripted_server("success", &[], &log).await;
    let before = unix_ms();
    let mut watcher = negotiated(&task).await;
    let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let generated = subscribed.result.unwrap()["generated_at_ms"]
        .as_u64()
        .unwrap();
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let params = serde_json::json!({"session_id": session});
    for method in [
        "debug.halt",
        "session.release_control",
        "session.acquire_control",
        "session.detach",
    ] {
        let done = rpc(&mut owner, method, params.clone()).await;
        assert!(done.result.is_some(), "{method}: {done:?}");
    }
    let seen = notifications_until(&mut watcher, "the closing event", |frame| {
        state_change_of(frame, &session) && frame["params"]["status"]["run_state"] == "detached"
    })
    .await;
    let after = unix_ms();
    assert!(
        (before..=after).contains(&generated),
        "{generated} not in [{before}, {after}]"
    );
    for frame in &seen {
        let params = &frame["params"];
        assert!(params.get("event_seq").is_some(), "{frame}");
        let time = params["time_ms"]
            .as_u64()
            .unwrap_or_else(|| panic!("no time_ms: {frame}"));
        assert!(
            (before..=after).contains(&time),
            "{time} not in [{before}, {after}]: {frame}"
        );
    }
    for method in [
        "session.control_changed",
        "session.operation",
        "session.state_changed",
    ] {
        assert!(
            seen.iter().any(|frame| frame["method"] == method),
            "no {method}: {seen:#?}"
        );
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// session.operation params among seen, in order
fn operations_in(seen: &[serde_json::Value]) -> Vec<serde_json::Value> {
    seen.iter()
        .filter(|frame| frame["method"] == "session.operation")
        .map(|frame| frame["params"].clone())
        .collect()
}

// session.operation result of kind
fn result_of(frame: &serde_json::Value, kind: &str) -> bool {
    frame["method"] == "session.operation"
        && frame["params"]["phase"] == "result"
        && frame["params"]["operation"]["kind"] == kind
}

// Keyless halt refused -32011, one refused event naming holder, no id
// Holder next id follows its last, Free session halt runs one-shot
#[tokio::test]
async fn a_halt_without_the_key_is_one_refused_event_naming_the_holder() {
    let log = command_log("refusal-events");
    let task = scripted_server("success", &[], &log).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let mut a = negotiated(&task).await;
    let mut b = negotiated(&task).await;
    rpc(&mut b, "session.subscribe", serde_json::Value::Null).await;
    let attached = attach(&mut a, serde_json::json!({"client_id": "a"})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let halt = |label: &str| serde_json::json!({"session_id": session, "client_id": label});
    let first = rpc(&mut a, "debug.halt", halt("a")).await;
    assert!(first.result.is_some(), "{first:?}");
    let refused = rpc(&mut b, "debug.halt", halt("b")).await;
    let error = refused.error.unwrap();
    assert_eq!(error.code, -32011, "{error:?}");
    let held = error.data.unwrap();
    assert_eq!(held["holder"]["client_id"], "a", "{held}");
    let second = rpc(&mut a, "debug.halt", halt("a")).await;
    assert!(second.result.is_some(), "{second:?}");

    let results = std::cell::Cell::new(0);
    let seen = notifications_until(&mut watcher, "the second halt's result", |frame| {
        results.set(results.get() + usize::from(result_of(frame, "debug.halt")));
        results.get() == 2
    })
    .await;
    let operations = operations_in(&seen);
    let phases: Vec<_> = operations
        .iter()
        .map(|params| params["phase"].as_str().unwrap())
        .collect();
    assert_eq!(
        phases,
        ["issued", "result", "refused", "issued", "result"],
        "{operations:#?}"
    );
    let event = &operations[2];
    assert!(event["operation"]["operation_id"].is_null(), "{event}");
    assert_eq!(event["operation"]["kind"], "debug.halt", "{event}");
    assert_eq!(event["origin"]["client_id"], "b", "{event}");
    assert_eq!(event["origin"]["kind"], "rpc", "{event}");
    assert_eq!(event["error"]["code"], "no_controller", "{event}");
    assert_eq!(event["error"]["holder"]["client_id"], "a", "{event}");
    assert_eq!(event["error"], held, "{event}");
    assert_event_code(event, error.code.into());
    let id = |params: &serde_json::Value| params["operation"]["operation_id"].as_u64().unwrap();
    assert_eq!(
        id(&operations[3]),
        id(&operations[0]) + 1,
        "{operations:#?}"
    );
    for params in [
        &operations[0],
        &operations[1],
        &operations[3],
        &operations[4],
    ] {
        assert_eq!(params["origin"]["client_id"], "a", "{params}");
    }

    // Free (nobody holds key, so b halt runs, no refused event)
    let released = rpc(&mut a, "session.release_control", halt("a")).await;
    assert!(released.result.is_some(), "{released:?}");
    let free = rpc(&mut b, "debug.halt", halt("b")).await;
    assert!(free.result.is_some(), "{free:?}");
    let seen = notifications_until(&mut watcher, "the Free halt's result", |frame| {
        result_of(frame, "debug.halt")
    })
    .await;
    let operations = operations_in(&seen);
    let phases: Vec<_> = operations
        .iter()
        .map(|params| params["phase"].as_str().unwrap())
        .collect();
    assert_eq!(phases, ["issued", "result"], "{operations:#?}");
    for params in &operations {
        assert_eq!(params["origin"]["client_id"], "b", "{params}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// session_id and client_id with extra members
fn as_client(
    session: &serde_json::Value,
    label: &str,
    extra: serde_json::Value,
) -> serde_json::Value {
    let mut params = serde_json::json!({"session_id": session, "client_id": label});
    let serde_json::Value::Object(extra) = extra else {
        panic!("extra members must be an object: {extra}");
    };
    params.as_object_mut().unwrap().extend(extra);
    params
}

fn one_word_write() -> serde_json::Value {
    serde_json::json!({"address": 0x2000_0000_u32, "data": "AAAAAA=="})
}

// Session attached by cli, then control given back (Free)
async fn free_session(owner: &mut Socket, target: Option<&str>) -> serde_json::Value {
    let extra = match target {
        Some(target) => serde_json::json!({"client_id": "cli", "target": target}),
        None => serde_json::json!({"client_id": "cli"}),
    };
    let attached = attach(owner, extra).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let released = rpc(
        owner,
        "session.release_control",
        as_client(&session, "cli", serde_json::json!({})),
    )
    .await;
    assert!(released.result.is_some(), "{released:?}");
    session
}

fn control_changes(seen: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    seen.iter()
        .filter(|frame| frame["method"] == "session.control_changed")
        .collect()
}

// Free session: newcomer halt and write run one-shot, no control change
// Other write meanwhile refused as one event, third client then takes
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_in_a_free_session_runs_on_a_one_shot_key_and_moves_no_control() {
    let log = command_log("one-shot-key");
    let task = scripted_server("slow-write", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut writer = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let mut late = negotiated(&task).await;
    let mut third = negotiated(&task).await;
    let session = free_session(&mut owner, None).await;
    let mut watcher = subscribed_watcher(&task).await;
    let halted = rpc(
        &mut writer,
        "debug.halt",
        as_client(&session, "writer", serde_json::json!({"timeout_ms": 100})),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    assert!(status_of(&mut writer, &session).await["controller"].is_null());
    send(
        &mut writer,
        "debug.write_memory",
        as_client(&session, "writer", one_word_write()),
    )
    .await;
    wait_for_commands(&log, "write_memory", 1).await;
    let snapshot = rpc(&mut late, "session.subscribe", serde_json::Value::Null).await;
    let snapshot = snapshot.result.unwrap();
    assert!(
        snapshot["sessions"][0]["status"]["controller"].is_null(),
        "{snapshot}"
    );
    let refused = rpc(
        &mut other,
        "debug.write_memory",
        as_client(&session, "other", one_word_write()),
    )
    .await;
    let error = refused.error.unwrap();
    assert_eq!(error.code, -32011, "{error:?}");
    let held = error.data.unwrap();
    assert_eq!(held["hold"], "one_shot", "{held}");
    assert_eq!(held["holder"]["client_id"], "writer", "{held}");
    let written = reply(&mut writer).await;
    assert!(written.result.is_some(), "{written:?}");
    assert!(status_of(&mut writer, &session).await["controller"].is_null());

    let seen = notifications_until(&mut watcher, "the write's result", |frame| {
        result_of(frame, "debug.write_memory")
    })
    .await;
    assert!(control_changes(&seen).is_empty(), "{seen:#?}");
    let operations = operations_in(&seen);
    let steps: Vec<_> = operations
        .iter()
        .map(|params| {
            (
                params["phase"].as_str().unwrap(),
                params["operation"]["kind"].as_str().unwrap(),
                params["origin"]["client_id"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        steps,
        [
            ("issued", "debug.halt", "writer"),
            ("result", "debug.halt", "writer"),
            ("issued", "debug.write_memory", "writer"),
            ("refused", "debug.write_memory", "other"),
            ("result", "debug.write_memory", "writer"),
        ],
        "{operations:#?}"
    );
    assert_eq!(operations[3]["error"], held, "{operations:#?}");
    let acquired = rpc(
        &mut third,
        "session.acquire_control",
        as_client(&session, "third", serde_json::json!({})),
    )
    .await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Leaving during one-shot flash before safe point cancels, no rebuild
// Session stays Free, another client takes control at once
#[tokio::test]
async fn leaving_during_a_one_shot_flash_cancels_it_and_leaves_the_session_free() {
    let log = command_log("one-shot-flash-leave");
    let release = command_log("one-shot-flash-leave-release");
    let task = progress_server(
        "hold-before-safe-point",
        &["--release", release.to_str().unwrap()],
        &log,
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = free_session(&mut owner, Some("stm32f030c8")).await;
    let named = serde_json::json!({"session_id": session});
    let mut writer = negotiated(&task).await;
    let mut taker = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let epoch = settled_epoch(&mut watcher, &named).await;
    subscribed_from(&mut watcher).await;
    send(
        &mut writer,
        "flash.program",
        as_client(
            &session,
            "writer",
            serde_json::json!({"format": "raw", "image": "AA==", "base_address": 0x0800_0000_u32}),
        ),
    )
    .await;
    let issued = notification(&mut watcher).await.params.unwrap();
    assert_eq!(issued["phase"], "issued", "{issued}");
    assert_eq!(issued["origin"]["client_id"], "writer", "{issued}");
    // Leave without close frame while flash held
    drop(writer);
    let operation_id = &issued["operation"]["operation_id"];
    let seen = up_to_operation_end(&mut watcher, operation_id, CANCELLATION_BOUND).await;
    let ended = seen.last().unwrap().params.clone().unwrap();
    assert_eq!(ended["phase"], "cancelled", "{seen:?}");
    assert!(
        seen.iter()
            .all(|frame| frame.method != "session.control_changed"
                && frame.method != "session.target_recovered"),
        "{seen:?}"
    );
    assert_eq!(settled_epoch(&mut watcher, &named).await, epoch);
    assert!(status_of(&mut watcher, &session).await["controller"].is_null());
    let acquired = rpc(
        &mut taker,
        "session.acquire_control",
        as_client(&session, "taker", serde_json::json!({})),
    )
    .await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
}

// Client leaving during one-shot write (slow-write) changes nothing
// Write ends with result, no control change, session Free after
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leaving_during_a_one_shot_write_lets_it_finish_and_leaves_the_session_free() {
    let log = command_log("one-shot-write-leave");
    let task = scripted_server("slow-write", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let session = free_session(&mut owner, None).await;
    let mut writer = negotiated(&task).await;
    let mut taker = negotiated(&task).await;
    let mut watcher = subscribed_watcher(&task).await;
    send(
        &mut writer,
        "debug.write_memory",
        as_client(&session, "writer", one_word_write()),
    )
    .await;
    wait_for_commands(&log, "write_memory", 1).await;
    drop(writer);
    let seen = notifications_until(&mut watcher, "the write's end", |frame| {
        frame["method"] == "session.operation"
            && frame["params"]["operation"]["kind"] == "debug.write_memory"
            && frame["params"]["phase"] != "issued"
    })
    .await;
    let ended = &seen.last().unwrap()["params"];
    assert_eq!(ended["phase"], "result", "{seen:#?}");
    assert_eq!(ended["origin"]["client_id"], "writer", "{ended}");
    assert!(control_changes(&seen).is_empty(), "{seen:#?}");
    assert!(status_of(&mut watcher, &session).await["controller"].is_null());
    let acquired = rpc(
        &mut taker,
        "session.acquire_control",
        as_client(&session, "taker", serde_json::json!({})),
    )
    .await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Force during other client one-shot write lets it finish
// One control_changed from no one, with force reason, taker holds
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_force_during_a_one_shot_write_lets_it_finish_and_seizes_from_no_one() {
    let log = command_log("one-shot-force");
    let task = scripted_server("slow-write", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let session = free_session(&mut owner, None).await;
    let mut writer = negotiated(&task).await;
    let mut taker = negotiated(&task).await;
    let mut watcher = subscribed_watcher(&task).await;
    send(
        &mut writer,
        "debug.write_memory",
        as_client(&session, "writer", one_word_write()),
    )
    .await;
    wait_for_commands(&log, "write_memory", 1).await;
    let forced = rpc(
        &mut taker,
        "session.force_control",
        interactive(&as_client(&session, "taker", serde_json::json!({}))),
    )
    .await;
    assert!(forced.result.is_some(), "{forced:?}");
    let written = reply(&mut writer).await;
    assert!(written.result.is_some(), "{written:?}");
    let seen = notifications_until(&mut watcher, "the write's result", |frame| {
        result_of(frame, "debug.write_memory")
    })
    .await;
    let changes = control_changes(&seen);
    assert_eq!(changes.len(), 1, "{seen:#?}");
    let seized = &changes[0]["params"];
    assert!(seized["from"].is_null(), "{seized}");
    assert_eq!(seized["to"]["client_id"], "taker", "{seized}");
    assert_eq!(seized["reason"], "bench reset", "{seized}");
    let controller = status_of(&mut watcher, &session).await["controller"].clone();
    assert_eq!(controller["client_id"], "taker", "{controller}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Never-holding client detach closes Free session, so does acquirer
// Detach without key of held session refused
#[tokio::test]
async fn a_client_that_never_held_the_key_detaches_a_free_session() {
    let log = command_log("one-shot-detach");
    let task = scripted_server("success", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut newcomer = negotiated(&task).await;
    let session = free_session(&mut owner, None).await;
    let detached = rpc(
        &mut newcomer,
        "session.detach",
        as_client(&session, "newcomer", serde_json::json!({})),
    )
    .await;
    assert_eq!(detached.result.unwrap()["ok"], true);
    let sessions = rpc(&mut newcomer, "session.list", serde_json::Value::Null).await;
    assert_eq!(sessions.result.unwrap()["sessions"], serde_json::json!([]));

    let session = free_session(&mut owner, None).await;
    let acquired = rpc(
        &mut newcomer,
        "session.acquire_control",
        as_client(&session, "newcomer", serde_json::json!({})),
    )
    .await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    let refused = rpc(
        &mut owner,
        "session.detach",
        as_client(&session, "cli", serde_json::json!({})),
    )
    .await;
    assert_eq!(refused.error.unwrap().code, -32011);
    let detached = rpc(
        &mut newcomer,
        "session.detach",
        as_client(&session, "newcomer", serde_json::json!({})),
    )
    .await;
    assert_eq!(detached.result.unwrap()["ok"], true);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Only keyless refusal is event: held write has id, bad erase no event
// Session current operation never has null id
#[tokio::test]
async fn a_held_write_is_issued_with_an_id_and_an_erase_without_its_token_is_no_event() {
    let log = command_log("refusal-events-none");
    let task = scripted_server("success", &[], &log).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let with = |extra: serde_json::Value| {
        let mut params = serde_json::json!({"session_id": session, "client_id": "cli"});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    let written = rpc(
        &mut owner,
        "debug.write_memory",
        with(serde_json::json!({"address": 0x2000_0000_u32, "data": "AAAAAA=="})),
    )
    .await;
    assert!(written.result.is_some(), "{written:?}");
    let erase = rpc(
        &mut owner,
        "flash.erase",
        with(serde_json::json!({"region": "main"})),
    )
    .await;
    assert_eq!(erase.error.unwrap().code, -32019);
    let status = rpc(
        &mut owner,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await;
    let status = status.result.unwrap();
    assert!(status.get("current_operation").is_none(), "{status}");
    let halted = rpc(&mut owner, "debug.halt", with(serde_json::json!({}))).await;
    assert!(halted.result.is_some(), "{halted:?}");

    let seen = notifications_until(&mut watcher, "the halt's result", |frame| {
        result_of(frame, "debug.halt")
    })
    .await;
    let operations = operations_in(&seen);
    let what: Vec<_> = operations
        .iter()
        .map(|params| {
            (
                params["phase"].as_str().unwrap(),
                params["operation"]["kind"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        what,
        [
            ("issued", "debug.write_memory"),
            ("result", "debug.write_memory"),
            ("issued", "debug.halt"),
            ("result", "debug.halt"),
        ],
        "{operations:#?}"
    );
    for params in &operations {
        assert!(params["operation"]["operation_id"].is_u64(), "{params}");
    }
    for frame in &seen {
        let status = &frame["params"]["status"];
        assert!(
            !status.is_object() || status.get("current_operation").is_none(),
            "{frame}"
        );
    }
    assert_eq!(logged_commands(&log, "flash_erase"), 0);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Control party or origin as events name it (connection and label)
fn client(
    connection_id: &serde_json::Value,
    label: impl Into<serde_json::Value>,
) -> serde_json::Value {
    serde_json::json!({"connection_id": connection_id, "client_id": label.into()})
}

// Operation origin for RPC client (party and how it reaches opi-hub)
fn rpc_origin(party: &serde_json::Value) -> serde_json::Value {
    let mut origin = party.clone();
    origin["kind"] = "rpc".into();
    origin
}

// Connection and label of ControlOwner
fn party(owner: &serde_json::Value) -> serde_json::Value {
    client(&owner["connection_id"], owner["client_id"].clone())
}

// Every phase of next operation subscriber sees (issued, then end)
async fn next_operation(watcher: &mut Socket) -> Vec<serde_json::Value> {
    tokio::time::timeout(LIVENESS_BOUND, async {
        let mut phases: Vec<serde_json::Value> = Vec::new();
        loop {
            let params = next_named(watcher, "session.operation").await;
            if let Some(first) = phases.first() {
                assert_eq!(
                    params["operation"]["operation_id"], first["operation"]["operation_id"],
                    "{params}"
                );
            }
            let done = params["phase"] != "issued";
            phases.push(params);
            if done {
                return phases;
            }
        }
    })
    .await
    .expect("the operation's events never reached the subscriber")
}

// Phases of operation that must have ended in phase
fn ended(phases: Vec<serde_json::Value>, phase: &str) -> Vec<serde_json::Value> {
    assert_eq!(phases.len(), 2, "{phases:#?}");
    assert_eq!(phases[0]["phase"], "issued", "{phases:#?}");
    assert_eq!(phases[1]["phase"], phase, "{phases:#?}");
    phases
}

async fn next_control_change(watcher: &mut Socket) -> serde_json::Value {
    tokio::time::timeout(
        LIVENESS_BOUND,
        next_named(watcher, "session.control_changed"),
    )
    .await
    .expect("the control change never reached the subscriber")
}

async fn subscribed_watcher(task: &HubServerTask) -> Socket {
    let mut watcher = negotiated(task).await;
    let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    assert!(subscribed.result.is_some(), "{subscribed:?}");
    watcher
}

async fn status_of(viewer: &mut Socket, session: &serde_json::Value) -> serde_json::Value {
    let status = rpc(
        viewer,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await;
    status.result.unwrap()
}

// Release and disconnect name previous owner by connection and label
// Acquire reply and status name it same way
#[tokio::test]
async fn a_release_and_a_disconnect_name_the_owner_they_take_control_from() {
    let log = command_log("origin-release");
    let task = scripted_server("success", &[], &log).await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut viewer = negotiated(&task).await;
    let mut a = negotiated(&task).await;
    let attached = attach(&mut a, serde_json::json!({"client_id": "a"})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let a_ref = client(&status["controller"]["connection_id"], "a");
    assert_eq!(party(&status["controller"]), a_ref);
    let attached = next_control_change(&mut watcher).await;
    assert!(attached["from"].is_null());
    assert_eq!(party(&attached["to"]), a_ref);

    let released = rpc(
        &mut a,
        "session.release_control",
        serde_json::json!({"session_id": session, "client_id": "a"}),
    )
    .await;
    assert!(released.result.is_some(), "{released:?}");
    let released = next_control_change(&mut watcher).await;
    assert_eq!(party(&released["from"]), a_ref);
    assert!(released["to"].is_null());

    let acquired = rpc(
        &mut a,
        "session.acquire_control",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert_eq!(party(&acquired.result.unwrap()), a_ref);
    let acquired = next_control_change(&mut watcher).await;
    assert!(acquired["from"].is_null());
    assert_eq!(party(&acquired["to"]), a_ref);
    assert_eq!(
        party(&status_of(&mut viewer, &session).await["controller"]),
        a_ref
    );

    drop(a);
    let left = next_control_change(&mut watcher).await;
    assert_eq!(party(&left["from"]), a_ref);
    assert!(left["to"].is_null());
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Read names label its connection sent last, null before any
// Failed request still sets it, status views show current label
#[tokio::test]
async fn a_read_names_the_label_its_connection_sent_last_and_null_before_any() {
    let log = command_log("origin-read");
    let task = scripted_server("success", &[], &log).await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut viewer = negotiated(&task).await;
    let mut first = negotiated(&task).await;
    let mut unnamed = negotiated(&task).await;
    let attached = attach(&mut first, serde_json::json!({"client_id": "first"})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let released = rpc(
        &mut first,
        "session.release_control",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(released.result.is_some(), "{released:?}");
    next_control_change(&mut watcher).await;
    next_control_change(&mut watcher).await;
    // Connection takes control without ever sending client_id
    let acquired = rpc(
        &mut unnamed,
        "session.acquire_control",
        serde_json::json!({"session_id": session}),
    )
    .await;
    let acquired = acquired.result.unwrap();
    let connection = acquired["connection_id"].clone();
    assert_eq!(
        party(&acquired),
        client(&connection, serde_json::Value::Null)
    );
    let seized = next_control_change(&mut watcher).await;
    assert!(seized["from"].is_null());
    assert_eq!(
        party(&seized["to"]),
        client(&connection, serde_json::Value::Null)
    );

    let pc = serde_json::json!({"session_id": session, "name": "pc"});
    let read = rpc(&mut unnamed, "debug.read_register", pc.clone()).await;
    assert!(read.result.is_some(), "{read:?}");
    let phases = ended(next_operation(&mut watcher).await, "result");
    assert_eq!(phases.len(), 2, "{phases:#?}");
    for phase in &phases {
        assert_eq!(
            phase["origin"],
            rpc_origin(&client(&connection, serde_json::Value::Null)),
            "{phase}"
        );
    }

    let refused = rpc(
        &mut unnamed,
        "debug.halt",
        serde_json::json!({"session_id": "no-such-session", "client_id": "late"}),
    )
    .await;
    assert!(refused.error.is_some(), "{refused:?}");
    let read = rpc(&mut unnamed, "debug.read_register", pc).await;
    assert!(read.result.is_some(), "{read:?}");
    for phase in &ended(next_operation(&mut watcher).await, "result") {
        assert_eq!(
            phase["origin"],
            rpc_origin(&client(&connection, "late")),
            "{phase}"
        );
    }
    assert_eq!(
        party(&status_of(&mut viewer, &session).await["controller"]),
        client(&connection, "late")
    );
    let snapshot = rpc(&mut viewer, "session.subscribe", serde_json::Value::Null).await;
    let snapshot = snapshot.result.unwrap();
    assert_eq!(
        party(&snapshot["sessions"][0]["status"]["controller"]),
        client(&connection, "late"),
        "{snapshot}"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Every phase of command cancelled by target loss names sender
#[tokio::test]
async fn a_command_cancelled_by_a_target_loss_names_its_sender() {
    // Scenario slow-recovery fails each read_memory as target loss
    let log = command_log("origin-cancelled");
    let task = resolve_server("slow-recovery", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut a = negotiated(&task).await;
    let attached = attach(&mut a, serde_json::json!({"client_id": "a"})).await;
    let status = attached.result.unwrap()["status"].clone();
    let a_ref = client(&status["controller"]["connection_id"], "a");
    next_control_change(&mut watcher).await;
    let read = read_memory(&mut a, &status["session_id"]).await;
    assert!(read.error.is_some(), "{read:?}");
    for phase in &ended(next_operation(&mut watcher).await, "cancelled") {
        assert_eq!(phase["origin"], rpc_origin(&a_ref), "{phase}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Operation keeps naming sender after mid-operation disconnect
#[tokio::test]
async fn an_operation_still_names_its_sender_after_the_sender_leaves() {
    let log = command_log("origin-left");
    let task = resolve_server("slow-read", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut a = negotiated(&task).await;
    let attached = attach(&mut a, serde_json::json!({"client_id": "a"})).await;
    let status = attached.result.unwrap()["status"].clone();
    let a_ref = client(&status["controller"]["connection_id"], "a");
    next_control_change(&mut watcher).await;
    send(
        &mut a,
        "debug.read_memory",
        serde_json::json!({
            "session_id": status["session_id"],
            "address": 0x2000_0000_u32,
            "length": 4,
        }),
    )
    .await;
    let started = Instant::now();
    while !logged(&log).iter().any(|line| line == "read_memory") {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "the read never reached the worker"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let issued = next_named(&mut watcher, "session.operation").await;
    assert_eq!(issued["phase"], "issued", "{issued}");
    assert_eq!(issued["origin"], rpc_origin(&a_ref), "{issued}");
    drop(a);
    let left = next_control_change(&mut watcher).await;
    assert_eq!(party(&left["from"]), a_ref);
    let ended = next_named(&mut watcher, "session.operation").await;
    assert_eq!(ended["operation"], issued["operation"], "{ended}");
    assert_ne!(ended["phase"], "issued", "{ended}");
    assert_eq!(ended["origin"], rpc_origin(&a_ref), "{ended}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Two connections with same client_id stay two owners by connection
// Release from one without lease frees nothing
#[tokio::test]
async fn two_connections_with_one_client_id_stay_two_owners() {
    let log = command_log("origin-same-label");
    let task = scripted_server("success", &[], &log).await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut viewer = negotiated(&task).await;
    let mut one = negotiated(&task).await;
    let mut two = negotiated(&task).await;
    let attached = attach(&mut one, serde_json::json!({"client_id": "same"})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let one_ref = client(&status["controller"]["connection_id"], "same");
    next_control_change(&mut watcher).await;
    let same = serde_json::json!({"session_id": session, "client_id": "same"});
    let pc = serde_json::json!({"session_id": session, "name": "pc"});

    let refused = rpc(&mut two, "session.release_control", same.clone()).await;
    assert!(refused.error.is_some(), "{refused:?}");
    assert_eq!(
        party(&status_of(&mut viewer, &session).await["controller"]),
        one_ref
    );
    let read = rpc(&mut one, "debug.read_register", pc.clone()).await;
    assert!(read.result.is_some(), "{read:?}");
    for phase in &ended(next_operation(&mut watcher).await, "result") {
        assert_eq!(phase["origin"], rpc_origin(&one_ref), "{phase}");
    }

    let forced = rpc(&mut two, "session.force_control", interactive(&same)).await;
    let two_ref = party(&forced.result.unwrap());
    assert_eq!(two_ref["client_id"], "same");
    assert_ne!(two_ref, one_ref);
    let seized = next_control_change(&mut watcher).await;
    assert_eq!(party(&seized["from"]), one_ref);
    assert_eq!(party(&seized["to"]), two_ref);
    let refused = rpc(&mut one, "session.release_control", same).await;
    assert!(refused.error.is_some(), "{refused:?}");
    assert_eq!(
        party(&status_of(&mut viewer, &session).await["controller"]),
        two_ref
    );
    let read = rpc(&mut two, "debug.read_register", pc).await;
    assert!(read.result.is_some(), "{read:?}");
    for phase in &ended(next_operation(&mut watcher).await, "result") {
        assert_eq!(phase["origin"], rpc_origin(&two_ref), "{phase}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// client_id far past label limit (must still be served)
const OVERSIZED_LABEL_BYTES: usize = 10_000;

// Over-long client_id cut at last char boundary within limit
// Request still served, fitting label kept whole
#[tokio::test]
async fn an_over_long_client_id_is_cut_at_a_character_boundary_and_still_served() {
    let fits = "f".repeat(MAX_CLIENT_LABEL_BYTES);
    let oversized = "z".repeat(OVERSIZED_LABEL_BYTES);
    let cases = [
        (fits.clone(), fits.clone()),
        (format!("{fits}x"), fits.clone()),
        (
            format!("a{}", "é".repeat(MAX_CLIENT_LABEL_BYTES)),
            format!("a{}", "é".repeat((MAX_CLIENT_LABEL_BYTES - 1) / 2)),
        ),
        (
            "€".repeat(MAX_CLIENT_LABEL_BYTES),
            "€".repeat(MAX_CLIENT_LABEL_BYTES / 3),
        ),
        (
            "😀".repeat(MAX_CLIENT_LABEL_BYTES),
            "😀".repeat(MAX_CLIENT_LABEL_BYTES / 4),
        ),
        (oversized.clone(), "z".repeat(MAX_CLIENT_LABEL_BYTES)),
    ];
    let log = command_log("origin-long-label");
    let task = scripted_server("success", &[], &log).await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut a = negotiated(&task).await;
    let attached = attach(&mut a, serde_json::json!({"client_id": oversized})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let connection = status["controller"]["connection_id"].clone();
    assert_eq!(
        party(&status["controller"]),
        client(&connection, "z".repeat(MAX_CLIENT_LABEL_BYTES))
    );
    next_control_change(&mut watcher).await;
    for (sent, kept) in cases {
        assert!(kept.len() <= MAX_CLIENT_LABEL_BYTES && sent.starts_with(&kept));
        let halted = rpc(
            &mut a,
            "debug.halt",
            serde_json::json!({"session_id": session, "client_id": sent}),
        )
        .await;
        assert!(halted.result.is_some(), "{halted:?}");
        for phase in &ended(next_operation(&mut watcher).await, "result") {
            assert_eq!(
                phase["origin"],
                rpc_origin(&client(&connection, kept.as_str())),
                "{phase}"
            );
        }
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Reset-halt into locked core halts it with reason reset
#[tokio::test]
async fn a_reset_halt_takes_a_locked_core_to_its_frozen_halt_reason() {
    for (method, reason) in [("debug.reset_halt", "reset")] {
        let log = command_log("lockup-leave");
        let task = scripted_server("success", &["--lock-up"], &log).await;
        let mut owner = negotiated(&task).await;
        let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
        let status = attached.result.unwrap()["status"].clone();
        assert_eq!(status["run_state"], "locked_up", "{method}");
        let named = serde_json::json!({"session_id": status["session_id"]});
        let left = rpc(&mut owner, method, named.clone()).await;
        assert!(left.result.is_some(), "{method}: {left:?}");
        let asked = rpc(&mut owner, "session.status", named)
            .await
            .result
            .unwrap();
        assert_eq!(asked["run_state"], "halted", "{method}");
        assert_eq!(asked["stop_reason"], reason, "{method}");
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// Step of a running or locked core refused core_not_halted
// (state known, core left as it was), after a halt it steps
#[tokio::test]
async fn a_step_of_a_core_that_is_not_halted_is_refused_and_leaves_it_as_it_was() {
    for (args, state) in [(&[][..], "running"), (&["--lock-up"][..], "locked_up")] {
        let log = command_log("step-not-halted");
        let task = scripted_server("success", args, &log).await;
        let mut owner = negotiated(&task).await;
        let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
        let status = attached.result.unwrap()["status"].clone();
        assert_eq!(status["run_state"], state);
        let named = serde_json::json!({"session_id": status["session_id"]});
        let refused = rpc(&mut owner, "debug.step", named.clone()).await;
        let error = refused.error.expect("a step of a core not halted");
        assert_eq!(error.code, -32012, "{state}: {error:?}");
        let data = error.data.unwrap();
        assert_eq!(data["code"], "core_not_halted", "{state}");
        assert_eq!(data["action"], "fix_request", "{state}");
        assert_eq!(data["target_state_uncertain"], false, "{state}");
        assert_eq!(run_state(&mut owner).await, state);
        let asked = rpc(&mut owner, "session.status", named.clone())
            .await
            .result
            .unwrap();
        assert_eq!(asked["run_state"], state);
        if state == "running" {
            let halted = rpc(&mut owner, "debug.halt", named.clone()).await;
            assert!(halted.result.is_some(), "{halted:?}");
            let stepped = rpc(&mut owner, "debug.step", named.clone()).await;
            assert!(stepped.result.is_some(), "{stepped:?}");
            let asked = rpc(&mut owner, "session.status", named)
                .await
                .result
                .unwrap();
            assert_eq!(asked["run_state"], "halted");
            assert_eq!(asked["stop_reason"], "step");
        }
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// Run or reset into locked core reported running, then poll reports
// relock once within poll interval plus slack, then nothing new
#[tokio::test]
async fn a_run_or_a_reset_into_a_locked_core_is_reported_locked_up_again() {
    let log = command_log("lockup-relock");
    let task = polled_server("success", &["--lock-up"], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["run_state"], "locked_up");
    let named = serde_json::json!({"session_id": status["session_id"]});
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    next_status(&log, logged_commands(&log, "status")).await;
    quiet(&mut watcher).await;
    for method in ["debug.run", "debug.reset"] {
        let resumed = rpc(&mut owner, method, named.clone()).await;
        assert!(resumed.result.is_some(), "{method}: {resumed:?}");
        let started = Instant::now();
        let (_, running) = up_to_state_change(&mut watcher).await;
        assert_eq!(running["status"]["run_state"], "running", "{method}");
        let (_, locked) =
            tokio::time::timeout(CANCELLATION_BOUND, up_to_state_change(&mut watcher))
                .await
                .unwrap_or_else(|_| panic!("{method}: no relock was reported"));
        let elapsed = started.elapsed();
        assert!(
            elapsed <= STATUS_POLL_INTERVAL + POLL_REPORT_SLACK,
            "{method}: reported after {elapsed:?}"
        );
        assert_eq!(locked["status"]["run_state"], "locked_up", "{method}");
        assert_eq!(
            locked["status"]["stop_reason"],
            serde_json::Value::Null,
            "{method}"
        );
        next_status(&log, logged_commands(&log, "status")).await;
        quiet(&mut watcher).await;
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Without lockup running core stays running, polls report nothing
#[tokio::test]
async fn a_running_core_with_no_lockup_stays_running_under_the_poll() {
    let log = command_log("no-lockup");
    let task = polled_server("success", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["run_state"], "running");
    let named = serde_json::json!({"session_id": status["session_id"]});
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let asked = logged_commands(&log, "status");
    for polled in 1..=3 {
        next_status(&log, asked + polled).await;
    }
    quiet(&mut watcher).await;
    let asked = rpc(&mut owner, "session.status", named)
        .await
        .result
        .unwrap();
    assert_eq!(asked["run_state"], "running");
    assert_eq!(asked["stop_reason"], serde_json::Value::Null);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Watchpoint and flash methods left out of controller_only
fn more_controller_only(session: &serde_json::Value) -> Vec<(&'static str, serde_json::Value)> {
    let named = |extra: serde_json::Value| {
        let mut params = serde_json::json!({"session_id": session, "client_id": "watcher"});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    vec![
        (
            "debug.set_watchpoint",
            named(serde_json::json!({"address": 0x2000_0000_u32, "access": "write"})),
        ),
        (
            "debug.clear_watchpoint",
            named(serde_json::json!({"address": 0x2000_0000_u32})),
        ),
        (
            "flash.erase",
            named(serde_json::json!({"region": "main",
                                     "erase_token": {"target": "STM32F072RB", "region": "main"}})),
        ),
        (
            "flash.program",
            named(serde_json::json!({"format": "raw", "image": "AA==",
                                     "base_address": 0x0800_0000_u32})),
        ),
    ]
}

// Session methods but three reads refused -32011 to observer and
// seize-demoted owner, none reaches worker
#[tokio::test]
async fn an_observer_and_a_demoted_owner_are_refused_every_write_before_the_worker() {
    let log = command_log("observer-writes");
    let task = scripted_server("success", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut observer = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let sent_before = logged(&log).len();
    let refused_all = |socket: &'static str, errors: Vec<(&'static str, Option<RpcError>)>| {
        for (method, error) in errors {
            assert_eq!(
                error.map(|error| error.code),
                Some(-32011),
                "{socket} {method}"
            );
        }
    };
    let mut codes = Vec::new();
    for (method, params) in controller_only(&session)
        .into_iter()
        .chain(more_controller_only(&session))
    {
        let refused = rpc(&mut observer, method, params).await;
        codes.push((method, refused.error));
    }
    refused_all("observer", codes);
    let seized = rpc(
        &mut observer,
        "session.force_control",
        serde_json::json!({"session_id": session, "client_id": "watcher", "approval": "interactive", "reason": "bench reset"}),
    )
    .await;
    assert!(seized.result.is_some(), "{seized:?}");
    let mut codes = Vec::new();
    for (method, params) in controller_only(&session)
        .into_iter()
        .chain(more_controller_only(&session))
    {
        let refused = rpc(&mut owner, method, params).await;
        codes.push((method, refused.error));
    }
    refused_all("demoted owner", codes);
    let sent = logged(&log);
    assert!(
        sent[sent_before..].iter().all(|tag| tag == "status"),
        "{:?}",
        &sent[sent_before..]
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Controller command waits behind one observer read, second refused
// -32012 fast, hub time read from timing line of a child run
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_controller_meets_one_observer_read_and_new_ones_are_refused() {
    const FAIL_FAST: Duration = Duration::from_millis(300);
    if std::env::var_os(TIMING_CHILD).is_some() {
        return held_read_child().await;
    }
    let stderr = timing_child_stderr(OBSERVER_TEST, "1");
    let refusals: Vec<&str> = stderr
        .lines()
        .filter_map(|line| line.find("TIMING hub-rpc ").map(|at| &line[at..]))
        .filter(|line| timing_fields(line).get("outcome") == Some(&"-32012"))
        .collect();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    let total = Duration::from_micros(timing_fields(refusals[0])["total_us"].parse().unwrap());
    let round_trip = stderr
        .lines()
        .find_map(|line| line.split_once(ROUND_TRIP))
        .map_or("missing", |(_, rest)| rest);
    eprintln!("hub refusal {total:?}, client round trip {round_trip}");
    assert!(total < FAIL_FAST, "{}", refusals[0]);
}

const OBSERVER_TEST: &str = "a_waiting_controller_meets_one_observer_read_and_new_ones_are_refused";
// Child line naming refused read client round trip
const ROUND_TRIP: &str = "refused read round trip ";

// Observer test child run, first read held until release file
// Halt runs within slack after release
async fn held_read_child() {
    const WAIT_SLACK: Duration = Duration::from_millis(500);
    const WAITING_SETTLES: Duration = Duration::from_millis(150);
    let log = command_log("observer-fail-fast");
    let release = log.with_extension("release");
    let task = scripted_server(
        "slow-read",
        &["--hold-read", release.to_str().unwrap()],
        &log,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let mut observer = negotiated(&task).await;
    let mut second = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let [memory, _, _] = observer_reads(&session);
    send(&mut observer, memory.0, memory.1.clone()).await;
    let started = Instant::now();
    while logged_commands(&log, "read_memory") == 0 {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "no read reached the worker"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let halt_params = serde_json::json!({"session_id": session, "timeout_ms": 100});
    let halting = tokio::spawn(async move { rpc(&mut owner, "debug.halt", halt_params).await });
    tokio::time::sleep(WAITING_SETTLES).await;
    let asked = Instant::now();
    let refused = tokio::time::timeout(
        CANCELLATION_BOUND,
        rpc(&mut second, memory.0, memory.1.clone()),
    )
    .await
    .expect("opi-hub kept the second read waiting");
    let refused_after = asked.elapsed();
    let error = refused.error.expect("a read while a command waits");
    assert_eq!(error.code, -32012);
    // Refused while read held (no first reply, halt not at worker)
    let early = tokio::time::timeout(Duration::ZERO, reply(&mut observer)).await;
    assert!(early.is_err(), "{early:?}");
    assert_eq!(logged_commands(&log, "halt"), 0, "{:?}", logged(&log));
    eprintln!("{ROUND_TRIP}{refused_after:?}");
    std::fs::write(&release, "").unwrap();
    let released = Instant::now();
    let halted = halting.await.unwrap();
    let waited = released.elapsed();
    assert!(halted.result.is_some(), "{halted:?}");
    assert!(
        waited <= WAIT_SLACK,
        "the halt ran {waited:?} after the release"
    );
    let first = reply(&mut observer).await;
    assert!(first.result.is_some(), "{first:?}");
    let order = logged(&log);
    assert_eq!(logged_commands(&log, "read_memory"), 1, "{order:?}");
    let read = order.iter().position(|tag| tag == "read_memory").unwrap();
    let halt = order.iter().position(|tag| tag == "halt").unwrap();
    assert!(read < halt, "{order:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
}

// Data of hub-raised -32012, reasons shared with worker lack origin
fn state_refusal_data(reason: &str) -> serde_json::Value {
    let action = match reason {
        "flash_in_progress"
        | "observer_read_in_flight"
        | "operation_in_flight"
        | "probe_reserved"
        | "status_in_flight" => "retry_later",
        "no_operation_in_flight" | "stale_reservation" => "stop",
        "session_detached" => "reattach",
        _ => "fix_request",
    };
    let mut data =
        serde_json::json!({"code": reason, "action": action, "target_state_uncertain": false});
    if !matches!(reason, "rtt_channel_missing" | "probe_mismatch") {
        data["origin"] = "hub".into();
    }
    data
}

// Hub-raised -32012 with own message, data reason, target untouched
fn assert_state_refusal(response: RpcResponse, reason: &str, message: &str) {
    assert!(response.result.is_none(), "{response:?}");
    let error = response.error.unwrap();
    assert_eq!(error.code, -32012, "{error:?}");
    assert_eq!(error.message, message, "{error:?}");
    assert_eq!(error.data, Some(state_refusal_data(reason)), "{error:?}");
}

async fn wait_for_commands(log: &Path, tag: &str, count: usize) {
    let started = Instant::now();
    while logged_commands(log, tag) < count {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "{tag} {count} never reached the worker"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Observer read during controller command refused operation_in_flight
// Other in-flight reasons wait, mapped in rpc/tests.rs
#[tokio::test]
async fn a_read_while_a_command_runs_is_refused_operation_in_flight() {
    let log = command_log("refusal-busy");
    let task = scripted_server("slow-read", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut first = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let [memory, _, _] = observer_reads(&session);
    send(&mut owner, memory.0, memory.1.clone()).await;
    wait_for_commands(&log, "read_memory", 1).await;
    assert_state_refusal(
        rpc(&mut first, memory.0, memory.1.clone()).await,
        "operation_in_flight",
        "an operation is already in flight",
    );
    let read = reply(&mut owner).await;
    assert!(read.result.is_some(), "{read:?}");
    // Same read goes through once the command ends
    let again = rpc(&mut first, memory.0, memory.1.clone()).await;
    assert!(again.result.is_some(), "{again:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Busy waits behind held flash

/// Start window W of the busy-wait cases
const BUSY_WITHIN: Duration = Duration::from_secs(2);

/// Hub busy-wait cap per session, a literal so tests check the wire
const BUSY_WAITERS: usize = 16;

/// Time for sent requests to reach their wait (far under W/2)
const WAIT_SETTLE: Duration = Duration::from_millis(250);

// Flash held at gate on scripted hub, owner awaiting reply
struct HeldFlash {
    task: HubServerTask,
    owner: Socket,
    session: serde_json::Value,
    gate: PathBuf,
    pid: String,
    log: PathBuf,
}

async fn held_flash(label: &str) -> HeldFlash {
    let log = command_log(label);
    let gate = command_log(&format!("{label}-gate"));
    std::fs::create_dir_all(&gate).unwrap();
    let task = progress_server(
        "success",
        &["--flash-gate", gate.to_str().unwrap()],
        &log,
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    send(&mut owner, "flash.program", one_byte_program(&session)).await;
    let pid = gate_held(&gate, &[]).await;
    HeldFlash {
        task,
        owner,
        session,
        gate,
        pid,
        log,
    }
}

impl HeldFlash {
    fn still_held(&self) -> bool {
        !self.gate.join(format!("{}.passed", self.pid)).exists()
    }

    // Let flash finish, then take its reply
    async fn release(&mut self) {
        gate_file(&self.gate, &self.pid, "pass");
        gate_file(&self.gate, &self.pid, "done");
        let flashed = reply(&mut self.owner).await;
        assert!(flashed.result.is_some(), "{flashed:?}");
    }

    async fn end(self) {
        self.task.shutdown().await;
        let _ = std::fs::remove_file(&self.log);
        let _ = std::fs::remove_dir_all(&self.gate);
    }
}

// Send with this start deadline (top-level start_within_ms member)
async fn send_within(
    socket: &mut Socket,
    method: &str,
    params: serde_json::Value,
    within: Duration,
) {
    let mut request = request(7, method, params);
    request["start_within_ms"] = u64::try_from(within.as_millis()).unwrap().into();
    socket
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
}

// Reset with start deadline but no control refused no_controller
// while flash held, never sent
#[tokio::test]
async fn a_reset_without_control_behind_a_flash_is_refused_no_controller() {
    let mut held = held_flash("busy-no-control").await;
    let mut other = negotiated(&held.task).await;
    let params = session_params("debug.reset", &held.session, &serde_json::json!({}));
    send_within(&mut other, "debug.reset", params, BUSY_WITHIN).await;
    let refused = reply(&mut other).await;
    failure_row(&refused, -32011, "no_controller", "acquire_control", false);
    assert!(held.still_held());
    held.release().await;
    assert_eq!(
        logged_commands(&held.log, "reset"),
        0,
        "{:?}",
        logged(&held.log)
    );
    held.end().await;
}

// BUSY_WAITERS reads wait behind held flash, next is queue_full
// At release (W) W/2 reads were refused, 2W reads ran
#[tokio::test]
async fn the_read_past_the_busy_waiters_is_refused_queue_full_and_the_waiters_run() {
    let mut held = held_flash("busy-cap").await;
    let [memory, _, _] = observer_reads(&held.session);
    let sent = Instant::now();
    let mut short = Vec::new();
    let mut long = Vec::new();
    for n in 0..BUSY_WAITERS {
        let mut reader = negotiated(&held.task).await;
        let (within, waiters) = if n % 2 == 0 {
            (BUSY_WITHIN / 2, &mut short)
        } else {
            (BUSY_WITHIN * 2, &mut long)
        };
        send_within(&mut reader, memory.0, memory.1.clone(), within).await;
        waiters.push(reader);
    }
    tokio::time::sleep(WAIT_SETTLE).await;
    let mut past = negotiated(&held.task).await;
    send_within(&mut past, memory.0, memory.1.clone(), BUSY_WITHIN * 2).await;
    let refused = reply(&mut past).await;
    assert!(sent.elapsed() < BUSY_WITHIN / 2, "{:?}", sent.elapsed());
    failure_row(&refused, -32024, "queue_full", "retry_later", false);
    assert!(held.still_held());
    for reader in &mut short {
        assert_state_refusal(
            reply(reader).await,
            "operation_in_flight",
            "an operation is already in flight",
        );
    }
    assert!(held.still_held());
    tokio::time::sleep(BUSY_WITHIN.saturating_sub(sent.elapsed())).await;
    held.release().await;
    for reader in &mut long {
        let read = reply(reader).await;
        assert!(read.result.is_some(), "{read:?}");
    }
    assert_eq!(
        logged_commands(&held.log, "read_memory"),
        BUSY_WAITERS / 2,
        "{:?}",
        logged(&held.log)
    );
    held.end().await;
}

// Reads with no start deadline behind held flash, past cap,
// each refused operation_in_flight at once, none queue_full
#[tokio::test]
async fn reads_without_a_start_deadline_never_wait_behind_a_flash() {
    let mut held = held_flash("busy-no-deadline").await;
    let [memory, _, _] = observer_reads(&held.session);
    for _ in 0..=BUSY_WAITERS {
        let mut reader = negotiated(&held.task).await;
        let asked = Instant::now();
        let refused = rpc(&mut reader, memory.0, memory.1.clone()).await;
        assert!(asked.elapsed() < UNBLOCKED_BOUND, "{:?}", asked.elapsed());
        assert_state_refusal(
            refused,
            "operation_in_flight",
            "an operation is already in flight",
        );
    }
    assert!(held.still_held());
    held.release().await;
    assert_eq!(
        logged_commands(&held.log, "read_memory"),
        0,
        "{:?}",
        logged(&held.log)
    );
    held.end().await;
}

// Owner second flash sent while first held waits
// Both answer in order once worker lets go, session intact
#[tokio::test]
async fn the_owner_s_second_flash_waits_and_both_run_in_order() {
    let log = command_log("busy-same-owner");
    let release = command_log("busy-same-owner-release");
    let task = progress_server(
        "hold-before-safe-point",
        &["--release", release.to_str().unwrap()],
        &log,
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"target": "stm32f030c8"})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    send_numbered(&mut owner, 1, "flash.program", one_byte_program(&session)).await;
    send_numbered(&mut owner, 2, "flash.program", one_byte_program(&session)).await;
    let issued = notification(&mut watcher).await.params.unwrap();
    assert_eq!(issued["phase"], "issued", "{issued}");
    let early = tokio::time::timeout(QUIET_PERIOD, reply(&mut owner)).await;
    assert!(early.is_err(), "{early:?}");
    std::fs::write(&release, b"").unwrap();
    let mut operations = Vec::new();
    for id in [1, 2] {
        let flashed = tokio::time::timeout(CANCELLATION_BOUND, reply(&mut owner))
            .await
            .unwrap_or_else(|_| panic!("flash {id} never answered"));
        assert_eq!(
            serde_json::to_value(&flashed.id).unwrap(),
            id,
            "{flashed:?}"
        );
        let result = flashed
            .result
            .as_ref()
            .unwrap_or_else(|| panic!("{flashed:?}"));
        operations.push(result["operation_id"].as_u64().unwrap());
    }
    assert!(operations[0] < operations[1], "{operations:?}");
    assert_eq!(
        logged_commands(&log, "flash_program"),
        2,
        "{:?}",
        logged(&log)
    );
    let named = serde_json::json!({"session_id": session});
    let now = rpc(&mut owner, "session.status", named).await;
    assert_eq!(now.result.unwrap()["controller"], status["controller"]);
    let third = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    assert!(third.result.is_some(), "{third:?}");
    assert_eq!(
        logged_commands(&log, "flash_program"),
        3,
        "{:?}",
        logged(&log)
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
}

// While owner flash held, other connection flash and reset refused
// no_controller, its read operation_in_flight
#[tokio::test]
async fn a_second_connection_is_refused_while_the_owner_s_flash_is_held() {
    let mut held = held_flash("busy-second-connection").await;
    let mut other = negotiated(&held.task).await;
    let flash = rpc(&mut other, "flash.program", one_byte_program(&held.session)).await;
    let flash = failure_row(&flash, -32011, "no_controller", "acquire_control", false);
    assert!(!flash["holder"].is_null(), "{flash}");
    let params = session_params("debug.reset", &held.session, &serde_json::json!({}));
    let reset = rpc(&mut other, "debug.reset", params).await;
    let reset = failure_row(&reset, -32011, "no_controller", "acquire_control", false);
    assert_eq!(reset["holder"], flash["holder"], "{reset}");
    let [memory, _, _] = observer_reads(&held.session);
    assert_state_refusal(
        rpc(&mut other, memory.0, memory.1).await,
        "operation_in_flight",
        "an operation is already in flight",
    );
    assert!(held.still_held());
    held.release().await;
    assert_eq!(
        logged_commands(&held.log, "reset"),
        0,
        "{:?}",
        logged(&held.log)
    );
    assert_eq!(
        logged_commands(&held.log, "flash_program"),
        1,
        "{:?}",
        logged(&held.log)
    );
    let named = serde_json::json!({"session_id": held.session});
    let now = rpc(&mut held.owner, "session.status", named).await;
    let status = now.result.unwrap();
    assert_eq!(status["session_id"], held.session);
    assert_eq!(flash["holder"], status["controller"], "{flash}");
    let again = rpc(
        &mut held.owner,
        "flash.program",
        one_byte_program(&held.session),
    )
    .await;
    assert!(again.result.is_some(), "{again:?}");
    held.end().await;
}

// Two connections take control at once, many rounds: one wins
// Other refused no_controller naming winner
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_connections_taking_control_at_once_leave_exactly_one_owner() {
    let log = command_log("take-race");
    let task = resolve_server("success", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let named = serde_json::json!({"session_id": session});
    let released = rpc(&mut owner, "session.release_control", named.clone()).await;
    assert!(released.result.is_some(), "{released:?}");
    let mut a = negotiated(&task).await;
    let mut b = negotiated(&task).await;
    for round in 0..CONTROL_RACE_ROUNDS {
        let ((back_a, took_a), (back_b, took_b)) = rpc_at_once(
            a,
            b,
            "session.acquire_control",
            named.clone(),
            named.clone(),
        )
        .await;
        (a, b) = (back_a, back_b);
        let (won, refused, winner) = match (took_a.result.is_some(), took_b.result.is_some()) {
            (true, false) => (took_a, took_b, &mut a),
            (false, true) => (took_b, took_a, &mut b),
            _ => panic!("round {round}: {took_a:?} {took_b:?}"),
        };
        let data = failure_row(&refused, -32011, "no_controller", "acquire_control", false);
        assert_eq!(data["holder"], won.result.unwrap(), "round {round}: {data}");
        let released = rpc(winner, "session.release_control", named.clone()).await;
        assert!(released.result.is_some(), "round {round}: {released:?}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Owner second take changes nothing, emits no control change
// Release when nobody holds refused no_controller, no holder
#[tokio::test]
async fn a_second_take_by_the_owner_changes_nothing_and_a_second_release_is_refused() {
    let log = command_log("take-twice");
    let task = resolve_server("success", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let named = serde_json::json!({"session_id": session});
    let mut next_seq = subscribed_from(&mut watcher).await;
    let released = rpc(&mut owner, "session.release_control", named.clone()).await;
    assert!(released.result.is_some(), "{released:?}");
    expect(&mut watcher, "session.control_changed", &mut next_seq).await;
    let taken = rpc(&mut owner, "session.acquire_control", named.clone()).await;
    assert!(taken.result.is_some(), "{taken:?}");
    expect(&mut watcher, "session.control_changed", &mut next_seq).await;
    let again = rpc(&mut owner, "session.acquire_control", named.clone()).await;
    assert_eq!(again.result, taken.result, "{again:?}");
    quiet(&mut watcher).await;
    let released = rpc(&mut owner, "session.release_control", named.clone()).await;
    assert!(released.result.is_some(), "{released:?}");
    expect(&mut watcher, "session.control_changed", &mut next_seq).await;
    let twice = rpc(&mut owner, "session.release_control", named).await;
    let data = failure_row(&twice, -32011, "no_controller", "acquire_control", false);
    assert!(data["holder"].is_null(), "{data}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Owner and other connection detach at once: session ends once
// Other refused no_controller, or unknown_session after end
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_connections_detaching_at_once_end_the_session_once() {
    let log = command_log("detach-race");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let other = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let named = serde_json::json!({"session_id": session});
    let ((_, by_owner), (mut other, by_other)) =
        rpc_at_once(owner, other, "session.detach", named.clone(), named).await;
    let ended = by_owner
        .result
        .as_ref()
        .unwrap_or_else(|| panic!("{by_owner:?}"));
    assert_eq!(ended["ok"], true, "{ended}");
    let code = refusal_code(&by_other);
    assert!(
        code == "no_controller" || code == "unknown_session",
        "{by_other:?}"
    );
    assert_eq!(logged_commands(&log, "detach"), 1, "{:?}", logged(&log));
    let again = attach(&mut other, serde_json::json!({})).await;
    assert!(again.result.is_some(), "{again:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Attach to probe held by other session refused probe_in_session
// Session id no longer open refused unknown_session
#[tokio::test]
async fn a_held_probe_and_a_closed_session_name_their_reasons() {
    let log = command_log("refusal-session");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session =
        serde_json::json!({"session_id": attached.result.unwrap()["status"]["session_id"]});
    assert_state_refusal(
        attach(&mut other, serde_json::json!({})).await,
        "probe_in_session",
        "probe already has an authoritative session",
    );
    let detached = rpc(&mut owner, "session.detach", session.clone()).await;
    assert!(detached.result.is_some(), "{detached:?}");
    assert_state_refusal(
        rpc(&mut owner, "session.detach", session).await,
        "unknown_session",
        "unknown session",
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Attach during target.resolve of probe refused probe_reserved
#[tokio::test]
async fn an_attach_while_a_resolve_holds_the_probe_is_refused_probe_reserved() {
    let log = command_log("refusal-reserved");
    let task = resolve_server("detect-block-once", &log, STOPPED_COMMAND_TIMEOUT).await;
    let mut resolving = negotiated(&task).await;
    send(
        &mut resolving,
        "target.resolve",
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await;
    let started = Instant::now();
    while !logged(&log).iter().any(|line| line == "heartbeat") {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "detect never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut other = negotiated(&task).await;
    assert_state_refusal(
        attach(&mut other, serde_json::json!({})).await,
        "probe_reserved",
        "probe is held by a standalone operation",
    );
    assert_eq!(
        listed_hold(&mut other).await,
        serde_json::json!([null, true])
    );
    drop(resolving);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Hub stop during session-worker attach leaves no session
// Blocked worker killed at bound, none started again
#[tokio::test]
async fn a_hub_stop_during_a_blocked_session_attach_kills_the_worker_at_the_bound() {
    let log = command_log("stop-blocked-attach");
    let task = resolve_server("attach-block-once", &log, STOPPED_COMMAND_TIMEOUT).await;
    let mut client = negotiated(&task).await;
    send(
        &mut client,
        "session.attach",
        serde_json::json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": true}),
    )
    .await;
    let started = Instant::now();
    while !logged(&log).iter().any(|line| line == "heartbeat") {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "attach never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        logged(&log)[..ATTACHED_STM32F072RB.len()],
        ATTACHED_STM32F072RB
    );
    let since = Instant::now();
    tokio::time::timeout(stop_bound() + REAP_MARGIN, task.shutdown())
        .await
        .expect("the server did not shut down within the bound");
    assert_worker_killed_at_the_bound(&log, since, &ATTACHED_STM32F072RB).await;
    let _ = std::fs::remove_file(log);
}

// Owner takes control, then its halt is refused session_detached
async fn assert_halt_refused_detached(socket: &mut Socket, session: &serde_json::Value) {
    let acquired = rpc(
        socket,
        "session.acquire_control",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    assert_state_refusal(
        rpc(
            socket,
            "debug.halt",
            serde_json::json!({"session_id": session, "timeout_ms": 100}),
        )
        .await,
        "session_detached",
        "session is detached; attach again",
    );
}

// Command on session detached by rebuild (other probe found)
// Refused session_detached
#[tokio::test]
async fn a_command_on_a_detached_session_is_refused_session_detached() {
    let log = command_log("refusal-detached");
    let task = resolve_server("probe-swapped-on-restart", &log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let lost = read_memory(&mut owner, &session).await;
    assert_eq!(lost.error.unwrap().code, -32010);
    assert_eq!(run_state(&mut owner).await, "detached");
    assert_halt_refused_detached(&mut owner, &session).await;
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Refused command result event carries caller error, fault members too
// Next successful command result has no error member
#[tokio::test]
async fn a_refused_commands_result_event_carries_the_callers_error() {
    use base64::Engine as _;
    let written = base64::engine::general_purpose::STANDARD.encode([0x5a_u8; 8]);
    // Write fault members: failing chunk start and bytes accepted
    for (scenario, refused, reason, fault_members, succeeds) in [
        (
            "refused-on-halt",
            (
                "debug.halt",
                serde_json::json!({"client_id": "cli", "timeout_ms": 100}),
            ),
            "core_not_halted",
            None,
            ("debug.run", serde_json::json!({"client_id": "cli"})),
        ),
        (
            "write-fault",
            (
                "debug.write_memory",
                serde_json::json!({"client_id": "cli", "address": 0x2000_0100_u32, "data": written}),
            ),
            "access_fault",
            Some((0x2000_0104_u32, 4_u64)),
            (
                "debug.read_memory",
                serde_json::json!({"address": 0x2000_0000_u32, "length": 4}),
            ),
        ),
    ] {
        let log = command_log(&format!("refusal-event-{scenario}"));
        let task = scripted_server(scenario, &[], &log).await;
        let mut owner = negotiated(&task).await;
        let mut watcher = negotiated(&task).await;
        let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
        let session = attached.result.unwrap()["status"]["session_id"].clone();
        subscribed_from(&mut watcher).await;
        let on_session = |(method, params): (&'static str, serde_json::Value)| {
            let mut params = params;
            params["session_id"] = session.clone();
            (method, params)
        };
        let (method, params) = on_session(refused);
        let error = rpc(&mut owner, method, params)
            .await
            .error
            .expect("a refusal");
        // Access fault has own code -32030 wherever it occurs
        let code = if reason == "access_fault" {
            -32030
        } else {
            -32012
        };
        assert_eq!(error.code, code, "{scenario}: {error:?}");
        let data = error.data.expect("a refusal's data");
        assert_eq!(data["code"], reason, "{scenario}");
        let frames = up_to_operation_result(&mut watcher).await;
        let event_error = &frames.last().unwrap()["params"]["error"];
        assert_eq!(*event_error, data, "{scenario}: {frames:?}");
        assert_event_code(&frames.last().unwrap()["params"], error.code.into());
        for frame in &frames[..frames.len() - 1] {
            assert!(
                frame["params"].get("error_code").is_none(),
                "{scenario}: {frame}"
            );
        }
        if let Some((address, completed_bytes)) = fault_members {
            assert_eq!(event_error["address"], address, "{event_error}");
            assert_eq!(
                event_error["completed_bytes"], completed_bytes,
                "{event_error}"
            );
        }
        let (method, params) = on_session(succeeds);
        let done = rpc(&mut owner, method, params).await;
        assert!(done.result.is_some(), "{scenario}: {done:?}");
        let frames = up_to_operation_result(&mut watcher).await;
        let result = &frames.last().unwrap()["params"];
        assert!(result.get("error").is_none(), "{scenario}: {result}");
        for frame in &frames {
            assert!(
                frame["params"].get("error_code").is_none(),
                "{scenario}: {frame}"
            );
        }
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// In-process hub with directories set (as binary runs it)
async fn hub_with_directories(run_dir: &Path) -> HubServerTask {
    HubServer::for_test_in(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog())
            .with_directories(run_dir.join("endpoint.json"), run_dir.join("logs")),
        run_dir,
    )
    .unwrap()
    .spawn()
    .await
    .unwrap()
}

fn fresh_run_dir(name: &str) -> PathBuf {
    let run_dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&run_dir);
    std::fs::create_dir_all(&run_dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(
        &run_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    run_dir
}

// Lock checks run off runtime, as binary runs them before serving
// So hub under test can answer stale check
async fn acquire(run_dir: &Path) -> Result<InstanceGuard, LifecycleError> {
    let run_dir = run_dir.to_path_buf();
    tokio::task::spawn_blocking(move || InstanceGuard::acquire(&run_dir))
        .await
        .unwrap()
}

fn record_for(task: &HubServerTask) -> DiscoveryRecord {
    DiscoveryRecord {
        pid: std::process::id(),
        endpoint: format!("wss://{}", task.local_addr()),
        api_version: RPC_API_VERSION.into(),
        started_at_ms: unix_time_ms(),
    }
}

// Live hub keeps lock, second refused with endpoint twice, files intact
// Guard drop removes both files, next hub takes lock
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_hub_keeps_its_lock_and_a_second_hub_is_refused() {
    let run_dir = fresh_run_dir("opi-hub-live-lock");
    let task = hub_with_directories(&run_dir).await;
    let record = record_for(&task);
    let mut guard = acquire(&run_dir).await.unwrap();
    guard.publish(&record).unwrap();
    let published = std::fs::read(run_dir.join("endpoint.json")).unwrap();
    for attempt in 1..=2 {
        match acquire(&run_dir).await {
            Err(LifecycleError::AlreadyRunning(endpoint)) => {
                assert_eq!(endpoint, record.endpoint, "attempt {attempt}");
            }
            other => panic!("attempt {attempt}: {other:?}"),
        }
        assert_eq!(
            std::fs::read(run_dir.join("endpoint.json")).unwrap(),
            published
        );
        assert!(run_dir.join("hub.lock").exists(), "attempt {attempt}");
    }
    assert_eq!(read_discovery(&run_dir).unwrap(), record);
    drop(guard);
    assert!(!run_dir.join("endpoint.json").exists());
    assert!(!run_dir.join("hub.lock").exists());
    let next = acquire(&run_dir).await.unwrap();
    drop(next);
    task.shutdown().await;
    let _ = std::fs::remove_dir_all(run_dir);
}

// Lock and discovery files a hub leaves dying without dropping guard
// Taken in own folder that no caller acquires in
async fn crashed_hub_files(name: &str) -> (Vec<u8>, Vec<u8>, DiscoveryRecord) {
    let source = fresh_run_dir(name);
    let task = hub_with_directories(&source).await;
    let record = record_for(&task);
    let mut guard = acquire(&source).await.unwrap();
    guard.publish(&record).unwrap();
    let lock = std::fs::read(source.join("hub.lock")).unwrap();
    let discovery = std::fs::read(source.join("endpoint.json")).unwrap();
    drop(guard);
    task.shutdown().await;
    let _ = std::fs::remove_dir_all(source);
    (lock, discovery, record)
}

// Lock of gone hub is stale (endpoint does not answer)
// Next hub takes lock within stale check bound, dead discovery goes
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lock_left_by_a_hub_that_stopped_is_reclaimed_within_the_check_bound() {
    const STALE_CHECK_BOUND: Duration = Duration::from_secs(2);
    let (lock, discovery, _) = crashed_hub_files("opi-hub-dead-lock-source").await;
    // Fresh run folder so a child copy of an older lock cannot hold it
    let run_dir = fresh_run_dir("opi-hub-dead-lock");
    // Key in folder so check dials and finds port dead
    let _access = TestAccess::new(Some(&run_dir)).unwrap();
    std::fs::write(run_dir.join("hub.lock"), lock).unwrap();
    std::fs::write(run_dir.join("endpoint.json"), discovery).unwrap();
    let started = Instant::now();
    let guard = acquire(&run_dir).await.unwrap();
    let took = started.elapsed();
    assert!(took < STALE_CHECK_BOUND, "took {took:?}");
    assert!(run_dir.join("hub.lock").exists());
    assert!(!run_dir.join("endpoint.json").exists());
    drop(guard);
    let _ = std::fs::remove_dir_all(run_dir);
}

// Discovery file naming no live hub leaves lock stale, reclaimed
// New guard publishes own file over old one
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lock_with_a_discovery_file_naming_no_live_hub_is_stale() {
    let (lock, _, record) = crashed_hub_files("opi-hub-bad-discovery-source").await;
    let as_json = |record: &DiscoveryRecord| serde_json::to_value(record).unwrap();
    let mut missing = as_json(&record);
    missing.as_object_mut().unwrap().remove("started_at_ms");
    let mut unknown = as_json(&record);
    unknown["ready"] = true.into();
    let mut not_ws = as_json(&record);
    not_ws["endpoint"] = record.endpoint.replace("wss://", "").into();
    let cases = [
        ("not json", b"{\"pid\":".to_vec()),
        ("not a ws url", not_ws.to_string().into_bytes()),
        (
            "nobody serves it",
            as_json(&record).to_string().into_bytes(),
        ),
        ("missing started_at_ms", missing.to_string().into_bytes()),
        ("unknown ready", unknown.to_string().into_bytes()),
    ];
    for (index, (case, contents)) in cases.into_iter().enumerate() {
        // Fresh run folder so a child copy of an older lock cannot hold it
        let run_dir = fresh_run_dir(&format!("opi-hub-bad-discovery-{index}"));
        // Each case keeps a key but unknown ready, the no key case
        let _access = (case != "unknown ready").then(|| TestAccess::new(Some(&run_dir)).unwrap());
        std::fs::write(run_dir.join("hub.lock"), &lock).unwrap();
        std::fs::write(run_dir.join("endpoint.json"), contents).unwrap();
        let mut guard = acquire(&run_dir)
            .await
            .unwrap_or_else(|error| panic!("{case}: {error:?}"));
        let ours = DiscoveryRecord {
            started_at_ms: record.started_at_ms + 1,
            ..record.clone()
        };
        guard.publish(&ours).unwrap();
        assert_eq!(read_discovery(&run_dir).unwrap(), ours, "{case}");
        drop(guard);
        assert!(!run_dir.join("endpoint.json").exists(), "{case}");
        let _ = std::fs::remove_dir_all(run_dir);
    }
}

// Directories absolute even from relative root or per-user variable
// Empty LOCALAPPDATA counts as unset
#[test]
fn hub_directories_are_absolute_and_an_empty_variable_is_unset() {
    let empty = std::collections::BTreeMap::new();
    let relative = Path::new("relative-hub-root");
    for platform in [HostPlatform::Windows, HostPlatform::Linux] {
        let directories = HubDirectories::resolve(Some(relative), &empty, platform).unwrap();
        assert!(directories.run_dir.is_absolute(), "{directories:?}");
        assert!(directories.run_dir.ends_with(relative), "{directories:?}");
        assert_eq!(directories.log_dir, directories.run_dir.join("logs"));
        assert_eq!(
            directories.discovery_path(),
            directories.run_dir.join("endpoint.json")
        );
    }
    let blank = std::collections::BTreeMap::from([("LOCALAPPDATA".to_string(), "".into())]);
    let refused = HubDirectories::resolve(None, &blank, HostPlatform::Windows);
    assert!(
        matches!(refused, Err(LifecycleError::NoUserDirectory(_))),
        "{refused:?}"
    );
    let relative_defaults: [(HostPlatform, &[&str]); 4] = [
        (HostPlatform::Windows, &["LOCALAPPDATA"]),
        (HostPlatform::Linux, &["XDG_RUNTIME_DIR", "XDG_STATE_HOME"]),
        (HostPlatform::Linux, &["XDG_STATE_HOME"]),
        (HostPlatform::Linux, &["HOME"]),
    ];
    let mut relative = Vec::new();
    for (platform, variables) in relative_defaults {
        let environment: std::collections::BTreeMap<_, _> = variables
            .iter()
            .map(|variable| (variable.to_string(), format!("relative-{variable}").into()))
            .collect();
        let directories = HubDirectories::resolve(None, &environment, platform);
        let directories = directories.unwrap_or_else(|error| panic!("{variables:?}: {error:?}"));
        if !directories.run_dir.is_absolute() || !directories.log_dir.is_absolute() {
            relative.push((variables, directories));
        }
    }
    assert!(relative.is_empty(), "{relative:?}");
}

// Worker reply in older IPC envelope refused, never read
#[test]
fn a_reply_with_another_ipc_version_is_rejected() {
    let worker = supervisor("old-version-on-read", 4);
    attach_worker(&worker);
    assert_eq!(
        worker.request(WorkerCommand::ReadMemory {
            address: 0x2000_0000,
            length: 4,
            access_width: None,
        }),
        Err(WorkerError::Ipc("incompatible IPC version".into()))
    );
    worker.shutdown().unwrap();
}

#[tokio::test]
async fn detach_reports_the_observed_state_and_release_not_observed() {
    let log = command_log("detach-result");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let halted = rpc(
        &mut owner,
        "debug.halt",
        serde_json::json!({"session_id": session, "timeout_ms": 100}),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    let detached = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    let result = detached.result.unwrap();
    assert!(result["operation_id"].as_u64().is_some(), "{result}");
    assert_eq!(result["ok"], true);
    // State seen before release, release itself not observed
    assert_eq!(result["initial_state"], "halted");
    assert_eq!(result["resulting_state"], "unknown");
    assert_eq!(result["outcome"], "released_unknown");
    assert_eq!(result["reason"], "release_not_observed");
    assert_eq!(result["target_state_uncertain"], true);
}

// Every notification until socket quiet for a while
async fn quiet_notifications(socket: &mut Socket) -> Vec<String> {
    let mut seen = Vec::new();
    while let Ok(Some(Ok(frame))) = tokio::time::timeout(QUIET_PERIOD, socket.next()).await {
        if let Message::Text(text) = frame {
            seen.push(text.to_string());
        }
    }
    seen
}

// Fault after hub accepted detach still releases session
// Outcome released_unknown with fault reason, no rebuild or recovery
#[tokio::test]
async fn a_detach_fault_after_acceptance_still_releases_the_session() {
    for (scenario, reason) in [
        ("crash-on-detach", "worker_crashed"),
        ("timeout-on-detach", "operation_timeout"),
        ("uncertain-on-detach", "command_outcome_unknown"),
        ("loss-on-detach", "transport_loss"),
        ("refused-on-detach", "release_step_failed"),
    ] {
        let log = command_log(scenario);
        let task = resolve_server(scenario, &log, ATTACH_TIMEOUT).await;
        let mut owner = negotiated(&task).await;
        let mut watcher = negotiated(&task).await;
        let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
        assert!(subscribed.result.is_some(), "{scenario}: {subscribed:?}");
        let attached = attach(&mut owner, serde_json::json!({})).await;
        let session = attached.result.unwrap()["status"]["session_id"].clone();
        let params = serde_json::json!({"session_id": session});
        let detached = rpc(&mut owner, "session.detach", params.clone()).await;
        let result = detached
            .result
            .unwrap_or_else(|| panic!("{scenario}: {:?}", detached.error));
        assert_eq!(result["outcome"], "released_unknown", "{scenario}");
        assert_eq!(result["initial_state"], "unknown", "{scenario}");
        assert_eq!(result["resulting_state"], "unknown", "{scenario}");
        assert_eq!(result["reason"], reason, "{scenario}");
        assert_eq!(result["target_state_uncertain"], true, "{scenario}");
        // Released not rebuilt (one attach, no session, no recovery event)
        assert_eq!(attach_lines(&log).len(), 1, "{scenario}");
        let listed = rpc(&mut owner, "session.list", serde_json::Value::Null).await;
        assert_eq!(
            listed.result.unwrap()["sessions"],
            serde_json::json!([]),
            "{scenario}"
        );
        let events = quiet_notifications(&mut watcher).await;
        assert!(
            !events
                .iter()
                .any(|event| event.contains("session.target_recovered")
                    || event.contains("\"recovering\"")),
            "{scenario}: {events:?}"
        );
        let again = rpc(&mut owner, "session.detach", params).await;
        assert_eq!(again.error.unwrap().code, -32012, "{scenario}");
        // Probe free for new session
        let reattached = attach(&mut owner, serde_json::json!({})).await;
        assert!(reattached.result.is_some(), "{scenario}: {reattached:?}");
    }
}

// Detach not cancelled when client leaves, releases session and probe
#[tokio::test]
async fn a_detach_whose_client_leaves_still_releases_the_session() {
    let log = command_log("block-on-detach");
    let task = resolve_server("block-on-detach", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let request = serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "session.detach", "params": {"session_id": session}});
    owner
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    let started = Instant::now();
    while !logged(&log).iter().any(|line| line == "heartbeat") {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "detach never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(owner);
    loop {
        let listed = rpc(&mut other, "session.list", serde_json::Value::Null).await;
        if listed.result.unwrap()["sessions"] == serde_json::json!([]) {
            break;
        }
        assert!(
            started.elapsed() < 2 * CANCELLATION_BOUND,
            "the session outlived its detach"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Detach unanswered: the probe stays releasing until the worker stopped
    loop {
        let reattached = attach(&mut other, serde_json::json!({})).await;
        let Some(error) = reattached.error else {
            assert!(reattached.result.is_some(), "{reattached:?}");
            break;
        };
        assert_eq!(error.code, -32012, "{error:?}");
        assert_eq!(error.data.unwrap()["code"], "probe_releasing");
        assert!(
            started.elapsed() < 2 * CANCELLATION_BOUND,
            "the probe outlived its detach"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// Row a2: the client leaves while the worker answers its detach late;
// the answered release frees the probe for the next attach at once
#[tokio::test]
async fn a_detach_answered_after_its_client_left_frees_the_probe_at_once() {
    let log = command_log("slow-detach");
    let task = resolve_server("slow-detach", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let request = serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "session.detach", "params": {"session_id": session}});
    owner
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    let started = Instant::now();
    while !logged(&log).iter().any(|line| line == "detach") {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "detach never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(owner);
    loop {
        let listed = rpc(&mut other, "session.list", serde_json::Value::Null).await;
        if listed.result.unwrap()["sessions"] == serde_json::json!([]) {
            break;
        }
        assert!(
            started.elapsed() < 2 * CANCELLATION_BOUND,
            "the session outlived its detach"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let reattached = attach(&mut other, serde_json::json!({})).await;
    assert!(reattached.result.is_some(), "{reattached:?}");
}

// Row a3: a detach its worker never answers, whose worker then ignores
// its stop: the list empties, an attach meanwhile is refused as
// releasing, and once the stop ended the attach works
#[tokio::test]
async fn an_unanswered_detach_holds_the_probe_until_its_worker_stopped() {
    let scenario = "block-on-detach-ignore-shutdown";
    let log = command_log(scenario);
    let task = resolve_server(scenario, &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let detach = request(
        9,
        "session.detach",
        serde_json::json!({"session_id": session}),
    );
    owner
        .send(Message::Text(detach.to_string().into()))
        .await
        .unwrap();
    let started = Instant::now();
    loop {
        let listed = rpc(&mut other, "session.list", serde_json::Value::Null).await;
        if listed.result.unwrap()["sessions"] == serde_json::json!([]) {
            break;
        }
        assert!(
            started.elapsed() < 2 * CANCELLATION_BOUND,
            "the session outlived its detach"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The ignored stop runs to the kill bound, so the probe is still held
    let refused = attach(&mut other, serde_json::json!({})).await;
    let error = refused.error.expect("attach while the worker stops");
    assert_eq!(error.code, -32012, "{error:?}");
    assert_eq!(error.data.unwrap()["code"], "probe_releasing");
    let detached = reply(&mut owner).await;
    assert!(detached.result.is_some(), "{detached:?}");
    loop {
        let reattached = attach(&mut other, serde_json::json!({})).await;
        let Some(error) = reattached.error else {
            assert!(reattached.result.is_some(), "{reattached:?}");
            break;
        };
        assert_eq!(error.code, -32012, "{error:?}");
        assert_eq!(error.data.unwrap()["code"], "probe_releasing");
        assert!(
            started.elapsed() < 2 * CANCELLATION_BOUND,
            "the probe outlived its worker's stop"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// A read loses worker, B takes control in recovery and detaches
//   return: A read reply and B detach result, server still running
async fn detach_during_rebuild(
    scenario: &str,
    log: &Path,
) -> (HubServerTask, RpcResponse, serde_json::Value) {
    let task = resolve_server(scenario, log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let read_session = session.clone();
    let reader = tokio::spawn(async move { read_memory(&mut owner, &read_session).await });
    let started = Instant::now();
    while run_state(&mut other).await != "recovering" {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "{scenario}: never recovering"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let params = serde_json::json!({"session_id": session});
    let acquired = rpc(&mut other, "session.acquire_control", params.clone()).await;
    assert!(acquired.result.is_some(), "{scenario}: {acquired:?}");
    let detached = rpc(&mut other, "session.detach", params).await;
    let result = detached
        .result
        .unwrap_or_else(|| panic!("{scenario}: {:?}", detached.error));
    let read = reader.await.unwrap();
    (task, read, result)
}

#[tokio::test]
async fn a_detach_during_a_rebuild_leaves_no_worker() {
    let log = command_log("crash-on-read-reattach-block");
    let (_task, _, result) = detach_during_rebuild("crash-on-read-reattach-block", &log).await;
    assert_eq!(result["outcome"], "released_unknown");
    assert_eq!(result["initial_state"], "unknown");
    assert_eq!(result["reason"], "session_recovering");
    // Replacement blocked in repeated attach stopped, heartbeat ends
    assert!(logged(&log).iter().any(|line| line == "heartbeat"));
    let started = Instant::now();
    let mut length = logged(&log).len();
    let mut quiet_since = Instant::now();
    while quiet_since.elapsed() < QUIET_PERIOD {
        assert!(
            started.elapsed() < 2 * CANCELLATION_BOUND,
            "the replacement worker kept running"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        let now = logged(&log).len();
        if now != length {
            length = now;
            quiet_since = Instant::now();
        }
    }
}

// Rebuild finding session closed ends quietly, started or not
// Read that lost worker answers own code, not unknown session
#[tokio::test]
async fn a_rebuild_that_finds_its_session_gone_stops_and_keeps_the_loss_code() {
    for scenario in [
        "crash-on-read-reattach-block",
        "crash-on-read-restart-fails",
    ] {
        let log = command_log(&format!("{scenario}-code"));
        let (_task, read, result) = detach_during_rebuild(scenario, &log).await;
        assert_eq!(result["reason"], "session_recovering", "{scenario}");
        let error = read
            .error
            .unwrap_or_else(|| panic!("{scenario}: {:?}", read.result));
        assert_eq!(error.code, -32025, "{scenario}: {error:?}");
    }
}

// Rebuild-detached session closes without worker command
#[tokio::test]
async fn a_detached_session_detaches_as_reattach_failed() {
    let log = command_log("detach-reattach-failed");
    let task = resolve_server("facts-change-on-restart", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let params = serde_json::json!({"session_id": session});
    let _ = read_memory(&mut owner, &session).await;
    let started = Instant::now();
    while run_state(&mut owner).await != "detached" {
        assert!(started.elapsed() < CANCELLATION_BOUND, "never detached");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let acquired = rpc(&mut owner, "session.acquire_control", params.clone()).await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    let sent = logged_commands(&log, "detach");
    let detached = rpc(&mut owner, "session.detach", params).await;
    let result = detached.result.unwrap();
    assert_eq!(result["outcome"], "released_unknown");
    assert_eq!(result["initial_state"], "unknown");
    assert_eq!(result["reason"], "reattach_failed");
    assert_eq!(result["target_state_uncertain"], true);
    assert_eq!(logged_commands(&log, "detach"), sent);
}

// Non-holding attach of scripted probe, extra merged in
async fn watch(socket: &mut Socket, extra: serde_json::Value) -> RpcResponse {
    let mut params = serde_json::json!({"hold": false, "under_reset": false});
    params
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    attach(socket, params).await
}

// Two non-holding attaches share one Free session, no control change
// Second joins by probe serial, nothing run on worker
#[tokio::test]
async fn two_watchers_share_one_session_without_a_controller() {
    let log = command_log("attach-to-watch");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut feed = subscribed_watcher(&task).await;
    let mut first = negotiated(&task).await;
    let mut second = negotiated(&task).await;
    let made = watch(&mut first, serde_json::json!({}))
        .await
        .result
        .expect("the first watch failed");
    let session = made["status"]["session_id"].clone();
    assert!(made["status"]["controller"].is_null(), "{made}");
    assert_eq!(made["status"]["observers"], 1, "{made}");
    assert_eq!(attached_targets(&log).len(), 1);
    let joined = watch(&mut second, serde_json::json!({"probe": "SCRIPTED"}))
        .await
        .result
        .expect("the join failed");
    assert_eq!(joined["status"]["session_id"], session);
    assert_eq!(joined["operation_id"], made["operation_id"]);
    let status = status_of(&mut second, &session).await;
    assert!(status["controller"].is_null(), "{status}");
    assert_eq!(status["observers"], 2, "{status}");
    assert_eq!(attached_targets(&log).len(), 1);
    let seen = quiet_notifications(&mut feed).await;
    assert!(
        seen.iter()
            .all(|frame| !frame.contains("session.control_changed")),
        "{seen:#?}"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Holding attach takes control, second refused probe_in_session
// Non-boolean hold refused before probe touched
#[tokio::test]
async fn a_holding_attach_takes_control_and_hold_must_be_a_boolean() {
    let log = command_log("attach-hold");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut feed = subscribed_watcher(&task).await;
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    for hold in [
        serde_json::json!("no"),
        serde_json::Value::Null,
        serde_json::json!(0),
    ] {
        let refused = attach(&mut owner, serde_json::json!({"hold": hold})).await;
        assert_eq!(refused.error.unwrap().code, -32602, "{hold}");
    }
    assert!(logged(&log).is_empty());
    let status = attach(&mut owner, serde_json::json!({}))
        .await
        .result
        .expect("the attach failed")["status"]
        .clone();
    assert!(status["controller"].is_object(), "{status}");
    let seized = tokio::time::timeout(
        CANCELLATION_BOUND,
        next_named(&mut feed, "session.control_changed"),
    )
    .await
    .expect("no control_changed for the attach");
    assert!(seized["from"].is_null(), "{seized}");
    assert_eq!(seized["to"], status["controller"]);
    assert_state_refusal(
        attach(&mut other, serde_json::json!({"hold": true})).await,
        "probe_in_session",
        "probe already has an authoritative session",
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Join with other target, transport or reset refused, nothing moves
// Agreeing join taken, target name case may differ
#[tokio::test]
async fn a_join_that_disagrees_with_the_session_is_refused_and_moves_nothing() {
    let log = command_log("join-refusals");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut joiner = negotiated(&task).await;
    let status = attach(&mut owner, serde_json::json!({}))
        .await
        .result
        .expect("the attach failed")["status"]
        .clone();
    let session = status["session_id"].clone();
    let target = status["target"]["probe_rs_target"]
        .as_str()
        .unwrap()
        .to_owned();
    let transport = status["target"]["transport"].as_str().unwrap().to_owned();
    let other_transport = if transport == "swd" { "jtag" } else { "swd" };
    let attaches = attached_targets(&log).len();
    let before = status_of(&mut owner, &session).await;
    assert_failed(
        watch(&mut joiner, serde_json::json!({"target": "NOT-A-TARGET"})).await,
        -32013,
        serde_json::json!({"code": "unknown_target", "action": "fix_request", "origin": "request", "target_state_uncertain": false}),
    );
    assert_failed(
        watch(&mut joiner, serde_json::json!({"target": "STM32F030C8"})).await,
        -32015,
        serde_json::json!({"code": "target_mismatch", "action": "stop", "target_state_uncertain": false, "candidates": [target]}),
    );
    assert_failed(
        watch(
            &mut joiner,
            serde_json::json!({"transport": other_transport}),
        )
        .await,
        -32015,
        serde_json::json!({"code": "transport_mismatch", "action": "stop", "target_state_uncertain": false}),
    );
    assert_state_refusal(
        watch(&mut joiner, serde_json::json!({"under_reset": true})).await,
        "probe_in_session",
        "probe already has an authoritative session",
    );
    let after = status_of(&mut owner, &session).await;
    assert_eq!(after["controller"], before["controller"]);
    assert_eq!(after["observers"], before["observers"]);
    assert_eq!(attached_targets(&log).len(), attaches);
    let second = watch(
        &mut joiner,
        serde_json::json!({"target": target.to_lowercase(), "transport": transport}),
    )
    .await
    .result
    .expect("an agreeing join failed");
    assert_eq!(second["status"]["session_id"], session);
    assert_eq!(
        second["status"]["observers"],
        before["observers"].as_u64().unwrap() + 1
    );
    assert_eq!(attached_targets(&log).len(), attaches);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Failed rebuild frees its probe once its worker is stopped
// A join then makes a new session and the record ends
#[tokio::test]
async fn a_join_after_a_failed_rebuild_starts_a_new_session() {
    let log = command_log("join-detached");
    let task = resolve_server("facts-change-on-restart", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut joiner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let _ = read_memory(&mut owner, &session).await;
    let started = Instant::now();
    while run_state(&mut owner).await != "detached" {
        assert!(started.elapsed() < CANCELLATION_BOUND, "never detached");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // A join in the stop window is refused
    let fresh = loop {
        let reply = watch(&mut joiner, serde_json::json!({})).await;
        if let Some(result) = reply.result {
            break result;
        }
        assert_state_refusal(
            reply,
            "session_detached",
            "session is detached; attach again",
        );
        assert!(started.elapsed() < CANCELLATION_BOUND, "probe never freed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_ne!(fresh["status"]["session_id"], session);
    assert_eq!(fresh["status"]["controller"], serde_json::Value::Null);
    assert_state_refusal(
        rpc(
            &mut owner,
            "session.detach",
            serde_json::json!({"session_id": session}),
        )
        .await,
        "unknown_session",
        "unknown session",
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Join beside holder watches, write refused naming holder
// Repeat join changes nothing, joiner disconnect drops only its watch
#[tokio::test]
async fn a_join_beside_a_holder_watches_without_the_key() {
    let log = command_log("join-holder");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut holder = negotiated(&task).await;
    let mut joiner = negotiated(&task).await;
    let attached = attach(&mut holder, serde_json::json!({}))
        .await
        .result
        .expect("the attach failed");
    let session = attached["status"]["session_id"].clone();
    let controller = attached["status"]["controller"].clone();
    assert!(controller.is_object(), "{attached}");
    let count = status_of(&mut holder, &session).await["observers"]
        .as_u64()
        .unwrap();
    let second = watch(&mut joiner, serde_json::json!({}))
        .await
        .result
        .expect("the join failed");
    assert_eq!(second["status"]["session_id"], session);
    assert_eq!(second["operation_id"], attached["operation_id"]);
    assert_eq!(second["status"]["controller"], controller);
    assert_eq!(second["status"]["observers"], count + 1);
    let named = serde_json::json!({"session_id": session});
    let held = no_controller_data(&mut joiner, "debug.halt", named.clone()).await;
    assert_eq!(held["holder"], controller);
    for socket in [&mut holder, &mut joiner] {
        let again = watch(socket, serde_json::json!({}))
            .await
            .result
            .expect("a repeated join failed");
        assert_eq!(again["status"]["session_id"], session);
        assert_eq!(again["operation_id"], attached["operation_id"]);
        assert_eq!(again["status"]["controller"], controller);
        assert_eq!(again["status"]["observers"], count + 1);
    }
    drop(joiner);
    let started = Instant::now();
    while status_of(&mut holder, &session).await["observers"] != count {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "the joiner's disconnect left it watching"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        status_of(&mut holder, &session).await["controller"],
        controller
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Watcher notifications up to first accepted by stop (hang guard)
async fn notifications_until(
    watcher: &mut Socket,
    what: &str,
    stop: impl Fn(&serde_json::Value) -> bool,
) -> Vec<serde_json::Value> {
    let mut seen = Vec::new();
    let read = tokio::time::timeout(CANCELLATION_BOUND, async {
        loop {
            let notification = notification(watcher).await;
            let frame = serde_json::json!({
                "method": notification.method,
                "params": notification.params.unwrap(),
            });
            let found = stop(&frame);
            seen.push(frame);
            if found {
                return;
            }
        }
    })
    .await;
    assert!(
        read.is_ok(),
        "no {what} within {CANCELLATION_BOUND:?}: {seen:#?}"
    );
    seen
}

// session.state_changed for session
fn state_change_of(frame: &serde_json::Value, session: &serde_json::Value) -> bool {
    frame["method"] == "session.state_changed" && frame["params"]["session_id"] == *session
}

// Closing rule (state change to detached with no reason)
fn assert_closing(frame: &serde_json::Value) {
    let status = &frame["params"]["status"];
    assert_eq!(status["run_state"], "detached", "{frame}");
    assert!(status["detached_reason"].is_null(), "{frame}");
}

// After closing event list shows no event or entry for session
// Status on it fails as for a never-opened id
async fn assert_closed(watcher: &mut Socket, session: &serde_json::Value) {
    send(watcher, "session.list", serde_json::Value::Null).await;
    let listed = tokio::time::timeout(CANCELLATION_BOUND, async {
        loop {
            let text = watcher.next().await.unwrap().unwrap().into_text().unwrap();
            let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
            if frame.get("id").is_some() {
                return frame;
            }
            assert_ne!(
                frame["params"]["session_id"], *session,
                "an event after the closing one: {frame}"
            );
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no session.list reply within {CANCELLATION_BOUND:?}"));
    let sessions = listed["result"]["sessions"].as_array().unwrap();
    assert!(
        sessions
            .iter()
            .all(|status| status["session_id"] != *session),
        "{listed}"
    );
    let status = rpc(
        watcher,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await;
    let never = rpc(
        watcher,
        "session.status",
        serde_json::json!({"session_id": "sess-ffffffffffffffffffffffffffffffff"}),
    )
    .await;
    assert_eq!(
        status.error.map(|error| error.code),
        never.error.map(|error| error.code)
    );
}

// Value of shape schema asks for (session for session id)
fn member_value(
    name: &str,
    schema: &serde_json::Value,
    session: &serde_json::Value,
) -> serde_json::Value {
    match name {
        "session_id" => session.clone(),
        "probe" => "scripted-probe".into(),
        "client_api_version" => RPC_API_VERSION.into(),
        "length" => 4.into(),
        "channel" | "from" => 0.into(),
        "max_bytes" => 1.into(),
        "region" => "main".into(),
        "data" | "image" => "AAAA".into(),
        _ => match (&schema["enum"][0], schema["type"].as_str()) {
            (first, _) if !first.is_null() => first.clone(),
            (_, Some("integer")) => 0x2000_0000_u32.into(),
            (_, Some("boolean")) => false.into(),
            _ => "cli".into(),
        },
    }
}

// Each params method refuses unlisted member by name before worker
// Status unchanged, required members alone never refused
#[tokio::test]
async fn a_member_its_contract_does_not_list_is_refused_by_name() {
    let log = command_log("unlisted-member");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let contract = published_contract();
    let rows: Vec<(&str, serde_json::Value)> = Method::ALL
        .iter()
        .filter_map(|method| {
            let entry = contract["methods"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["name"] == method.name())
                .unwrap();
            let schema = entry["params"].get(0)?["schema"].clone();
            let mut params = serde_json::json!({});
            for name in schema["required"].as_array().unwrap() {
                let name = name.as_str().unwrap();
                params[name] = member_value(name, &schema["properties"][name], &session);
            }
            Some((method.name(), params))
        })
        .collect();
    assert_eq!(rows.len(), 41);
    let status = status_of(&mut owner, &session).await;
    let sent = logged(&log);
    for (method, params) in &rows {
        let mut extra = params.clone();
        extra["lenght"] = 1.into();
        let error = rpc(&mut owner, method, extra)
            .await
            .error
            .unwrap_or_else(|| panic!("{method} took an unlisted member"));
        assert_eq!(error.code, -32602, "{method}: {error:?}");
        assert_eq!(error.message, "unknown parameter lenght", "{method}");
        assert_eq!(
            error.data,
            Some(
                serde_json::json!({"code": "invalid_params", "action": "fix_request", "origin": "request", "target_state_uncertain": false})
            ),
            "{method}: {error:?}"
        );
    }
    assert_eq!(logged(&log), sent);
    assert_eq!(status_of(&mut owner, &session).await, status);
    for (method, params) in rows {
        if let Some(error) = rpc(&mut owner, method, params.clone()).await.error {
            assert!(
                !error.message.starts_with("unknown parameter"),
                "{method} {params}: {error:?}"
            );
        }
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Unlisted client_id on read refused by name
// Label stays as attach set it, next read event names it
#[tokio::test]
async fn a_client_id_a_read_does_not_list_is_refused_and_keeps_the_label() {
    let log = command_log("unlisted-label");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"client_id": "a"})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let read = serde_json::json!({"session_id": session, "address": 0x2000_0000_u32, "length": 4});
    let mut labelled = read.clone();
    labelled["client_id"] = "x".into();
    let error = rpc(&mut owner, "debug.read_memory", labelled)
        .await
        .error
        .expect("a client_id on a read must be refused");
    assert_eq!(error.code, -32602, "{error:?}");
    assert_eq!(error.message, "unknown parameter client_id");
    let done = rpc(&mut owner, "debug.read_memory", read).await;
    assert!(done.result.is_some(), "{done:?}");
    let seen = notifications_until(&mut watcher, "the read's issued event", |frame| {
        frame["method"] == "session.operation"
            && frame["params"]["phase"] == "issued"
            && frame["params"]["operation"]["kind"] == "debug.read_memory"
    })
    .await;
    assert_eq!(seen.last().unwrap()["params"]["origin"]["client_id"], "a");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Detach result then closing change naming controller, no reason
// Then gone from list and session.status
#[tokio::test]
async fn a_detach_tells_subscribers_the_session_closed() {
    let log = command_log("detach-closes");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let detached = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    let operation_id = detached.result.unwrap()["operation_id"].clone();
    let seen = notifications_until(&mut watcher, "closing state change", |frame| {
        state_change_of(frame, &session)
    })
    .await;
    let [.., result, closing] = seen.as_slice() else {
        panic!("{seen:#?}");
    };
    assert_eq!(result["method"], "session.operation", "{seen:#?}");
    assert_eq!(result["params"]["phase"], "result", "{seen:#?}");
    assert_eq!(result["params"]["operation"]["operation_id"], operation_id);
    assert_closing(closing);
    assert_eq!(
        closing["params"]["status"]["controller"],
        status["controller"]
    );
    assert_closed(&mut watcher, &session).await;
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Free, observer and controller commands in rebuild refused -32017
// No worker reached, no operation issued, detach still closes
#[tokio::test]
async fn every_command_during_a_rebuild_is_refused_as_recovering_and_reaches_no_worker() {
    let log = command_log("recovering-refusals");
    let task = resolve_server("crash-on-read-reattach-block", &log, ATTACH_TIMEOUT).await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut owner = negotiated(&task).await;
    let mut first = negotiated(&task).await;
    let mut second = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let read_session = session.clone();
    let reader = tokio::spawn(async move { read_memory(&mut owner, &read_session).await });
    notifications_until(&mut watcher, "recovering state change", |frame| {
        state_change_of(frame, &session) && frame["params"]["status"]["run_state"] == "recovering"
    })
    .await;
    // Replacement blocked in its repeated attach (heartbeat), old one gone
    let started = Instant::now();
    while !logged(&log).iter().any(|line| line == "heartbeat") {
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "replacement never blocked"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let commands = || {
        logged(&log)
            .into_iter()
            .filter(|line| line != "heartbeat")
            .collect::<Vec<_>>()
    };
    let before = commands();
    let params = serde_json::json!({"session_id": session});
    let flash = serde_json::json!({"image": "AAAAAA==", "format": "raw", "base_address": 0x0800_0000_u32, "verify": false});
    let write = serde_json::json!({"channel": 0, "data": "AAAA"});
    let mut replies = vec![
        (
            "free debug.read_memory",
            read_memory(&mut first, &session).await,
        ),
        (
            "free debug.halt",
            rpc(&mut first, "debug.halt", params.clone()).await,
        ),
    ];
    let acquired = rpc(&mut second, "session.acquire_control", params.clone()).await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    replies.push((
        "controller debug.halt",
        rpc(&mut second, "debug.halt", params.clone()).await,
    ));
    replies.push((
        "observer debug.read_memory",
        read_memory(&mut first, &session).await,
    ));
    replies.push((
        "controller flash.program",
        rpc(
            &mut second,
            "flash.program",
            session_params("flash.program", &session, &flash),
        )
        .await,
    ));
    replies.push((
        "controller rtt.write",
        rpc(
            &mut second,
            "rtt.write",
            session_params("rtt.write", &session, &write),
        )
        .await,
    ));
    for (call, reply) in &replies {
        let error = reply
            .error
            .as_ref()
            .unwrap_or_else(|| panic!("{call}: {reply:?}"));
        assert_eq!(error.code, -32017, "{call}: {error:?}");
        assert_eq!(
            error.data.as_ref().unwrap()["code"],
            "session_recovering",
            "{call}"
        );
    }
    assert_eq!(commands(), before, "a refused command reached a worker");
    let detached = rpc(&mut second, "session.detach", params).await;
    assert_eq!(detached.result.unwrap()["reason"], "session_recovering");
    let seen = notifications_until(&mut watcher, "closing state change", |frame| {
        state_change_of(frame, &session) && frame["params"]["status"]["run_state"] == "detached"
    })
    .await;
    let issued: Vec<_> = seen
        .iter()
        .filter(|frame| {
            frame["method"] == "session.operation" && frame["params"]["phase"] == "issued"
        })
        .collect();
    assert!(issued.is_empty(), "{issued:#?}");
    let _ = reader.await;
    let _ = std::fs::remove_file(log);
}

// Session detached while recovering closes same way
// Last event after takeover is closing change
#[tokio::test]
async fn a_detach_during_a_rebuild_tells_subscribers_the_session_closed() {
    let log = command_log("detach-rebuild-closes");
    let task = resolve_server("crash-on-read-reattach-block", &log, ATTACH_TIMEOUT).await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let read_session = session.clone();
    let reader = tokio::spawn(async move { read_memory(&mut owner, &read_session).await });
    let recovering = notifications_until(&mut watcher, "recovering state change", |frame| {
        state_change_of(frame, &session) && frame["params"]["status"]["run_state"] == "recovering"
    })
    .await;
    assert!(
        recovering
            .iter()
            .any(|frame| frame["method"] == "session.target_recovered"
                && frame["params"]["session_id"] == session),
        "{recovering:#?}"
    );
    let params = serde_json::json!({"session_id": session});
    let acquired = rpc(&mut other, "session.acquire_control", params.clone()).await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    let detached = rpc(&mut other, "session.detach", params).await;
    assert_eq!(detached.result.unwrap()["reason"], "session_recovering");
    let seen = notifications_until(&mut watcher, "closing state change", |frame| {
        state_change_of(frame, &session) && frame["params"]["status"]["run_state"] == "detached"
    })
    .await;
    let seized = seen
        .iter()
        .find(|frame| frame["method"] == "session.control_changed")
        .unwrap_or_else(|| panic!("no control_changed for the takeover: {seen:#?}"));
    let closing = seen.last().unwrap();
    assert_closing(closing);
    assert_eq!(
        closing["params"]["status"]["controller"],
        seized["params"]["to"]
    );
    assert_closed(&mut watcher, &session).await;
    let _ = reader.await.unwrap();
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Rebuild-detached session keeps reason until closing change clears it
#[tokio::test]
async fn a_detached_session_keeps_its_reason_until_its_closing_state_change() {
    let log = command_log("detached-reason-closes");
    let task = resolve_server("facts-change-on-restart", &log, ATTACH_TIMEOUT).await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let _ = read_memory(&mut owner, &session).await;
    let left = notifications_until(&mut watcher, "detached state change", |frame| {
        state_change_of(frame, &session) && frame["params"]["status"]["run_state"] == "detached"
    })
    .await;
    // Restarted worker reports other facts, detach says reattach_failed
    let left = left.last().unwrap();
    assert_eq!(
        left["params"]["status"]["detached_reason"],
        "capability_mismatch"
    );
    let listed = listed_status(&mut owner).await;
    assert_eq!(listed["run_state"], "detached");
    assert_eq!(listed["detached_reason"], "capability_mismatch");
    let params = serde_json::json!({"session_id": session});
    let acquired = rpc(&mut owner, "session.acquire_control", params.clone()).await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    let detached = rpc(&mut owner, "session.detach", params).await;
    assert_eq!(detached.result.unwrap()["reason"], "reattach_failed");
    let seen = notifications_until(&mut watcher, "closing state change", |frame| {
        state_change_of(frame, &session)
    })
    .await;
    assert_closing(seen.last().unwrap());
    assert_closed(&mut watcher, &session).await;
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

#[tokio::test]
async fn an_id_that_is_not_open_fails_and_releases_nothing() {
    let log = command_log("detach-not-open");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let refused = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": "sess-ffffffffffffffffffffffffffffffff"}),
    )
    .await;
    assert_eq!(refused.error.unwrap().code, -32012);
    assert_eq!(listed_status(&mut owner).await, status);
}

fn published_contract() -> serde_json::Value {
    serde_json::from_slice(
        &std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/openrpc.json"))
            .unwrap(),
    )
    .unwrap()
}

// True when value fits one closed DetachResult variant
fn fits_detach_variant(
    schemas: &serde_json::Value,
    variant: &serde_json::Value,
    value: &serde_json::Value,
) -> bool {
    let fields = value.as_object().unwrap();
    let properties = variant["properties"].as_object().unwrap();
    let required = variant["required"].as_array().unwrap();
    fields.keys().all(|name| properties.contains_key(name))
        && required
            .iter()
            .all(|name| fields.contains_key(name.as_str().unwrap()))
        && properties.iter().all(|(name, property)| {
            let Some(field) = fields.get(name) else {
                return true;
            };
            if let Some(constant) = property.get("const") {
                return field == constant;
            }
            match property["$ref"].as_str() {
                Some(reference) => {
                    let schema = reference.rsplit('/').next().unwrap();
                    schemas[schema]["enum"].as_array().unwrap().contains(field)
                }
                None => true,
            }
        })
}

// Hub detach result fits exactly one published schema variant
fn assert_fits_published_detach_result(result: &serde_json::Value) {
    let contract = published_contract();
    let schemas = &contract["components"]["schemas"];
    let fitting = schemas["DetachResult"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|variant| fits_detach_variant(schemas, variant, result))
        .count();
    assert_eq!(fitting, 1, "{result}");
}

// Contract gives detach own result and five errors, other writes Ack
// RunState lacks attaching and lost
#[test]
fn the_contract_gives_detach_its_own_result_and_five_errors() {
    let contract = published_contract();
    let methods = contract["methods"].as_array().unwrap();
    let detach = methods
        .iter()
        .find(|method| method["name"] == "session.detach")
        .unwrap();
    assert_eq!(
        detach["result"]["schema"]["$ref"],
        "#/components/schemas/DetachResult"
    );
    let mut codes: Vec<i64> = detach["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| error["code"].as_i64().unwrap())
        .collect();
    codes.sort_unstable();
    assert_eq!(codes, [-32602, -32024, -32022, -32012, -32011]);

    let mut acks: Vec<&str> = methods
        .iter()
        .filter(|method| method["result"]["schema"]["$ref"] == "#/components/schemas/Ack")
        .map(|method| method["name"].as_str().unwrap())
        .collect();
    acks.sort_unstable();
    assert_eq!(
        acks,
        [
            "debug.clear_breakpoint",
            "debug.clear_watchpoint",
            "debug.halt",
            "debug.reset",
            "debug.reset_halt",
            "debug.run",
            "debug.set_breakpoint",
            "debug.set_watchpoint",
            "debug.step",
            "debug.write_memory",
            "debug.write_register",
        ]
    );

    let schemas = &contract["components"]["schemas"];
    assert_eq!(
        schemas["RunState"]["enum"],
        serde_json::json!([
            "detached",
            "running",
            "halted",
            "recovering",
            "locked_up",
            "unknown"
        ])
    );
    assert_eq!(schemas["RunState"]["type"], "string");
    let mut outcomes = Vec::new();
    for variant in schemas["DetachResult"]["oneOf"].as_array().unwrap() {
        assert_eq!(variant["additionalProperties"], false, "{variant}");
        let properties = &variant["properties"];
        let resulting = properties["resulting_state"]["const"].as_str().unwrap();
        let outcome = properties["outcome"]["const"].as_str().unwrap();
        assert_eq!(outcome, format!("released_{resulting}"));
        let required = variant["required"].as_array().unwrap();
        for field in [
            "ok",
            "operation_id",
            "initial_state",
            "resulting_state",
            "outcome",
            "target_state_uncertain",
        ] {
            assert!(
                required.contains(&serde_json::json!(field)),
                "{outcome}: {field}"
            );
        }
        // Every outcome but seen running core needs reason
        assert_eq!(
            required.contains(&serde_json::json!("reason")),
            resulting != "running",
            "{outcome}"
        );
        if resulting == "unknown" {
            assert_eq!(properties["target_state_uncertain"]["const"], true);
        }
        outcomes.push(outcome.to_owned());
    }
    outcomes.sort_unstable();
    assert_eq!(
        outcomes,
        [
            "released_halted",
            "released_locked_up",
            "released_running",
            "released_unknown",
        ]
    );
}

// Detach reports state found for running or locked-up core
// Outcome released_unknown, uncertain, fits published schema
#[tokio::test]
async fn a_running_or_locked_up_core_is_reported_as_found_and_left_unknown() {
    for (label, extra, found) in [
        ("detach-running", &[][..], "running"),
        ("detach-lockup", &["--lock-up"][..], "locked_up"),
    ] {
        let log = command_log(label);
        let task = scripted_server("success", extra, &log).await;
        let mut owner = negotiated(&task).await;
        let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
        let status = attached.result.unwrap()["status"].clone();
        assert_eq!(status["run_state"], found, "{label}");
        let detached = rpc(
            &mut owner,
            "session.detach",
            serde_json::json!({"session_id": status["session_id"]}),
        )
        .await;
        let result = detached
            .result
            .unwrap_or_else(|| panic!("{label}: {:?}", detached.error));
        assert_fits_published_detach_result(&result);
        assert_eq!(result["initial_state"], found, "{label}");
        assert_eq!(result["resulting_state"], "unknown", "{label}");
        assert_eq!(result["outcome"], "released_unknown", "{label}");
        assert_eq!(result["reason"], "release_not_observed", "{label}");
        assert_eq!(result["target_state_uncertain"], true, "{label}");
        let listed = rpc(&mut owner, "session.list", serde_json::Value::Null).await;
        assert_eq!(
            listed.result.unwrap()["sessions"],
            serde_json::json!([]),
            "{label}"
        );
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// Worker detach is normal operation, issued then result under its id
#[tokio::test]
async fn the_detach_result_names_the_operation_its_events_carry() {
    let log = command_log("detach-events");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let subscribed = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    assert!(subscribed.result.is_some(), "{subscribed:?}");
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let detached = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    let result = detached.result.unwrap();
    assert_fits_published_detach_result(&result);
    let operation_id = result["operation_id"].clone();
    assert!(operation_id.as_u64().is_some(), "{result}");
    let phases: Vec<serde_json::Value> = quiet_notifications(&mut watcher)
        .await
        .iter()
        .map(|text| serde_json::from_str::<serde_json::Value>(text).unwrap())
        .filter(|event| {
            event["method"] == "session.operation"
                && event["params"]["operation"]["operation_id"] == operation_id
        })
        .map(|event| event["params"]["phase"].clone())
        .collect();
    assert_eq!(
        phases,
        [serde_json::json!("issued"), serde_json::json!("result")]
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Detach from non-lease connection refused -32011 before worker
// Session stays open, controller can detach
#[tokio::test]
async fn a_detach_without_the_lease_is_refused_and_releases_nothing() {
    let log = command_log("detach-observer");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let mut observer = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let params = serde_json::json!({"session_id": status["session_id"]});
    let refused = rpc(&mut observer, "session.detach", params.clone()).await;
    assert_eq!(refused.error.unwrap().code, -32011);
    assert_eq!(logged_commands(&log, "detach"), 0);
    assert_eq!(listed_status(&mut owner).await, status);
    let detached = rpc(&mut owner, "session.detach", params).await;
    let result = detached.result.unwrap();
    assert_fits_published_detach_result(&result);
    assert_eq!(result["outcome"], "released_unknown");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Published hub.status keeps 7 required fields, adds optional logging
// Ok with no stopped sink, degraded with one or two, each sink once
#[test]
fn the_contract_gives_hub_status_an_optional_log_health() {
    let contract = published_contract();
    let method = contract["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| method["name"] == "hub.status")
        .unwrap();
    assert_eq!(method["params"], serde_json::json!([]));
    let schema = &method["result"]["schema"];
    let mut required: Vec<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    required.sort_unstable();
    let existing = [
        "api_version",
        "discovery_path",
        "endpoint",
        "hub_version",
        "log_dir",
        "pid",
        "uptime_ms",
    ];
    assert_eq!(required, existing);
    let mut properties: Vec<&str> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    properties.sort_unstable();
    let mut expected = existing.to_vec();
    expected.push("logging");
    expected.sort_unstable();
    assert_eq!(properties, expected);
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["properties"]["logging"]["$ref"],
        "#/components/schemas/LogHealth"
    );

    let schemas = &contract["components"]["schemas"];
    let variants = schemas["LogHealth"]["oneOf"].as_array().unwrap();
    assert_eq!(variants.len(), 2);
    for variant in variants {
        assert_eq!(variant["additionalProperties"], false, "{variant}");
        assert_eq!(
            variant["required"],
            serde_json::json!(["state", "stopped_sinks"]),
            "{variant}"
        );
        let sinks = &variant["properties"]["stopped_sinks"];
        assert_eq!(
            sinks["items"]["$ref"], "#/components/schemas/StoppedSink",
            "{variant}"
        );
        let bounds = (sinks.get("minItems").cloned(), sinks["maxItems"].clone());
        match variant["properties"]["state"]["const"].as_str().unwrap() {
            "ok" => assert_eq!(bounds, (None, serde_json::json!(0))),
            "degraded" => {
                assert_eq!(bounds, (Some(serde_json::json!(1)), serde_json::json!(2)));
                let each_once: Vec<serde_json::Value> = ["hub", "session"]
                    .iter()
                    .map(|sink| {
                        serde_json::json!({
                            "contains": {"required": ["sink"], "properties": {"sink": {"const": sink}}},
                            "minContains": 0,
                            "maxContains": 1,
                        })
                    })
                    .collect();
                assert_eq!(sinks["allOf"], serde_json::json!(each_once), "{variant}");
            }
            other => panic!("a log state the contract does not name: {other}"),
        }
    }
    let states: Vec<&str> = variants
        .iter()
        .map(|variant| variant["properties"]["state"]["const"].as_str().unwrap())
        .collect();
    assert_eq!(states, ["ok", "degraded"]);

    let sink = &schemas["StoppedSink"];
    assert_eq!(sink["additionalProperties"], false);
    let mut sink_required: Vec<&str> = sink["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    sink_required.sort_unstable();
    assert_eq!(sink_required, ["reason", "sink"]);
    assert_eq!(
        sink["properties"]["sink"]["enum"],
        serde_json::json!(["hub", "session"])
    );
    assert_eq!(
        sink["properties"]["reason"]["enum"],
        serde_json::json!(["rotation_failed", "deletion_failed"])
    );
}

// Count of LogHealth variants logging fits
// Checks state, fields, sink count and each allOf rule bound
fn log_health_variants_fitting(contract: &serde_json::Value, logging: &serde_json::Value) -> usize {
    let fields = logging.as_object().unwrap();
    contract["components"]["schemas"]["LogHealth"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|variant| {
            let properties = &variant["properties"];
            let sinks = properties["stopped_sinks"].clone();
            let count = logging["stopped_sinks"]
                .as_array()
                .map_or(u64::MAX, |list| list.len() as u64);
            let mut names: Vec<&str> = fields.keys().map(String::as_str).collect();
            names.sort_unstable();
            let mut required: Vec<&str> = variant["required"]
                .as_array()
                .unwrap()
                .iter()
                .map(|name| name.as_str().unwrap())
                .collect();
            required.sort_unstable();
            let rules_hold = sinks["allOf"].as_array().is_none_or(|rules| {
                rules.iter().all(|rule| {
                    let sink = &rule["contains"]["properties"]["sink"]["const"];
                    let matching = logging["stopped_sinks"].as_array().map_or(0, |list| {
                        list.iter().filter(|item| item["sink"] == *sink).count() as u64
                    });
                    matching >= rule["minContains"].as_u64().unwrap_or(1)
                        && matching <= rule["maxContains"].as_u64().unwrap_or(u64::MAX)
                })
            });
            names == required
                && logging["state"] == properties["state"]["const"]
                && count >= sinks["minItems"].as_u64().unwrap_or(0)
                && count <= sinks["maxItems"].as_u64().unwrap_or(u64::MAX)
                && rules_hold
        })
        .count()
}

// Hub with log file reports logging ok, fits published schema
// Hub without one in same process never reports it
#[tokio::test]
async fn a_hub_with_a_log_and_a_hub_without_report_logging_independently() {
    let contract = published_contract();
    let run_dir = fresh_run_dir("opi-hub-status-two-hubs");
    let without = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog())
            .with_directories(run_dir.join("plain.json"), run_dir.join("plain-logs")),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut first = negotiated(&without).await;
    let before = rpc(&mut first, "hub.status", serde_json::Value::Null).await;
    assert!(before.result.unwrap().get("logging").is_none());

    let log: &'static HubLog = Box::leak(Box::new(HubLog::open(&run_dir.join("logs")).unwrap()));
    let with = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog())
            .with_directories(run_dir.join("endpoint.json"), run_dir.join("logs"))
            .with_hub_log(log),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    for round in 0..2 {
        let mut logged = negotiated(&with).await;
        let status = rpc(&mut logged, "hub.status", serde_json::Value::Null)
            .await
            .result
            .unwrap();
        assert_eq!(
            status["logging"],
            serde_json::json!({"state": "ok", "stopped_sinks": []}),
            "round {round}"
        );
        assert_eq!(
            log_health_variants_fitting(&contract, &status["logging"]),
            1,
            "round {round}"
        );
        assert_eq!(
            status["log_dir"],
            run_dir.join("logs").to_string_lossy().as_ref()
        );
        let mut plain = negotiated(&without).await;
        let status = rpc(&mut plain, "hub.status", serde_json::Value::Null)
            .await
            .result
            .unwrap();
        assert!(status.get("logging").is_none(), "round {round}: {status}");
    }
    with.shutdown().await;
    without.shutdown().await;
    let _ = std::fs::remove_dir_all(run_dir);
}

// Set only in internal-failure opi-hub child process (its data dir)
const CHILD_HUB_DIR: &str = "OPI_HUB_TEST_CHILD_DIR";
const INTERNAL_FAILURE_TEST: &str =
    "a_panic_under_the_hub_lock_closes_every_client_and_a_new_hub_starts";
// Bound from injected panic to opi-hub exit and each client close
const INTERNAL_FAILURE_BOUND: Duration = Duration::from_secs(2);
// Scripted slow-write delay plus slack for its command log line
// Line written just before worker sleeps
const SLOW_WRITE: Duration = Duration::from_secs(3);
const WRITE_LOG_SLACK: Duration = Duration::from_millis(250);
const CHILD_READY_BOUND: Duration = Duration::from_secs(30);
const FAILURE_LINE: &str =
    "opi-hub: internal failure: a panic while the opi-hub lock was held; exiting";

fn host_platform() -> HostPlatform {
    if cfg!(windows) {
        HostPlatform::Windows
    } else {
        HostPlatform::Linux
    }
}

fn data_dir_directories(data_dir: &Path) -> HubDirectories {
    HubDirectories::resolve(
        Some(data_dir),
        &std::collections::BTreeMap::new(),
        host_platform(),
    )
    .unwrap()
}

// Real hub process: this test binary rerun as hub, binary setup
// Scripted worker with slow writes
struct ChildHub {
    process: std::process::Child,
    endpoint: String,
    run_dir: PathBuf,
    stderr: thread::JoinHandle<String>,
}

impl ChildHub {
    fn start(data_dir: &Path) -> Self {
        use std::io::{BufRead, Read};
        let mut process = opi_spawn::rerun_test(
            INTERNAL_FAILURE_TEST,
            &[(CHILD_HUB_DIR, data_dir.as_os_str())],
        )
        .unwrap();
        let stdout = std::io::BufReader::new(process.stdout.take().unwrap());
        let (ready, endpoint) = std::sync::mpsc::channel();
        thread::spawn(move || {
            // libtest names test first on same line
            for line in stdout.lines().map_while(Result::ok) {
                if let Some((_, endpoint)) = line.split_once("READY ") {
                    let _ = ready.send(endpoint.to_owned());
                }
            }
        });
        let mut errors = process.stderr.take().unwrap();
        let stderr = thread::spawn(move || {
            let mut text = String::new();
            let _ = errors.read_to_string(&mut text);
            text
        });
        let endpoint = endpoint
            .recv_timeout(CHILD_READY_BOUND)
            .expect("the child opi-hub printed no READY line");
        Self {
            process,
            endpoint,
            run_dir: data_dir_directories(data_dir).run_dir,
            stderr,
        }
    }

    fn send(&mut self, line: &str) {
        use std::io::Write;
        let stdin = self.process.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    async fn exit_code(&mut self, by: Instant) -> Option<i32> {
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                return status.code();
            }
            assert!(Instant::now() < by, "the child opi-hub is still running");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

// Child hub built as main does, runs until parent says panic or stop
async fn child_hub(data_dir: PathBuf) {
    let directories = data_dir_directories(&data_dir);
    let mut guard = acquire(&directories.run_dir).await.unwrap();
    let hub_log = opi_hub::install_hub_log(HubLog::open(&directories.log_dir).unwrap());
    let commands = data_dir.join("worker-commands");
    let exit_marker = data_dir.join("worker-exit");
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            worker_path(),
            &[
                "slow-write",
                "--command-log",
                commands.to_str().unwrap(),
                "--exit-marker",
                exit_marker.to_str().unwrap(),
            ],
        ),
        deadlines: CommandDeadlines::FROZEN,
        discovery_deadline: CommandDeadlines::FROZEN.short,
        ..supervisor_config("slow-write", 16)
    };
    let state = RpcState::with_supervisor(config, shipped_catalog())
        .with_directories(directories.discovery_path(), directories.log_dir.clone())
        .with_hub_log(hub_log)
        .exit_on_internal_failure();
    let task = HubServer::for_test_in(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        state.clone(),
        &directories.run_dir,
    )
    .unwrap()
    .poll_status(STATUS_POLL_INTERVAL)
    .spawn()
    .await
    .unwrap();
    let endpoint = format!("wss://{}", task.local_addr());
    guard
        .publish(&DiscoveryRecord {
            pid: std::process::id(),
            endpoint: endpoint.clone(),
            api_version: RPC_API_VERSION.into(),
            started_at_ms: unix_time_ms(),
        })
        .unwrap();
    println!("READY {endpoint}");
    let order = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        line
    })
    .await
    .unwrap();
    if order.trim() == "panic" {
        state.panic_under_lock();
    }
    task.shutdown().await;
    drop(guard);
}

async fn negotiated_at(endpoint: &str, run_dir: &Path) -> Socket {
    let mut socket = dial_test_hub(endpoint, run_dir).await.unwrap();
    let negotiation = rpc(
        &mut socket,
        "hub.negotiate",
        serde_json::to_value(HubNegotiateParams {
            client_api_version: RPC_API_VERSION.to_owned(),
        })
        .unwrap(),
    )
    .await;
    let negotiation: HubNegotiateResult =
        serde_json::from_value(negotiation.result.unwrap()).unwrap();
    assert!(negotiation.accepted);
    socket
}

// Connection ends before by with no reply
// Close, reset or stream end, notifications may come first
async fn closed_without_reply(socket: &mut Socket, by: Instant) {
    loop {
        let frame = tokio::time::timeout_at(by.into(), socket.next())
            .await
            .expect("the connection is still open");
        match frame {
            None | Some(Err(_) | Ok(Message::Close(_))) => return,
            Some(Ok(Message::Text(text))) => {
                let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert!(frame.get("id").is_none(), "a reply after the panic: {text}");
            }
            Some(Ok(_)) => {}
        }
    }
}

fn lines_of(path: &Path, line: &str) -> usize {
    logged(path).iter().filter(|logged| *logged == line).count()
}

// Time the file first holds more than seen copies of line (until by)
async fn appears(path: &Path, line: &str, seen: usize, by: Instant) -> Instant {
    loop {
        if lines_of(path, line) > seen {
            return Instant::now();
        }
        assert!(Instant::now() < by, "{} never had {line}", path.display());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

// Panic under hub lock: one log line, internal-failure exit, clients
// closed unanswered, worker ends write, next hub takes stale lock
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panic_under_the_hub_lock_closes_every_client_and_a_new_hub_starts() {
    if let Some(data_dir) = std::env::var_os(CHILD_HUB_DIR) {
        return child_hub(PathBuf::from(data_dir)).await;
    }
    let data_dir = fresh_run_dir("opi-hub-internal-failure");
    let commands = data_dir.join("worker-commands");
    let exit_marker = data_dir.join("worker-exit");
    let mut hub = ChildHub::start(&data_dir);
    let mut writer = negotiated_at(&hub.endpoint, &hub.run_dir).await;
    let mut idle = negotiated_at(&hub.endpoint, &hub.run_dir).await;
    let attached = attach(&mut writer, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let write = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "debug.write_memory",
        "params": session_params(
            "debug.write_memory",
            &session,
            &serde_json::json!({"address": 0x2000_0000_u32, "data": "AAAA"}),
        ),
    });
    writer
        .send(Message::Text(write.to_string().into()))
        .await
        .unwrap();
    let write_seen = appears(&commands, "write_memory", 0, Instant::now() + SLOW_WRITE).await;
    // Detection workers already stopped
    let stopped_before = lines_of(&exit_marker, "stopped");
    hub.send("panic");
    let bound = Instant::now() + INTERNAL_FAILURE_BOUND;
    assert_eq!(
        hub.exit_code(bound).await,
        Some(opi_hub::INTERNAL_FAILURE_EXIT_CODE)
    );
    assert_eq!(
        lines_of(&exit_marker, "stopped"),
        stopped_before,
        "the worker stopped with opi-hub"
    );
    closed_without_reply(&mut writer, bound).await;
    closed_without_reply(&mut idle, bound).await;
    // Worker runs write to end, then finds opi-hub gone
    let stopped = appears(
        &exit_marker,
        "stopped",
        stopped_before,
        write_seen + SLOW_WRITE + INTERNAL_FAILURE_BOUND,
    )
    .await;
    let ran = stopped.duration_since(write_seen);
    assert!(
        ran + WRITE_LOG_SLACK >= SLOW_WRITE,
        "the worker stopped {ran:?} after the write began"
    );
    let stderr = hub.stderr.join().unwrap();
    assert_eq!(
        stderr.lines().filter(|line| *line == FAILURE_LINE).count(),
        1,
        "{stderr}"
    );
    let log_file = data_dir_directories(&data_dir).log_dir.join("hub.log");
    let log = std::fs::read_to_string(log_file).unwrap_or_default();
    assert_eq!(
        log.lines()
            .filter(|line| line.ends_with(FAILURE_LINE))
            .count(),
        1,
        "{log}"
    );
    // Next opi-hub on same data directory takes stale lock over
    let mut next = ChildHub::start(&data_dir);
    let mut client = negotiated_at(&next.endpoint, &next.run_dir).await;
    let status = rpc(&mut client, "hub.status", serde_json::Value::Null).await;
    assert_eq!(status.result.unwrap()["api_version"], RPC_API_VERSION);
    let attached = attach(&mut client, serde_json::json!({})).await;
    assert!(attached.result.is_some(), "{attached:?}");
    next.send("stop");
    assert_eq!(
        next.exit_code(Instant::now() + CHILD_READY_BOUND).await,
        Some(0)
    );
    let _ = next.stderr.join();
    let _ = std::fs::remove_dir_all(data_dir);
}

// Client gone without close frame logged lost with socket error
// Logged under connection number, which only attach tells client
#[tokio::test]
async fn a_client_gone_without_a_close_frame_is_logged_with_the_socket_error() {
    let data_dir = fresh_run_dir("opi-hub-lost-client");
    let mut hub = ChildHub::start(&data_dir);
    let mut socket = negotiated_at(&hub.endpoint, &hub.run_dir).await;
    let attached = attach(&mut socket, serde_json::json!({})).await;
    let connection = attached.result.unwrap()["status"]["controller"]["connection_id"].clone();
    drop(socket);
    let log_file = data_dir_directories(&data_dir).log_dir.join("hub.log");
    let deadline = Instant::now() + CANCELLATION_BOUND;
    let line = loop {
        let log = std::fs::read_to_string(&log_file).unwrap_or_default();
        if let Some(line) = log.lines().find(|line| line.contains(" ended: lost, ")) {
            break line.to_owned();
        }
        assert!(Instant::now() < deadline, "no lost line in hub.log: {log}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let (head, text) = line.split_once(" ended: lost, ").unwrap();
    assert!(
        head.ends_with(&format!("opi-hub: connection {connection}")),
        "{line}"
    );
    assert!(!text.is_empty(), "{line}");
    assert_ne!(text, "the stream ended without a close frame", "{line}");
    hub.send("stop");
    assert_eq!(
        hub.exit_code(Instant::now() + CHILD_READY_BOUND).await,
        Some(0)
    );
    let _ = hub.stderr.join();
    let _ = std::fs::remove_dir_all(data_dir);
}

// Set only in timing child processes (timing variable 1 or 0)
const TIMING_CHILD: &str = "OPI_HUB_TEST_TIMING_CHILD";
const TIMING_TEST: &str = "timing_lines_record_restarts_rebuilds_and_waits_only_with_timing_on";
// Uniform deadline timing child reads run out
const TIMING_CHILD_DEADLINE: Duration = Duration::from_secs(1);
const TIMING_CHILD_BOUND: Duration = Duration::from_mins(1);
// Halt meets fresh slow-status exchange (waits for most of it)
const STATUS_WAIT_FLOOR: Duration = Duration::from_millis(100);

// Timing child: read timeout restarts and rebuilds, halt waits status
// Then a supervisor with no restarts left meets timeout
async fn timing_child() {
    let log = command_log("restart-timing");
    let task = resolve_server("timeout-on-read", &log, TIMING_CHILD_DEADLINE).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let lost = read_memory(&mut owner, &session).await;
    assert_eq!(lost.error.unwrap().code, -32023);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);

    let log = command_log("status-wait-timing");
    let task = polled_server("slow-status", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    next_status(&log, logged_commands(&log, "status")).await;
    let halted = rpc(
        &mut owner,
        "debug.halt",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);

    let worker = WorkerSupervisor::start(SupervisorConfig {
        deadlines: CommandDeadlines::uniform(TIMING_CHILD_DEADLINE),
        max_restarts: 0,
        ..supervisor_config("timeout-on-read", 4)
    })
    .unwrap();
    attach_worker(&worker);
    let read = worker.request(WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    });
    assert_eq!(read, Err(WorkerError::Timeout));
    let _ = worker.shutdown();
}

// Stderr of test rerun as timing child (timing variable set to timing)
fn timing_child_stderr(test: &str, timing: &str) -> String {
    let child = opi_spawn::rerun_test(
        test,
        &[
            (TIMING_CHILD, std::ffi::OsStr::new("1")),
            (opi_protocol::TIMING_ENV, std::ffi::OsStr::new(timing)),
        ],
    )
    .unwrap();
    let output =
        opi_spawn::wait_rerun(child, TIMING_CHILD_BOUND).expect("the timing child did not finish");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{stderr}");
    stderr
}

// Session workers in order: attach, restart, rebuild, second hub attach
// No line from other workers
fn session_worker_lines_in_order(lines: &[&str], stderr: &str) {
    let workers: Vec<_> = lines.iter().copied().map(timing_fields).collect();
    let events: Vec<_> = workers.iter().map(|fields| fields["event"]).collect();
    assert_eq!(events, ["start", "restart", "start", "start"], "{stderr}");
    let generations: Vec<_> = workers.iter().map(|fields| fields["generation"]).collect();
    assert_eq!(generations, ["1", "2", "1", "1"], "{stderr}");
    let sessions: Vec<_> = workers.iter().map(|fields| fields["session"]).collect();
    assert!(
        sessions[..3].iter().all(|session| *session == sessions[0]),
        "{stderr}"
    );
    assert_ne!(sessions[3], sessions[0], "{stderr}");
    for fields in &workers {
        assert!(fields["session"].starts_with("sess-"), "{fields:?}");
        assert!(
            fields["pid"].parse::<u32>().is_ok_and(|pid| pid != 0),
            "{fields:?}"
        );
        let class = if cfg!(windows) {
            "above-normal"
        } else {
            "normal"
        };
        assert_eq!(fields.get("priority"), Some(&class), "{fields:?}");
    }
    assert_ne!(workers[0]["pid"], workers[1]["pid"], "{stderr}");
}

// Fields of one TIMING line (key=value parts after its kind)
fn timing_fields(line: &str) -> std::collections::BTreeMap<&str, &str> {
    line.split_whitespace()
        .skip(2)
        .filter_map(|part| part.split_once('='))
        .collect()
}

fn numeric(fields: &std::collections::BTreeMap<&str, &str>, keys: &[&str], line: &str) {
    for key in keys {
        assert!(
            fields
                .get(key)
                .is_some_and(|value| value.parse::<u128>().is_ok()),
            "{key} in {line}"
        );
    }
}

#[tokio::test]
async fn timing_lines_record_restarts_rebuilds_and_waits_only_with_timing_on() {
    if std::env::var_os(TIMING_CHILD).is_some() {
        return timing_child().await;
    }
    // Same commands, restarts and rebuild with timing off print no line
    let quiet = timing_child_stderr(TIMING_TEST, "0");
    assert!(!quiet.contains("TIMING "), "{quiet}");

    let stderr = timing_child_stderr(TIMING_TEST, "1");
    // libtest may print on same line before child line
    let timing: Vec<&str> = stderr
        .lines()
        .filter_map(|line| line.find("TIMING ").map(|at| &line[at..]))
        .collect();
    for line in &timing {
        numeric(&timing_fields(line), &["at_unix_ms"], line);
    }
    let of_kind = |kind: &str| -> Vec<&str> {
        timing
            .iter()
            .copied()
            .filter(|line| line.split_whitespace().nth(1) == Some(kind))
            .collect()
    };
    let restarts = of_kind("hub-worker-restart");
    assert_eq!(restarts.len(), 2, "{stderr}");
    for line in &restarts {
        let restart = timing_fields(line);
        assert_eq!(restart["cause"], "timeout", "{line}");
        numeric(
            &restart,
            &["generation", "kill_us", "spawn_us", "hello_us", "total_us"],
            line,
        );
    }
    let outcomes: Vec<_> = restarts
        .iter()
        .map(|line| timing_fields(line)["outcome"])
        .collect();
    assert_eq!(outcomes, ["ok", "exhausted"], "{stderr}");
    // First worker is generation 1, so replacement is 2
    assert_eq!(
        timing_fields(restarts[0])["generation"],
        "2",
        "{}",
        restarts[0]
    );
    // Nothing started for restart past budget
    let exhausted = timing_fields(restarts[1]);
    assert_eq!(
        (exhausted["spawn_us"], exhausted["hello_us"]),
        ("0", "0"),
        "{}",
        restarts[1]
    );
    let rebuilds = of_kind("hub-rebuild");
    assert_eq!(rebuilds.len(), 1, "{stderr}");
    let rebuild = timing_fields(rebuilds[0]);
    assert_eq!(rebuild["cause"], "OperationTimedOut", "{}", rebuilds[0]);
    assert_eq!(rebuild["outcome"], "rebuilt", "{}", rebuilds[0]);
    numeric(
        &rebuild,
        &["start_us", "reattach_us", "total_us"],
        rebuilds[0],
    );
    session_worker_lines_in_order(&of_kind("hub-session-worker"), &stderr);
    let rpc_line = |method: &str| {
        let line = of_kind("hub-rpc")
            .into_iter()
            .find(|line| line.contains(&format!(" method={method} ")))
            .unwrap_or_else(|| panic!("no {method} line in {stderr}"));
        timing_fields(line)
    };
    // Timed-out read with nothing waiting ahead
    let read = rpc_line("debug.read_memory");
    assert_eq!(read["outcome"], "-32023");
    assert_eq!(read["waiting"], "0");
    // Halt waited for status exchange, line counts only earlier waiters
    let halt = rpc_line("debug.halt");
    assert_eq!(halt["outcome"], "ok");
    assert_eq!(halt["waiting"], "0");
    let total: u128 = halt["total_us"].parse().unwrap();
    assert!(total >= STATUS_WAIT_FLOOR.as_micros(), "{halt:?}");
    for line in of_kind("hub-worker") {
        numeric(&timing_fields(line), &["queue_depth"], line);
    }
    let workers = of_kind("worker");
    assert!(!workers.is_empty(), "{stderr}");
    for line in workers {
        let fields = timing_fields(line);
        assert_eq!(fields["engine"], "scripted", "{line}");
        numeric(&fields, &["probe_us", "overhead_us"], line);
        assert!(
            ["unmeasured", "0"].contains(&fields["probe_scopes"]),
            "{line}"
        );
    }
    assert!(
        of_kind("worker")
            .iter()
            .any(|line| timing_fields(line)["probe_scopes"] == "unmeasured"),
        "{stderr}"
    );
    for line in of_kind("hub-rpc") {
        numeric(&timing_fields(line), &["exchanges"], line);
    }
}

const EXCHANGES_TEST: &str = "hub_rpc_lines_count_the_worker_requests_of_each_command";

// Exchanges child: 4-byte read, register list, unwaited halt, RTT
// subscribe then 4-byte read, polled halt waiting for status
async fn exchanges_child() {
    use std::io::Write as _;
    let log = command_log("exchanges-timing");
    let task = scripted_server("slow-status", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let read = read_memory(&mut owner, &session).await;
    assert!(read.result.is_some(), "{read:?}");
    let listed = rpc(
        &mut owner,
        "debug.list_registers",
        serde_json::json!({"session_id": session}),
    )
    .await;
    // Register count goes to parent through child stderr
    let registers = listed.result.unwrap()["registers"]
        .as_array()
        .unwrap()
        .len();
    // Straight to stderr, libtest captures eprintln in passing tests
    let _ = writeln!(std::io::stderr(), "EXCHANGES-CHILD registers={registers}");
    let halted = rpc(
        &mut owner,
        "debug.halt",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);

    let log = command_log("exchanges-rtt-timing");
    let task = scripted_server("rtt", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let subscribed = rpc(
        &mut owner,
        "rtt.subscribe",
        serde_json::json!({"session_id": session, "channel": 0}),
    )
    .await;
    let _ = writeln!(
        std::io::stderr(),
        "EXCHANGES-CHILD subscribed={}",
        subscribed.result.is_some()
    );
    let read = read_memory(&mut owner, &session).await;
    assert!(read.result.is_some(), "{read:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);

    let log = command_log("exchanges-wait-timing");
    let task = polled_server("slow-status", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    next_status(&log, logged_commands(&log, "status")).await;
    let halted = rpc(
        &mut owner,
        "debug.halt",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Hub-rpc exchanges counts own worker requests: 4-byte read 1,
// register list 1 plus one per register, halt same with or without wait
#[tokio::test]
async fn hub_rpc_lines_count_the_worker_requests_of_each_command() {
    if std::env::var_os(TIMING_CHILD).is_some() {
        return exchanges_child().await;
    }
    let stderr = timing_child_stderr(EXCHANGES_TEST, "1");
    let rpc_lines = |method: &str| -> Vec<std::collections::BTreeMap<&str, &str>> {
        stderr
            .lines()
            .filter_map(|line| line.find("TIMING hub-rpc ").map(|at| &line[at..]))
            .filter(|line| line.contains(&format!(" method={method} ")))
            .map(timing_fields)
            .collect()
    };
    assert!(
        stderr.contains("EXCHANGES-CHILD subscribed=true"),
        "{stderr}"
    );
    let reads = rpc_lines("debug.read_memory");
    assert_eq!(reads.len(), 2, "{stderr}");
    for read in &reads {
        assert_eq!(read["exchanges"], "1", "{read:?}");
    }
    let registers: u64 = stderr
        .lines()
        .find_map(|line| line.split("EXCHANGES-CHILD registers=").nth(1))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(registers > 0, "{stderr}");
    let lists = rpc_lines("debug.list_registers");
    assert_eq!(lists.len(), 1, "{stderr}");
    assert_eq!(
        lists[0]["exchanges"],
        (1 + registers).to_string(),
        "{stderr}"
    );
    let halts = rpc_lines("debug.halt");
    assert_eq!(halts.len(), 2, "{stderr}");
    let waited: u128 = halts[1]["total_us"].parse().unwrap();
    assert!(waited >= STATUS_WAIT_FLOOR.as_micros(), "{:?}", halts[1]);
    assert_eq!(halts[0]["exchanges"], halts[1]["exchanges"], "{stderr}");
}

// Halt and reset-halt pass timeout_ms as sent, 0 and 4750 ms too
// 1000 ms when absent, refused value sends nothing
#[tokio::test]
async fn a_halt_timeout_reaches_the_worker_as_sent_and_is_1000_when_absent() {
    let log = command_log("halt-timeout");
    let task = scripted_server("success", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    for (method, tag) in [("debug.halt", "halt"), ("debug.reset_halt", "reset_halt")] {
        for (sent, waited) in [
            (Some(200), 200),
            (None, 1000),
            (Some(0), 0),
            (Some(4750), 4750),
        ] {
            let mut params = serde_json::json!({"session_id": session, "client_id": "cli"});
            if let Some(sent) = sent {
                params["timeout_ms"] = sent.into();
            }
            let reply = rpc(&mut owner, method, params).await;
            assert!(reply.result.is_some(), "{method} {sent:?}: {reply:?}");
            let lines = logged(&log);
            assert!(
                lines.ends_with(&[tag.to_owned(), format!("{tag} {waited}")]),
                "{method} {sent:?}: {lines:?}"
            );
        }
        let before = logged(&log);
        let refused = rpc(
            &mut owner,
            method,
            serde_json::json!({"session_id": session, "client_id": "cli", "timeout_ms": 4751}),
        )
        .await;
        let error = refused.error.unwrap();
        assert_eq!(error.code, -32602, "{method}: {error:?}");
        assert_eq!(logged(&log), before, "{method}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Command scripted worker logged right after first flash
// Skips flash line size, reset and run lines
fn after_the_flash(log: &Path) -> Option<String> {
    let commands = logged(log);
    let flash_at = commands.iter().position(|line| line == "flash_program")?;
    commands[flash_at + 1..]
        .iter()
        .find(|line| {
            !line.starts_with("line_bytes ")
                && !line.starts_with("reset ")
                && !line.starts_with("run ")
        })
        .cloned()
}

// Halted session reads running after program, one state change
// Observer status says running, next worker command is hub status
#[tokio::test]
async fn a_flash_from_a_halted_session_reads_the_core_running_after_it() {
    let log = command_log("status-after-flash");
    let task = progress_server("fill-progress", &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let named = serde_json::json!({"session_id": session});
    let halt = serde_json::json!({"timeout_ms": 100});
    let halted = rpc(
        &mut owner,
        "debug.halt",
        session_params("debug.halt", &session, &halt),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    let before = rpc(&mut watcher, "session.status", named.clone()).await;
    assert_eq!(before.result.unwrap()["run_state"], "halted");
    let flashed = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    assert!(flashed.result.is_some(), "{flashed:?}");
    up_to_operation_result(&mut watcher).await;
    let changed = notification(&mut watcher).await;
    assert_eq!(changed.method, "session.state_changed", "{changed:?}");
    assert_eq!(changed.params.unwrap()["status"]["run_state"], "running");
    quiet(&mut watcher).await;
    let observed = rpc(&mut watcher, "session.status", named).await;
    assert_eq!(observed.result.unwrap()["run_state"], "running");
    assert_eq!(
        after_the_flash(&log).as_deref(),
        Some("status"),
        "{:?}",
        logged(&log)
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Restarted program from the halt of the attach: one state change to the
// breakpoint the core reports, as status says
#[tokio::test]
async fn a_restarted_program_reads_the_halt_its_status_reports() {
    let flashed = program_from_a_self_halting_core("fill-progress", "debug.halt").await;
    assert_eq!(flashed.before["stop_reason"], "reset");
    let result = flashed.reply.as_ref().expect("program succeeds");
    assert_eq!(result["outcome"], "verified");
    for status in [&flashed.changed, &flashed.after] {
        assert_eq!(status["run_state"], "halted", "{status}");
        assert_eq!(status["stop_reason"], "breakpoint", "{status}");
    }
}

// Program whose run reset failed answers -32028 with bytes written
// Not restarted, status as read
#[tokio::test]
async fn a_program_whose_run_reset_failed_reads_the_breakpoint_its_status_reports() {
    let flashed = program_from_a_self_halting_core("reset-fails-after-program", "debug.halt").await;
    assert_eq!(flashed.before["stop_reason"], "reset");
    let error = flashed.reply.as_ref().expect_err("program_reset_failed");
    assert_eq!(error["code"], -32028, "{error}");
    let data = &error["data"];
    assert_eq!(data["code"], "program_reset_failed", "{error}");
    assert_eq!(data["action"], "check_target", "{error}");
    assert_eq!(data["target_state_uncertain"], false, "{error}");
    assert_eq!(data["outcome"], "verified", "{error}");
    assert_eq!(data["bytes_written"], 1, "{error}");
    // Result event carries reply error and flash summary
    assert_eq!(flashed.event["error"], *data, "{}", flashed.event);
    assert_event_code(&flashed.event, error["code"].as_i64().unwrap());
    assert_eq!(
        flashed.event["summary"]["bytes_written"], 1,
        "{}",
        flashed.event
    );
    // No recovery exchange, status read is only command after it
    assert_eq!(
        flashed.after_flash,
        ["reset run", RUN_RESET_FAILED, "status"]
    );
    for status in [&flashed.changed, &flashed.after] {
        assert_eq!(status["run_state"], "halted", "{status}");
        assert_eq!(status["stop_reason"], "breakpoint", "{status}");
    }
}

// Verify mismatch from a running session reads its status as read
#[tokio::test]
async fn a_program_whose_readback_differs_reads_the_breakpoint_its_status_reports() {
    let flashed = program_from_a_self_halting_core("verify-failed-on-program", "debug.run").await;
    assert_eq!(flashed.before["run_state"], "running");
    let result = flashed.reply.as_ref().expect("program answers");
    assert_eq!(result["outcome"], "verify_failed");
    for status in [&flashed.changed, &flashed.after] {
        assert_eq!(status["run_state"], "halted", "{status}");
        assert_eq!(status["stop_reason"], "breakpoint", "{status}");
    }
}

// Verify mismatch from user halt keeps user_halt: readback fails
// before program step, so core stays put
#[tokio::test]
async fn a_program_whose_readback_differs_from_a_user_halt_keeps_user_halt() {
    let log = command_log("readback-differs-user-halt");
    let task = progress_server(
        "verify-failed-on-program",
        &[],
        &log,
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = running_flash_session(&mut owner).await;
    let named = serde_json::json!({"session_id": session});
    let halt = serde_json::json!({"timeout_ms": 100});
    let halted = rpc(
        &mut owner,
        "debug.halt",
        session_params("debug.halt", &session, &halt),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    let flashed = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    let result = answer_of(flashed).expect("program answers");
    assert_eq!(result["outcome"], "verify_failed", "{result}");
    let status = rpc(&mut owner, "session.status", named).await;
    let status = status.result.unwrap();
    assert_eq!(status["run_state"], "halted", "{status}");
    assert_eq!(status["stop_reason"], "user_halt", "{status}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Erase on F030 halted by debug.halt
//   return: erase answer and status read after it
async fn erase_from_a_user_halt(
    scenario: &str,
) -> (
    Result<serde_json::Value, serde_json::Value>,
    serde_json::Value,
) {
    let log = command_log(&format!("erase-halt-{scenario}"));
    let task = progress_server(scenario, &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let session = running_flash_session(&mut owner).await;
    let halt = serde_json::json!({"timeout_ms": 100});
    let halted = rpc(
        &mut owner,
        "debug.halt",
        session_params("debug.halt", &session, &halt),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    let erased = rpc(
        &mut owner,
        "flash.erase",
        session_params("flash.erase", &session, &f030_erase()),
    )
    .await;
    let reply = answer_of(erased);
    let status = status_of(&mut owner, &session).await;
    assert_eq!(logged_commands(&log, "flash_erase"), 1);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    (reply, status)
}

// Erase that kept core keeps halt reason status reads
#[tokio::test]
async fn a_kept_erase_from_a_user_halt_reads_its_status() {
    let (reply, status) = erase_from_a_user_halt("success").await;
    let result = reply.expect("erase succeeds");
    assert!(result.get("warnings").is_none(), "{result}");
    assert_eq!(status["run_state"], "halted", "{status}");
    assert_eq!(status["stop_reason"], "user_halt", "{status}");
}

// Erase that could not keep core warns, its flash routines ran after the reset
#[tokio::test]
async fn a_fallback_erase_answers_its_warning_and_reads_its_status() {
    let (reply, status) = erase_from_a_user_halt("keep-core-refused").await;
    let result = reply.expect("erase succeeds");
    assert_eq!(
        result["warnings"],
        serde_json::json!([opi_protocol::FALLBACK_ERASE_WARNING]),
        "{result}"
    );
    assert_eq!(status["run_state"], "halted", "{status}");
    assert_eq!(status["stop_reason"], "user_halt", "{status}");
}

// ELF program whose run reset failed (worker block reset path)
// answers -32028 with bytes written, no recovery, status as read
#[tokio::test]
async fn a_run_reset_failure_after_an_elf_image_answers_program_reset_failed() {
    let (error, after_flash, status) = elf_program_whose_run_reset_fails("elf", &[]).await;
    assert_reset_failed(&error, ELF_HEADER_BYTES);
    // Hub status read after program, then the one from this test
    assert_eq!(
        after_flash,
        ["reset run", RUN_RESET_FAILED, "status", "status"]
    );
    assert_eq!(status["run_state"], "halted", "{status}");
    assert_eq!(status["stop_reason"], "breakpoint", "{status}");
}

// Reply held after settle still answers -32028 with outcome and bytes
// No timeout or recovery, status as read
#[tokio::test]
async fn a_held_reply_whose_run_reset_failed_still_answers_program_reset_failed() {
    let held = ["--settle-delay-ms", "500"];
    let (error, after_flash, status) = elf_program_whose_run_reset_fails("elf-held", &held).await;
    assert_reset_failed(&error, ELF_HEADER_BYTES);
    // Reply held (settled line), then status read only
    let settled: Vec<_> = after_flash
        .iter()
        .filter(|line| line.starts_with("settled "))
        .collect();
    assert_eq!(settled.len(), 1, "{after_flash:?}");
    let rest: Vec<_> = after_flash
        .iter()
        .filter(|line| !line.starts_with("settled "))
        .collect();
    assert_eq!(rest, ["reset run", RUN_RESET_FAILED, "status", "status"]);
    assert_eq!(status["run_state"], "halted", "{status}");
    assert_eq!(status["stop_reason"], "breakpoint", "{status}");
}

// Scripted worker log line for failed run reset
const RUN_RESET_FAILED: &str = "program-reset-run-failed";

// Logged worker commands and steps, without line_bytes size lines
fn worker_commands(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter(|line| !line.starts_with("line_bytes "))
        .cloned()
        .collect()
}

// First 7 ELF header bytes (7F E L F 01 01 01) in base64
const ELF_HEADER: &str = "f0VMRgEBAQ==";
const ELF_HEADER_BYTES: u64 = 7;

fn assert_reset_failed(error: &serde_json::Value, bytes: u64) {
    assert_eq!(error["code"], -32028, "{error}");
    let data = &error["data"];
    assert_eq!(data["code"], "program_reset_failed", "{error}");
    assert_eq!(data["action"], "check_target", "{error}");
    assert_eq!(data["target_state_uncertain"], false, "{error}");
    assert_eq!(data["outcome"], "verified", "{error}");
    assert_eq!(data["bytes_written"], bytes, "{error}");
}

// ELF program on self-halting F030 with failing run reset
//   return: error, worker commands after program, status then
async fn elf_program_whose_run_reset_fails(
    label: &str,
    extra: &[&str],
) -> (serde_json::Value, Vec<String>, serde_json::Value) {
    let log = command_log(&format!("reset-failed-{label}"));
    let mut args = vec!["--self-halt", "breakpoint"];
    args.extend_from_slice(extra);
    let task = progress_server(
        "reset-fails-after-program",
        &args,
        &log,
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let image = serde_json::json!({"format": "elf", "image": ELF_HEADER});
    let params = session_params("flash.program", &session, &image);
    let flashed = rpc(&mut owner, "flash.program", params).await;
    assert!(flashed.result.is_none(), "{flashed:?}");
    let error = serde_json::to_value(flashed.error.unwrap()).unwrap();
    let named = serde_json::json!({"session_id": session});
    let status = rpc(&mut owner, "session.status", named).await;
    let commands = logged(&log);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let flash_at = commands.iter().position(|line| line == "flash_program");
    let after_flash = worker_commands(&commands[flash_at.expect("flash_program logged") + 1..]);
    (error, after_flash, status.result.unwrap())
}

// Status before program, answer, result event, state change after,
// status then and worker commands after program
struct Flashed {
    before: serde_json::Value,
    reply: Result<serde_json::Value, serde_json::Value>,
    event: serde_json::Value,
    changed: serde_json::Value,
    after: serde_json::Value,
    after_flash: Vec<String>,
}

// RPC answer as its result, or its error as JSON
fn answer_of(response: RpcResponse) -> Result<serde_json::Value, serde_json::Value> {
    match (response.result, response.error) {
        (Some(result), None) => Ok(result),
        (None, Some(error)) => Err(serde_json::to_value(error).unwrap()),
        other => panic!("{other:?}"),
    }
}

// Program on F030 self-halting at breakpoint, after start command
// Status is last worker command, after program
async fn program_from_a_self_halting_core(scenario: &str, start: &str) -> Flashed {
    let log = command_log(&format!("restart-{scenario}"));
    let self_halt = ["--self-halt", "breakpoint"];
    let task = progress_server(scenario, &self_halt, &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let named = serde_json::json!({"session_id": session});
    let extra = if start == "debug.halt" {
        serde_json::json!({"timeout_ms": 100})
    } else {
        serde_json::json!({})
    };
    let started = rpc(&mut owner, start, session_params(start, &session, &extra)).await;
    assert!(started.result.is_some(), "{started:?}");
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    let before = rpc(&mut watcher, "session.status", named.clone()).await;
    let flashed = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    let reply = answer_of(flashed);
    let ended = up_to_operation_result(&mut watcher).await;
    let event = ended.last().unwrap()["params"].clone();
    let changed = notification(&mut watcher).await;
    assert_eq!(changed.method, "session.state_changed", "{changed:?}");
    quiet(&mut watcher).await;
    let after = rpc(&mut watcher, "session.status", named).await;
    let commands = logged(&log);
    let flash_at = commands.iter().position(|line| line == "flash_program");
    assert!(flash_at.is_some(), "{commands:?}");
    assert_eq!(commands.last().map(String::as_str), Some("status"));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    Flashed {
        before: before.result.unwrap(),
        reply,
        event,
        after_flash: worker_commands(&commands[flash_at.unwrap() + 1..]),
        changed: changed.params.unwrap()["status"].clone(),
        after: after.result.unwrap(),
    }
}

// Flash cancelled before safe point by leaving controller
// Still followed by one status, session keeps reported halt
#[tokio::test]
async fn a_flash_cancelled_before_its_safe_point_still_reads_the_core() {
    let log = command_log("status-after-cancel");
    let release = command_log("status-after-cancel-release");
    let task = progress_server(
        "hold-before-safe-point",
        &["--release", release.to_str().unwrap()],
        &log,
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let session = running_flash_session(&mut owner).await;
    let named = serde_json::json!({"session_id": session});
    let halt = serde_json::json!({"timeout_ms": 100});
    let halted = rpc(
        &mut owner,
        "debug.halt",
        session_params("debug.halt", &session, &halt),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    send(&mut owner, "flash.program", one_byte_program(&session)).await;
    let issued = notification(&mut watcher).await.params.unwrap();
    assert_eq!(issued["phase"], "issued", "{issued}");
    drop(owner);
    let operation_id = &issued["operation"]["operation_id"];
    let seen = up_to_operation_end(&mut watcher, operation_id, CANCELLATION_BOUND).await;
    let ended = seen.last().unwrap().params.clone().unwrap();
    assert_eq!(ended["phase"], "cancelled", "{seen:?}");
    assert_eq!(
        after_the_flash(&log).as_deref(),
        Some("status"),
        "{:?}",
        logged(&log)
    );
    let observed = rpc(&mut watcher, "session.status", named).await;
    let observed = observed.result.unwrap();
    assert_eq!(observed["run_state"], "halted");
    // Cancel before safe point touched nothing, halt keeps user_halt
    assert_eq!(observed["stop_reason"], "user_halt", "{observed}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
}

// Session log files

// Session files under logs whose name ends in -<session>.jsonl
fn session_files(logs: &Path, session: &serde_json::Value) -> Vec<PathBuf> {
    let suffix = format!("-{}.jsonl", session.as_str().unwrap());
    let Ok(listed) = std::fs::read_dir(logs.join("sessions")) else {
        return Vec::new();
    };
    listed
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().ends_with(&suffix))
        .collect()
}

// Each line of path as JSON
fn json_lines_of(path: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|error| panic!("{error}: {line}")))
        .collect()
}

// Session file lines after header, checked against first fed event
// and values flag
fn after_header(
    file: &[serde_json::Value],
    fed: &[serde_json::Value],
    values: bool,
) -> Vec<serde_json::Value> {
    let (header, rest) = file.split_first().expect("an empty session file");
    assert_eq!(header["method"], "log.segment", "{header}");
    let params = &header["params"];
    assert_eq!(
        params["session_id"], fed[0]["params"]["session_id"],
        "{header}"
    );
    assert_eq!(
        params["first_event_seq"], fed[0]["params"]["event_seq"],
        "{header}"
    );
    assert_eq!(params["values"], values, "{header}");
    rest.to_vec()
}

// Feed as session file writes it: each read one log.read line
// Each address read once here, so nothing folds
fn reads_merged(fed: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut lines = Vec::new();
    let mut held: Option<&serde_json::Value> = None;
    for frame in fed {
        let params = &frame["params"];
        let read = frame["method"] == "session.operation"
            && params["operation"]["kind"] == "debug.read_memory";
        match (read, params["phase"].as_str()) {
            (true, Some("issued")) => held = Some(params),
            (true, Some("result")) => {
                let issued = held.take().expect("a read's result before its issued");
                let mut summary = issued["summary"].clone();
                if let Some(data) = params["summary"].get("data") {
                    summary["data"] = data.clone();
                }
                lines.push(serde_json::json!({"jsonrpc": "2.0", "method": "log.read",
                    "params": {"session_id": params["session_id"],
                        "operation_id": params["operation"]["operation_id"],
                        "event_seq": issued["event_seq"], "result_event_seq": params["event_seq"],
                        "time_ms": issued["time_ms"], "duration_ms": params["duration_ms"],
                        "origin": issued["origin"], "summary": summary}}));
            }
            _ => {
                assert!(held.is_none(), "a read split by {frame}");
                lines.push(frame.clone());
            }
        }
    }
    lines
}

// Notifications in frames for session, in order
fn notifications_for(frames: &[String], session: &serde_json::Value) -> Vec<serde_json::Value> {
    frames
        .iter()
        .map(|text| serde_json::from_str::<serde_json::Value>(text).unwrap())
        .filter(|frame| frame["params"]["session_id"] == *session)
        .collect()
}

// Two sessions on unmatched silicon as F030: flash, refusal, force
// Each session file holds exactly what kept-up subscriber got
#[tokio::test]
async fn a_session_file_holds_exactly_the_notifications_a_kept_up_subscriber_got() {
    // Values kept, so file matches feed after header, reads merged
    let run_dir = fresh_run_dir("opi-hub-session-file");
    let logs = run_dir.join("logs");
    let log: &'static HubLog = Box::leak(Box::new(HubLog::open(&logs).unwrap()));
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("unknown-silicon", 4), shipped_catalog())
            .with_directories(run_dir.join("endpoint.json"), logs.clone())
            .with_hub_log_reading_free_space(log, PLENTY_OF_FREE_SPACE)
            .with_log_values(true),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;

    let first = attach(&mut owner, serde_json::json!({"target": "stm32f030c8"}))
        .await
        .result
        .unwrap()["status"]["session_id"]
        .clone();
    let detached = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": first}),
    )
    .await;
    assert!(detached.result.is_some(), "{detached:?}");

    let attached = attach(&mut owner, serde_json::json!({"target": "stm32f030c8"})).await;
    let session = attached
        .result
        .unwrap_or_else(|| panic!("{:?}", attached.error))["status"]["session_id"]
        .clone();
    let named = serde_json::json!({"session_id": session});
    let program = serde_json::json!({"format": "raw", "image": "AA==",
                                     "base_address": 0x0800_0000_u32, "verify": false});
    let programmed = rpc(
        &mut owner,
        "flash.program",
        session_params("flash.program", &session, &program),
    )
    .await;
    assert!(programmed.result.is_some(), "{programmed:?}");
    let refused = rpc(
        &mut other,
        "debug.halt",
        session_params("debug.halt", &session, &serde_json::json!({})),
    )
    .await;
    assert_eq!(refused.error.unwrap().code, -32011);
    let forced = rpc(&mut other, "session.force_control", interactive(&named)).await;
    assert!(forced.result.is_some(), "{forced:?}");
    let detached = rpc(&mut other, "session.detach", named).await;
    assert!(detached.result.is_some(), "{detached:?}");
    let frames = quiet_notifications(&mut watcher).await;
    task.shutdown().await;

    let fed = notifications_for(&frames, &session);
    let methods: Vec<String> = fed
        .iter()
        .map(|frame| frame["method"].as_str().unwrap().to_owned())
        .collect();
    assert!(fed.len() >= 4, "{methods:?}");
    for (id, fed) in [
        (&first, notifications_for(&frames, &first)),
        (&session, fed),
    ] {
        let files = session_files(&logs, id);
        assert_eq!(files.len(), 1, "{id}: {files:?}");
        let file = json_lines_of(&files[0]);
        assert_eq!(after_header(&file, &fed, true), reads_merged(&fed), "{id}");
    }
    assert!(
        fed_has_refusal(&frames, &session),
        "the refused command's error is on the feed: {methods:?}"
    );
    let _ = std::fs::remove_dir_all(run_dir);
}

// Whether feed has refused command notification with its error
fn fed_has_refusal(frames: &[String], session: &serde_json::Value) -> bool {
    notifications_for(frames, session)
        .iter()
        .any(|frame| frame["params"]["phase"] == "refused")
}

// Session file lines and feed for attach, 4-byte read, pc read, detach
// Values flag sets --log-values
async fn session_file_and_feed(
    name: &str,
    values: bool,
) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    let run_dir = fresh_run_dir(name);
    let logs = run_dir.join("logs");
    let log: &'static HubLog = Box::leak(Box::new(HubLog::open(&logs).unwrap()));
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog())
            .with_directories(run_dir.join("endpoint.json"), logs.clone())
            .with_hub_log_reading_free_space(log, PLENTY_OF_FREE_SPACE)
            .with_log_values(values),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        session_params(
            "debug.read_memory",
            &session,
            &serde_json::json!({"address": 0x2000_0000_u32, "length": 4}),
        ),
    )
    .await;
    assert!(read.result.is_some(), "{read:?}");
    let register = rpc(
        &mut owner,
        "debug.read_register",
        session_params(
            "debug.read_register",
            &session,
            &serde_json::json!({"name": "pc"}),
        ),
    )
    .await;
    assert!(register.result.is_some(), "{register:?}");
    let detached = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(detached.result.is_some(), "{detached:?}");
    let frames = quiet_notifications(&mut watcher).await;
    task.shutdown().await;
    let files = session_files(&logs, &session);
    assert_eq!(files.len(), 1, "{files:?}");
    let file_lines = json_lines_of(&files[0]);
    let _ = std::fs::remove_dir_all(run_dir);
    (file_lines, notifications_for(&frames, &session))
}

// Whether any frame has member in operation summary
fn summary_has(frames: &[serde_json::Value], member: &str) -> bool {
    frames
        .iter()
        .any(|frame| frame["params"]["summary"].get(member).is_some())
}

// Without --log-values file is feed minus data and value, with it feed
// Either way after header, reads merged
#[tokio::test]
async fn session_files_leave_out_read_values_unless_log_values_is_on() {
    let (file, feed) = session_file_and_feed("opi-hub-log-values-off", false).await;
    assert!(
        summary_has(&feed, "data") && summary_has(&feed, "value"),
        "{feed:?}"
    );
    assert!(
        !summary_has(&file, "data") && !summary_has(&file, "value"),
        "{file:?}"
    );
    let without_values: Vec<serde_json::Value> = feed
        .into_iter()
        .map(|mut frame| {
            if let Some(summary) = frame
                .pointer_mut("/params/summary")
                .and_then(serde_json::Value::as_object_mut)
            {
                summary.remove("data");
                summary.remove("value");
            }
            frame
        })
        .collect();
    assert_eq!(
        after_header(&file, &without_values, false),
        reads_merged(&without_values)
    );
    let (file, feed) = session_file_and_feed("opi-hub-log-values-on", true).await;
    assert!(
        summary_has(&file, "data") && summary_has(&file, "value"),
        "{file:?}"
    );
    assert_eq!(after_header(&file, &feed, true), reads_merged(&feed));
}

// Feed operation id and data of each memory read result in fed
fn read_results(fed: &[serde_json::Value]) -> Vec<(serde_json::Value, serde_json::Value)> {
    fed.iter()
        .filter(|frame| {
            frame["params"]["operation"]["kind"] == "debug.read_memory"
                && frame["params"]["phase"] == "result"
        })
        .map(|frame| {
            let params = &frame["params"];
            (
                params["operation"]["operation_id"].clone(),
                params["summary"]["data"].clone(),
            )
        })
        .collect()
}

// Values left out, three reads of one unchanged word fold
// After a write the same read is logged in full
#[tokio::test]
async fn with_values_left_out_unchanged_reads_fold_and_a_write_logs_the_next_read() {
    let run_dir = fresh_run_dir("opi-hub-fold-values-off");
    let logs = run_dir.join("logs");
    let log: &'static HubLog = Box::leak(Box::new(HubLog::open(&logs).unwrap()));
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog())
            .with_directories(run_dir.join("endpoint.json"), logs.clone())
            .with_hub_log_reading_free_space(log, PLENTY_OF_FREE_SPACE)
            .with_log_values(false),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let word = serde_json::json!({"address": 0x2000_0000_u32, "length": 4});
    let write = serde_json::json!({"address": 0x2000_0000_u32, "data": "AAAAAA=="});
    for (method, params) in [
        ("debug.read_memory", &word),
        ("debug.read_memory", &word),
        ("debug.read_memory", &word),
        ("debug.write_memory", &write),
        ("debug.read_memory", &word),
    ] {
        let reply = rpc(&mut owner, method, session_params(method, &session, params)).await;
        assert!(reply.result.is_some(), "{method}: {reply:?}");
    }
    let detached = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(detached.result.is_some(), "{detached:?}");
    let frames = quiet_notifications(&mut watcher).await;
    task.shutdown().await;

    let reads = read_results(&notifications_for(&frames, &session));
    assert_eq!(reads.len(), 4, "{reads:?}");
    assert!(
        reads[0].1.is_string() && reads[1].1 == reads[0].1 && reads[2].1 == reads[0].1,
        "the three reads saw one value: {reads:?}"
    );
    let files = session_files(&logs, &session);
    assert_eq!(files.len(), 1, "{files:?}");
    let text = std::fs::read_to_string(&files[0]).unwrap();
    assert!(!text.contains("\"data\""), "{text}");
    let file = json_lines_of(&files[0]);
    let logged: Vec<&serde_json::Value> = file
        .iter()
        .filter(|line| line["method"] == "log.read")
        .map(|line| &line["params"]["operation_id"])
        .collect();
    assert_eq!(logged, [&reads[0].0, &reads[3].0], "{text}");
    let folds: Vec<usize> = (0..file.len())
        .filter(|&n| file[n]["method"] == "log.read_repeated")
        .collect();
    let folded: u64 = folds
        .iter()
        .map(|&n| file[n]["params"]["count"].as_u64().unwrap())
        .sum();
    assert_eq!(folded, 2, "{text}");
    let write_at = file
        .iter()
        .position(|line| {
            line["params"]["operation"]["kind"] == "debug.write_memory"
                && line["params"]["phase"] == "issued"
        })
        .unwrap();
    let fourth = file
        .iter()
        .position(|line| {
            line["method"] == "log.read" && line["params"]["operation_id"] == reads[3].0
        })
        .unwrap();
    assert!(
        folds.iter().all(|&n| n < write_at) && write_at < fourth,
        "{text}"
    );
    let _ = std::fs::remove_dir_all(run_dir);
}

// Real hub process whose sessions folder cannot be made
// Hub.log names folder once, session works, log health ok
#[tokio::test]
async fn a_hub_whose_sessions_folder_cannot_be_made_logs_it_and_keeps_the_session() {
    let data_dir = fresh_run_dir("opi-hub-no-sessions-folder");
    let log_dir = data_dir_directories(&data_dir).log_dir;
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::write(log_dir.join("sessions"), "a file\n").unwrap();
    let mut hub = ChildHub::start(&data_dir);
    let mut owner = negotiated_at(&hub.endpoint, &hub.run_dir).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        session_params(
            "debug.read_memory",
            &session,
            &serde_json::json!({"address": 0x2000_0000_u32, "length": 4}),
        ),
    )
    .await;
    assert!(read.result.is_some(), "{read:?}");
    let status = rpc(&mut owner, "hub.status", serde_json::Value::Null)
        .await
        .result
        .unwrap();
    assert_eq!(
        status["logging"],
        serde_json::json!({"state": "ok", "stopped_sinks": []})
    );
    hub.send("stop");
    assert_eq!(
        hub.exit_code(Instant::now() + CHILD_READY_BOUND).await,
        Some(0)
    );
    let _ = hub.stderr.join();
    let log = std::fs::read_to_string(log_dir.join("hub.log")).unwrap();
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("session log: "))
        .collect();
    assert_eq!(lines.len(), 1, "{log}");
    assert!(lines[0].contains("sessions"), "{log}");
    assert_eq!(
        std::fs::read_to_string(log_dir.join("sessions")).unwrap(),
        "a file\n"
    );
    let _ = std::fs::remove_dir_all(data_dir);
}

// Session segment roll size of stopped-sink test
// Above attach lines, reached by a few reads after
const SMALL_SEGMENT_BYTES: u64 = 4096;

const PLENTY_OF_FREE_SPACE: fn(&Path) -> std::io::Result<u64> = |_| Ok(u64::MAX);

// Max time for session sink to show stopped or guard delete to land
// Takes milliseconds, 10 s allows loaded CI, still catches no try
const SESSION_SINK_STOP_BOUND: Duration = Duration::from_secs(10);
const SESSION_SINK_POLL: Duration = Duration::from_millis(20);

// Session file of session once the writer made it
async fn made_session_file(logs: &Path, session: &serde_json::Value) -> PathBuf {
    let deadline = Instant::now() + SESSION_SINK_STOP_BOUND;
    loop {
        if let [file] = session_files(logs, session).as_slice() {
            return file.clone();
        }
        assert!(Instant::now() < deadline, "no session file made");
        tokio::time::sleep(SESSION_SINK_POLL).await;
    }
}

// Session read of 4 bytes at address, answered
async fn read_ok(owner: &mut Socket, session: &serde_json::Value, address: u32) {
    let read = rpc(
        owner,
        "debug.read_memory",
        session_params(
            "debug.read_memory",
            session,
            &serde_json::json!({"address": address, "length": 4}),
        ),
    )
    .await;
    assert!(read.result.is_some(), "{read:?}");
}

// Hub log stopped, then session roll into a non-empty folder name
// Status lists hub sink then session sink
#[tokio::test]
async fn hub_status_lists_the_hub_sink_then_the_session_sink_when_both_stopped() {
    // Session roll failure instead of filler past ceiling
    let contract = published_contract();
    let run_dir = fresh_run_dir("opi-hub-status-both-stopped");
    let logs = run_dir.join("logs");
    std::fs::create_dir_all(logs.join("hub.log.1").join("kept")).unwrap();
    let log: &'static HubLog = Box::leak(Box::new(
        HubLog::open_with_cap(&logs, HUB_LOG_MIN_CAP_BYTES).unwrap(),
    ));
    let line = "x".repeat(usize::try_from(HUB_LOG_MIN_CAP_BYTES).unwrap());
    for _ in 0..2 {
        log.write_line(&line);
    }
    assert!(log.stopped());
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog())
            .with_directories(run_dir.join("endpoint.json"), logs.clone())
            .with_session_segment_bytes(SMALL_SEGMENT_BYTES)
            .with_hub_log_reading_free_space(log, PLENTY_OF_FREE_SPACE),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let mut owner = negotiated(&task).await;
    let hub_only = serde_json::json!({"sink": "hub", "reason": "rotation_failed"});
    let status = rpc(&mut owner, "hub.status", serde_json::Value::Null)
        .await
        .result
        .unwrap();
    assert_eq!(
        status["logging"],
        serde_json::json!({"state": "degraded", "stopped_sinks": [hub_only]})
    );
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let file = made_session_file(&logs, &session).await;
    let next = PathBuf::from(format!("{}.1", file.display()));
    assert!(!next.exists(), "rolled before the block");
    std::fs::create_dir_all(next.join("kept")).unwrap();
    let both = serde_json::json!({"state": "degraded", "stopped_sinks": [
        hub_only,
        {"sink": "session", "reason": "rotation_failed"},
    ]});
    // Reads until the writer roll fails (sink shows once it has)
    let deadline = Instant::now() + SESSION_SINK_STOP_BOUND;
    let mut address = 0x2000_0000_u32;
    let status = loop {
        read_ok(&mut owner, &session, address).await;
        address += 4;
        let status = rpc(&mut owner, "hub.status", serde_json::Value::Null)
            .await
            .result
            .unwrap();
        if status["logging"] == both || Instant::now() >= deadline {
            break status;
        }
        tokio::time::sleep(SESSION_SINK_POLL).await;
    };
    assert_eq!(status["logging"], both);
    assert_eq!(
        log_health_variants_fitting(&contract, &status["logging"]),
        1
    );
    let typed: opi_protocol::HubStatusResult = serde_json::from_value(status).unwrap();
    assert_eq!(
        typed.logging,
        Some(opi_protocol::LogHealth::Degraded {
            stopped_sinks: vec![
                opi_protocol::StoppedSink {
                    sink: opi_protocol::LogSink::Hub,
                    reason: opi_protocol::SinkStopReason::RotationFailed,
                },
                opi_protocol::StoppedSink {
                    sink: opi_protocol::LogSink::Session,
                    reason: opi_protocol::SinkStopReason::RotationFailed,
                },
            ],
        })
    );
    // Session goes on, its file kept as it was before the roll
    read_ok(&mut owner, &session, 0x2000_0000).await;
    assert_eq!(session_files(&logs, &session), [file]);
    assert!(next.join("kept").is_dir());
    task.shutdown().await;
    let _ = std::fs::remove_dir_all(run_dir);
}

// Closed session file of an earlier run (start time n)
fn earlier_session_file(n: u64) -> String {
    format!("{n}-sess-{n:032x}.jsonl")
}

// Earlier run bytes per planted file, budget two of three
const EARLIER_FILE_BYTES: u64 = 1_000;
const TWO_EARLIER_FILES_AND_A_HALF: u64 = 2 * EARLIER_FILE_BYTES + EARLIER_FILE_BYTES / 2;

// Budget builder before or after the hub log: three earlier files
// over the budget, the first session file create deletes the oldest
#[tokio::test]
async fn the_session_budget_reaches_the_files_whether_set_before_or_after_the_hub_log() {
    for budget_first in [true, false] {
        let run_dir = fresh_run_dir(&format!("opi-hub-session-budget-{budget_first}"));
        let logs = run_dir.join("logs");
        let sessions = logs.join("sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        let earlier: Vec<String> = (1..=3).map(earlier_session_file).collect();
        for name in &earlier {
            std::fs::File::create(sessions.join(name))
                .unwrap()
                .set_len(EARLIER_FILE_BYTES)
                .unwrap();
        }
        let log: &'static HubLog = Box::leak(Box::new(
            HubLog::open_with_cap(&logs, HUB_LOG_MIN_CAP_BYTES).unwrap(),
        ));
        let state = RpcState::with_supervisor(supervisor_config("success", 4), shipped_catalog())
            .with_directories(run_dir.join("endpoint.json"), logs.clone());
        let state = if budget_first {
            state
                .with_session_budget(TWO_EARLIER_FILES_AND_A_HALF)
                .with_hub_log_reading_free_space(log, PLENTY_OF_FREE_SPACE)
        } else {
            state
                .with_hub_log_reading_free_space(log, PLENTY_OF_FREE_SPACE)
                .with_session_budget(TWO_EARLIER_FILES_AND_A_HALF)
        };
        let task = HubServer::for_test(
            EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
            OriginPolicy::default(),
            state,
        )
        .unwrap()
        .spawn()
        .await
        .unwrap();
        let mut owner = negotiated(&task).await;
        let attached = attach(&mut owner, serde_json::json!({})).await;
        let session = attached.result.unwrap()["status"]["session_id"].clone();
        made_session_file(&logs, &session).await;
        assert!(
            !sessions.join(&earlier[0]).exists(),
            "budget first: {budget_first}"
        );
        assert!(
            sessions.join(&earlier[1]).exists() && sessions.join(&earlier[2]).exists(),
            "budget first: {budget_first}"
        );
        task.shutdown().await;
        let _ = std::fs::remove_dir_all(run_dir);
    }
}

// Status since attach at which scripted core resets, attach status first
const EXTERNAL_RESET_STATUS: usize = 3;
// Halted reset report slack over its two-interval bound
const HALTED_REPORT_SLACK: Duration = Duration::from_millis(500);
const RESET_BREAKPOINTS: [u32; 2] = [0x0800_0100, 0x0800_0040];
const RESET_WATCHPOINT: u32 = 0x2000_0010;

// Log line without its --log-times stamp
fn untimed(line: &str) -> &str {
    match line.rsplit_once(" @") {
        Some((text, ms)) if !ms.is_empty() && ms.bytes().all(|digit| digit.is_ascii_digit()) => {
            text
        }
        _ => line,
    }
}

fn stamped_count(log: &Path, tag: &str) -> usize {
    logged(log)
        .iter()
        .filter(|line| untimed(line) == tag)
        .count()
}

// Stamp of a --log-times line
fn stamp(line: &str) -> u64 {
    line.rsplit_once(" @").unwrap().1.parse().unwrap()
}

// Logged lines after nth status since session worker attach
fn logged_after_status(log: &Path, nth: usize) -> Vec<String> {
    let lines = logged(log);
    let attach = lines
        .iter()
        .position(|line| untimed(line) == "attach")
        .unwrap();
    let mut seen = 0;
    let at = lines[attach..]
        .iter()
        .position(|line| {
            seen += usize::from(untimed(line) == "status");
            seen == nth
        })
        .unwrap_or_else(|| panic!("no status {nth}: {lines:?}"));
    lines[attach + at + 1..].to_vec()
}

// Stamps of each status since session worker attach
fn status_stamps(log: &Path) -> Vec<u64> {
    let lines = logged(log);
    let attach = lines
        .iter()
        .position(|line| untimed(line) == "attach")
        .unwrap();
    lines[attach..]
        .iter()
        .filter(|line| untimed(line) == "status")
        .map(|line| stamp(line))
        .collect()
}

// Two breakpoints (higher address first) and one write watchpoint
async fn set_reset_comparators(owner: &mut Socket, session: &serde_json::Value) {
    for address in RESET_BREAKPOINTS {
        let set = rpc(
            owner,
            "debug.set_breakpoint",
            serde_json::json!({
                "session_id": session, "client_id": "cli", "address": address, "kind": "hardware"
            }),
        )
        .await;
        assert!(set.result.is_some(), "{set:?}");
    }
    let set = rpc(
        owner,
        "debug.set_watchpoint",
        serde_json::json!({
            "session_id": session, "client_id": "cli", "address": RESET_WATCHPOINT, "access": "write"
        }),
    )
    .await;
    assert!(set.result.is_some(), "{set:?}");
}

async fn rtt_subscribe_epoch(reader: &mut Socket, session: &serde_json::Value) -> u64 {
    let subscribed = rpc(
        reader,
        "rtt.subscribe",
        serde_json::json!({"session_id": session, "channel": 0}),
    )
    .await;
    subscribed.result.unwrap()["epoch"].as_u64().unwrap()
}

// RTT epoch once it passes before (reads the subscribed channel)
async fn rtt_epoch_after(reader: &mut Socket, session: &serde_json::Value, before: u64) -> u64 {
    let started = Instant::now();
    loop {
        let read = rpc(
            reader,
            "rtt.read",
            serde_json::json!({
                "session_id": session, "channel": 0, "from": "latest", "max_bytes": 64, "wait_ms": 0
            }),
        )
        .await;
        let epoch = read.result.unwrap()["epoch"].as_u64().unwrap();
        if epoch > before {
            return epoch;
        }
        assert!(
            started.elapsed() < CANCELLATION_BOUND,
            "RTT epoch stayed {epoch}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// An erase on a halted core with RTT found drops last found: no try follows
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erase_on_a_halted_core_leaves_no_rtt_try_at_the_old_block() {
    let log = command_log("erase-forgets-rtt");
    let task = polled_server("rtt", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let (status, _reader) = halted_with_rtt(&task, &mut owner, &log, "STM32F072RB").await;
    let erased = rpc(
        &mut owner,
        "flash.erase",
        serde_json::json!({"session_id": status["session_id"], "client_id": "cli", "region": "main",
                           "erase_token": {"target": "STM32F072RB", "region": "main"}}),
    )
    .await;
    assert!(erased.result.is_some(), "{erased:?}");
    no_rtt_try_while_halted(&mut owner, &log).await;
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// A program that did not verify on a halted core drops last found too
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_program_on_a_halted_core_leaves_no_rtt_try_at_the_old_block() {
    let log = command_log("failed-program-forgets-rtt");
    let task = polled_server("verify-failed-on-program", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let (status, _reader) = halted_with_rtt(&task, &mut owner, &log, "stm32f030c8").await;
    let reply = rpc(
        &mut owner,
        "flash.program",
        one_byte_program(&status["session_id"]),
    )
    .await;
    let result = reply
        .result
        .unwrap_or_else(|| panic!("a verify failure is a result: {:?}", reply.error));
    assert_eq!(result["outcome"], "verify_failed", "{result}");
    no_rtt_try_while_halted(&mut owner, &log).await;
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// T1: at the poll thread's real intervals, after a reset halt and a
// step, the halted try at last found goes out on the first tick after the
// halt, well before the halted poll interval
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_halted_try_goes_out_on_the_first_tick_after_the_halt() {
    let log = command_log("halted-try-time");
    let task = polled_server("rtt", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(
        &mut owner,
        serde_json::json!({"target": "STM32F072RB", "under_reset": false}),
    )
    .await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let mut reader = negotiated(&task).await;
    rtt_subscribe_epoch(&mut reader, &session).await;
    wait_for_commands(&log, "rtt_attach", 1).await;
    for (method, extra) in [
        ("debug.reset_halt", serde_json::json!({"timeout_ms": 100})),
        ("debug.step", serde_json::json!({})),
    ] {
        let mut params = serde_json::json!({"session_id": session, "client_id": "cli"});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let reply = rpc(&mut owner, method, params).await;
        assert!(reply.result.is_some(), "{method}: {reply:?}");
    }
    let halted = Instant::now();
    let before = logged_commands(&log, "rtt_attach");
    wait_for_commands(&log, "rtt_attach", before + 1).await;
    let at = halted.elapsed();
    // Shown with --nocapture, so loops record the time on a pass too
    eprintln!("halted try after {at:?}");
    let slack = STATUS_POLL_INTERVAL * 3;
    assert!(
        at <= STATUS_POLL_INTERVAL * 2 + slack && at + slack < HALTED_STATUS_POLL_INTERVAL,
        "{at:?}: {:?}",
        logged(&log)
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Running session whose RTT block a reader found (last found), then halted
// The reader stays subscribed while its socket is held
async fn halted_with_rtt(
    task: &HubServerTask,
    owner: &mut Socket,
    log: &Path,
    target: &str,
) -> (serde_json::Value, Socket) {
    let attached = attach(
        owner,
        serde_json::json!({"target": target, "under_reset": false}),
    )
    .await;
    let status = attached.result.unwrap()["status"].clone();
    let mut reader = negotiated(task).await;
    rtt_subscribe_epoch(&mut reader, &status["session_id"]).await;
    wait_for_commands(log, "rtt_attach", 1).await;
    let halted = rpc(
        owner,
        "debug.halt",
        serde_json::json!({"session_id": status["session_id"], "client_id": "cli"}),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    (status, reader)
}

// Past two halted polls and the attach retry wait no attach is sent
async fn no_rtt_try_while_halted(owner: &mut Socket, log: &Path) {
    let before = logged_commands(log, "rtt_attach");
    tokio::time::sleep(HALTED_STATUS_POLL_INTERVAL * 3 + STATUS_POLL_INTERVAL).await;
    assert_eq!(run_state(owner).await, "halted");
    assert_eq!(
        logged_commands(log, "rtt_attach"),
        before,
        "{:?}",
        logged(log)
    );
}

// Every notification for a while
async fn notifications_within(socket: &mut Socket, window: Duration) -> Vec<RpcNotification> {
    let mut seen = Vec::new();
    let until = tokio::time::Instant::now() + window;
    while let Ok(next) = tokio::time::timeout_at(until, notification(socket)).await {
        seen.push(next);
    }
    seen
}

fn is_reset_state_change(frame: &serde_json::Value, epoch: u64) -> bool {
    frame["method"] == "session.state_changed" && frame["params"]["status"]["target_epoch"] == epoch
}

// No rebuild: no recovery notification, no recovering state
fn assert_no_recovery(frames: &[serde_json::Value]) {
    assert!(
        frames
            .iter()
            .all(|frame| frame["method"] != "session.target_recovered"
                && frame["params"]["status"]["run_state"] != "recovering"),
        "{frames:#?}"
    );
}

async fn observed_status(watcher: &mut Socket, session: &serde_json::Value) -> serde_json::Value {
    rpc(
        watcher,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await
    .result
    .unwrap()
}

// External reset seen by poll: epoch up one, same worker, comparators
// set again on held slot, RTT reattached, one state change, no recovery
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_external_reset_raises_the_epoch_sets_every_comparator_again_and_attaches_rtt_again() {
    let log = command_log("external-reset-running");
    let task = polled_server("external-reset-running", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let mut reader = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let hellos = logged_commands(&log, "hello");
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let epoch = status["target_epoch"].as_u64().unwrap();
    set_reset_comparators(&mut owner, &session).await;
    let rtt_epoch = rtt_subscribe_epoch(&mut reader, &session).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let ran = rpc(
        &mut owner,
        "debug.run",
        serde_json::json!({"session_id": session, "client_id": "cli"}),
    )
    .await;
    assert!(ran.result.is_some(), "{ran:?}");
    let mut frames = notifications_until(&mut watcher, "the reset state change", |frame| {
        is_reset_state_change(frame, epoch + 1)
    })
    .await;
    let reset = frames.last().unwrap()["params"]["status"].clone();
    assert_eq!(reset["run_state"], "running", "{reset}");
    assert_eq!(
        rtt_epoch_after(&mut reader, &session, rtt_epoch).await,
        rtt_epoch + 1
    );
    frames.extend(
        notifications_within(&mut watcher, QUIET_PERIOD)
            .await
            .into_iter()
            .map(|n| serde_json::json!({"method": n.method, "params": n.params})),
    );
    assert_eq!(
        frames
            .iter()
            .filter(|frame| frame["method"] == "session.state_changed"
                && frame["params"]["status"]["target_epoch"] != epoch)
            .count(),
        1,
        "{frames:#?}"
    );
    assert_no_recovery(&frames);
    let now = observed_status(&mut watcher, &session).await;
    assert_eq!(now["target_epoch"], epoch + 1, "{now}");
    assert_eq!(now["run_state"], "running", "{now}");
    // Same worker: one attach, no new hello
    assert_eq!(logged_commands(&log, "attach"), 1);
    assert_eq!(logged_commands(&log, "hello"), hellos);
    // Re-arm right after reset status, then RTT attach
    let after = logged_after_status(&log, EXTERNAL_RESET_STATUS);
    // Breakpoints by address, then watchpoint, detail line after each tag
    assert_eq!(
        after[..6],
        [
            "breakpoint_set",
            "breakpoint_set 134217792",
            "breakpoint_set",
            "breakpoint_set 134217984",
            "watchpoint_set",
            "watchpoint_set 536870928 write 4",
        ],
        "{after:?}"
    );
    let rtt = after.iter().find(|line| line.starts_with("rtt_"));
    assert_eq!(rtt.map(String::as_str), Some("rtt_attach"), "{after:?}");
    assert_eq!(logged_commands(&log, "breakpoint_set"), 4);
    assert_eq!(logged_commands(&log, "watchpoint_set"), 2);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Halted session polled once per halted interval, reset found within
// two of them plus slack, then running at new epoch, comparator reset
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_halted_session_is_polled_and_an_external_reset_is_seen_within_two_halted_intervals() {
    let log = command_log("external-reset-halted");
    let task = polled_server("external-reset-halted", &["--log-times"], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let mut reader = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let started = Instant::now();
    let hellos = stamped_count(&log, "hello");
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["run_state"], "halted", "{status}");
    let session = status["session_id"].clone();
    let epoch = status["target_epoch"].as_u64().unwrap();
    let set = rpc(
        &mut owner,
        "debug.set_breakpoint",
        serde_json::json!({
            "session_id": session, "client_id": "cli", "address": RESET_BREAKPOINTS[0], "kind": "hardware"
        }),
    )
    .await;
    assert!(set.result.is_some(), "{set:?}");
    rtt_subscribe_epoch(&mut reader, &session).await;
    let frames = notifications_until(&mut watcher, "the reset state change", |frame| {
        is_reset_state_change(frame, epoch + 1)
    })
    .await;
    let elapsed = started.elapsed();
    let reset = frames.last().unwrap()["params"]["status"].clone();
    assert_eq!(reset["run_state"], "running", "{reset}");
    assert!(reset["stop_reason"].is_null(), "{reset}");
    // First halted tick at most one running interval after attach
    assert!(
        elapsed <= HALTED_STATUS_POLL_INTERVAL * 2 + STATUS_POLL_INTERVAL + HALTED_REPORT_SLACK,
        "reset reported after {elapsed:?}"
    );
    // Halted core not asked every tick (the halted interval holds)
    let stamps = status_stamps(&log);
    assert!(stamps.len() >= EXTERNAL_RESET_STATUS, "{stamps:?}");
    let interval = u64::try_from(HALTED_STATUS_POLL_INTERVAL.as_millis()).unwrap();
    let tick = u64::try_from(STATUS_POLL_INTERVAL.as_millis()).unwrap();
    let slack = u64::try_from(HALTED_REPORT_SLACK.as_millis()).unwrap();
    for pair in stamps[..EXTERNAL_RESET_STATUS].windows(2) {
        let gap = pair[1] - pair[0];
        assert!(
            gap >= interval - tick && gap <= interval + tick + slack,
            "halted status gap {gap} ms: {stamps:?}"
        );
    }
    assert_no_recovery(&frames);
    let now = observed_status(&mut watcher, &session).await;
    assert_eq!(now["target_epoch"], epoch + 1, "{now}");
    assert_eq!(now["run_state"], "running", "{now}");
    let after = logged_after_status(&log, EXTERNAL_RESET_STATUS);
    assert_eq!(untimed(&after[0]), "breakpoint_set", "{after:?}");
    assert_eq!(untimed(&after[1]), "breakpoint_set 134217984", "{after:?}");
    // Halted polls drain no RTT though subscribed
    // Nothing between attach status and reset status polls a channel
    let since_attach = logged_after_status(&log, 1);
    let halted = &since_attach[..since_attach.len() - after.len() - 1];
    assert!(
        halted.iter().any(|line| untimed(line) == "status"),
        "{halted:?}"
    );
    assert!(
        !halted.iter().any(|line| untimed(line) == "rtt_poll"),
        "{halted:?}"
    );
    // Same worker
    assert_eq!(stamped_count(&log, "hello"), hellos);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Command and observer read meeting halted poll both succeed
// Each waits for poll in flight, halted poll keeps its cadence
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_and_an_observer_read_meeting_the_halted_poll_both_succeed() {
    let log = command_log("halted-poll-yield");
    let task = polled_server("slow-status", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut observer = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["run_state"], "halted", "{status}");
    let session = status["session_id"].clone();
    let [memory, _, _] = observer_reads(&session);
    let started = Instant::now();
    for _ in 0..2 {
        next_status(&log, logged_commands(&log, "status")).await;
        let read = rpc(&mut observer, memory.0, memory.1.clone()).await;
        assert!(read.result.is_some(), "{read:?}");
        let command = rpc(&mut owner, memory.0, memory.1.clone()).await;
        assert!(command.result.is_some(), "{command:?}");
    }
    // Two halted polls after attach status, a halted interval apart
    assert!(
        started.elapsed() >= HALTED_STATUS_POLL_INTERVAL.saturating_sub(STATUS_POLL_INTERVAL),
        "halted core polled every tick"
    );
    assert_eq!(run_state(&mut owner).await, "halted");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Hub resets after an external one: reset and reset-halt move no epoch
// and set no comparator again
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hubs_own_resets_raise_no_epoch_and_set_no_comparator_again() {
    let log = command_log("own-resets");
    let task = polled_server("external-reset-running", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let hellos = logged_commands(&log, "hello");
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let epoch = status["target_epoch"].as_u64().unwrap();
    set_reset_comparators(&mut owner, &session).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let named = serde_json::json!({"session_id": session, "client_id": "cli"});
    let ran = rpc(&mut owner, "debug.run", named.clone()).await;
    assert!(ran.result.is_some(), "{ran:?}");
    notifications_until(&mut watcher, "the reset state change", |frame| {
        is_reset_state_change(frame, epoch + 1)
    })
    .await;
    let sets = logged_commands(&log, "breakpoint_set") + logged_commands(&log, "watchpoint_set");
    for method in ["debug.reset", "debug.reset_halt", "debug.reset"] {
        let reset = rpc(&mut owner, method, named.clone()).await;
        assert!(reset.result.is_some(), "{method}: {reset:?}");
        // Several running ticks (and one halted) after the command
        tokio::time::sleep(STATUS_POLL_INTERVAL * 5).await;
        let now = observed_status(&mut watcher, &session).await;
        assert_eq!(now["target_epoch"], epoch + 1, "{method}: {now}");
        assert_eq!(
            logged_commands(&log, "breakpoint_set") + logged_commands(&log, "watchpoint_set"),
            sets,
            "{method}"
        );
    }
    assert_eq!(logged_commands(&log, "hello"), hellos);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Hub flash (a reset it commands) moves no epoch and sets nothing
#[tokio::test]
async fn a_flash_program_raises_no_epoch_and_sets_no_comparator() {
    let log = command_log("flash-no-epoch");
    let task = progress_server("fill-progress", &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let epoch = observed_status(&mut watcher, &session).await["target_epoch"].clone();
    let programmed = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    assert!(programmed.result.is_some(), "{programmed:?}");
    tokio::time::sleep(STATUS_POLL_INTERVAL * 5).await;
    let now = observed_status(&mut watcher, &session).await;
    assert_eq!(now["target_epoch"], epoch, "{now}");
    assert_eq!(logged_commands(&log, "flash_program"), 1);
    assert_eq!(
        logged_commands(&log, "breakpoint_set") + logged_commands(&log, "watchpoint_set"),
        0
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// opi-hub log directory (set only in refused-rearm child)
const REARM_LOG_CHILD: &str = "OPI_HUB_TEST_REARM_LOG_DIR";
const REARM_LOG_TEST: &str =
    "a_comparator_refused_after_an_external_reset_leaves_the_set_and_is_logged";

// Comparator refused after reset leaves the set, clear says never set
// Other comparators stay, hub log names it
#[test]
fn a_comparator_refused_after_an_external_reset_leaves_the_set_and_is_logged() {
    let refused = format!("{:#x}", RESET_BREAKPOINTS[1]);
    if let Some(log_dir) = std::env::var_os(REARM_LOG_CHILD) {
        opi_hub::install_hub_log(HubLog::open(Path::new(&log_dir)).unwrap());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let log = command_log("refused-rearm");
            let task = polled_server(
                "external-reset-running",
                &["--refuse-rearm", &refused],
                &log,
            )
            .await;
            let mut owner = negotiated(&task).await;
            let mut watcher = negotiated(&task).await;
            let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
            let hellos = logged_commands(&log, "hello");
            let status = attached.result.unwrap()["status"].clone();
            let session = status["session_id"].clone();
            let epoch = status["target_epoch"].as_u64().unwrap();
            set_reset_comparators(&mut owner, &session).await;
            rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
            let clear = |address: u32| {
                serde_json::json!({"session_id": session, "client_id": "cli", "address": address})
            };
            let ran = rpc(
                &mut owner,
                "debug.run",
                serde_json::json!({"session_id": session, "client_id": "cli"}),
            )
            .await;
            assert!(ran.result.is_some(), "{ran:?}");
            notifications_until(&mut watcher, "the reset state change", |frame| {
                is_reset_state_change(frame, epoch + 1)
            })
            .await;
            let gone = rpc(&mut owner, "debug.clear_breakpoint", clear(RESET_BREAKPOINTS[1])).await;
            assert_failed(
                gone,
                -32012,
                serde_json::json!({"code": "breakpoint_not_set", "action": "fix_request", "origin": "hub", "target_state_uncertain": false}),
            );
            let kept = rpc(&mut owner, "debug.clear_breakpoint", clear(RESET_BREAKPOINTS[0])).await;
            assert!(kept.result.is_some(), "{kept:?}");
            let kept = rpc(&mut owner, "debug.clear_watchpoint", clear(RESET_WATCHPOINT)).await;
            assert!(kept.result.is_some(), "{kept:?}");
            // Refusal cost no rebuild
            assert_eq!(logged_commands(&log, "hello"), hellos);
            task.shutdown().await;
            let _ = std::fs::remove_file(log);
        });
        return;
    }
    let log_dir = command_log("refused-rearm-dir");
    let child =
        opi_spawn::rerun_test(REARM_LOG_TEST, &[(REARM_LOG_CHILD, log_dir.as_os_str())]).unwrap();
    let output = opi_spawn::wait_rerun(child, STDERR_LOG_CHILD_BOUND)
        .expect("the refused-rearm child did not finish");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let hub_log = std::fs::read_to_string(log_dir.join("hub.log")).unwrap();
    let wanted = format!("breakpoint {refused} not set again after a reset");
    assert_eq!(
        hub_log
            .lines()
            .filter(|line| line.contains(&wanted))
            .count(),
        1,
        "{hub_log}"
    );
    // Only the refused one is logged
    assert_eq!(
        hub_log.matches("not set again after a reset").count(),
        1,
        "{hub_log}"
    );
    let _ = std::fs::remove_dir_all(&log_dir);
}

// Second RTT poll refused rtt_corrupted: handle dropped, next tick
// reattaches at higher RTT epoch, same worker and epoch, no recovery
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_rtt_header_drops_the_handle_and_attaches_again() {
    let log = command_log("rtt-header-changed");
    let task = polled_server("rtt-header-changed", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let mut reader = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    let hellos = logged_commands(&log, "hello");
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["run_state"], "running", "{status}");
    let session = status["session_id"].clone();
    let epoch = status["target_epoch"].as_u64().unwrap();
    let rtt_epoch = rtt_subscribe_epoch(&mut reader, &session).await;
    assert_eq!(
        rtt_epoch_after(&mut reader, &session, rtt_epoch).await,
        rtt_epoch + 1
    );
    let frames: Vec<serde_json::Value> = notifications_within(&mut watcher, QUIET_PERIOD)
        .await
        .into_iter()
        .map(|n| serde_json::json!({"method": n.method, "params": n.params}))
        .collect();
    assert_no_recovery(&frames);
    let now = observed_status(&mut watcher, &session).await;
    assert_eq!(now["target_epoch"], epoch, "{now}");
    assert_eq!(logged_commands(&log, "hello"), hellos);
    // Refused poll reads no channel, next RTT exchange is attach
    let lines = logged(&log);
    let polls: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| *line == "rtt_poll")
        .map(|(at, _)| at)
        .collect();
    assert!(polls.len() >= 2, "{lines:?}");
    let next_rtt = lines[polls[1] + 1..]
        .iter()
        .find(|line| line.starts_with("rtt_"));
    assert_eq!(
        next_rtt.map(String::as_str),
        Some("rtt_attach"),
        "{lines:?}"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Worker lost on first read after external reset: recovery carries
// last status epoch (attach + 1), rebuild then attach + 2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rebuild_after_an_external_reset_recovers_one_epoch_above_the_reset() {
    let log = command_log("external-reset-crash");
    let task = polled_server("external-reset-running", &["--crash-after-reset"], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let epoch = status["target_epoch"].as_u64().unwrap();
    let ran = rpc(
        &mut owner,
        "debug.run",
        serde_json::json!({"session_id": session, "client_id": "cli"}),
    )
    .await;
    assert!(ran.result.is_some(), "{ran:?}");
    notifications_until(&mut watcher, "the reset state change", |frame| {
        is_reset_state_change(frame, epoch + 1)
    })
    .await;
    // Reply may be the loss, only recovery is judged
    let _ = rpc(
        &mut owner,
        "debug.read_memory",
        serde_json::json!({
            "session_id": session, "address": 0x2000_0000_u32, "length": 4
        }),
    )
    .await;
    let frames = notifications_until(&mut watcher, "the recovery", |frame| {
        frame["method"] == "session.target_recovered"
    })
    .await;
    let recovered = &frames.last().unwrap()["params"];
    assert_eq!(recovered["target_epoch"], epoch + 1, "{frames:#?}");
    let settled = notifications_until(&mut watcher, "the state after recovery", |frame| {
        frame["method"] == "session.state_changed"
            && frame["params"]["status"]["run_state"] != "recovering"
    })
    .await;
    let after = &settled.last().unwrap()["params"]["status"];
    assert_eq!(after["target_epoch"], epoch + 2, "{settled:#?}");
    let now = observed_status(&mut watcher, &session).await;
    assert_eq!(now["target_epoch"], epoch + 2, "{now}");
    assert_eq!(logged_commands(&log, "attach"), 2);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Refusal text of scenario wrong-image-on-program, worker gate wording
const WRONG_IMAGE_DETAIL: &str = "image built for v7E-M cannot run on this target's Armv6m core";

// Worker image-gate refusal answers -32019 with detail, not uncertain
// Session keeps id, controller and state, no recovery or second attach
#[tokio::test]
async fn a_wrong_image_refusal_answers_32019_and_keeps_the_session() {
    let log = command_log("wrong-image");
    let task = resolve_server("wrong-image-on-program", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"target": "stm32f030c8"})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let controller = status["controller"].clone();
    let mut watcher = subscribed_watcher(&task).await;
    let program =
        serde_json::json!({"format": "raw", "image": "AA==", "base_address": 0x0800_0000_u32});
    let refused = rpc(
        &mut owner,
        "flash.program",
        session_params("flash.program", &session, &program),
    )
    .await;
    let error = refused
        .error
        .unwrap_or_else(|| panic!("the program succeeded: {:?}", refused.result));
    assert_eq!(error.code, -32019, "{error:?}");
    assert_eq!(
        error.data,
        Some(serde_json::json!({
            "code": "flash_gate_rejected",
            "action": "stop",
            "detail": WRONG_IMAGE_DETAIL,
            "target_state_uncertain": false,
        })),
        "{error:?}"
    );
    let seen = quiet_notifications(&mut watcher).await;
    assert!(
        !seen
            .iter()
            .any(|frame| frame.contains("session.target_recovered")),
        "{seen:?}"
    );
    let now = rpc(
        &mut owner,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await
    .result
    .unwrap();
    assert_eq!(now["session_id"], session, "{now}");
    assert_eq!(now["controller"], controller, "{now}");
    assert_ne!(now["run_state"], "recovering", "{now}");
    assert_eq!(now["run_state"], status["run_state"], "{now}");
    assert_eq!(logged_commands(&log, "attach"), 1, "{:?}", logged(&log));
    assert_eq!(
        logged_commands(&log, "flash_program"),
        1,
        "{:?}",
        logged(&log)
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Program with bytes in a second flash region succeeds and its result
// carries the warning line of that region, a boot-only one has none
#[tokio::test]
async fn a_program_into_a_second_flash_region_carries_its_warning_line() {
    let log = command_log("second-flash-region");
    let task = resolve_server("second-flash-region", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"target": "stm32f030c8"})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let program = raw_program_at(&session, "AAAAAA==", SECOND_REGION.start);
    let programmed = rpc(&mut owner, "flash.program", program).await;
    let programmed = programmed
        .result
        .unwrap_or_else(|| panic!("the program failed: {:?}", programmed.error));
    let image = SECOND_REGION.start..SECOND_REGION.start + 4;
    let expected =
        opi_protocol::outside_boot_warnings(&[image], &[(SECOND_REGION, Some(SECOND_REGION_NAME))]);
    assert_eq!(expected.len(), 1, "{expected:?}");
    assert_eq!(
        programmed["warnings"],
        serde_json::json!(expected),
        "{programmed}"
    );
    let boot = raw_program(&session, "AAAAAA==");
    let boot_only = rpc(&mut owner, "flash.program", boot).await;
    let boot_only = boot_only
        .result
        .unwrap_or_else(|| panic!("the program failed: {:?}", boot_only.error));
    assert!(boot_only.get("warnings").is_none(), "{boot_only}");
    assert_eq!(
        logged_commands(&log, "flash_program"),
        2,
        "{:?}",
        logged(&log)
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Message of every mutation gate refusal (unchanged by its cause)
const GATE_REFUSED_MESSAGE: &str = "A destructive flash op was refused by policy.";

// Main-flash erase params with plain token for built-in STM32F030C8
fn f030_erase() -> serde_json::Value {
    serde_json::json!({"region": "main",
                       "erase_token": {"target": "STM32F030C8", "region": "main"}})
}

// Main-flash erase with each token (None: no token) refused as a
// mismatch before the worker
async fn assert_erase_tokens_refused<const N: usize>(
    socket: &mut Socket,
    session: &serde_json::Value,
    tokens: [Option<serde_json::Value>; N],
) {
    for token in tokens {
        let mut params =
            serde_json::json!({"session_id": session, "client_id": "cli", "region": "main"});
        if let Some(token) = token {
            params["erase_token"] = token;
        }
        let refused = rpc(socket, "flash.erase", params).await;
        assert_gate_refused(&refused.error.unwrap(), "erase_token_mismatch");
    }
}

// Mutation gate refusal: -32019, fixed message, data naming cause
fn assert_gate_refused(error: &RpcError, cause: &str) {
    assert_eq!(error.code, -32019, "{error:?}");
    assert_eq!(error.message, GATE_REFUSED_MESSAGE, "{error:?}");
    assert_eq!(
        error.data,
        Some(
            serde_json::json!({"code": cause, "action": "fix_request", "origin": "hub", "target_state_uncertain": false})
        ),
        "{error:?}"
    );
}

// Set only in a stop-test child opi-hub (its data directory)
const STOP_CHILD_DIR: &str = "OPI_HUB_TEST_STOP_CHILD_DIR";
// Worker arguments of the stop-test child, unit-separator joined
const STOP_CHILD_ARGS: &str = "OPI_HUB_TEST_STOP_CHILD_ARGS";
// Child core and default ms and restart budget (unset runs FROZEN)
const STOP_CHILD_CONFIG: &str = "OPI_HUB_TEST_STOP_CHILD_CONFIG";
const STOP_ARG_SEPARATOR: char = '\u{1f}';
// Child send buffer and liveness times (unset: as HubServer::new)
const STOP_CHILD_LINK: &str = "OPI_HUB_TEST_STOP_CHILD_LINK";
// Operator token the stop-test child opi-hub takes (unset: none)
const STOP_CHILD_TOKEN: &str = "OPI_HUB_TEST_STOP_CHILD_TOKEN";
// State folder of the child flash-uncertain records (unset: none)
const STOP_CHILD_STATE: &str = "OPI_HUB_TEST_STOP_CHILD_STATE";
// User target folder of the child catalog (unset: none)
const STOP_CHILD_USER_TARGETS: &str = "OPI_HUB_TEST_STOP_CHILD_USER_TARGETS";
// Child stdout line when an interrupt finds the signal stream closed
const SIGNALS_CLOSED: &str = "STOP CHILD: signals closed";
// Stop slack over the stop bound (process exit and test scheduling)
const STOP_EXIT_SLACK: Duration = Duration::from_secs(1);
// Test wait for a held read, a gate file or a log line (failure only)
const STOP_STAGE_BOUND: Duration = Duration::from_secs(10);
// Flash step the gate tests report (idle 42 s, over the 30 s gate)
const GATE_FLASH_STEP_MS: &str = "40000";

// Real hub process for the stop tests (this test binary rerun)
// Stops on hub.stop or on an interrupt stdin line (Ctrl-C)
struct StopHub {
    process: std::process::Child,
    endpoint: String,
    dir: PathBuf,
    stdout: Arc<Mutex<Vec<String>>>,
}

impl StopHub {
    fn start(test: &str, dir: &Path, args: &[&str]) -> Self {
        Self::start_with(test, dir, args, None)
    }

    // Child with a short config (see STOP_CHILD_CONFIG), timing off
    fn start_short(test: &str, dir: &Path, args: &[&str], config: &ShortChild) -> Self {
        Self::start_with(test, dir, args, Some(config))
    }

    fn start_with(test: &str, dir: &Path, args: &[&str], config: Option<&ShortChild>) -> Self {
        Self::start_env(test, dir, args, config, Vec::new())
    }

    // Child with link settings (see STOP_CHILD_LINK), timing on
    fn start_link(test: &str, dir: &Path, args: &[&str], link: &ChildLink) -> Self {
        let env = vec![
            (STOP_CHILD_LINK, link.encoded().into()),
            (opi_protocol::TIMING_ENV, "1".into()),
        ];
        Self::start_env(test, dir, args, None, env)
    }

    // Child with an operator token and a state folder (each optional)
    fn start_operated(
        test: &str,
        dir: &Path,
        args: &[&str],
        token: Option<&str>,
        state: &Path,
    ) -> Self {
        let mut env = vec![(STOP_CHILD_STATE, state.as_os_str().to_owned())];
        if let Some(token) = token {
            env.push((STOP_CHILD_TOKEN, token.into()));
        }
        Self::start_env(test, dir, args, None, env)
    }

    fn start_env(
        test: &str,
        dir: &Path,
        args: &[&str],
        config: Option<&ShortChild>,
        extra: Vec<(&'static str, std::ffi::OsString)>,
    ) -> Self {
        use std::io::BufRead;
        std::fs::create_dir_all(dir).unwrap();
        let joined = args.join(&STOP_ARG_SEPARATOR.to_string());
        let mut env = vec![
            (STOP_CHILD_DIR, dir.as_os_str().to_owned()),
            (STOP_CHILD_ARGS, std::ffi::OsString::from(&joined)),
        ];
        env.extend(extra);
        if let Some(config) = config {
            env.push((STOP_CHILD_CONFIG, config.encoded().into()));
            env.push((opi_protocol::TIMING_ENV, "0".into()));
        }
        let env: Vec<(&str, &std::ffi::OsStr)> = env
            .iter()
            .map(|(name, value)| (*name, value.as_os_str()))
            .collect();
        let mut process = opi_spawn::rerun_test(test, &env).unwrap();
        let stdout = Arc::new(Mutex::new(Vec::new()));
        let lines = std::io::BufReader::new(process.stdout.take().unwrap());
        let (ready, endpoint) = std::sync::mpsc::channel();
        let kept = Arc::clone(&stdout);
        thread::spawn(move || {
            for line in lines.lines().map_while(Result::ok) {
                if let Some((_, endpoint)) = line.split_once("READY ") {
                    let _ = ready.send(endpoint.to_owned());
                }
                kept.lock().unwrap().push(line);
            }
        });
        let endpoint = endpoint
            .recv_timeout(CHILD_READY_BOUND)
            .expect("the stop child printed no READY line");
        Self {
            process,
            endpoint,
            dir: dir.to_owned(),
            stdout,
        }
    }

    async fn client(&self) -> Socket {
        negotiated_at(&self.endpoint, &self.dir).await
    }

    fn addr(&self) -> std::net::SocketAddr {
        self.endpoint.trim_start_matches("wss://").parse().unwrap()
    }

    // Close the child stdin as a killed parent would
    fn close_stdin(&mut self) {
        drop(self.process.stdin.take());
    }

    fn interrupt(&mut self) {
        use std::io::Write;
        let stdin = self.process.stdin.as_mut().unwrap();
        writeln!(stdin, "interrupt").unwrap();
        stdin.flush().unwrap();
    }

    fn hub_log(&self) -> String {
        std::fs::read_to_string(self.dir.join("hub.log")).unwrap_or_default()
    }

    // Wait until a hub log line ends with the tail
    async fn logged(&self, tail: &str) {
        let by = Instant::now() + STOP_STAGE_BOUND;
        while !self.hub_log().lines().any(|line| line.ends_with(tail)) {
            assert!(Instant::now() < by, "no `{tail}` line: {}", self.hub_log());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // Wait until a hub log line holds every part
    async fn logged_with(&self, parts: &[&str]) {
        let by = Instant::now() + STOP_STAGE_BOUND;
        while !self
            .hub_log()
            .lines()
            .any(|line| parts.iter().all(|part| line.contains(part)))
        {
            assert!(Instant::now() < by, "no {parts:?} line: {}", self.hub_log());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // Child exit code by the deadline (fails if it still runs)
    async fn exited(&mut self, by: Instant) -> Option<i32> {
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                return status.code();
            }
            if Instant::now() >= by {
                let _ = self.process.kill();
                panic!("the stop child is still running: {}", self.hub_log());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn signals_closed(&self) -> bool {
        self.stdout
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains(SIGNALS_CLOSED))
    }
}

impl Drop for StopHub {
    fn drop(&mut self) {
        if matches!(self.process.try_wait(), Ok(None)) {
            let _ = self.process.kill();
        }
    }
}

// Child side, opi-hub as main runs it, Ctrl-C from stdin lines
async fn stop_child(dir: PathBuf) {
    let args: Vec<String> = std::env::var(STOP_CHILD_ARGS)
        .unwrap()
        .split(STOP_ARG_SEPARATOR)
        .map(str::to_owned)
        .collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let hub_log = opi_hub::install_hub_log(HubLog::open(&dir).unwrap());
    let short = std::env::var(STOP_CHILD_CONFIG)
        .ok()
        .map(|config| ShortChild::decoded(&config));
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(worker_path(), &args),
        startup_timeout: SLACK_STARTUP_TIMEOUT,
        deadlines: short.map_or(CommandDeadlines::FROZEN, |short| short.deadlines),
        discovery_deadline: CommandDeadlines::FROZEN.short,
        max_restarts: short.map_or(4, |short| short.max_restarts),
        ..supervisor_config(args[0], 4)
    };
    let catalog = match std::env::var_os(STOP_CHILD_USER_TARGETS) {
        Some(user_targets) => Arc::new(
            HubTargetCatalog::load(&CatalogConfig {
                user_target_dir: PathBuf::from(user_targets),
            })
            .unwrap(),
        ),
        None => shipped_catalog(),
    };
    let mut state = RpcState::with_supervisor(config, catalog).with_hub_log(hub_log);
    if let Ok(token) = std::env::var(STOP_CHILD_TOKEN) {
        state = state.with_operator_token(token);
    }
    if let Some(records) = std::env::var_os(STOP_CHILD_STATE) {
        state = state.with_flash_records(Path::new(&records));
        state = state.with_action_log(
            opi_crash::private::PrivateFolder::check(
                Path::new(&records),
                opi_crash::private::FolderKind::State,
            )
            .unwrap(),
        );
    }
    let mut server = HubServer::for_test_in(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        state,
        &dir,
    )
    .unwrap()
    .poll_status(STATUS_POLL_INTERVAL);
    if let Ok(link) = std::env::var(STOP_CHILD_LINK) {
        let link = ChildLink::decoded(&link);
        server = server.liveness(link.liveness).send_buffer(link.send_buffer);
    }
    let task = server.spawn().await.unwrap();
    println!("READY wss://{}", task.local_addr());
    let (sender, signals) = tokio::sync::mpsc::channel(1);
    thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if line.trim() != "interrupt" {
                continue;
            }
            if let Err(tokio::sync::mpsc::error::TrySendError::Closed(())) = sender.try_send(()) {
                println!("{SIGNALS_CLOSED}");
            }
        }
        // End of stdin is Ctrl-C (parent gone)
        let _ = sender.blocking_send(());
    });
    task.run_until_stopped(signals).await;
}

// Worker hellos after the first session attach (a replacement worker)
fn respawned(log: &Path) -> usize {
    let lines = logged(log);
    let attach = lines.iter().position(|line| line == "attach").unwrap();
    lines[attach..]
        .iter()
        .filter(|line| *line == "hello")
        .count()
}

fn stop_child_dir() -> Option<PathBuf> {
    std::env::var_os(STOP_CHILD_DIR).map(PathBuf::from)
}

// Wait until the command log holds count lines of the tag
async fn logged_at_least(log: &Path, tag: &str, count: usize) {
    let by = Instant::now() + STOP_STAGE_BOUND;
    while stamped_count(log, tag) < count {
        assert!(Instant::now() < by, "{tag}: {:?}", logged(log));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Wait for a new <pid>.held file in the gate directory
//   return: pid of that worker
async fn gate_held(gate: &Path, known: &[String]) -> String {
    let by = Instant::now() + STOP_STAGE_BOUND;
    loop {
        let held: Vec<String> = std::fs::read_dir(gate)
            .unwrap()
            .filter_map(|entry| {
                let name = entry.unwrap().file_name().into_string().unwrap();
                name.strip_suffix(".held").map(str::to_owned)
            })
            .filter(|pid| !known.contains(pid))
            .collect();
        if let [pid] = held.as_slice() {
            return pid.clone();
        }
        assert!(held.is_empty(), "{held:?}");
        assert!(Instant::now() < by, "no flash reached the gate");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Refusal data of an unforced stop (keys as in the contract fixture)
fn flash_in_progress(
    started: &serde_json::Value,
    cancelled: &[&serde_json::Value],
) -> serde_json::Value {
    let data = serde_json::json!({
        "code": "flash_in_progress",
        "action": "retry_later",
        "origin": "hub",
        "sessions": [started],
        "cancelled": cancelled,
        "target_state_uncertain": false,
    });
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/err_hub_stop_flash_in_progress.json"
    ))
    .unwrap();
    let keys = |data: &serde_json::Value| {
        let mut keys: Vec<String> = data.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    assert_eq!(keys(&data), keys(&fixture["error"]["data"]));
    data
}

// Wait until the worker wrote <pid>.passed (past its safe point)
async fn gate_passed(gate: &Path, pid: &str) {
    let passed = gate.join(format!("{pid}.passed"));
    let by = Instant::now() + STOP_STAGE_BOUND;
    while !passed.exists() {
        assert!(
            Instant::now() < by,
            "worker {pid} did not pass its safe point"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn gate_file(gate: &Path, pid: &str, suffix: &str) {
    std::fs::write(gate.join(format!("{pid}.{suffix}")), b"").unwrap();
}

// Flash sent through the gate on its own client
//   return: the client (its reply comes later) and the worker pid
async fn gated_flash(
    hub: &StopHub,
    gate: &Path,
    probe: Option<&str>,
    known: &[String],
) -> (Socket, serde_json::Value, String) {
    let mut owner = hub.client().await;
    let mut target = serde_json::json!({"target": "stm32f072rb"});
    if let Some(probe) = probe {
        target["probe"] = probe.into();
    }
    let attached = attach(&mut owner, target).await;
    let session = attached
        .result
        .clone()
        .unwrap_or_else(|| panic!("{attached:?}"))["status"]["session_id"]
        .clone();
    send(&mut owner, "flash.program", one_byte_program(&session)).await;
    let pid = gate_held(gate, known).await;
    (owner, session, pid)
}

// Error data of a failure reply (code, data.code, uncertain flag)
fn stop_failure(response: &RpcResponse) -> (i32, serde_json::Value, serde_json::Value) {
    let error = response
        .error
        .as_ref()
        .unwrap_or_else(|| panic!("{response:?}"));
    let data = error.data.clone().unwrap();
    (
        error.code,
        data["code"].clone(),
        data["target_state_uncertain"].clone(),
    )
}

// Failure reply on its contract row (code, reason, action, flag)
fn failure_row(
    response: &RpcResponse,
    code: i32,
    reason: &str,
    action: &str,
    uncertain: bool,
) -> serde_json::Value {
    let error = response
        .error
        .as_ref()
        .unwrap_or_else(|| panic!("{response:?}"));
    assert_eq!(error.code, code, "{error:?}");
    let data = error.data.clone().unwrap_or_else(|| panic!("{error:?}"));
    assert_eq!(data["code"], reason, "{data}");
    assert_eq!(data["action"], action, "{data}");
    assert_eq!(data["target_state_uncertain"], uncertain, "{data}");
    data
}

fn hub_stop_bound() -> Duration {
    opi_protocol::HubBounds::FROZEN.stop_bound()
}

fn gate_args<'a>(scenario: &'a str, gate: &'a Path, log: &'a Path) -> Vec<&'a str> {
    vec![
        scenario,
        "--flash-gate",
        gate.to_str().unwrap(),
        "--flash-step-ms",
        GATE_FLASH_STEP_MS,
        "--command-log",
        log.to_str().unwrap(),
    ]
}

// Stages of the one stop line in a hub log, in order
// Each <stage> <ms> ms with optional note, kept as name, ms, note
fn stop_stages(log: &str) -> Vec<(String, u64, Option<String>)> {
    let line = log
        .lines()
        .find_map(|line| line.split_once(" stop: decision ").map(|(_, rest)| rest))
        .unwrap_or_else(|| panic!("no stop line: {log}"));
    // A note holds the comma separator too, so pieces join back to its paren
    let mut stages = Vec::new();
    let mut pending = String::new();
    for piece in format!("decision {line}").split(", ") {
        if !pending.is_empty() {
            pending.push_str(", ");
        }
        pending.push_str(piece);
        if pending.contains('(') && !pending.ends_with(')') {
            continue;
        }
        let (timed, note) = match pending.split_once(" ms (") {
            Some((timed, note)) => (timed, Some(note.trim_end_matches(')').to_owned())),
            None => (
                pending
                    .strip_suffix(" ms")
                    .unwrap_or_else(|| panic!("stage out of shape: {pending}: {log}")),
                None,
            ),
        };
        let (stage, ms) = timed
            .rsplit_once(' ')
            .unwrap_or_else(|| panic!("stage out of shape: {pending}: {log}"));
        stages.push((stage.to_owned(), ms.parse().unwrap(), note));
        pending.clear();
    }
    stages
}

// Ms and note of the named stage
fn stop_stage<'a>(
    stages: &'a [(String, u64, Option<String>)],
    name: &str,
) -> (u64, Option<&'a str>) {
    let stage = stages
        .iter()
        .find(|(stage, _, _)| stage == name)
        .unwrap_or_else(|| panic!("no {name} stage: {stages:?}"));
    (stage.1, stage.2.as_deref())
}

// Frame a client reads during a hub stop
#[derive(Debug)]
enum StopFrame {
    Reply(serde_json::Value),
    Notice(String),
    Close(CloseCode, String),
}

// Text frames up to the Close, in order, Close last (pings skipped)
async fn frames_to_close<S>(socket: &mut S, bound: Duration) -> Vec<StopFrame>
where
    S: futures_util::Stream<Item = Result<Message, WsError>> + Unpin,
{
    let by = Instant::now() + bound;
    let mut frames = Vec::new();
    loop {
        let Ok(message) = tokio::time::timeout_at(by.into(), socket.next()).await else {
            panic!("no Close within {bound:?}: {frames:?}");
        };
        match message {
            Some(Ok(Message::Text(text))) => {
                let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
                if frame.get("id").is_some() {
                    frames.push(StopFrame::Reply(frame));
                } else {
                    frames.push(StopFrame::Notice(
                        frame["method"].as_str().unwrap().to_owned(),
                    ));
                }
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Close(Some(close)))) => {
                frames.push(StopFrame::Close(
                    close.code,
                    close.reason.as_str().to_owned(),
                ));
                return frames;
            }
            other => panic!("expected a frame or the Close, got {other:?}: {frames:?}"),
        }
    }
}

fn is_stop_close(frame: &StopFrame) -> bool {
    matches!(frame, StopFrame::Close(CloseCode::Away, reason) if reason == "hub stopping")
}

// Clean stop: no open connection or owed reply is counted
// So the stop waits for neither and logs no undelivered reply
#[tokio::test(flavor = "multi_thread")]
async fn a_clean_stop_counts_no_open_connection_or_owed_reply_and_waits_for_neither() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-clean-count");
    let log = dir.join("commands.log");
    let args = ["success", "--command-log", log.to_str().unwrap()];
    let mut hub = StopHub::start(
        "a_clean_stop_counts_no_open_connection_or_owed_reply_and_waits_for_neither",
        &dir,
        &args,
    );
    let mut owner = hub.client().await;
    let session = attach(&mut owner, serde_json::json!({"under_reset": false}))
        .await
        .result
        .unwrap()["status"]["session_id"]
        .clone();
    let [memory, _, _] = observer_reads(&session);
    let read = rpc(&mut owner, memory.0, memory.1).await;
    assert!(read.result.is_some(), "{read:?}");
    hub.interrupt();
    let asked = Instant::now();
    let frames = frames_to_close(&mut owner, hub_stop_bound()).await;
    assert!(
        matches!(&frames[..], [StopFrame::Notice(method), close]
            if method == "hub.stopping" && is_stop_close(close)),
        "{frames:?}"
    );
    assert_eq!(hub.exited(asked + hub_stop_bound()).await, Some(0));
    let hub_log = hub.hub_log();
    assert!(!hub_log.contains("replies not delivered"), "{hub_log}");
    let stages = stop_stages(&hub_log);
    let (notice, counted) = stop_stage(&stages, "notice");
    assert_eq!(counted, Some("aborted 0 ws, 0 gdb"), "{hub_log}");
    // A signal decided the stop: its decision stage has no call note
    assert_eq!(stop_stage(&stages, "decision").1, None, "{hub_log}");
    assert!(
        u128::from(notice) < opi_protocol::STOP_NOTICE_WAIT.as_millis(),
        "{hub_log}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

// End of the stop child stdin (a killed parent) stops it cleanly
#[tokio::test(flavor = "multi_thread")]
async fn the_stop_child_stops_when_its_stdin_ends() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-stdin-end");
    let log = dir.join("commands.log");
    let args = ["success", "--command-log", log.to_str().unwrap()];
    let mut hub = StopHub::start("the_stop_child_stops_when_its_stdin_ends", &dir, &args);
    hub.close_stdin();
    let closed = Instant::now();
    hub.logged_with(&[" stop: decision ", "notice"]).await;
    assert_eq!(
        hub.exited(closed + hub_stop_bound() + STOP_EXIT_SLACK)
            .await,
        Some(0)
    );
    let _ = std::fs::remove_dir_all(dir);
}

// Full reads the blocked client sends before it reads anything
// Replies far over both small buffers on either OS
const READS: usize = 16;
// Id of first read, READS ids in a row, halt takes the next
const FIRST_READ_ID: u64 = 7;
// Worker and opi-hub read counts unchanged this long: reads stopped
const READS_SETTLED: Duration = Duration::from_millis(300);

// Attach on small-window client, build READS largest-block reads
//   return: session id and unsent read requests
async fn attached_with_full_reads(
    client: &mut RawSocket,
) -> (serde_json::Value, Vec<serde_json::Value>) {
    let attached = call(
        client,
        "session.attach",
        serde_json::json!({"client_id": "cli", "probe": "scripted-probe", "under_reset": false}),
    )
    .await;
    let session = attached.result.expect("attach")["status"]["session_id"].clone();
    let reads = (FIRST_READ_ID..)
        .take(READS)
        .map(|id| {
            request(
                id,
                "debug.read_memory",
                serde_json::json!({
                    "session_id": session,
                    "address": 0x2000_0000_u32,
                    "length": opi_protocol::MAX_MEMORY_BLOCK_BYTES,
                }),
            )
        })
        .collect();
    (session, reads)
}

// Wait until reads stop reaching worker, each reply held by hub
//   return: reads the worker ran
async fn reads_settled(hub: &StopHub, log: &Path) -> usize {
    let counts = || {
        let held = hub
            .hub_log()
            .lines()
            .filter(|line| {
                ["TIMING hub-worker", "command=ReadMemory", "outcome=ok"]
                    .iter()
                    .all(|part| line.contains(part))
            })
            .count();
        (logged_commands(log, "read_memory"), held)
    };
    let by = Instant::now() + STOP_STAGE_BOUND;
    let mut seen = counts();
    let mut since = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let now = counts();
        if now != seen {
            (seen, since) = (now, Instant::now());
        } else if seen.0 > 0 && seen.0 == seen.1 && since.elapsed() >= READS_SETTLED {
            return seen.0;
        }
        assert!(
            Instant::now() < by,
            "reads never settled {seen:?}: {:?}",
            logged(log)
        );
    }
}

// Read the raw stream to its end, writing nothing (no pong)
//   return: whole text frames received, parsed
async fn whole_frames_to_end(client: &mut RawSocket) -> Vec<serde_json::Value> {
    use tokio::io::AsyncReadExt as _;
    let by = Instant::now() + LIVENESS_BOUND;
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let left = by.saturating_duration_since(Instant::now());
        let Ok(got) = tokio::time::timeout(left, client.get_mut().read(&mut chunk)).await else {
            panic!(
                "no stream end within {LIVENESS_BOUND:?}: {} bytes, {:?}",
                bytes.len(),
                whole_text_frames(&bytes)
            );
        };
        match got {
            Ok(0) => return whole_text_frames(&bytes),
            // A reset ends the stream too (shown, it may cut bytes)
            Err(error) => {
                eprintln!("stream ended by {error} after {} bytes", bytes.len());
                return whole_text_frames(&bytes);
            }
            Ok(read) => bytes.extend_from_slice(&chunk[..read]),
        }
    }
}

// Whole text frames of a server byte stream (unmasked frames)
// Pings, pongs and Close skipped, a partial last frame dropped
fn whole_text_frames(bytes: &[u8]) -> Vec<serde_json::Value> {
    use tokio_tungstenite::tungstenite::protocol::frame::FrameHeader;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::{Control, Data, OpCode};
    let mut frames = Vec::new();
    let mut cursor = std::io::Cursor::new(bytes);
    while let Some((header, length)) = FrameHeader::parse(&mut cursor).unwrap() {
        assert!(header.mask.is_none(), "masked server frame: {frames:?}");
        assert!(header.is_final, "fragmented frame after {frames:?}");
        let head = usize::try_from(cursor.position()).unwrap();
        let end = head + usize::try_from(length).unwrap();
        let Some(payload) = bytes.get(head..end) else {
            break;
        };
        match header.opcode {
            OpCode::Data(Data::Text) => frames.push(serde_json::from_slice(payload).unwrap()),
            OpCode::Control(Control::Close | Control::Ping | Control::Pong) => {}
            other => panic!("opcode {other:?} after {frames:?}"),
        }
        cursor.set_position(u64::try_from(end).unwrap());
    }
    frames
}

// Frames after ran reads, then the stop: the ran replies with data,
// the notice, a refusal for each read still queued, the Close last
fn assert_blocked_stop_frames(frames: &[StopFrame], ran: usize) {
    assert_eq!(frames.len(), READS + 2, "{frames:?}");
    for (at, frame) in frames.iter().enumerate() {
        match frame {
            StopFrame::Reply(reply) => {
                assert!(at != ran && at <= READS, "{frames:?}");
                let read = if at < ran { at } else { at - 1 };
                let id = FIRST_READ_ID + u64::try_from(read).unwrap();
                assert_eq!(reply["id"], id, "{frames:?}");
                if at < ran {
                    use base64::Engine as _;
                    let data = base64::engine::general_purpose::STANDARD
                        .decode(reply["result"]["data"].as_str().expect("a read result"))
                        .unwrap();
                    assert_eq!(data.len(), opi_protocol::MAX_MEMORY_BLOCK_BYTES);
                } else {
                    let refused: RpcResponse = serde_json::from_value(reply.clone()).unwrap();
                    assert_eq!(
                        stop_failure(&refused),
                        (-32022, "aborted".into(), false.into()),
                        "{frames:?}"
                    );
                }
            }
            StopFrame::Notice(method) => {
                assert!(at == ran && method == "hub.stopping", "{frames:?}");
            }
            StopFrame::Close(..) => {
                assert!(at == READS + 1 && is_stop_close(frame), "{frames:?}");
            }
        }
    }
}

// Stop holds a reply whose send blocks in a full socket
// Replies stage waits until the client reads it, then the reply arrives
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_waits_for_a_reply_blocked_in_a_full_socket_and_delivers_it() {
    // Client reads nothing for this long after the stop commits
    const HOLD: Duration = Duration::from_millis(500);
    // Stages before replies (decision to poller)
    const STAGES_BEFORE_REPLIES: u64 = 7;
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-blocked-reply");
    let log = dir.join("commands.log");
    let args = ["success", "--command-log", log.to_str().unwrap()];
    let link = ChildLink {
        send_buffer: SEND_WINDOW,
        liveness: STUFFED,
    };
    let mut hub = StopHub::start_link(
        "a_stop_waits_for_a_reply_blocked_in_a_full_socket_and_delivers_it",
        &dir,
        &args,
        &link,
    );
    let mut blocked = small_window_client_at(hub.addr(), &hub.dir).await;
    let (_, reads) = attached_with_full_reads(&mut blocked).await;
    for read in reads {
        blocked
            .send(Message::Text(read.to_string().into()))
            .await
            .unwrap();
    }
    // Hub holds worker replies, so a stop cannot abort these reads
    let ran = reads_settled(&hub, &log).await;
    eprintln!("reads ran before the stop: {ran}");
    assert!(ran < READS, "no reply send blocked: all {READS} reads ran");
    hub.interrupt();
    hub.logged_with(&["stop: committed"]).await;
    let seen = Instant::now();
    tokio::time::sleep_until((seen + HOLD).into()).await;
    let frames = frames_to_close(&mut blocked, hub_stop_bound()).await;
    assert_blocked_stop_frames(&frames, ran);
    assert_eq!(
        logged_commands(&log, "read_memory"),
        ran,
        "reads still ran after they settled: {:?}",
        logged(&log)
    );
    assert_eq!(hub.exited(seen + hub_stop_bound()).await, Some(0));
    let hub_log = hub.hub_log();
    assert!(!hub_log.contains("replies not delivered"), "{hub_log}");
    let stages = stop_stages(&hub_log);
    let at = stages
        .iter()
        .position(|(stage, _, _)| stage == "replies")
        .unwrap_or_else(|| panic!("no replies stage: {hub_log}"));
    assert_eq!(
        u64::try_from(at).unwrap(),
        STAGES_BEFORE_REPLIES,
        "{hub_log}"
    );
    let prior: u64 = stages[..at].iter().map(|(_, ms, _)| ms).sum();
    let hold = u64::try_from(HOLD.as_millis()).unwrap();
    assert!(
        prior + STAGES_BEFORE_REPLIES + 1 < hold,
        "stages before replies too slow to judge: {hub_log}"
    );
    // Each stage time is truncated to whole ms (the replies stage included)
    let floor = hold - prior - (STAGES_BEFORE_REPLIES + 1);
    let (replies, _) = stop_stage(&stages, "replies");
    assert!(
        replies >= floor,
        "replies {replies} ms under {floor} ms: {hub_log}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

// Reply the hub cannot send ends its connection
// Request queued behind it never reaches the worker, lease freed
#[tokio::test(flavor = "multi_thread")]
async fn a_reply_the_hub_cannot_send_ends_the_connection_before_a_queued_request_runs() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("blocked-reply-queued");
    let log = dir.join("commands.log");
    let args = ["success", "--command-log", log.to_str().unwrap()];
    let link = ChildLink {
        send_buffer: SEND_WINDOW,
        liveness: LIVE,
    };
    let mut hub = StopHub::start_link(
        "a_reply_the_hub_cannot_send_ends_the_connection_before_a_queued_request_runs",
        &dir,
        &args,
        &link,
    );
    let mut silent = small_window_client_at(hub.addr(), &hub.dir).await;
    let (session, reads) = attached_with_full_reads(&mut silent).await;
    let halt_id = FIRST_READ_ID + u64::try_from(READS).unwrap();
    let halt = request(
        halt_id,
        "debug.halt",
        serde_json::json!({"session_id": session}),
    );
    // Reads and halt, then nothing (never read, so no pong either)
    for frame in reads.into_iter().chain([halt]) {
        silent
            .send(Message::Text(frame.to_string().into()))
            .await
            .unwrap();
    }
    hub.logged_with(&["ended: silent"]).await;
    let frames = whole_frames_to_end(&mut silent).await;
    let whole = frames
        .iter()
        .filter(|frame| {
            frame["id"]
                .as_u64()
                .is_some_and(|id| (FIRST_READ_ID..halt_id).contains(&id))
                && frame["result"]["data"].is_string()
        })
        .count();
    eprintln!("whole read replies before the silent end: {whole}");
    assert!(
        whole < READS,
        "no reply send blocked: all {READS} reads ran"
    );
    let by = Instant::now() + LIVENESS_BOUND;
    let hub_log = hub.hub_log();
    assert_eq!(hub_log.matches("ended: silent").count(), 1, "{hub_log}");
    let mut taker = hub.client().await;
    loop {
        let acquired = rpc(
            &mut taker,
            "session.acquire_control",
            serde_json::json!({"session_id": session}),
        )
        .await;
        if acquired.result.is_some() {
            break;
        }
        assert!(Instant::now() < by, "{acquired:?}: {}", hub.hub_log());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Delivered reads plus the one whose reply blocked, nothing else
    // Windows can take a blocked reply's bytes whole, so it may arrive
    let commands = logged(&log);
    assert!(
        !commands.iter().any(|line| line.starts_with("halt")),
        "{commands:?}"
    );
    let ran = logged_commands(&log, "read_memory");
    if cfg!(windows) {
        assert!(ran == whole || ran == whole + 1, "{commands:?}");
    } else {
        assert_eq!(ran, whole + 1, "{commands:?}");
    }
    let first = commands
        .iter()
        .position(|line| line == "read_memory")
        .unwrap_or_else(|| panic!("no read: {commands:?}"));
    for line in &commands[first..] {
        let read = line == "read_memory" || line.starts_with("read_memory ");
        assert!(
            read || line == "status" || line == "heartbeat",
            "{line}: {commands:?}"
        );
    }
    drop(silent);
    // Child ends before its folder goes (an open log keeps it on Windows)
    hub.interrupt();
    let asked = Instant::now();
    assert_eq!(hub.exited(asked + hub_stop_bound()).await, Some(0));
    let _ = std::fs::remove_dir_all(dir);
}

// Stop during a held read ends it aborted and uncertain
// opi-hub ends inside the stop bound, no worker started again
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stop_aborts_a_held_read_and_ends_inside_the_stop_bound() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    held_read_stop(
        "a_hub_stop_aborts_a_held_read_and_ends_inside_the_stop_bound",
        "stop-held-read",
        None,
    )
    .await;
}

// Same stop at reported slow clock ends inside unscaled stop bound
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stop_at_a_reported_clock_aborts_a_held_read_inside_the_stop_bound() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    held_read_stop(
        "a_hub_stop_at_a_reported_clock_aborts_a_held_read_inside_the_stop_bound",
        "stop-held-read-clock",
        Some(SLOW_CLOCK_KHZ),
    )
    .await;
}

// Worker args reporting speed_khz at attach, none gives no args
fn clock_args(speed_khz: Option<&String>) -> Vec<&str> {
    speed_khz.map_or_else(Vec::new, |speed| vec!["--report-speed-khz", speed])
}

// Attach of a stop case, status checked for the reported clock
async fn stop_case_session(owner: &mut Socket, speed_khz: Option<u32>) -> serde_json::Value {
    let status = attach(owner, serde_json::json!({"under_reset": false}))
        .await
        .result
        .unwrap()["status"]
        .clone();
    if let Some(speed) = speed_khz {
        assert_eq!(status["speed_khz"], speed, "{status}");
    }
    status["session_id"].clone()
}

// Hub stop of a held read on a worker reporting speed_khz
async fn held_read_stop(test: &str, label: &str, speed_khz: Option<u32>) {
    let dir = command_log(label);
    let log = dir.join("commands.log");
    let never = dir.join("never-released");
    let reported = speed_khz.map(|speed| speed.to_string());
    let mut args = vec![
        "slow-read",
        "--hold-read",
        never.to_str().unwrap(),
        "--command-log",
        log.to_str().unwrap(),
    ];
    args.extend(clock_args(reported.as_ref()));
    let mut hub = StopHub::start(test, &dir, &args);
    let mut owner = hub.client().await;
    let session = stop_case_session(&mut owner, speed_khz).await;
    let [memory, _, _] = observer_reads(&session);
    send(&mut owner, memory.0, memory.1).await;
    logged_at_least(&log, "read_memory", 1).await;
    let mut asker = hub.client().await;
    let stopped = rpc(&mut asker, "hub.stop", serde_json::Value::Null).await;
    let answered = Instant::now();
    assert!(stopped.result.is_some(), "{stopped:?}");
    let read = reply(&mut owner).await;
    assert_eq!(
        stop_failure(&read),
        (-32022, "aborted".into(), true.into()),
        "{read:?}"
    );
    assert_eq!(hub.exited(answered + hub_stop_bound()).await, Some(0));
    assert_eq!(respawned(&log), 0, "{:?}", logged(&log));
    let _ = std::fs::remove_dir_all(dir);
}

// Stop during a hung status poll ends inside the stop bound
// No replacement worker (a poll wait is not a worker loss)
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stop_during_a_hung_status_poll_ends_inside_the_stop_bound_and_respawns_no_worker() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-status-hang");
    let log = dir.join("commands.log");
    let args = ["status-hang", "--command-log", log.to_str().unwrap()];
    let mut hub = StopHub::start(
        "a_hub_stop_during_a_hung_status_poll_ends_inside_the_stop_bound_and_respawns_no_worker",
        &dir,
        &args,
    );
    let mut owner = hub.client().await;
    let session = attach(&mut owner, serde_json::json!({"under_reset": true}))
        .await
        .result
        .unwrap()["status"]["session_id"]
        .clone();
    let ran = rpc(
        &mut owner,
        "debug.run",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(ran.result.is_some(), "{ran:?}");
    let after_run = logged(&log).iter().filter(|tag| *tag == "status").count();
    logged_at_least(&log, "status", after_run + 1).await;
    let stopped = rpc(&mut owner, "hub.stop", serde_json::Value::Null).await;
    let answered = Instant::now();
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(answered + hub_stop_bound()).await, Some(0));
    assert_eq!(respawned(&log), 0, "{:?}", logged(&log));
    let _ = std::fs::remove_dir_all(dir);
}

// Unforced stop refused while a flash is past safe point, second waits
// Other flash cancelled, hub keeps serving, started flash completes
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stop_is_refused_while_a_flash_is_past_its_safe_point_and_the_hub_keeps_running() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-refused");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    let mut args = gate_args("success", &gate, &log);
    args.extend(["--scripted-probes", "success,success"]);
    let mut hub = StopHub::start(
        "a_hub_stop_is_refused_while_a_flash_is_past_its_safe_point_and_the_hub_keeps_running",
        &dir,
        &args,
    );
    let (mut first, started, first_pid) =
        gated_flash(&hub, &gate, Some("scripted-probe-0"), &[]).await;
    let (mut second, held, _) = gated_flash(
        &hub,
        &gate,
        Some("scripted-probe-1"),
        std::slice::from_ref(&first_pid),
    )
    .await;
    gate_file(&gate, &first_pid, "pass");
    gate_passed(&gate, &first_pid).await;
    let mut asker = hub.client().await;
    let mut again = hub.client().await;
    let sent = Instant::now();
    send(&mut asker, "hub.stop", serde_json::Value::Null).await;
    send(&mut again, "hub.stop", serde_json::Value::Null).await;
    // Either stop may decide first, the later one finds B ended
    // Both windows run from arrival, the later waits no second core
    let arrival = |(refused, at): (RpcResponse, Instant)| {
        let error = refused
            .error
            .clone()
            .unwrap_or_else(|| panic!("{refused:?}"));
        assert_eq!(error.code, -32012, "{refused:?}");
        (error.data.unwrap(), at)
    };
    let (one, two) = tokio::join!(async { (reply(&mut asker).await, Instant::now()) }, async {
        (reply(&mut again).await, Instant::now())
    },);
    let mut answers = [arrival(one), arrival(two)];
    answers.sort_by_key(|(data, _)| data["cancelled"].as_array().unwrap().len());
    let [(later, later_at), (earlier, earlier_at)] = answers;
    let core = opi_protocol::HubBounds::FROZEN.deadlines.core;
    assert_stop_answers(sent, earlier_at, later_at, core);
    assert_eq!(
        [later, earlier],
        [
            flash_in_progress(&started, &[]),
            flash_in_progress(&started, &[&held]),
        ]
    );
    let cancelled = reply(&mut second).await;
    assert_eq!(
        stop_failure(&cancelled),
        (-32022, "cancelled".into(), false.into()),
        "{cancelled:?}"
    );
    // An unforced refusal is audited and its cancel carries the cause
    let cause = stop_cause(&cancelled);
    assert_eq!(cause["forced"], false, "{cause}");
    assert_eq!(cause["authority"], "none", "{cause}");
    let lines = stop_lines(&hub);
    assert!(
        lines[0].starts_with("stop: refused forced=false by connection "),
        "{lines:?}"
    );
    assert!(
        lines.contains(&session_stop_line(&held, "cancelled uncertain=false")),
        "{lines:?}"
    );
    assert_refused_decisions(&hub.hub_log(), core);
    let status = rpc(
        &mut asker,
        "session.status",
        serde_json::json!({"session_id": started}),
    )
    .await;
    assert!(status.result.is_some(), "{status:?}");
    gate_file(&gate, &first_pid, "done");
    let flashed = reply(&mut first).await;
    assert!(flashed.result.is_some(), "{flashed:?}");
    // The refusal cleared the stop mark, a new command runs
    let halted = rpc(
        &mut first,
        "debug.halt",
        serde_json::json!({"session_id": started, "timeout_ms": 100}),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    // One command log per scripted probe, no replacement in either
    for probe in 0..2 {
        let worker = PathBuf::from(format!("{}.{probe}", log.display()));
        assert_eq!(respawned(&worker), 0, "{:?}", logged(&worker));
    }
    let stopped = rpc(&mut asker, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    let _ = std::fs::remove_dir_all(dir);
}

// Caller that sends hub.stop and leaves at once still stops the hub
// Operator forced stop, decided while a started flash makes it wait
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stop_whose_caller_leaves_at_once_still_stops_the_hub() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-caller-leaves");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    let args = gate_args("success", &gate, &log);
    let mut hub = StopHub::start_operated(
        "a_hub_stop_whose_caller_leaves_at_once_still_stops_the_hub",
        &dir,
        &args,
        Some(TEST_OPERATOR_TOKEN),
        &dir.join("state"),
    );
    let (mut owner, _, pid) = gated_flash(&hub, &gate, None, &[]).await;
    gate_file(&gate, &pid, "pass");
    gate_passed(&gate, &pid).await;
    let mut asker = hub.client().await;
    let sent = Instant::now();
    send(
        &mut asker,
        "hub.stop",
        serde_json::json!({"force": true, "operator_token": TEST_OPERATOR_TOKEN}),
    )
    .await;
    drop(asker);
    let flash = reply(&mut owner).await;
    assert_eq!(
        stop_failure(&flash),
        (-32022, "aborted".into(), true.into()),
        "{flash:?}"
    );
    assert_eq!(
        hub.exited(sent + hub_stop_bound() + STOP_EXIT_SLACK).await,
        Some(0)
    );
    let _ = std::fs::remove_dir_all(dir);
}

// Forced stop from force_control holder aborts started flash, uncertain
// Cause in reply, hub ends inside stop bound with record written
#[tokio::test(flavor = "multi_thread")]
async fn a_forced_stop_aborts_a_started_flash_inside_the_stop_bound_and_says_the_target_is_uncertain()
 {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-forced");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    let state = dir.join("state");
    std::fs::create_dir_all(&gate).unwrap();
    let args = gate_args("success", &gate, &log);
    let mut hub = StopHub::start_operated(
        "a_forced_stop_aborts_a_started_flash_inside_the_stop_bound_and_says_the_target_is_uncertain",
        &dir,
        &args,
        None,
        &state,
    );
    let (mut owner, session, pid) = gated_flash(&hub, &gate, None, &[]).await;
    gate_file(&gate, &pid, "pass");
    gate_passed(&gate, &pid).await;
    let mut taker = lease_taker(&hub, &session).await;
    let mut bystander = hub.client().await;
    let core = opi_protocol::HubBounds::FROZEN.deadlines.core;
    let sent = Instant::now();
    send(&mut taker, "hub.stop", serde_json::json!({"force": true})).await;
    // A plain stop queued behind that decision finds it committed
    tokio::time::sleep(core / 4).await;
    send(&mut bystander, "hub.stop", serde_json::Value::Null).await;
    let stopped = reply(&mut taker).await;
    let result = stopped
        .result
        .clone()
        .unwrap_or_else(|| panic!("{stopped:?}"));
    assert_eq!(result["cutting"][0]["session_id"], session, "{result}");
    let flash = reply(&mut owner).await;
    assert_eq!(
        stop_failure(&flash),
        (-32022, "aborted".into(), true.into()),
        "{flash:?}"
    );
    let cause = stop_cause(&flash);
    assert_eq!(cause["authority"], "holder", "{cause}");
    assert_eq!(cause["forced"], true, "{cause}");
    let late = reply(&mut bystander).await;
    assert!(late.result.is_some(), "{late:?}");
    assert_eq!(
        hub.exited(sent + hub_stop_bound() + STOP_EXIT_SLACK).await,
        Some(0)
    );
    // The call decided after the committed line, the plain one
    // only found the stop committed (its line may come anywhere)
    let hub_log = hub.hub_log();
    let decided = decided_lines(&hub_log);
    assert_eq!(decided.len(), 2, "{hub_log}");
    let (plain, call): (Vec<_>, Vec<_>) = decided.iter().partition(|(_, entry)| entry[3] == 0);
    assert!(
        matches!(&plain[..], [(_, [took, queued, 0, 0])] if took == queued),
        "{hub_log}"
    );
    let [(before, entry)] = call[..] else {
        panic!("no call decided line: {hub_log}");
    };
    assert!(before.starts_with("stop: committed "), "{hub_log}");
    assert_waited_on_flash(*entry, core, &hub_log);
    assert_eq!(
        stop_stage(&stop_stages(&hub_log), "decision"),
        (entry[0], Some("call")),
        "{hub_log}"
    );
    let lines = stop_lines(&hub);
    assert!(
        lines[0].starts_with("stop: committed forced=true by connection ")
            && lines[0].ends_with(" authority=holder"),
        "{lines:?}"
    );
    assert_eq!(
        flash_records(&state)["records"][0]["reason"],
        cause,
        "{lines:?}"
    );
    // The flash ended uncertain after the cut: its end kept the stop record
    let records = held_records(&state);
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["kind"], "stop", "{records:?}");
    let _ = std::fs::remove_dir_all(dir);
}
// Operator token the token rows give their child opi-hub (test value)
const TEST_OPERATOR_TOKEN: &str =
    "0f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a6978";

// Connection that takes control of a session by session.force_control
async fn lease_taker(hub: &StopHub, session: &serde_json::Value) -> Socket {
    let mut taker = hub.client().await;
    let forced = rpc(
        &mut taker,
        "session.force_control",
        serde_json::json!({"session_id": session, "approval": "interactive", "reason": "bench reset"}),
    )
    .await;
    assert!(forced.result.is_some(), "{forced:?}");
    taker
}

// opi-hub log stop audit lines (decision and session lines), in order
fn stop_lines(hub: &StopHub) -> Vec<String> {
    hub.hub_log()
        .lines()
        .filter_map(|line| line.find("stop: ").map(|at| &line[at..]))
        .filter(|line| {
            line.starts_with("stop: committed ")
                || line.starts_with("stop: refused ")
                || (line.starts_with("stop: session ") && line.contains(" uncertain="))
        })
        .map(str::to_owned)
        .collect()
}

// Each decided line of a hub log with the stop line before it
// Numbers N, Q, M and K in log order
fn decided_lines(log: &str) -> Vec<(String, [u64; 4])> {
    let mut before = String::new();
    let mut decided = Vec::new();
    for line in log
        .lines()
        .filter_map(|line| line.find("stop: ").map(|at| &line[at..]))
    {
        if !line.starts_with("stop: decided in ") {
            line.clone_into(&mut before);
            continue;
        }
        let numbers: Vec<u64> = line
            .split(|c: char| !c.is_ascii_digit())
            .filter(|piece| !piece.is_empty())
            .map(|piece| piece.parse().unwrap())
            .collect();
        let [took, queued, answers, asked] = numbers[..] else {
            panic!("decided line out of shape: {line}");
        };
        assert_eq!(
            line,
            format!(
                "stop: decided in {took} ms (queued {queued} ms, flash answers {answers} ms, {asked} asked)"
            ),
            "decided line out of shape"
        );
        decided.push((before.clone(), [took, queued, answers, asked]));
    }
    decided
}

// Both stops refused, the earlier waited on the started flash
// The later queued behind it and had little window left
// Each decision logs after the lock, so their lines may interleave
fn assert_refused_decisions(hub_log: &str, core: Duration) {
    let decided = decided_lines(hub_log);
    assert_eq!(decided.len(), 2, "{hub_log}");
    let decisions: Vec<_> = hub_log
        .lines()
        .filter_map(|line| line.find("stop: ").map(|at| &line[at..]))
        .filter(|line| line.starts_with("stop: refused ") || line.starts_with("stop: committed "))
        .collect();
    assert_eq!(decisions.len(), 2, "{hub_log}");
    assert!(
        decisions
            .iter()
            .all(|line| line.starts_with("stop: refused ")),
        "{hub_log}"
    );
    // The one that waited is told apart by its numbers
    let (waited, later): (Vec<_>, Vec<_>) = decided
        .iter()
        .map(|(_, entry)| *entry)
        .partition(|entry| u128::from(entry[2]) >= core.as_millis() / 2);
    let ([waited], [later]) = (&waited[..], &later[..]) else {
        panic!("not exactly one decision waited on the flash: {hub_log}");
    };
    assert_waited_on_flash(*waited, core, hub_log);
    // The earlier asked both flashes, the later only the started one
    assert_eq!((waited[3], later[3]), (2, 1), "{hub_log}");
    // The later window ran from its arrival, so its queued time is
    // counted and less than half a core is left for answers
    assert_decided_adds_up(*later, hub_log);
    let [_, queued, answers, _] = later.map(u128::from);
    let (core, half) = (core.as_millis(), core.as_millis() / 2);
    assert!(queued >= half && answers < half, "{hub_log}");
    assert!(queued + answers <= core + half, "{hub_log}");
}

// Both refused stops answer within a core and a half of the sends, the
// later less than half a core after the earlier
fn assert_stop_answers(sent: Instant, earlier_at: Instant, later_at: Instant, core: Duration) {
    let after = |at: Instant| at.saturating_duration_since(sent);
    assert!(
        after(earlier_at.max(later_at)) <= core + core / 2,
        "the stops answered {:?} and {:?} after the sends",
        after(earlier_at),
        after(later_at)
    );
    assert!(
        later_at < earlier_at + core / 2,
        "the second stop answered {:?} after the first",
        later_at.saturating_duration_since(earlier_at)
    );
}

// Decision that waited on a started flash
fn assert_waited_on_flash(entry: [u64; 4], core: Duration, hub_log: &str) {
    assert_decided_adds_up(entry, hub_log);
    let [_, _, answers, _] = entry;
    assert!(u128::from(answers) >= core.as_millis() / 2, "{hub_log}");
}

// Decision that asked a flash, N holds Q and M
fn assert_decided_adds_up(entry: [u64; 4], hub_log: &str) {
    let [took, queued, answers, asked] = entry;
    assert!(asked >= 1 && took >= queued + answers, "{hub_log}");
}

// Stop cause a cancelled or cut flash reply carries
fn stop_cause(response: &RpcResponse) -> serde_json::Value {
    response
        .error
        .as_ref()
        .and_then(|error| error.data.as_ref())
        .unwrap_or_else(|| panic!("{response:?}"))["stop"]
        .clone()
}

fn flash_records(state: &Path) -> serde_json::Value {
    let file = state.join(opi_protocol::FLASH_UNCERTAIN_FILE);
    serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap()
}

// Records in the state file (no file: none)
fn held_records(state: &Path) -> Vec<serde_json::Value> {
    if !state.join(opi_protocol::FLASH_UNCERTAIN_FILE).exists() {
        return Vec::new();
    }
    flash_records(state)["records"].as_array().unwrap().clone()
}

fn uncertain_since(status: &RpcResponse) -> serde_json::Value {
    status
        .result
        .as_ref()
        .unwrap_or_else(|| panic!("{status:?}"))["flash_uncertain_since_ms"]
        .clone()
}

fn session_text(session: &serde_json::Value) -> &str {
    session.as_str().unwrap()
}

// Stop that names a session, as the audit writes it
fn session_stop_line(session: &serde_json::Value, what: &str) -> String {
    format!("stop: session {}: {what}", session_text(session))
}

// Operator-token stop cuts started flash, record written before abort
// Next hub marks that probe and target, verified flash drops record
#[tokio::test(flavor = "multi_thread")]
async fn an_operator_forced_stop_records_the_cut_flash_and_the_next_hub_marks_its_probe() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "an_operator_forced_stop_records_the_cut_flash_and_the_next_hub_marks_its_probe";
    let dir = command_log("stop-operator");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    let state = dir.join("state");
    std::fs::create_dir_all(&gate).unwrap();
    let args = gate_args("success", &gate, &log);
    let mut hub = StopHub::start_operated(test, &dir, &args, Some(TEST_OPERATOR_TOKEN), &state);
    let (mut owner, session, pid) = gated_flash(&hub, &gate, None, &[]).await;
    gate_file(&gate, &pid, "pass");
    gate_passed(&gate, &pid).await;
    let mut asker = hub.client().await;
    let sent = Instant::now();
    let stopped = rpc(
        &mut asker,
        "hub.stop",
        serde_json::json!({"force": true, "operator_token": TEST_OPERATOR_TOKEN}),
    )
    .await;
    let result = stopped
        .result
        .clone()
        .unwrap_or_else(|| panic!("{stopped:?}"));
    let cutting = result["cutting"].as_array().unwrap();
    assert_eq!(cutting.len(), 1, "{result}");
    assert_eq!(cutting[0]["session_id"], session);
    assert_eq!(cutting[0]["probe"]["selector"], "scripted-probe");
    assert_eq!(cutting[0]["target"], "STM32F072RB", "{result}");
    // The gated flash sent no progress yet, so none is listed
    assert!(cutting[0].get("last_progress").is_none(), "{result}");
    // Stage 1 logs the cut right after it asks the abort: the record
    // must already be on disk then
    let cut = format!(
        "{} probe=scripted-probe target=STM32F072RB last_progress=",
        session_stop_line(&session, "cut uncertain=true")
    );
    let by = Instant::now() + STOP_STAGE_BOUND;
    while !stop_lines(&hub).iter().any(|line| line.starts_with(&cut)) {
        assert!(Instant::now() < by, "no cut line: {}", hub.hub_log());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let records = flash_records(&state);
    let flash = reply(&mut owner).await;
    assert_eq!(
        stop_failure(&flash),
        (-32022, "aborted".into(), true.into()),
        "{flash:?}"
    );
    let cause = stop_cause(&flash);
    assert_eq!(cause["forced"], true, "{cause}");
    assert_eq!(cause["authority"], "operator", "{cause}");
    assert_eq!(cause["caller"]["kind"], "connection", "{cause}");
    assert_eq!(
        hub.exited(sent + hub_stop_bound() + STOP_EXIT_SLACK).await,
        Some(0)
    );
    let lines = stop_lines(&hub);
    assert!(
        lines[0].starts_with("stop: committed forced=true by connection ")
            && lines[0].ends_with(" authority=operator"),
        "{lines:?}"
    );
    assert!(lines.iter().any(|line| line.starts_with(&cut)), "{lines:?}");
    let [record] = records["records"].as_array().unwrap().as_slice() else {
        panic!("{records}")
    };
    assert_eq!(record["selector"], "scripted-probe", "{record}");
    assert_eq!(record["target"], "STM32F072RB", "{record}");
    assert_eq!(record["reason"], cause, "{record}");
    let at_ms = record["at_ms"].clone();
    assert!(at_ms.as_u64().unwrap() > 0, "{record}");

    next_hub_marks_the_recorded_probe(test, &dir, &state, &at_ms).await;
    let _ = std::fs::remove_dir_all(dir);
}

// Forced stop after an erase report logs its stage on the cut line
#[tokio::test(flavor = "multi_thread")]
async fn a_forced_stop_that_cuts_a_flash_after_progress_logs_the_stage_word() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "a_forced_stop_that_cuts_a_flash_after_progress_logs_the_stage_word";
    let dir = command_log("stop-progress");
    let release = dir.join("release");
    let args = ["hold-progress", "--release", release.to_str().unwrap()];
    let env = vec![(STOP_CHILD_TOKEN, TEST_OPERATOR_TOKEN.into())];
    // Short core class so the stop decides inside the 2 s worker hold
    let hub = StopHub::start_env(test, &dir, &args, Some(&STALL_CHILD), env);
    let mut owner = hub.client().await;
    let session = flash_session(&mut owner).await;
    let mut watcher = hub.client().await;
    subscribed_from(&mut watcher).await;
    let mut asker = hub.client().await;
    send(&mut owner, "flash.program", one_byte_program(&session)).await;
    within_gated_bound("erase report", next_named(&mut watcher, "flash.progress")).await;
    let stopped = rpc(
        &mut asker,
        "hub.stop",
        serde_json::json!({"force": true, "operator_token": TEST_OPERATOR_TOKEN}),
    )
    .await;
    let result = stopped
        .result
        .clone()
        .unwrap_or_else(|| panic!("{stopped:?}"));
    let cutting = result["cutting"].as_array().unwrap();
    assert_eq!(cutting.len(), 1, "{result}");
    assert_eq!(
        cutting[0]["last_progress"],
        serde_json::json!({"stage": "erase", "bytes_done": 0, "total_bytes": 1}),
        "{result}"
    );
    let cut = format!(
        "{} probe=scripted-probe target=STM32F030C8 last_progress=erase 0/1",
        session_stop_line(&session, "cut uncertain=true")
    );
    hub.logged(&cut).await;
    drop(hub);
    let _ = std::fs::remove_dir_all(dir);
}

// Next hub: attach on recorded probe marks session, reason logged once
// A verified flash clears the mark and empties the record file
async fn next_hub_marks_the_recorded_probe(
    test: &str,
    dir: &Path,
    state: &Path,
    at_ms: &serde_json::Value,
) {
    let next = dir.join("next");
    let next_log = dir.join("next-commands.log");
    let args = ["success", "--command-log", next_log.to_str().unwrap()];
    let mut hub = StopHub::start_operated(test, &next, &args, None, state);
    let mut client = hub.client().await;
    let mut marked = Vec::new();
    for _ in 0..2 {
        let attached = attach(&mut client, serde_json::json!({"target": "stm32f072rb"})).await;
        let status = attached
            .result
            .clone()
            .unwrap_or_else(|| panic!("{attached:?}"))["status"]
            .clone();
        assert_eq!(&status["flash_uncertain_since_ms"], at_ms, "{status}");
        marked.push(status["session_id"].clone());
        let detached = rpc(
            &mut client,
            "session.detach",
            serde_json::json!({"session_id": status["session_id"]}),
        )
        .await;
        assert!(detached.result.is_some(), "{detached:?}");
    }
    let why = "flash-uncertain, an opi-hub stop cut a flash on this probe and target (stop: committed forced=true by connection ";
    let logged_why: Vec<String> = hub
        .hub_log()
        .lines()
        .filter(|line| line.contains(why))
        .map(str::to_owned)
        .collect();
    assert_eq!(logged_why.len(), 1, "{}", hub.hub_log());
    assert!(
        logged_why[0].contains(&format!("session {}: ", session_text(&marked[0])))
            && logged_why[0].ends_with(" authority=operator)"),
        "{logged_why:?}"
    );
    let attached = attach(&mut client, serde_json::json!({"target": "stm32f072rb"})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let flashed = rpc(&mut client, "flash.program", one_byte_program(&session)).await;
    assert!(flashed.result.is_some(), "{flashed:?}");
    let status = rpc(
        &mut client,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert_eq!(uncertain_since(&status), serde_json::Value::Null);
    assert_eq!(flash_records(state), serde_json::json!({"records": []}));
    let stopped = rpc(&mut client, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
}

// Record marks only its selector and target (any case, no serial)
// Others mark nothing, verified flash drops only its record
#[tokio::test(flavor = "multi_thread")]
async fn a_flash_record_marks_only_its_own_probe_and_target() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-record-match");
    let log = dir.join("commands.log");
    let state = dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let reason = serde_json::json!({
        "forced": true,
        "caller": {"kind": "connection", "connection_id": 3},
        "authority": "holder"
    });
    // Seeded without kind as older files are, written back as stop
    let kept = [
        serde_json::json!({"selector": "scripted-probe-1", "target": "STM32F103C8",
            "at_ms": 2222, "kind": "stop", "reason": reason}),
        serde_json::json!({"selector": "scripted-probe-2", "at_ms": 3333, "kind": "stop",
            "reason": reason}),
    ];
    let mut seeded = vec![serde_json::json!({"selector": "scripted-probe-0",
        "target": "stm32f072rb", "at_ms": 1111, "reason": reason})];
    seeded.extend(kept.iter().map(|record| {
        let mut record = record.clone();
        record.as_object_mut().unwrap().remove("kind");
        record
    }));
    std::fs::write(
        state.join(opi_protocol::FLASH_UNCERTAIN_FILE),
        serde_json::json!({"records": seeded}).to_string(),
    )
    .unwrap();
    let args = [
        "success",
        "--scripted-probes",
        "success,success,success",
        "--command-log",
        log.to_str().unwrap(),
    ];
    let mut hub = StopHub::start_operated(
        "a_flash_record_marks_only_its_own_probe_and_target",
        &dir,
        &args,
        None,
        &state,
    );
    let mut sessions = Vec::new();
    let mut clients = Vec::new();
    for (probe, since) in [
        ("scripted-probe-0", serde_json::json!(1111)),
        ("scripted-probe-1", serde_json::Value::Null),
        ("scripted-probe-2", serde_json::Value::Null),
    ] {
        let mut client = hub.client().await;
        let attached = attach(
            &mut client,
            serde_json::json!({"probe": probe, "target": "stm32f072rb"}),
        )
        .await;
        let status = attached
            .result
            .clone()
            .unwrap_or_else(|| panic!("{attached:?}"))["status"]
            .clone();
        assert_eq!(
            status["flash_uncertain_since_ms"], since,
            "{probe}: {status}"
        );
        sessions.push(status["session_id"].clone());
        clients.push(client);
    }
    assert_eq!(
        hub.hub_log()
            .matches("flash-uncertain, an opi-hub stop cut a flash")
            .count(),
        1,
        "{}",
        hub.hub_log()
    );
    let flashed = rpc(
        &mut clients[0],
        "flash.program",
        one_byte_program(&sessions[0]),
    )
    .await;
    assert!(flashed.result.is_some(), "{flashed:?}");
    let status = rpc(
        &mut clients[0],
        "session.status",
        serde_json::json!({"session_id": sessions[0]}),
    )
    .await;
    assert_eq!(uncertain_since(&status), serde_json::Value::Null);
    assert_eq!(flash_records(&state), serde_json::json!({"records": kept}));
    let stopped = rpc(&mut clients[0], "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    let _ = std::fs::remove_dir_all(dir);
}

// Wrong-token forced stop refused before any flash is asked
// Flash before safe point ends verified, audit has one refused line
#[tokio::test(flavor = "multi_thread")]
async fn a_forced_stop_with_a_wrong_operator_token_cancels_nothing() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-wrong-token");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    let state = dir.join("state");
    std::fs::create_dir_all(&gate).unwrap();
    let mut args = gate_args("success", &gate, &log);
    args.extend(["--scripted-probes", "success,success"]);
    let mut hub = StopHub::start_operated(
        "a_forced_stop_with_a_wrong_operator_token_cancels_nothing",
        &dir,
        &args,
        Some(TEST_OPERATOR_TOKEN),
        &state,
    );
    let (mut first, _, first_pid) = gated_flash(&hub, &gate, Some("scripted-probe-0"), &[]).await;
    let (mut second, _, second_pid) = gated_flash(
        &hub,
        &gate,
        Some("scripted-probe-1"),
        std::slice::from_ref(&first_pid),
    )
    .await;
    gate_file(&gate, &first_pid, "pass");
    gate_passed(&gate, &first_pid).await;
    let mut asker = hub.client().await;
    let wrong = TEST_OPERATOR_TOKEN.replace('0', "1");
    let refused = rpc(
        &mut asker,
        "hub.stop",
        serde_json::json!({"force": true, "operator_token": wrong}),
    )
    .await;
    let error = refused
        .error
        .clone()
        .unwrap_or_else(|| panic!("{refused:?}"));
    assert_eq!(error.code, -32602, "{refused:?}");
    assert!(error.message.contains("operator_token"), "{refused:?}");
    for (client, pid) in [(&mut second, &second_pid), (&mut first, &first_pid)] {
        gate_file(&gate, pid, "pass");
        gate_file(&gate, pid, "done");
        let flashed = reply(client).await;
        assert!(flashed.result.is_some(), "{flashed:?}");
    }
    let lines = stop_lines(&hub);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("stop: refused forced=true by connection ")
            && lines[0].ends_with(" authority=none"),
        "{lines:?}"
    );
    let stopped = rpc(&mut asker, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    assert_eq!(held_records(&state), Vec::<serde_json::Value>::new());
    let _ = std::fs::remove_dir_all(dir);
}

// Tokenless forced stop from non-holder refused not_holder
// Started flash ends verified, unstarted one cancelled, hub runs on
#[tokio::test(flavor = "multi_thread")]
async fn a_forced_stop_from_a_connection_that_holds_no_started_flash_is_refused() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-not-holder");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    let state = dir.join("state");
    std::fs::create_dir_all(&gate).unwrap();
    let mut args = gate_args("success", &gate, &log);
    args.extend(["--scripted-probes", "success,success"]);
    let mut hub = StopHub::start_operated(
        "a_forced_stop_from_a_connection_that_holds_no_started_flash_is_refused",
        &dir,
        &args,
        None,
        &state,
    );
    let (mut first, started, first_pid) =
        gated_flash(&hub, &gate, Some("scripted-probe-0"), &[]).await;
    let (mut second, held, _) = gated_flash(
        &hub,
        &gate,
        Some("scripted-probe-1"),
        std::slice::from_ref(&first_pid),
    )
    .await;
    gate_file(&gate, &first_pid, "pass");
    gate_passed(&gate, &first_pid).await;
    let mut asker = hub.client().await;
    let refused = rpc(&mut asker, "hub.stop", serde_json::json!({"force": true})).await;
    let error = refused
        .error
        .clone()
        .unwrap_or_else(|| panic!("{refused:?}"));
    assert_eq!(error.code, -32012, "{refused:?}");
    let mut expected = flash_in_progress(&started, &[&held]);
    expected["force_refused"] = "not_holder".into();
    expected["not_held"] = serde_json::json!([started]);
    assert_eq!(error.data.unwrap(), expected);
    let cancelled = reply(&mut second).await;
    assert_eq!(
        stop_failure(&cancelled),
        (-32022, "cancelled".into(), false.into()),
        "{cancelled:?}"
    );
    let cause = stop_cause(&cancelled);
    assert_eq!(cause["forced"], true, "{cause}");
    assert_eq!(cause["authority"], "none", "{cause}");
    assert_eq!(cause["caller"]["kind"], "connection", "{cause}");
    let lines = stop_lines(&hub);
    assert!(
        lines[0].starts_with("stop: refused forced=true by connection ")
            && lines[0].ends_with(" authority=none"),
        "{lines:?}"
    );
    assert_eq!(
        lines[1..],
        [
            session_stop_line(&held, "cancelled uncertain=false"),
            session_stop_line(&started, "kept uncertain=false"),
        ]
    );
    gate_file(&gate, &first_pid, "done");
    let flashed = reply(&mut first).await;
    assert!(flashed.result.is_some(), "{flashed:?}");
    let status = rpc(&mut asker, "hub.status", serde_json::Value::Null).await;
    assert!(status.result.is_some(), "{status:?}");
    let stopped = rpc(&mut asker, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    assert_eq!(held_records(&state), Vec::<serde_json::Value>::new());
    let _ = std::fs::remove_dir_all(dir);
}

// Holder of one of two started flashes cannot force, refusal names the
// other, asked from each holder, both flashes end verified
#[tokio::test(flavor = "multi_thread")]
async fn a_forced_stop_from_the_holder_of_one_of_two_started_flashes_is_refused() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-one-of-two");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    let mut args = gate_args("success", &gate, &log);
    args.extend(["--scripted-probes", "success,success"]);
    let mut hub = StopHub::start(
        "a_forced_stop_from_the_holder_of_one_of_two_started_flashes_is_refused",
        &dir,
        &args,
    );
    let (mut first, taken, first_pid) =
        gated_flash(&hub, &gate, Some("scripted-probe-0"), &[]).await;
    let (mut second, other, second_pid) = gated_flash(
        &hub,
        &gate,
        Some("scripted-probe-1"),
        std::slice::from_ref(&first_pid),
    )
    .await;
    for pid in [&first_pid, &second_pid] {
        gate_file(&gate, pid, "pass");
        gate_passed(&gate, pid).await;
    }
    let mut holder = lease_taker(&hub, &taken).await;
    let mut other_holder = lease_taker(&hub, &other).await;
    let mut both = vec![taken.clone(), other.clone()];
    both.sort_by_key(ToString::to_string);
    for (asker, unheld) in [(&mut holder, &other), (&mut other_holder, &taken)] {
        let refused = rpc(asker, "hub.stop", serde_json::json!({"force": true})).await;
        let error = refused
            .error
            .clone()
            .unwrap_or_else(|| panic!("{refused:?}"));
        assert_eq!(error.code, -32012, "{refused:?}");
        let data = error.data.unwrap();
        assert_eq!(data["force_refused"], "not_holder", "{data}");
        assert_eq!(data["not_held"], serde_json::json!([unheld]), "{data}");
        let mut sessions = data["sessions"].as_array().unwrap().clone();
        sessions.sort_by_key(ToString::to_string);
        assert_eq!(sessions, both, "{data}");
    }
    for (client, pid) in [(&mut first, &first_pid), (&mut second, &second_pid)] {
        gate_file(&gate, pid, "done");
        let flashed = reply(client).await;
        assert!(flashed.result.is_some(), "{flashed:?}");
    }
    let stopped = rpc(&mut holder, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    let _ = std::fs::remove_dir_all(dir);
}

// Forced stop by the holder aborts a started flash and a held read
// Only the flash is cut, listed and recorded, the read aborted
#[tokio::test(flavor = "multi_thread")]
async fn a_forced_stop_cuts_only_the_flash_and_aborts_a_held_read() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-cut-and-read");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    let state = dir.join("state");
    let never = dir.join("never-released");
    std::fs::create_dir_all(&gate).unwrap();
    let mut args = gate_args("success", &gate, &log);
    args.extend([
        "--scripted-probes",
        "success,slow-read",
        "--hold-read",
        never.to_str().unwrap(),
    ]);
    let mut hub = StopHub::start_operated(
        "a_forced_stop_cuts_only_the_flash_and_aborts_a_held_read",
        &dir,
        &args,
        None,
        &state,
    );
    let (mut owner, flashing, pid) = gated_flash(&hub, &gate, Some("scripted-probe-0"), &[]).await;
    gate_file(&gate, &pid, "pass");
    gate_passed(&gate, &pid).await;
    let mut reader = hub.client().await;
    let reading = attach(
        &mut reader,
        serde_json::json!({"probe": "scripted-probe-1", "under_reset": false}),
    )
    .await
    .result
    .unwrap()["status"]["session_id"]
        .clone();
    let [memory, _, _] = observer_reads(&reading);
    send(&mut reader, memory.0, memory.1).await;
    let read_log = PathBuf::from(format!("{}.1", log.display()));
    logged_at_least(&read_log, "read_memory", 1).await;
    let mut taker = lease_taker(&hub, &flashing).await;
    let stopped = rpc(&mut taker, "hub.stop", serde_json::json!({"force": true})).await;
    let result = stopped
        .result
        .clone()
        .unwrap_or_else(|| panic!("{stopped:?}"));
    let cutting = result["cutting"].as_array().unwrap();
    assert_eq!(cutting.len(), 1, "{result}");
    assert_eq!(cutting[0]["session_id"], flashing);
    assert_eq!(cutting[0]["probe"]["selector"], "scripted-probe-0");
    let flash = reply(&mut owner).await;
    assert_eq!(
        stop_failure(&flash),
        (-32022, "aborted".into(), true.into()),
        "{flash:?}"
    );
    let read = reply(&mut reader).await;
    assert_eq!(stop_failure(&read).1, "aborted", "{read:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    let lines = stop_lines(&hub);
    assert!(lines[0].ends_with(" authority=holder"), "{lines:?}");
    assert!(
        lines.contains(&session_stop_line(&reading, "aborted uncertain=false")),
        "{lines:?}"
    );
    let cut = session_stop_line(&flashing, "cut uncertain=true probe=scripted-probe-0 ");
    assert!(lines.iter().any(|line| line.starts_with(&cut)), "{lines:?}");
    assert!(
        !lines
            .iter()
            .any(|line| line.starts_with(&session_stop_line(&reading, "cut"))),
        "{lines:?}"
    );
    let records = flash_records(&state);
    let selectors: Vec<&serde_json::Value> = records["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| &record["selector"])
        .collect();
    assert_eq!(
        selectors,
        [&serde_json::json!("scripted-probe-0")],
        "{records}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

// Flash whose sender left has no holder: a forced stop with no token
// is refused not_holder, the same stop with the operator token commits
#[tokio::test(flavor = "multi_thread")]
async fn a_flash_whose_sender_left_is_cut_only_with_the_operator_token() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-sender-left");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    let state = dir.join("state");
    std::fs::create_dir_all(&gate).unwrap();
    let args = gate_args("success", &gate, &log);
    let mut hub = StopHub::start_operated(
        "a_flash_whose_sender_left_is_cut_only_with_the_operator_token",
        &dir,
        &args,
        Some(TEST_OPERATOR_TOKEN),
        &state,
    );
    let (owner, session, pid) = gated_flash(&hub, &gate, None, &[]).await;
    gate_file(&gate, &pid, "pass");
    gate_passed(&gate, &pid).await;
    drop(owner);
    let mut asker = hub.client().await;
    let refused = rpc(&mut asker, "hub.stop", serde_json::json!({"force": true})).await;
    let error = refused
        .error
        .clone()
        .unwrap_or_else(|| panic!("{refused:?}"));
    assert_eq!(error.code, -32012, "{refused:?}");
    let data = error.data.unwrap();
    assert_eq!(data["force_refused"], "not_holder", "{data}");
    assert_eq!(data["not_held"], serde_json::json!([session]), "{data}");
    let sent = Instant::now();
    let stopped = rpc(
        &mut asker,
        "hub.stop",
        serde_json::json!({"force": true, "operator_token": TEST_OPERATOR_TOKEN}),
    )
    .await;
    let result = stopped
        .result
        .clone()
        .unwrap_or_else(|| panic!("{stopped:?}"));
    assert_eq!(result["cutting"][0]["session_id"], session, "{result}");
    assert_eq!(
        hub.exited(sent + hub_stop_bound() + STOP_EXIT_SLACK).await,
        Some(0)
    );
    assert_eq!(
        flash_records(&state)["records"][0]["reason"]["authority"],
        "operator"
    );
    let _ = std::fs::remove_dir_all(dir);
}

// Operator force with nothing past its safe point cuts nothing: the
// flash is cancelled with the cause, cutting is empty, no record
#[tokio::test(flavor = "multi_thread")]
async fn an_operator_forced_stop_with_no_started_flash_cuts_nothing_and_records_nothing() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-operator-nothing");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    let state = dir.join("state");
    std::fs::create_dir_all(&gate).unwrap();
    let args = gate_args("success", &gate, &log);
    let mut hub = StopHub::start_operated(
        "an_operator_forced_stop_with_no_started_flash_cuts_nothing_and_records_nothing",
        &dir,
        &args,
        Some(TEST_OPERATOR_TOKEN),
        &state,
    );
    let (mut owner, session, _) = gated_flash(&hub, &gate, None, &[]).await;
    let mut asker = hub.client().await;
    let stopped = rpc(
        &mut asker,
        "hub.stop",
        serde_json::json!({"force": true, "operator_token": TEST_OPERATOR_TOKEN}),
    )
    .await;
    assert_eq!(
        stopped.result,
        Some(serde_json::json!({"sessions": 1, "cutting": []})),
        "{stopped:?}"
    );
    let flash = reply(&mut owner).await;
    assert_eq!(
        stop_failure(&flash),
        (-32022, "cancelled".into(), false.into()),
        "{flash:?}"
    );
    assert_eq!(stop_cause(&flash)["authority"], "operator");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    let lines = stop_lines(&hub);
    assert!(lines[0].ends_with(" authority=operator"), "{lines:?}");
    assert!(
        lines.contains(&session_stop_line(&session, "cancelled uncertain=false")),
        "{lines:?}"
    );
    assert_eq!(held_records(&state), Vec::<serde_json::Value>::new());
    let _ = std::fs::remove_dir_all(dir);
}

// Unforced stop with no flash commits: no cutting member, the first
// audit line names the caller, no record (operator token ignored)
#[tokio::test(flavor = "multi_thread")]
async fn an_unforced_stop_with_no_flash_writes_the_first_audit_line_and_no_record() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-unforced-nothing");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    let state = dir.join("state");
    std::fs::create_dir_all(&gate).unwrap();
    let args = gate_args("success", &gate, &log);
    let mut hub = StopHub::start_operated(
        "an_unforced_stop_with_no_flash_writes_the_first_audit_line_and_no_record",
        &dir,
        &args,
        Some(TEST_OPERATOR_TOKEN),
        &state,
    );
    let mut asker = hub.client().await;
    let stopped = rpc(
        &mut asker,
        "hub.stop",
        serde_json::json!({"operator_token": TEST_OPERATOR_TOKEN}),
    )
    .await;
    assert_eq!(
        stopped.result,
        Some(serde_json::json!({"sessions": 0})),
        "{stopped:?}"
    );
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    let lines = stop_lines(&hub);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("stop: committed forced=false by connection ")
            && lines[0].ends_with(" authority=none"),
        "{lines:?}"
    );
    assert!(!state.join(opi_protocol::FLASH_UNCERTAIN_FILE).exists());
    let _ = std::fs::remove_dir_all(dir);
}

// Stop with a flash before its safe point is not refused
// Flash ends cancelled, state known, inside the stop bound
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stop_cancels_a_flash_before_its_safe_point_and_ends_inside_the_stop_bound() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-before-safe-point");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    let args = gate_args("success", &gate, &log);
    let mut hub = StopHub::start(
        "a_hub_stop_cancels_a_flash_before_its_safe_point_and_ends_inside_the_stop_bound",
        &dir,
        &args,
    );
    let (mut owner, _, _) = gated_flash(&hub, &gate, None, &[]).await;
    let mut asker = hub.client().await;
    let sent = Instant::now();
    let stopped = rpc(&mut asker, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    let flash = reply(&mut owner).await;
    assert_eq!(
        stop_failure(&flash),
        (-32022, "cancelled".into(), false.into()),
        "{flash:?}"
    );
    assert_eq!(
        hub.exited(sent + hub_stop_bound() + STOP_EXIT_SLACK).await,
        Some(0)
    );
    let _ = std::fs::remove_dir_all(dir);
}

// Stop between a flash settle and its reply is not refused
// Flash keeps its success reply (half the core class delay)
#[tokio::test(flavor = "multi_thread")]
async fn a_flash_that_has_just_ended_does_not_refuse_the_stop() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-just-ended");
    let log = dir.join("commands.log");
    let delay = (opi_protocol::HubBounds::FROZEN.deadlines.core / 2)
        .as_millis()
        .to_string();
    let args = [
        "success",
        "--settle-delay-ms",
        &delay,
        "--command-log",
        log.to_str().unwrap(),
    ];
    let mut hub = StopHub::start(
        "a_flash_that_has_just_ended_does_not_refuse_the_stop",
        &dir,
        &args,
    );
    let mut owner = hub.client().await;
    let session = attach(&mut owner, serde_json::json!({"target": "stm32f072rb"}))
        .await
        .result
        .unwrap()["status"]["session_id"]
        .clone();
    send(&mut owner, "flash.program", one_byte_program(&session)).await;
    let by = Instant::now() + STOP_STAGE_BOUND;
    while !logged(&log).iter().any(|line| line.starts_with("settled ")) {
        assert!(Instant::now() < by, "no settled line: {:?}", logged(&log));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut asker = hub.client().await;
    let stopped = rpc(&mut asker, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    let flash = reply(&mut owner).await;
    assert!(flash.result.is_some(), "{flash:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    let _ = std::fs::remove_dir_all(dir);
}

// Ctrl-C stop waits for a flash past its safe point
// Flash before it cancelled, status and a command refused aborted
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_stop_waits_for_a_started_flash_and_cancels_one_before_its_safe_point() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-interrupted");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    let mut args = gate_args("success", &gate, &log);
    args.extend(["--scripted-probes", "success,success"]);
    let state = dir.join("state");
    let mut hub = StopHub::start_operated(
        "an_interrupted_stop_waits_for_a_started_flash_and_cancels_one_before_its_safe_point",
        &dir,
        &args,
        Some(TEST_OPERATOR_TOKEN),
        &state,
    );
    let (mut first, started, first_pid) =
        gated_flash(&hub, &gate, Some("scripted-probe-0"), &[]).await;
    let (mut second, idle, _) = gated_flash(
        &hub,
        &gate,
        Some("scripted-probe-1"),
        std::slice::from_ref(&first_pid),
    )
    .await;
    gate_file(&gate, &first_pid, "pass");
    gate_passed(&gate, &first_pid).await;
    let mut other = hub.client().await;
    hub.interrupt();
    let cancelled = reply(&mut second).await;
    assert_eq!(
        stop_failure(&cancelled),
        (-32022, "cancelled".into(), false.into()),
        "{cancelled:?}"
    );
    let started_text = started.as_str().unwrap();
    hub.logged(&format!(
        "stop: session {started_text}: flash past its safe point; waiting for it to end"
    ))
    .await;
    let status = rpc(
        &mut other,
        "session.status",
        serde_json::json!({"session_id": started}),
    )
    .await;
    assert_eq!(
        stop_failure(&status),
        (-32022, "aborted".into(), false.into()),
        "{status:?}"
    );
    // A command on the idle cancelled session is refused too
    let halt = rpc(
        &mut second,
        "debug.halt",
        session_params("debug.halt", &idle, &serde_json::json!({})),
    )
    .await;
    assert_eq!(
        stop_failure(&halt),
        (-32022, "aborted".into(), false.into()),
        "{halt:?}"
    );
    // While the stop waits, a wrong token is still refused as a token
    let wrong = rpc(
        &mut other,
        "hub.stop",
        serde_json::json!({"force": true, "operator_token": "wrong"}),
    )
    .await;
    assert_eq!(
        wrong.error.as_ref().map(|error| error.code),
        Some(-32602),
        "{wrong:?}"
    );
    gate_file(&gate, &first_pid, "done");
    let flashed = reply(&mut first).await;
    assert!(flashed.result.is_some(), "{flashed:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    let lines = stop_lines(&hub);
    assert_eq!(
        lines[0], "stop: committed forced=false by signal authority=none",
        "{lines:?}"
    );
    assert!(
        lines.contains(&session_stop_line(&idle, "cancelled uncertain=false")),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.contains(": cut uncertain=true")),
        "{lines:?}"
    );
    assert_eq!(held_records(&state), Vec::<serde_json::Value>::new());
    let _ = std::fs::remove_dir_all(dir);
}

// Second Ctrl-C during the stop is logged and changes nothing
// Signal stream stays open until the stop returns
#[tokio::test(flavor = "multi_thread")]
async fn a_second_interrupt_during_the_stop_is_logged_and_changes_nothing() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("stop-second-interrupt");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    let args = gate_args("success", &gate, &log);
    let mut hub = StopHub::start(
        "a_second_interrupt_during_the_stop_is_logged_and_changes_nothing",
        &dir,
        &args,
    );
    let (mut owner, started, pid) = gated_flash(&hub, &gate, None, &[]).await;
    gate_file(&gate, &pid, "pass");
    gate_passed(&gate, &pid).await;
    hub.interrupt();
    let started_text = started.as_str().unwrap();
    hub.logged(&format!(
        "stop: session {started_text}: flash past its safe point; waiting for it to end"
    ))
    .await;
    hub.interrupt();
    hub.logged("stop: another stop signal; the stop goes on")
        .await;
    assert!(!hub.signals_closed());
    gate_file(&gate, &pid, "done");
    let flashed = reply(&mut owner).await;
    assert!(flashed.result.is_some(), "{flashed:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    assert!(!hub.signals_closed());
    let _ = std::fs::remove_dir_all(dir);
}

// Timed out read marks no flash uncertainty and names no next step
#[tokio::test]
async fn a_read_that_times_out_marks_no_flash_uncertainty_and_names_no_next_step() {
    let log = command_log("timeout-no-flash-mark");
    let task = resolve_server("timeout-on-read", &log, Duration::from_secs(1)).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let read = read_memory(&mut owner, &session).await;
    let error = read
        .error
        .unwrap_or_else(|| panic!("the read did not fail"));
    assert_eq!(error.code, -32023, "{error:?}");
    let data = error.data.unwrap();
    assert_eq!(data["target_state_uncertain"], true, "{data}");
    assert!(data.get("next_step").is_none(), "{data}");
    assert!(data.get("last_progress").is_none(), "{data}");
    let status = status_of(&mut owner, &session).await;
    assert!(status.get("flash_uncertain_since_ms").is_none(), "{status}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Link settings of a stop-test child opi-hub
#[derive(Debug, Clone, Copy)]
struct ChildLink {
    send_buffer: u32,
    liveness: Liveness,
}

impl ChildLink {
    fn encoded(&self) -> String {
        format!(
            "{},{},{},{}",
            self.send_buffer,
            self.liveness.ping_interval.as_millis(),
            self.liveness.read_timeout.as_millis(),
            self.liveness.close_bound.as_millis()
        )
    }

    fn decoded(text: &str) -> Self {
        let parts: Vec<u64> = text.split(',').map(|part| part.parse().unwrap()).collect();
        let [send_buffer, ping, read, close] = parts[..] else {
            panic!("child link out of shape: {text}");
        };
        Self {
            send_buffer: u32::try_from(send_buffer).unwrap(),
            liveness: Liveness {
                ping_interval: Duration::from_millis(ping),
                read_timeout: Duration::from_millis(read),
                close_bound: Duration::from_millis(close),
            },
        }
    }
}

// Short config of a stop-test child opi-hub
#[derive(Debug, Clone, Copy)]
struct ShortChild {
    deadlines: CommandDeadlines,
    max_restarts: u32,
}

impl ShortChild {
    fn encoded(&self) -> String {
        format!(
            "{},{},{},{},{}",
            self.deadlines.core.as_millis(),
            self.deadlines.attach.as_millis(),
            self.deadlines.memory.as_millis(),
            self.deadlines.short.as_millis(),
            self.max_restarts
        )
    }

    fn decoded(text: &str) -> Self {
        let parts: Vec<u64> = text.split(',').map(|part| part.parse().unwrap()).collect();
        let [core, attach, memory, short, restarts] = parts[..] else {
            panic!("child config out of shape: {text}");
        };
        Self {
            deadlines: CommandDeadlines {
                core: Duration::from_millis(core),
                attach: Duration::from_millis(attach),
                memory: Duration::from_millis(memory),
                short: Duration::from_millis(short),
                flash_idle: None,
            },
            max_restarts: u32::try_from(restarts).unwrap(),
        }
    }

    fn bounds(&self) -> opi_protocol::HubBounds {
        opi_protocol::HubBounds {
            deadlines: self.deadlines,
            ..opi_protocol::HubBounds::FROZEN
        }
    }
}

// Stall scenario hold per 1 KiB chunk (its STALL_PER_CHUNK)
const STALL_CHUNK: Duration = Duration::from_millis(400);
// Stall read of the largest block (16 chunks, 6.4 s held)
const STALL_READ_BYTES: usize = 16 * 1024;
// Deadline of the wire stall tests (between the first two stop points)
const STALL_DEADLINE: Duration = Duration::from_millis(600);
// Short child whose kill at 4.3 s lands inside the stall read
const STALL_CHILD: ShortChild = ShortChild {
    deadlines: CommandDeadlines {
        core: Duration::from_millis(300),
        attach: Duration::from_secs(1),
        memory: Duration::from_secs(1),
        short: Duration::from_secs(1),
        flash_idle: None,
    },
    max_restarts: 4,
};

fn stall_deadlines() -> CommandDeadlines {
    CommandDeadlines {
        memory: STALL_DEADLINE,
        ..CommandDeadlines::uniform(ATTACH_TIMEOUT)
    }
}

fn stall_read(session: &serde_json::Value, length: usize) -> serde_json::Value {
    serde_json::json!({"session_id": session, "address": 0x2000_0000_u32, "length": length})
}

// Bytes in one chunk of a stalled read or write
const CHUNK_BYTES: usize = 1024;

// Write of whole chunks of zero bytes (base64, three bytes a group)
fn stall_write(session: &serde_json::Value, chunks: usize) -> serde_json::Value {
    let data = "A".repeat(chunks * CHUNK_BYTES / 3 * 4);
    serde_json::json!({"session_id": session, "address": 0x2000_0000_u32, "data": data})
}

// Bytes a stopped write landed (whole chunks, some but not all)
fn landed_chunk_bytes(error: &serde_json::Value, chunks: usize) -> u64 {
    let landed = error["completed_bytes"]
        .as_u64()
        .unwrap_or_else(|| panic!("{error}"));
    let chunk = CHUNK_BYTES as u64;
    assert!(landed > 0 && landed < chunks as u64 * chunk, "{error}");
    assert_eq!(landed % chunk, 0, "{error}");
    landed
}

// First ended operation on the watcher, with every frame seen
async fn operation_end(watcher: &mut Socket) -> (serde_json::Value, Vec<serde_json::Value>) {
    let seen = notifications_until(watcher, "an ended operation", |frame| {
        frame["method"] == "session.operation" && frame["params"]["phase"] != "issued"
    })
    .await;
    (seen.last().unwrap()["params"].clone(), seen)
}

// Stuck read honouring its cancel stops cleanly and keeps its worker
#[tokio::test]
async fn a_read_stuck_between_chunks_that_honours_the_cancel_is_stopped_cleanly_and_keeps_its_worker()
 {
    let log = command_log("stall-read");
    let task = catalog_server(
        "stall-between-chunks",
        &log,
        stall_deadlines(),
        shipped_catalog(),
    )
    .await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let epoch = status_of(&mut owner, &session).await["target_epoch"].clone();
    let started = Instant::now();
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        stall_read(&session, STALL_READ_BYTES),
    )
    .await;
    let answered = started.elapsed();
    failure_row(&read, -32023, "deadline_exceeded", "retry_later", false);
    assert!(
        answered < STALL_DEADLINE + STALL_CHUNK + STOP_MARGIN,
        "{answered:?}"
    );
    let (ended, mut seen) = operation_end(&mut watcher).await;
    assert_eq!(ended["phase"], "cancelled", "{ended}");
    assert_eq!(
        ended["error"],
        serde_json::json!({"code": "deadline_exceeded", "action": "retry_later", "target_state_uncertain": false}),
        "{ended}"
    );
    assert_event_code(&ended, read.error.as_ref().unwrap().code.into());
    assert!(ended["duration_ms"].is_u64(), "{ended}");
    let again = rpc(&mut owner, "debug.read_memory", stall_read(&session, 4)).await;
    assert!(again.result.is_some(), "{again:?}");
    let (ended, more) = operation_end(&mut watcher).await;
    assert_eq!(ended["phase"], "result", "{ended}");
    seen.extend(more);
    assert!(
        seen.iter()
            .all(|frame| frame["method"] != "session.target_recovered"),
        "{seen:#?}"
    );
    assert_eq!(status_of(&mut owner, &session).await["target_epoch"], epoch);
    // One worker throughout (no restart hello, no second attach)
    assert_eq!(respawned(&log), 0, "{:?}", logged(&log));
    assert_eq!(logged_commands(&log, "attach"), 1, "{:?}", logged(&log));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Read ending inside the stop wait answers its data
#[tokio::test]
async fn a_read_that_ends_inside_the_cancel_wait_answers_its_data() {
    let log = command_log("stall-read-ends");
    let task = catalog_server(
        "stall-between-chunks",
        &log,
        stall_deadlines(),
        shipped_catalog(),
    )
    .await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let started = Instant::now();
    let read = rpc(&mut owner, "debug.read_memory", stall_read(&session, 2048)).await;
    let answered = started.elapsed();
    assert!(read.result.is_some(), "{read:?}");
    assert!(answered >= STALL_DEADLINE, "{answered:?}");
    let (ended, _) = operation_end(&mut watcher).await;
    assert_eq!(ended["phase"], "result", "{ended}");
    assert_eq!(respawned(&log), 0, "{:?}", logged(&log));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Write stopped after a chunk landed is uncertain, its worker kept
#[tokio::test]
async fn a_write_stopped_after_a_chunk_landed_is_uncertain_and_keeps_its_worker() {
    let log = command_log("stall-write");
    let task = catalog_server(
        "stall-between-chunks",
        &log,
        stall_deadlines(),
        shipped_catalog(),
    )
    .await;
    let mut watcher = subscribed_watcher(&task).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let written = rpc(&mut owner, "debug.write_memory", stall_write(&session, 6)).await;
    let data = failure_row(&written, -32023, "deadline_exceeded", "check_target", true);
    let landed = landed_chunk_bytes(&data, 6);
    let (ended, _) = operation_end(&mut watcher).await;
    assert_eq!(ended["phase"], "cancelled", "{ended}");
    assert_eq!(ended["error"]["code"], "deadline_exceeded", "{ended}");
    assert_eq!(ended["error"]["target_state_uncertain"], true, "{ended}");
    assert_eq!(ended["error"]["action"], "check_target", "{ended}");
    assert_eq!(ended["error"]["completed_bytes"], landed, "{ended}");
    let again = rpc(&mut owner, "debug.read_memory", stall_read(&session, 4)).await;
    assert!(again.result.is_some(), "{again:?}");
    assert_eq!(respawned(&log), 0, "{:?}", logged(&log));
    assert_eq!(logged_commands(&log, "attach"), 1, "{:?}", logged(&log));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Owner leaving cancels a stuck read or write at its next stop point
#[tokio::test]
async fn a_disconnect_cancel_of_a_read_or_write_answers_cancelled_with_the_uncertainty_rule() {
    for (case, method, uncertain, action) in [
        ("write", "debug.write_memory", true, "check_target"),
        ("read", "debug.read_memory", false, "stop"),
    ] {
        let log = command_log(&format!("stall-leave-{case}"));
        // Deadline past the whole command (only the cancel can stop it)
        let deadlines = CommandDeadlines::uniform(Duration::from_secs(10));
        let task = catalog_server("stall-between-chunks", &log, deadlines, shipped_catalog()).await;
        let mut watcher = subscribed_watcher(&task).await;
        let mut owner = negotiated(&task).await;
        let attached = attach(&mut owner, serde_json::json!({})).await;
        let session = attached.result.unwrap()["status"]["session_id"].clone();
        let params = if case == "read" {
            stall_read(&session, 6 * 1024)
        } else {
            stall_write(&session, 6)
        };
        send(&mut owner, method, params).await;
        let tag = method.trim_start_matches("debug.");
        logged_at_least(&log, tag, 1).await;
        drop(owner);
        let (ended, _) = operation_end(&mut watcher).await;
        assert_eq!(ended["phase"], "cancelled", "{case}: {ended}");
        assert_eq!(ended["error"]["code"], "cancelled", "{case}: {ended}");
        assert_eq!(
            ended["error"]["target_state_uncertain"], uncertain,
            "{case}: {ended}"
        );
        assert_eq!(ended["error"]["action"], action, "{case}: {ended}");
        if case == "write" {
            landed_chunk_bytes(&ended["error"], 6);
        } else {
            assert!(
                ended["error"].get("completed_bytes").is_none(),
                "{case}: {ended}"
            );
        }
        // Stopped at a stop point, the worker kept
        assert_eq!(respawned(&log), 0, "{case}: {:?}", logged(&log));
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// Session status until it is detached (its detached reason)
async fn detached_reason(socket: &mut Socket, session: &serde_json::Value) -> serde_json::Value {
    let by = Instant::now() + STOP_STAGE_BOUND;
    loop {
        let status = status_of(socket, session).await;
        if status["run_state"] == "detached" {
            return status["detached_reason"].clone();
        }
        assert!(Instant::now() < by, "never detached: {status}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// Attach refused as a probe that needs a replug, on its row
fn assert_replug_refusal(response: &RpcResponse) {
    let data = failure_row(response, -32018, "probe_needs_replug", "replug_probe", true);
    assert_eq!(data["probe"], "scripted-probe", "{data}");
}

// Opens of the probe in the command log (attach and detect tags)
fn probe_opens(log: &Path) -> usize {
    logged_commands(log, "attach") + logged_commands(log, "detect")
}

// Child dir, command log and probe-hold file of a mark test
fn mark_paths(label: &str) -> (PathBuf, PathBuf, PathBuf) {
    let dir = command_log(label);
    let (log, hold) = (dir.join("commands.log"), dir.join("probe.hold"));
    (dir, log, hold)
}

fn mark_args<'a>(scenario: &'a str, log: &'a Path, hold: &'a Path) -> Vec<&'a str> {
    vec![
        scenario,
        "--command-log",
        log.to_str().unwrap(),
        "--probe-hold",
        hold.to_str().unwrap(),
    ]
}

// Deadline kill whose rebuild cannot open the probe needs a replug
#[tokio::test(flavor = "multi_thread")]
async fn a_deadline_kill_whose_rebuild_cannot_open_the_probe_detaches_it_as_needing_a_replug() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let (dir, log, hold) = mark_paths("mark-deadline");
    let hub = StopHub::start_short(
        "a_deadline_kill_whose_rebuild_cannot_open_the_probe_detaches_it_as_needing_a_replug",
        &dir,
        &mark_args("stall-ignoring-cancel", &log, &hold),
        &STALL_CHILD,
    );
    let mut owner = hub.client().await;
    let session = attach(&mut owner, serde_json::json!({"under_reset": false}))
        .await
        .result
        .unwrap()["status"]["session_id"]
        .clone();
    let opened = probe_opens(&log);
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        stall_read(&session, STALL_READ_BYTES),
    )
    .await;
    failure_row(&read, -32023, "deadline_exceeded", "check_target", true);
    assert_eq!(
        detached_reason(&mut owner, &session).await,
        "probe_needs_replug"
    );
    hub.logged("probe: scripted-probe killed in use (path=deadline)")
        .await;
    hub.logged(
        "probe: scripted-probe recovery failed at open; it may need a replug (probe_needs_replug)",
    )
    .await;
    // One open after the kill, the rebuild re-attach
    assert_eq!(probe_opens(&log), opened + 1, "{:?}", logged(&log));
    assert_halt_refused_detached(&mut owner, &session).await;
    let mut other = hub.client().await;
    let refused = attach(&mut other, serde_json::json!({"under_reset": false})).await;
    assert_replug_refusal(&refused);
    assert_eq!(probe_opens(&log), opened + 1, "{:?}", logged(&log));
    let _ = std::fs::remove_dir_all(dir);
}

// Crash whose rebuild cannot open the probe needs a replug
#[tokio::test(flavor = "multi_thread")]
async fn a_crash_whose_rebuild_cannot_open_the_probe_detaches_it_as_needing_a_replug() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let (dir, log, hold) = mark_paths("mark-crash");
    let hub = StopHub::start_short(
        "a_crash_whose_rebuild_cannot_open_the_probe_detaches_it_as_needing_a_replug",
        &dir,
        &mark_args("crash-on-read", &log, &hold),
        &STALL_CHILD,
    );
    let mut owner = hub.client().await;
    let session = attach(&mut owner, serde_json::json!({"under_reset": false}))
        .await
        .result
        .unwrap()["status"]["session_id"]
        .clone();
    let opened = probe_opens(&log);
    let read = rpc(&mut owner, "debug.read_memory", stall_read(&session, 4)).await;
    failure_row(&read, -32025, "worker_crashed", "reattach", true);
    assert_eq!(
        detached_reason(&mut owner, &session).await,
        "probe_needs_replug"
    );
    hub.logged("probe: scripted-probe killed in use (path=crash)")
        .await;
    hub.logged(
        "probe: scripted-probe recovery failed at open; it may need a replug (probe_needs_replug)",
    )
    .await;
    assert_eq!(probe_opens(&log), opened + 1, "{:?}", logged(&log));
    assert_halt_refused_detached(&mut owner, &session).await;
    let mut other = hub.client().await;
    let refused = attach(&mut other, serde_json::json!({"under_reset": false})).await;
    assert_replug_refusal(&refused);
    assert_eq!(probe_opens(&log), opened + 1, "{:?}", logged(&log));
    assert!(!hub.hub_log().contains("TIMING"), "{}", hub.hub_log());
    let _ = std::fs::remove_dir_all(dir);
}

// Kill past the restart budget leaves the next attach to recover
#[tokio::test(flavor = "multi_thread")]
async fn a_kill_with_no_open_behind_it_leaves_the_next_attach_as_the_recovery_attempt() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let (dir, log, hold) = mark_paths("mark-budget");
    let hub = StopHub::start_short(
        "a_kill_with_no_open_behind_it_leaves_the_next_attach_as_the_recovery_attempt",
        &dir,
        &mark_args("crash-on-read", &log, &hold),
        &ShortChild {
            max_restarts: 0,
            ..STALL_CHILD
        },
    );
    let mut owner = hub.client().await;
    let session = attach(&mut owner, serde_json::json!({"under_reset": false}))
        .await
        .result
        .unwrap()["status"]["session_id"]
        .clone();
    let read = rpc(&mut owner, "debug.read_memory", stall_read(&session, 4)).await;
    assert!(read.error.is_some(), "{read:?}");
    assert_eq!(
        detached_reason(&mut owner, &session).await,
        "worker_start_failed"
    );
    hub.logged("probe: scripted-probe killed in use (path=crash)")
        .await;
    // Detach ends the record and stops no worker
    let closed = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(closed.result.is_some(), "{closed:?}");
    let opened = probe_opens(&log);
    let mut other = hub.client().await;
    let recovery = attach(&mut other, serde_json::json!({"under_reset": false})).await;
    assert_replug_refusal(&recovery);
    assert_eq!(probe_opens(&log), opened + 1, "{:?}", logged(&log));
    let refused = attach(&mut other, serde_json::json!({"under_reset": false})).await;
    assert_replug_refusal(&refused);
    assert_eq!(probe_opens(&log), opened + 1, "{:?}", logged(&log));
    // Replug: the probe list sees it again, the next attach opens once
    let listed = rpc(&mut other, "probe.list", serde_json::Value::Null).await;
    assert!(listed.result.is_some(), "{listed:?}");
    hub.logged("probe: scripted-probe listed again; next open is a recovery attempt")
        .await;
    std::fs::remove_file(&hold).unwrap();
    let opened = logged_commands(&log, "attach");
    let attached = attach(&mut other, serde_json::json!({"under_reset": false})).await;
    assert!(attached.result.is_some(), "{attached:?}");
    assert_eq!(
        logged_commands(&log, "attach"),
        opened + 1,
        "{:?}",
        logged(&log)
    );
    hub.logged("probe: scripted-probe recovered at open").await;
    // Cleared: a later failed open is an open failure, not a replug
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let closed = rpc(
        &mut other,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(closed.result.is_some(), "{closed:?}");
    std::fs::write(&hold, "0").unwrap();
    let failed = attach(&mut other, serde_json::json!({"under_reset": false})).await;
    let error = failed
        .error
        .unwrap_or_else(|| panic!("the open did not fail"));
    assert_ne!(error.code, -32018, "{error:?}");
    let _ = std::fs::remove_dir_all(dir);
}

// Detection worker kill leaves the next resolve to recover
#[tokio::test(flavor = "multi_thread")]
async fn a_detection_worker_kill_leaves_the_next_resolve_as_the_recovery_attempt() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let (dir, log, hold) = mark_paths("mark-detection");
    let hub = StopHub::start_short(
        "a_detection_worker_kill_leaves_the_next_resolve_as_the_recovery_attempt",
        &dir,
        &mark_args("detect-block-once", &log, &hold),
        &STALL_CHILD,
    );
    let mut leaving = hub.client().await;
    send(
        &mut leaving,
        "target.resolve",
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await;
    logged_at_least(&log, "detect", 1).await;
    drop(leaving);
    hub.logged("probe: scripted-probe killed in use (path=abort)")
        .await;
    // Probe file stands for the wedged probe (block comes before open)
    std::fs::write(&hold, "0").unwrap();
    let mut next = hub.client().await;
    let recovery = rpc(
        &mut next,
        "target.resolve",
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await;
    assert_replug_refusal(&recovery);
    assert_eq!(logged_commands(&log, "detect"), 2, "{:?}", logged(&log));
    let refused = rpc(
        &mut next,
        "target.resolve",
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await;
    assert_replug_refusal(&refused);
    assert_eq!(logged_commands(&log, "detect"), 2, "{:?}", logged(&log));
    let _ = std::fs::remove_dir_all(dir);
}

// opi-hub stop kills a read that never stops inside the stop bound
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stop_of_a_read_that_never_stops_kills_it_inside_the_stop_bound_and_marks_the_probe()
{
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    never_stopping_read_stop(
        "a_hub_stop_of_a_read_that_never_stops_kills_it_inside_the_stop_bound_and_marks_the_probe",
        "mark-abort",
        None,
    )
    .await;
}

// Same kill at reported slow clock waits unscaled stop, inside bound
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stop_at_a_reported_clock_kills_a_read_that_never_stops_inside_the_stop_bound() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    never_stopping_read_stop(
        "a_hub_stop_at_a_reported_clock_kills_a_read_that_never_stops_inside_the_stop_bound",
        "mark-abort-clock",
        Some(STOP_CLOCK_KHZ),
    )
    .await;
}

// Hub stop at reported slow clock kills idle worker 1.5 s shutdown
// at the unscaled 1 s
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stop_at_a_reported_clock_kills_a_slow_shutdown_at_the_unscaled_release_bound() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let (mut hub, mut owner, _, dir, _) = marked_stop_hub(
        "a_hub_stop_at_a_reported_clock_kills_a_slow_shutdown_at_the_unscaled_release_bound",
        "mark-stop-clock",
        "slow-shutdown",
        Some(SLOW_CLOCK_KHZ),
    )
    .await;
    let sent = Instant::now();
    let stopped = rpc(&mut owner, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    let bound = STALL_CHILD.bounds().stop_bound();
    assert_eq!(hub.exited(sent + bound + STOP_EXIT_SLACK).await, Some(0));
    hub.logged("probe: scripted-probe killed in use (path=stop)")
        .await;
    let _ = std::fs::remove_dir_all(dir);
}

// Stop hub on a marking scenario worker reporting speed_khz
//   return: hub, owner, session, dir and log
async fn marked_stop_hub(
    test: &str,
    label: &str,
    scenario: &str,
    speed_khz: Option<u32>,
) -> (StopHub, Socket, serde_json::Value, PathBuf, PathBuf) {
    let (dir, log, hold) = mark_paths(label);
    let reported = speed_khz.map(|speed| speed.to_string());
    let mut args = mark_args(scenario, &log, &hold);
    args.extend(clock_args(reported.as_ref()));
    let hub = StopHub::start_short(test, &dir, &args, &STALL_CHILD);
    let mut owner = hub.client().await;
    let session = stop_case_session(&mut owner, speed_khz).await;
    (hub, owner, session, dir, log)
}

// Hub stop of a read ignoring cancel, worker reporting speed_khz
async fn never_stopping_read_stop(test: &str, label: &str, speed_khz: Option<u32>) {
    let (mut hub, mut owner, session, dir, log) =
        marked_stop_hub(test, label, "stall-ignoring-cancel", speed_khz).await;
    send(
        &mut owner,
        "debug.read_memory",
        stall_read(&session, STALL_READ_BYTES),
    )
    .await;
    logged_at_least(&log, "read_memory", 1).await;
    let mut asker = hub.client().await;
    let sent = Instant::now();
    let stopped = rpc(&mut asker, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    let read = reply(&mut owner).await;
    assert_eq!(read.error.as_ref().unwrap().code, -32022, "{read:?}");
    let bound = STALL_CHILD.bounds().stop_bound();
    assert_eq!(hub.exited(sent + bound + STOP_EXIT_SLACK).await, Some(0));
    let gone = sent.elapsed();
    println!("stopped in {gone:?}, bound {bound:?}");
    // Waited the cancel wait before the stop killed it
    assert!(
        gone >= STALL_CHILD.bounds().cancel_wait() + STALL_CHILD.deadlines.release_bound(),
        "{gone:?}"
    );
    assert!(
        hub.hub_log()
            .lines()
            .any(|line| line.ends_with("probe: scripted-probe killed in use (path=abort)")),
        "{}",
        hub.hub_log()
    );
    let _ = std::fs::remove_dir_all(dir);
}

fn cold_config(executable: PathBuf, args: &[&str]) -> SupervisorConfig {
    SupervisorConfig {
        program: WorkerProgram::scripted(executable, args),
        startup_timeout: COLD_WARM,
        deadlines: CommandDeadlines::uniform(ATTACH_TIMEOUT),
        discovery_deadline: COLD_WARM,
        ..supervisor_config("success", 4)
    }
}

async fn cold_hub(config: SupervisorConfig, budget: Duration) -> HubServerTask {
    HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_cold_start(config, shipped_catalog(), budget),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap()
}

// probe.list with how long it took
async fn timed_list(socket: &mut Socket) -> (RpcResponse, Duration) {
    let started = Instant::now();
    let listed = rpc(socket, "probe.list", serde_json::Value::Null).await;
    (listed, started.elapsed())
}

fn listed_ok(listed: &RpcResponse, what: &str) {
    let result = listed
        .result
        .clone()
        .unwrap_or_else(|| panic!("{what}: {:?}", listed.error));
    let probes: ProbeListResult = serde_json::from_value(result).unwrap();
    assert_eq!(probes.probes[0].selector, "scripted-probe", "{what}");
}

fn listed_late(listed: &RpcResponse, took: Duration, what: &str) {
    let error = listed
        .error
        .clone()
        .unwrap_or_else(|| panic!("{what} finished: {:?}", listed.result));
    assert!(
        format!("{error:?}").contains("did not finish"),
        "{what}: {error:?}"
    );
    assert!(
        took < COLD_WARM_FAIL_BY,
        "{what} ran past the warm deadline: {took:?}"
    );
}

// Cold discovery runs to cold budget and warms the build
// Second hub with same worker keeps own state, first list cold
#[tokio::test]
async fn a_cold_discovery_runs_past_the_discovery_deadline_and_warms_only_its_own_hub() {
    let config = cold_config(
        worker_path(),
        &["success", "--discover-delay-ms", COLD_DELAY],
    );
    let first = cold_hub(config.clone(), COLD_BUDGET).await;
    let mut client = negotiated(&first).await;
    let (listed, took) = timed_list(&mut client).await;
    listed_ok(&listed, "the cold list");
    assert!(
        took >= COLD_DELAY_TIME,
        "the discovery was not delayed: {took:?}"
    );
    let (listed, took) = timed_list(&mut client).await;
    listed_late(&listed, took, "the warm list");
    let second = cold_hub(config, COLD_BUDGET).await;
    let mut other = negotiated(&second).await;
    let (listed, _) = timed_list(&mut other).await;
    listed_ok(&listed, "the second opi-hub's first list");
    first.shutdown().await;
    second.shutdown().await;
}

// Bytes appended to a private copy (no worker running) change its key
#[tokio::test]
async fn a_rebuilt_worker_exe_makes_the_next_discovery_cold_again() {
    let folder = command_log("cold-rebuilt-hub").with_extension("bin");
    std::fs::create_dir_all(&folder).unwrap();
    let copy = folder.join(worker_path().file_name().unwrap());
    std::fs::copy(worker_path(), &copy).unwrap();
    let task = cold_hub(
        cold_config(
            copy.clone(),
            &["success", "--discover-delay-ms", COLD_DELAY],
        ),
        COLD_BUDGET,
    )
    .await;
    let mut client = negotiated(&task).await;
    let (listed, _) = timed_list(&mut client).await;
    listed_ok(&listed, "the first list of the copy");
    let (listed, took) = timed_list(&mut client).await;
    listed_late(&listed, took, "the warm list of the copy");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&copy)
        .unwrap();
    std::io::Write::write_all(&mut file, b"rebuilt").unwrap();
    drop(file);
    let (listed, _) = timed_list(&mut client).await;
    listed_ok(&listed, "the first list of the rebuilt copy");
    task.shutdown().await;
    let _ = std::fs::remove_dir_all(folder);
}

// The discovery pays the scan, so the detection start after it is warm
#[tokio::test]
async fn a_successful_cold_discovery_makes_the_next_start_warm() {
    let log = command_log("cold-discovery-warms");
    let args = [
        "success",
        "--command-log",
        log.to_str().unwrap(),
        "--hello-delay-ms",
        COLD_DELAY,
        "--hello-delay-starts",
        "1",
    ];
    let task = cold_hub(cold_config(worker_path(), &args), COLD_BUDGET).await;
    let mut client = negotiated(&task).await;
    let started = Instant::now();
    let resolved = rpc(
        &mut client,
        "target.resolve",
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await;
    let took = started.elapsed();
    assert!(
        resolved.error.is_some(),
        "the delayed detection start waited past warm S: {resolved:?}"
    );
    assert!(took < COLD_WARM_FAIL_BY, "{took:?}");
    assert_eq!(logged(&log), ["hello"]);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// An attach after a new build: its cold discovery runs past the warm
// deadline and the attach opens the probe
#[tokio::test]
async fn an_attach_on_a_new_build_runs_its_cold_discovery_and_opens_the_probe() {
    let log = command_log("cold-attach");
    let args = [
        "success",
        "--command-log",
        log.to_str().unwrap(),
        "--discover-delay-ms",
        COLD_DELAY,
    ];
    let task = cold_hub(cold_config(worker_path(), &args), COLD_BUDGET).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    assert!(attached.result.is_some(), "{attached:?}");
    assert_eq!(logged(&log)[..2], ["hello", "attach"]);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Restarts and crash rebuild wait warm S, under the 1.5 s exit, detach
// Same with exe replaced under live session, though new build is cold
#[tokio::test]
async fn a_restart_and_a_rebuild_keep_warm_s_even_when_the_exe_was_rebuilt() {
    const RESTART_EXIT: Duration = Duration::from_millis(1500);
    for rebuilt in [false, true] {
        let log = command_log(&format!("cold-restart-{rebuilt}"));
        let folder = log.with_extension("bin");
        std::fs::create_dir_all(&folder).unwrap();
        let copy = folder.join(worker_path().file_name().unwrap());
        std::fs::copy(worker_path(), &copy).unwrap();
        let mut config = cold_config(
            copy.clone(),
            &[
                "crash-on-read-restart-fails",
                "--command-log",
                log.to_str().unwrap(),
                "--log-times",
            ],
        );
        config.startup_timeout = Duration::from_millis(700);
        config.discovery_deadline = ATTACH_TIMEOUT;
        let task = cold_hub(config, COLD_BUDGET).await;
        let mut owner = negotiated(&task).await;
        let attached = attach(&mut owner, serde_json::json!({})).await;
        let session = attached.result.unwrap()["status"]["session_id"].clone();
        if rebuilt {
            // Running exe moved aside (a running exe cannot be rewritten)
            std::fs::rename(&copy, copy.with_extension("old")).unwrap();
            std::fs::copy(copy.with_extension("old"), &copy).unwrap();
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&copy)
                .unwrap();
            std::io::Write::write_all(&mut file, b"rebuilt").unwrap();
        }
        let _ = read_memory(&mut owner, &session).await;
        let started = Instant::now();
        let detached_at = loop {
            let status = status_of(&mut owner, &session).await;
            if status["run_state"] == "detached" {
                assert_eq!(status["detached_reason"], "worker_start_failed", "{status}");
                break u128::from(unix_time_ms());
            }
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "never detached: {status}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let lines = logged(&log);
        let stamps: Vec<u128> = lines
            .iter()
            .skip_while(|line| !line.starts_with("attach"))
            .filter(|line| line.starts_with("hello @"))
            .map(|line| line.rsplit_once(" @").unwrap().1.parse().unwrap())
            .collect();
        assert!(
            stamps.len() >= 2,
            "rebuilt {rebuilt}: no restart and rebuild: {lines:?}"
        );
        // Each start ends at the next Hello, the rebuild at the detach
        let ends = stamps.iter().skip(1).copied().chain([detached_at]);
        for (hello, end) in stamps.iter().zip(ends) {
            let gap = Duration::from_millis(u64::try_from(end - hello).unwrap());
            assert!(
                gap < RESTART_EXIT,
                "rebuilt {rebuilt}: a start waited past warm S: {gap:?} {lines:?}"
            );
        }
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
        let _ = std::fs::remove_dir_all(folder);
    }
}

// What the hub advertises does not carry the cold budget
#[tokio::test]
async fn the_cold_budget_is_not_in_what_the_hub_advertises() {
    async fn budgets(task: &HubServerTask) -> serde_json::Value {
        let mut socket = dial_task(task).await.unwrap();
        let negotiation = rpc(
            &mut socket,
            "hub.negotiate",
            serde_json::to_value(HubNegotiateParams {
                client_api_version: RPC_API_VERSION.to_owned(),
            })
            .unwrap(),
        )
        .await;
        negotiation.result.unwrap()["budgets"].clone()
    }
    let config = cold_config(worker_path(), &["success"]);
    let cold = cold_hub(config.clone(), opi_hub::COLD_START_BUDGET).await;
    let warm = hub_server(config, shipped_catalog()).await;
    let advertised = budgets(&cold).await;
    assert!(!advertised.is_null());
    assert_eq!(advertised, budgets(&warm).await);
    cold.shutdown().await;
    warm.shutdown().await;
}

// Hub stop cuts a cold discovery in flight once its child runs
// Runtime drop waits for the discovery thread, so it is timed too
#[test]
fn a_hub_stop_cuts_a_cold_discovery_in_flight() {
    let long = Duration::from_secs(20);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let stopped = runtime.block_on(async {
        let config = cold_config(worker_path(), &["success", "--discover-delay-ms", "20000"]);
        let task = cold_hub(config, long).await;
        let mut client = negotiated(&task).await;
        send(&mut client, "probe.list", serde_json::Value::Null).await;
        // The discovery child is past its spawn by then
        tokio::time::sleep(Duration::from_millis(500)).await;
        let stopped = Instant::now();
        tokio::time::timeout(long, task.shutdown())
            .await
            .expect("the stop waited out the cold discovery");
        stopped
    });
    drop(runtime);
    assert!(
        stopped.elapsed() < COLD_KILL_BY,
        "the stop did not cut the cold discovery: {:?}",
        stopped.elapsed()
    );
}

// Attach params of the scripted probe without any client_id member
fn unlabelled_attach() -> serde_json::Value {
    serde_json::json!({"probe": "scripted-probe", "under_reset": true})
}

// Attach and rtt.write serve a call with no client_id and one with null
#[tokio::test]
async fn attach_and_rtt_write_serve_a_missing_or_null_client_id() {
    let log = command_log("label-optional");
    let task = scripted_server("rtt", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = rpc(&mut owner, "session.attach", unlabelled_attach()).await;
    let session =
        attached
            .result
            .unwrap_or_else(|| panic!("attach without client_id: {:?}", attached.error))["status"]
            ["session_id"]
            .clone();
    rtt_subscribe_epoch(&mut owner, &session).await;
    for write in [
        serde_json::json!({"session_id": session, "data": "AAAA"}),
        serde_json::json!({"session_id": session, "data": "AAAA", "client_id": null}),
    ] {
        let written = rpc(&mut owner, "rtt.write", write.clone()).await;
        assert!(written.result.is_some(), "{write}: {written:?}");
    }
    let detached = rpc(
        &mut owner,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(detached.result.is_some(), "{detached:?}");
    let mut null = unlabelled_attach();
    null["client_id"] = serde_json::Value::Null;
    let attached = rpc(&mut owner, "session.attach", null).await;
    assert!(
        attached.result.is_some(),
        "attach with null client_id: {attached:?}"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Every method that lists client_id serves a call without it:
// no reply is invalid params (other refusals belong to each method)
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn no_session_method_refuses_a_call_for_a_missing_client_id() {
    let log = command_log("label-optional-all");
    let task = scripted_server("rtt", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut other = negotiated(&task).await;
    let attached = rpc(&mut owner, "session.attach", unlabelled_attach()).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    rtt_subscribe_epoch(&mut owner, &session).await;
    let with = |extra: serde_json::Value| {
        let mut params = serde_json::json!({"session_id": session});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    let calls = [
        ("debug.halt", with(serde_json::json!({}))),
        (
            "debug.write_register",
            with(serde_json::json!({"name": "r0", "value": 0})),
        ),
        (
            "debug.write_memory",
            with(serde_json::json!({"address": 0x2000_0000_u32, "data": "AAAA"})),
        ),
        (
            "debug.set_breakpoint",
            with(serde_json::json!({"address": 0x0800_0100_u32, "kind": "hardware"})),
        ),
        (
            "debug.clear_breakpoint",
            with(serde_json::json!({"address": 0x0800_0100_u32})),
        ),
        (
            "debug.set_watchpoint",
            with(serde_json::json!({"address": 0x2000_0000_u32, "access": "write"})),
        ),
        (
            "debug.clear_watchpoint",
            with(serde_json::json!({"address": 0x2000_0000_u32})),
        ),
        ("debug.step", with(serde_json::json!({}))),
        ("debug.run", with(serde_json::json!({}))),
        ("debug.reset", with(serde_json::json!({}))),
        ("debug.reset_halt", with(serde_json::json!({}))),
        ("flash.erase", with(serde_json::json!({"region": "main"}))),
        (
            "flash.program",
            with(
                serde_json::json!({"format": "raw", "image": "AAAAAA==", "base_address": 0x0800_0000_u32, "verify": false}),
            ),
        ),
        ("rtt.write", with(serde_json::json!({"data": "AAAA"}))),
        ("session.release_control", with(serde_json::json!({}))),
        ("session.acquire_control", with(serde_json::json!({}))),
    ];
    let mut methods = vec!["session.attach"];
    for (method, params) in calls {
        let reply = rpc(&mut owner, method, params.clone()).await;
        if let Some(error) = &reply.error {
            assert_ne!(error.code, -32602, "{method} {params}: {error:?}");
        }
        methods.push(method);
    }
    let forced = rpc(
        &mut other,
        "session.force_control",
        with(serde_json::json!({"approval": "interactive", "reason": "bench"})),
    )
    .await;
    if let Some(error) = &forced.error {
        assert_ne!(error.code, -32602, "session.force_control: {error:?}");
    }
    let detached = rpc(&mut other, "session.detach", with(serde_json::json!({}))).await;
    if let Some(error) = &detached.error {
        assert_ne!(error.code, -32602, "session.detach: {error:?}");
    }
    methods.extend(["session.force_control", "session.detach"]);
    methods.sort_unstable();
    let mut listed: Vec<&str> = [
        "session.attach",
        "session.detach",
        "session.acquire_control",
        "session.release_control",
        "session.force_control",
        "debug.halt",
        "debug.run",
        "debug.step",
        "debug.reset",
        "debug.reset_halt",
        "debug.write_register",
        "debug.write_memory",
        "debug.set_breakpoint",
        "debug.clear_breakpoint",
        "debug.set_watchpoint",
        "debug.clear_watchpoint",
        "flash.program",
        "flash.erase",
        "rtt.write",
    ]
    .to_vec();
    listed.sort_unstable();
    assert_eq!(methods, listed);
    for method in &listed {
        assert!(lists_client_id(method), "{method}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Call without client_id keeps the label the connection sent last
// Connection that never sends one reads null
#[tokio::test]
async fn a_call_without_client_id_keeps_the_label_and_a_silent_connection_reads_null() {
    let log = command_log("label-kept");
    let task = scripted_server("rtt", &[], &log).await;
    let mut named = negotiated(&task).await;
    let mut viewer = negotiated(&task).await;
    let mut labelled = unlabelled_attach();
    labelled["client_id"] = "a".into();
    let attached = rpc(&mut named, "session.attach", labelled).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    rtt_subscribe_epoch(&mut named, &session).await;
    let written = rpc(
        &mut named,
        "rtt.write",
        serde_json::json!({"session_id": session, "data": "AAAA"}),
    )
    .await;
    assert!(written.result.is_some(), "{written:?}");
    assert_eq!(
        status_of(&mut viewer, &session).await["controller"]["client_id"],
        "a"
    );
    let detached = rpc(
        &mut named,
        "session.detach",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(detached.result.is_some(), "{detached:?}");
    let attached = rpc(&mut named, "session.attach", unlabelled_attach()).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["controller"]["client_id"], "a", "{status}");
    let detached = rpc(
        &mut named,
        "session.detach",
        serde_json::json!({"session_id": status["session_id"]}),
    )
    .await;
    assert!(detached.result.is_some(), "{detached:?}");
    let mut silent = negotiated(&task).await;
    let attached = rpc(&mut silent, "session.attach", unlabelled_attach()).await;
    let status = attached.result.unwrap()["status"].clone();
    assert!(status["controller"]["client_id"].is_null(), "{status}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// No view of a session carries a current_operation member:
// status, list, subscribe snapshot, attach result and state change
#[tokio::test]
async fn no_session_view_carries_a_current_operation_member() {
    let log = command_log("no-current-operation");
    let task = scripted_server("success", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = subscribed_watcher(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    assert!(
        status.get("current_operation").is_none(),
        "attach: {status}"
    );
    let ran = rpc(
        &mut owner,
        "debug.run",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(ran.result.is_some(), "{ran:?}");
    let seen = notifications_until(&mut watcher, "the run's state change", |frame| {
        state_change_of(frame, &session)
    })
    .await;
    let change = &seen.last().unwrap()["params"]["status"];
    assert!(change.is_object(), "{seen:#?}");
    assert!(
        change.get("current_operation").is_none(),
        "state change: {change}"
    );
    let read = status_of(&mut owner, &session).await;
    assert!(read.get("current_operation").is_none(), "status: {read}");
    let listed = rpc(&mut owner, "session.list", serde_json::Value::Null).await;
    let sessions = listed.result.unwrap()["sessions"].clone();
    assert_eq!(sessions.as_array().unwrap().len(), 1, "{sessions}");
    for entry in sessions.as_array().unwrap() {
        assert!(entry.get("current_operation").is_none(), "list: {entry}");
    }
    let mut late = negotiated(&task).await;
    let snapshot = rpc(&mut late, "session.subscribe", serde_json::Value::Null).await;
    let snapshot = snapshot.result.unwrap();
    let sessions = snapshot["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1, "{snapshot}");
    for entry in sessions {
        assert!(
            entry.get("current_operation").is_none(),
            "snapshot: {entry}"
        );
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Misspelled client_id refused by name before any worker
#[tokio::test]
async fn a_misspelled_client_id_is_refused_as_an_unknown_parameter() {
    let log = command_log("label-misspelled");
    let task = scripted_server("success", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut params = unlabelled_attach();
    params["client_idd"] = "x".into();
    let reply = rpc(&mut owner, "session.attach", params).await;
    let error = reply.error.unwrap_or_else(|| panic!("{:?}", reply.result));
    assert_eq!(error.code, -32602, "{error:?}");
    assert_eq!(error.message, "unknown parameter client_idd", "{error:?}");
    assert!(attach_lines(&log).is_empty(), "{:?}", logged(&log));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Memory call params on attached session, address 0x2000_0000
// Writes name client cli (reads take no client_id)
fn memory_params(session: &serde_json::Value, extra: serde_json::Value) -> serde_json::Value {
    let mut params = serde_json::json!({"session_id": session, "address": 0x2000_0000_u32});
    if extra.get("data").is_some() {
        params["client_id"] = "cli".into();
    }
    let serde_json::Value::Object(extra) = extra else {
        panic!("extra params must be an object");
    };
    params.as_object_mut().unwrap().extend(extra);
    params
}

fn encoded_block(length: usize) -> serde_json::Value {
    use base64::Engine as _;
    let block: Vec<u8> = (0..=250u8).cycle().take(length).collect();
    base64::engine::general_purpose::STANDARD
        .encode(block)
        .into()
}

// Attached session on scenario plus subscribed watcher
async fn memory_session(
    scenario: &str,
    log: &Path,
) -> (HubServerTask, Socket, Socket, serde_json::Value) {
    let task = resolve_server(scenario, log, BLOCKED_COMMAND_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let watcher = subscribed_watcher(&task).await;
    (task, owner, watcher, session)
}

fn assert_invalid_params(response: RpcResponse, message: &str) {
    assert!(response.result.is_none(), "{response:?}");
    let error = response.error.unwrap();
    assert_eq!(error.code, -32602, "{error:?}");
    assert_eq!(error.message, message);
    assert_eq!(
        error.data,
        Some(
            serde_json::json!({"code": "invalid_params", "action": "fix_request", "origin": "request", "target_state_uncertain": false})
        ),
        "{error:?}"
    );
}

// No session.operation for refused call (watcher sees none)
async fn assert_no_operation(watcher: &mut Socket) {
    let seen = notifications_within(watcher, Duration::from_millis(300)).await;
    assert!(
        seen.iter().all(|seen| seen.method != "session.operation"),
        "{seen:?}"
    );
}

// Session limit 256: 256 read served, 257 refused naming 256
// Worker gets no read and no operation is issued
#[tokio::test]
async fn a_read_above_the_sessions_block_limit_is_refused_before_the_worker() {
    let log = command_log("session-read-cap");
    let (task, mut owner, mut watcher, session) = memory_session("small-memory-blocks", &log).await;
    let named = serde_json::json!({"session_id": session});
    let capabilities = rpc(&mut owner, "session.capabilities", named).await;
    assert_eq!(capabilities.result.unwrap()["max_memory_block_bytes"], 256);
    let before = logged_commands(&log, "read_memory");
    let read = |length: u64| memory_params(&session, serde_json::json!({"length": length}));
    let full = rpc(&mut owner, "debug.read_memory", read(256)).await;
    let full = full.result.unwrap();
    assert_eq!(full["truncated"], false);
    assert_eq!(logged_commands(&log, "read_memory"), before + 1);
    let _ = notifications_within(&mut watcher, Duration::from_millis(300)).await;
    let over = rpc(&mut owner, "debug.read_memory", read(257)).await;
    assert_invalid_params(over, "length must be at most 256 bytes for this session");
    assert_eq!(logged_commands(&log, "read_memory"), before + 1);
    assert_no_operation(&mut watcher).await;
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Same for writes (256 served, 257 refused naming 256)
// Empty write is refused as empty, not as above limit
#[tokio::test]
async fn a_write_above_the_sessions_block_limit_is_refused_before_the_worker() {
    let log = command_log("session-write-cap");
    let (task, mut owner, mut watcher, session) = memory_session("small-memory-blocks", &log).await;
    let write =
        |length: usize| memory_params(&session, serde_json::json!({"data": encoded_block(length)}));
    let before = logged_commands(&log, "write_memory");
    let full = rpc(&mut owner, "debug.write_memory", write(256)).await;
    assert_eq!(full.result.unwrap()["ok"], true);
    assert_eq!(logged_commands(&log, "write_memory"), before + 1);
    let _ = notifications_within(&mut watcher, Duration::from_millis(300)).await;
    let over = rpc(&mut owner, "debug.write_memory", write(257)).await;
    assert_invalid_params(over, "data must be at most 256 bytes for this session");
    assert_eq!(logged_commands(&log, "write_memory"), before + 1);
    assert_no_operation(&mut watcher).await;
    let empty = rpc(&mut owner, "debug.write_memory", write(0)).await;
    assert_invalid_params(empty, "data must be at least 1 byte");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Below session limit check, contract checks keep their message
// Unknown session keeps its own error
#[tokio::test]
async fn the_contract_checks_and_an_unknown_session_answer_before_the_sessions_limit() {
    let log = command_log("session-cap-order");
    let (task, mut owner, _watcher, session) = memory_session("small-memory-blocks", &log).await;
    let before = (
        logged_commands(&log, "read_memory"),
        logged_commands(&log, "write_memory"),
    );
    for length in [0, 16385] {
        let refused = rpc(
            &mut owner,
            "debug.read_memory",
            memory_params(&session, serde_json::json!({"length": length})),
        )
        .await;
        assert_invalid_params(refused, "length must be between 1 and 16384");
    }
    let refused = rpc(
        &mut owner,
        "debug.write_memory",
        memory_params(&session, serde_json::json!({"data": encoded_block(16385)})),
    )
    .await;
    assert_invalid_params(refused, "data must be at most 16384 bytes");
    let unknown = serde_json::json!("sess-00000000000000000000000000000099");
    let refused = rpc(
        &mut owner,
        "debug.read_memory",
        memory_params(&unknown, serde_json::json!({"length": 257})),
    )
    .await;
    assert_eq!(refusal_code(&refused), "unknown_session", "{refused:?}");
    assert_eq!(
        (
            logged_commands(&log, "read_memory"),
            logged_commands(&log, "write_memory")
        ),
        before
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Session limit 0, every read and write refused before the worker
#[tokio::test]
async fn a_zero_block_limit_refuses_every_read_and_every_write() {
    let log = command_log("session-cap-zero");
    let (task, mut owner, mut watcher, session) = memory_session("zero-memory-blocks", &log).await;
    let named = serde_json::json!({"session_id": session});
    let capabilities = rpc(&mut owner, "session.capabilities", named).await;
    assert_eq!(capabilities.result.unwrap()["max_memory_block_bytes"], 0);
    let before = (
        logged_commands(&log, "read_memory"),
        logged_commands(&log, "write_memory"),
    );
    let _ = notifications_within(&mut watcher, Duration::from_millis(300)).await;
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        memory_params(&session, serde_json::json!({"length": 1})),
    )
    .await;
    assert_invalid_params(read, "length must be at most 0 bytes for this session");
    let write = rpc(
        &mut owner,
        "debug.write_memory",
        memory_params(&session, serde_json::json!({"data": encoded_block(1)})),
    )
    .await;
    assert_invalid_params(write, "data must be at most 0 bytes for this session");
    assert_eq!(
        (
            logged_commands(&log, "read_memory"),
            logged_commands(&log, "write_memory")
        ),
        before
    );
    assert_no_operation(&mut watcher).await;
    let empty = rpc(
        &mut owner,
        "debug.write_memory",
        memory_params(&session, serde_json::json!({"data": encoded_block(0)})),
    )
    .await;
    assert_invalid_params(empty, "data must be at least 1 byte");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Non-controller: oversized write is invalid params (size first)
// In-limit write keeps control refusal
#[tokio::test]
async fn a_non_controllers_oversized_write_is_refused_for_its_size_first() {
    let log = command_log("session-cap-control");
    let (task, _owner, _watcher, session) = memory_session("small-memory-blocks", &log).await;
    let mut other = negotiated(&task).await;
    let write =
        |length: usize| memory_params(&session, serde_json::json!({"data": encoded_block(length)}));
    let before = logged_commands(&log, "write_memory");
    let over = rpc(&mut other, "debug.write_memory", write(257)).await;
    assert_invalid_params(over, "data must be at most 256 bytes for this session");
    let within = rpc(&mut other, "debug.write_memory", write(4)).await;
    let error = within
        .error
        .clone()
        .unwrap_or_else(|| panic!("served: {within:?}"));
    assert_ne!(error.code, -32602, "{error:?}");
    assert_eq!(refusal_code(&within), "no_controller", "{within:?}");
    assert_eq!(logged_commands(&log, "write_memory"), before);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Attach log lines of a flash-uncertain record, by kind
const UNSETTLED_LINE: &str = "flash-uncertain, a flash was running when the last opi-hub ended";
const FAILED_LINE: &str =
    "flash-uncertain, a flash on this probe and target failed with the target state unknown";
const STOP_LINE: &str = "flash-uncertain, an opi-hub stop cut a flash on this probe and target (";

// One unsettled record of scripted probe on target, timed after before
fn unsettled_record(state: &Path, target: &str, before: u64) -> serde_json::Value {
    let records = held_records(state);
    let found: Vec<&serde_json::Value> = records
        .iter()
        .filter(|record| {
            record["target"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(target))
        })
        .collect();
    let [record] = found.as_slice() else {
        panic!("{target}: {records:?}")
    };
    assert_eq!(record["selector"], "scripted-probe", "{record}");
    assert_eq!(record["kind"], "unsettled", "{record}");
    assert!(record.get("reason").is_none(), "{record}");
    let at_ms = record["at_ms"].as_u64().unwrap();
    assert!(before <= at_ms && at_ms <= unix_ms(), "{before}: {record}");
    (*record).clone()
}

// Records in state file, stop kind dropped as in older files
fn stop_records(state: &Path) -> Vec<serde_json::Value> {
    let mut records = held_records(state);
    for record in &mut records {
        if record["kind"] == "stop" {
            record.as_object_mut().unwrap().remove("kind");
        }
    }
    records
}

// Hub log lines that hold the line
fn session_lines(hub: &StopHub, line: &str) -> Vec<String> {
    hub.hub_log()
        .lines()
        .filter(|logged| logged.contains(line))
        .map(str::to_owned)
        .collect()
}

// Kill child hub as the OS does (no stop runs), then let the worker
// held at the gate end its flash
fn os_kill(hub: &mut StopHub, gate: &Path, pid: &str) {
    hub.process.kill().unwrap();
    hub.process.wait().unwrap();
    gate_file(gate, pid, "done");
}

// Next hub: two attaches marked at at_ms, line logged once, verified
// program clears mark and leaves others (F072 on success silicon)
async fn next_hub_reports_the_record(
    test: &str,
    dir: &Path,
    state: &Path,
    target: &str,
    at_ms: &serde_json::Value,
    line: &str,
    others: &[serde_json::Value],
) {
    let next = dir.join(format!("next-{target}"));
    let next_log = dir.join(format!("next-{target}-commands.log"));
    let scenario = if target == "stm32f072rb" {
        "success"
    } else {
        "unknown-silicon"
    };
    let args = [scenario, "--command-log", next_log.to_str().unwrap()];
    let mut hub = StopHub::start_operated(test, &next, &args, None, state);
    let mut client = hub.client().await;
    let mut marked = Vec::new();
    for _ in 0..2 {
        let attached = attach(&mut client, serde_json::json!({"target": target})).await;
        let status = attached
            .result
            .clone()
            .unwrap_or_else(|| panic!("{attached:?}"))["status"]
            .clone();
        assert_eq!(&status["flash_uncertain_since_ms"], at_ms, "{status}");
        marked.push(status["session_id"].clone());
        let detached = rpc(
            &mut client,
            "session.detach",
            serde_json::json!({"session_id": status["session_id"]}),
        )
        .await;
        assert!(detached.result.is_some(), "{detached:?}");
    }
    let logged = session_lines(&hub, line);
    assert_eq!(logged.len(), 1, "{}", hub.hub_log());
    let first = format!("session {}: {line}", session_text(&marked[0]));
    assert!(logged[0].contains(&first), "{logged:?}");
    let attached = attach(&mut client, serde_json::json!({"target": target})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let flashed = rpc(&mut client, "flash.program", one_byte_program(&session)).await;
    let result = flashed
        .result
        .unwrap_or_else(|| panic!("{:?}", flashed.error));
    assert_eq!(result["outcome"], "verified", "{result}");
    let status = rpc(
        &mut client,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert_eq!(uncertain_since(&status), serde_json::Value::Null);
    assert_eq!(held_records(state), others);
    let stopped = rpc(&mut client, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
}

// OS kill mid flash leaves unsettled record, next hub reports it once
// Proof hub.flash.unsettled-record-survives-hub-end
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_killed_mid_flash_leaves_an_unsettled_record_the_next_hub_reports() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "a_hub_killed_mid_flash_leaves_an_unsettled_record_the_next_hub_reports";
    let dir = command_log("kill-mid-flash");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    let state = dir.join("state");
    std::fs::create_dir_all(&gate).unwrap();
    let args = gate_args("success", &gate, &log);
    let mut hub = StopHub::start_operated(test, &dir, &args, None, &state);
    let before = unix_ms();
    let (_owner, _session, pid) = gated_flash(&hub, &gate, None, &[]).await;
    gate_file(&gate, &pid, "pass");
    gate_passed(&gate, &pid).await;
    let record = unsettled_record(&state, "STM32F072RB", before);
    os_kill(&mut hub, &gate, &pid);
    assert_eq!(held_records(&state), std::slice::from_ref(&record));
    next_hub_reports_the_record(
        test,
        &dir,
        &state,
        "stm32f072rb",
        &record["at_ms"],
        UNSETTLED_LINE,
        &[],
    )
    .await;
    let _ = std::fs::remove_dir_all(dir);
}

// Stop record on target A kept when OS kill cuts target B flash
// Proof hub.flash.older-record-kept-per-target
#[tokio::test(flavor = "multi_thread")]
async fn an_os_kill_mid_flash_of_another_target_keeps_the_stop_record_of_the_first() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "an_os_kill_mid_flash_of_another_target_keeps_the_stop_record_of_the_first";
    let dir = command_log("kill-other-target");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    let state = dir.join("state");
    std::fs::create_dir_all(&gate).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let reason = serde_json::json!({
        "forced": true,
        "caller": {"kind": "connection", "connection_id": 3},
        "authority": "operator"
    });
    let stop = serde_json::json!({"selector": "scripted-probe", "target": "STM32F030R8",
        "at_ms": 1111, "reason": reason});
    std::fs::write(
        state.join(opi_protocol::FLASH_UNCERTAIN_FILE),
        serde_json::json!({"records": [stop]}).to_string(),
    )
    .unwrap();
    let mut kept = stop.clone();
    kept["kind"] = "stop".into();
    // Unknown silicon: an explicit F030 attaches on the scripted probe
    let args = gate_args("unknown-silicon", &gate, &log);
    let mut hub = StopHub::start_operated(test, &dir, &args, None, &state);
    let mut owner = hub.client().await;
    let attached = attach(&mut owner, serde_json::json!({"target": "stm32f030c8"})).await;
    let session = attached
        .result
        .clone()
        .unwrap_or_else(|| panic!("{attached:?}"))["status"]["session_id"]
        .clone();
    let before = unix_ms();
    send(&mut owner, "flash.program", one_byte_program(&session)).await;
    let pid = gate_held(&gate, &[]).await;
    gate_file(&gate, &pid, "pass");
    gate_passed(&gate, &pid).await;
    let other = unsettled_record(&state, "STM32F030C8", before);
    assert_eq!(held_records(&state), [kept.clone(), other.clone()]);
    os_kill(&mut hub, &gate, &pid);
    assert_eq!(held_records(&state), [kept.clone(), other.clone()]);
    // One hub attaches A then B, each marked at own time, own line once
    let both = dir.join("both");
    let both_log = dir.join("both-commands.log");
    let args = [
        "unknown-silicon",
        "--command-log",
        both_log.to_str().unwrap(),
    ];
    let mut hub = StopHub::start_operated(test, &both, &args, None, &state);
    let mut client = hub.client().await;
    for (target, at_ms) in [
        ("stm32f030r8", &kept["at_ms"]),
        ("stm32f030c8", &other["at_ms"]),
    ] {
        let attached = attach(&mut client, serde_json::json!({"target": target})).await;
        let status = attached
            .result
            .clone()
            .unwrap_or_else(|| panic!("{attached:?}"))["status"]
            .clone();
        assert_eq!(&status["flash_uncertain_since_ms"], at_ms, "{status}");
        let detached = rpc(
            &mut client,
            "session.detach",
            serde_json::json!({"session_id": status["session_id"]}),
        )
        .await;
        assert!(detached.result.is_some(), "{detached:?}");
    }
    assert_eq!(session_lines(&hub, STOP_LINE).len(), 1, "{}", hub.hub_log());
    assert_eq!(
        session_lines(&hub, UNSETTLED_LINE).len(),
        1,
        "{}",
        hub.hub_log()
    );
    let stopped = rpc(&mut client, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    assert_eq!(held_records(&state), [kept.clone(), other.clone()]);
    next_hub_reports_the_record(
        test,
        &dir,
        &state,
        "stm32f030c8",
        &other["at_ms"],
        UNSETTLED_LINE,
        &[kept],
    )
    .await;
    let _ = std::fs::remove_dir_all(dir);
}

// Record held while flash runs, gone after verified or safe-point end
// Proof hub.flash.record-follows-flash-end
#[tokio::test(flavor = "multi_thread")]
async fn a_flash_that_ends_verified_or_stops_at_its_safe_point_leaves_no_record() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "a_flash_that_ends_verified_or_stops_at_its_safe_point_leaves_no_record";
    let dir = command_log("record-clean-end");
    let log = dir.join("commands.log");
    let gate = dir.join("gate");
    let state = dir.join("state");
    std::fs::create_dir_all(&gate).unwrap();
    let args = gate_args("success", &gate, &log);
    let mut hub = StopHub::start_operated(test, &dir, &args, None, &state);
    let before = unix_ms();
    let (mut owner, session, pid) = gated_flash(&hub, &gate, None, &[]).await;
    unsettled_record(&state, "STM32F072RB", before);
    gate_file(&gate, &pid, "pass");
    gate_passed(&gate, &pid).await;
    gate_file(&gate, &pid, "done");
    let flashed = reply(&mut owner).await;
    let result = flashed
        .result
        .unwrap_or_else(|| panic!("{:?}", flashed.error));
    assert_eq!(result["outcome"], "verified", "{result}");
    assert_eq!(held_records(&state), Vec::<serde_json::Value>::new());

    // Same worker again: its gate files go first
    for suffix in ["held", "pass", "passed", "done"] {
        std::fs::remove_file(gate.join(format!("{pid}.{suffix}"))).unwrap();
    }
    let before = unix_ms();
    send(&mut owner, "flash.program", one_byte_program(&session)).await;
    let again = gate_held(&gate, &[]).await;
    unsettled_record(&state, "STM32F072RB", before);
    drop(owner);
    let by = Instant::now() + STOP_STAGE_BOUND;
    while !held_records(&state).is_empty() {
        assert!(
            Instant::now() < by,
            "record kept: {:?}",
            held_records(&state)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!gate.join(format!("{again}.passed")).exists());
    let mut asker = hub.client().await;
    let stopped = rpc(&mut asker, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    assert_eq!(held_records(&state), Vec::<serde_json::Value>::new());
    let _ = std::fs::remove_dir_all(dir);
}

// Uncertain flash end leaves failed record, next hub reports it once
// Proof hub.flash.record-follows-flash-end
#[tokio::test(flavor = "multi_thread")]
async fn a_flash_that_ends_uncertain_leaves_a_failed_record_the_next_hub_reports() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "a_flash_that_ends_uncertain_leaves_a_failed_record_the_next_hub_reports";
    let dir = command_log("record-failed");
    let log = dir.join("commands.log");
    let state = dir.join("state");
    let args = ["crash-on-flash", "--command-log", log.to_str().unwrap()];
    let mut hub = StopHub::start_operated(test, &dir, &args, None, &state);
    let mut owner = hub.client().await;
    let session = flash_session(&mut owner).await;
    let lost = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    let error = lost.error.clone().unwrap_or_else(|| panic!("{lost:?}"));
    assert_eq!(error.code, -32025, "{lost:?}");
    assert_eq!(error.data.unwrap()["target_state_uncertain"], true);
    let status = rpc(
        &mut owner,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await;
    let mark = uncertain_since(&status);
    assert!(mark.is_u64(), "{status:?}");
    let records = held_records(&state);
    let [record] = records.as_slice() else {
        panic!("{records:?}")
    };
    assert_eq!(record["selector"], "scripted-probe", "{record}");
    assert!(
        record["target"]
            .as_str()
            .unwrap()
            .eq_ignore_ascii_case("stm32f030c8"),
        "{record}"
    );
    assert_eq!(record["kind"], "failed", "{record}");
    assert_eq!(record["at_ms"], mark, "{record}");
    assert!(record.get("reason").is_none(), "{record}");
    let stopped = rpc(&mut owner, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    assert_eq!(held_records(&state), records);
    next_hub_reports_the_record(test, &dir, &state, "stm32f030c8", &mark, FAILED_LINE, &[]).await;
    let _ = std::fs::remove_dir_all(dir);
}

// Old-format stop record survives unverified program, verified removes
// Proofs older-record-kept-per-target, record-file-reads-old-format
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_record_stays_through_an_unverified_program_and_goes_with_a_verified_one() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "a_stop_record_stays_through_an_unverified_program_and_goes_with_a_verified_one";
    let dir = command_log("record-unverified");
    let log = dir.join("commands.log");
    let state = dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    // Older save_records form: pretty, struct field order, no kind
    let old = r#"{
  "records": [
    {
      "selector": "scripted-probe",
      "target": "STM32F072RB",
      "at_ms": 1111,
      "reason": {
        "forced": true,
        "caller": {
          "kind": "connection",
          "connection_id": 3
        },
        "authority": "operator"
      }
    }
  ]
}
"#;
    std::fs::write(state.join(opi_protocol::FLASH_UNCERTAIN_FILE), old).unwrap();
    let kept: serde_json::Value =
        serde_json::from_str::<serde_json::Value>(old).unwrap()["records"][0].clone();
    let args = ["success", "--command-log", log.to_str().unwrap()];
    let mut hub = StopHub::start_operated(test, &dir, &args, None, &state);
    let mut owner = hub.client().await;
    let attached = attach(&mut owner, serde_json::json!({"target": "stm32f072rb"})).await;
    let status = attached
        .result
        .clone()
        .unwrap_or_else(|| panic!("{attached:?}"))["status"]
        .clone();
    assert_eq!(status["flash_uncertain_since_ms"], 1111, "{status}");
    let session = status["session_id"].clone();
    let logged = session_lines(&hub, STOP_LINE);
    assert_eq!(logged.len(), 1, "{}", hub.hub_log());
    assert!(
        logged[0].contains(&format!("session {}: ", session_text(&session)))
            && logged[0].ends_with(" authority=operator)"),
        "{logged:?}"
    );
    let program = serde_json::json!({"format": "raw", "image": "AA==",
        "base_address": 0x0800_0000_u32, "verify": false});
    let flashed = rpc(
        &mut owner,
        "flash.program",
        session_params("flash.program", &session, &program),
    )
    .await;
    let result = flashed
        .result
        .unwrap_or_else(|| panic!("{:?}", flashed.error));
    assert_eq!(result["outcome"], "programmed", "{result}");
    assert_eq!(stop_records(&state), std::slice::from_ref(&kept));
    let status = rpc(
        &mut owner,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert_eq!(uncertain_since(&status), 1111);
    let stopped = rpc(&mut owner, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    assert_eq!(stop_records(&state), [kept]);
    next_hub_reports_the_record(
        test,
        &dir,
        &state,
        "stm32f072rb",
        &serde_json::json!(1111),
        STOP_LINE,
        &[],
    )
    .await;
    let _ = std::fs::remove_dir_all(dir);
}

// Unwritable record path: flash runs to normal reply, hub log flags it
// Proof hub.flash.unwritten-record-logged
#[tokio::test(flavor = "multi_thread")]
async fn a_flash_whose_record_cannot_be_written_still_runs_and_is_logged() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "a_flash_whose_record_cannot_be_written_still_runs_and_is_logged";
    let dir = command_log("record-unwritable");
    let log = dir.join("commands.log");
    let state = dir.join("state");
    std::fs::create_dir_all(state.join(opi_protocol::FLASH_UNCERTAIN_FILE)).unwrap();
    let args = ["success", "--command-log", log.to_str().unwrap()];
    let mut hub = StopHub::start_operated(test, &dir, &args, None, &state);
    let mut owner = hub.client().await;
    let attached = attach(&mut owner, serde_json::json!({"target": "stm32f072rb"})).await;
    let session = attached
        .result
        .clone()
        .unwrap_or_else(|| panic!("{attached:?}"))["status"]["session_id"]
        .clone();
    let flashed = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    let result = flashed
        .result
        .unwrap_or_else(|| panic!("{:?}", flashed.error));
    assert_eq!(result["outcome"], "verified", "{result}");
    let unwritten = session_lines(&hub, "flash-uncertain record not written durably (");
    assert_eq!(unwritten.len(), 1, "{}", hub.hub_log());
    assert!(
        unwritten[0].contains(&format!(
            "session {}: flash-uncertain record not written durably (",
            session_text(&session)
        )) && unwritten[0].ends_with("); this flash may be unrecorded"),
        "{unwritten:?}"
    );
    let stopped = rpc(&mut owner, "hub.stop", serde_json::Value::Null).await;
    assert!(stopped.result.is_some(), "{stopped:?}");
    assert_eq!(hub.exited(Instant::now() + hub_stop_bound()).await, Some(0));
    assert!(state.join(opi_protocol::FLASH_UNCERTAIN_FILE).is_dir());
}

// STM32F0 correction whose NVM region lies over its RAM (regions_overlap)
fn overlapping_correction() -> String {
    include_str!("../../opi-target-catalog/tests/fixtures/catalog/corrected-family.yaml").replacen(
        "        cores: [main]\n",
        "        cores: [main]\n      - !Nvm\n        range:\n          start: 0x20000000\n          end: 0x20001000\n        cores: [main]\n",
        1,
    )
}

// User file refusal: -32019, gate message, the checks, the first, detail
// naming the target, what failed, the file and both ways on
fn assert_user_file_refused(error: &RpcError, checks: &[&str], file: &Path) {
    assert_eq!(error.code, -32019, "{error:?}");
    assert_eq!(error.message, GATE_REFUSED_MESSAGE, "{error:?}");
    let data = error.data.as_ref().expect("refusal data");
    let members: Vec<&str> = data
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        members,
        [
            "action",
            "check",
            "checks",
            "code",
            "detail",
            "origin",
            "target_state_uncertain"
        ],
        "{data}"
    );
    assert_eq!(data["code"], "user_file_check_failed", "{data}");
    assert_eq!(data["checks"], serde_json::json!(checks), "{data}");
    assert_eq!(data["check"], checks[0], "{data}");
    assert_eq!(data["target_state_uncertain"], false, "{data}");
    let detail = data["detail"].as_str().unwrap();
    for part in [
        format!("target STM32F072RB in {}: ", file.display()),
        "Fix the target file and restart opi-hub".to_owned(),
        "accept these checks for this one erase or program".to_owned(),
        "the readback is the only check of what was written".to_owned(),
    ] {
        assert!(detail.contains(&part), "{part}: {detail}");
    }
}

// Failing user file: erase and program refused -32019 before worker
// Accepted (erase with token) each runs, one hub log line per request
#[tokio::test(flavor = "multi_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "one opi-hub run: refusals, then accepted requests and their log lines"
)]
async fn a_failing_user_file_refuses_erase_and_program_until_accepted_and_logs_each() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("user-file-gate");
    let log = dir.join("commands.log");
    let user_targets = dir.join("user-targets");
    std::fs::create_dir_all(&user_targets).unwrap();
    let file = user_targets.join("stm32f0-correction.yaml");
    std::fs::write(&file, overlapping_correction()).unwrap();
    let args = ["success", "--command-log", log.to_str().unwrap()];
    let hub = StopHub::start_env(
        "a_failing_user_file_refuses_erase_and_program_until_accepted_and_logs_each",
        &dir,
        &args,
        None,
        vec![(STOP_CHILD_USER_TARGETS, user_targets.as_os_str().to_owned())],
    );
    let mut owner = hub.client().await;
    let attached = attach(&mut owner, serde_json::json!({"target": "STM32F072RB"})).await;
    let status = attached.result.expect("attached")["status"].clone();
    let session = status["session_id"].clone();
    let target = status["target"]["probe_rs_target"].clone();
    assert_eq!(target, "STM32F072RB", "{status}");
    // A named user-file target is never verified
    let token =
        serde_json::json!({"target": target, "region": "main", "identity_unverified": true});
    let accept = serde_json::json!({"target": target, "checks": ["regions_overlap"]});
    let erase = |extra: serde_json::Value| {
        let mut params =
            serde_json::json!({"session_id": session, "client_id": "cli", "region": "main"});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    let program = |extra: serde_json::Value| {
        let mut params = serde_json::json!({"session_id": session, "client_id": "cli", "format": "raw",
                                            "image": "AA==", "base_address": 0x0800_0000_u32});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    let refused = [
        (
            "flash.erase",
            erase(serde_json::json!({"erase_token": token})),
        ),
        ("flash.erase", erase(serde_json::json!({}))),
        (
            "flash.erase",
            erase(serde_json::json!({"erase_token": token,
                                     "accept_failed_checks": {"target": target, "checks": ["sectors_do_not_tile"]}})),
        ),
        ("flash.program", program(serde_json::json!({}))),
        (
            "flash.program",
            program(
                serde_json::json!({"accept_failed_checks": {"target": "STM32F030C8", "checks": ["regions_overlap"]}}),
            ),
        ),
    ];
    for (method, params) in refused {
        let error = rpc(&mut owner, method, params.clone())
            .await
            .error
            .unwrap_or_else(|| panic!("{method} {params} was not refused"));
        assert_user_file_refused(&error, &["regions_overlap"], &file);
    }
    // A verify is refused too, its way on names the verify
    let error = rpc(&mut owner, "flash.verify", program(serde_json::json!({})))
        .await
        .error
        .expect("the verify was not refused");
    assert_eq!(error.code, -32019, "{error:?}");
    let data = error.data.expect("refusal data");
    assert_eq!(data["code"], "user_file_check_failed", "{data}");
    let detail = data["detail"].as_str().unwrap();
    assert!(detail.contains("for this one verify"), "{detail}");
    assert!(!detail.contains("erase or program"), "{detail}");
    assert_eq!(logged_commands(&log, "flash_verify"), 0);
    assert_eq!(logged_commands(&log, "flash_erase"), 0);
    assert_eq!(logged_commands(&log, "flash_program"), 0);
    let accepted_lines = || {
        hub.hub_log()
            .lines()
            .filter(|line| line.contains("user file check accepted: "))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert!(accepted_lines().is_empty(), "{}", hub.hub_log());
    // Accepted erase still needs its token
    let error = rpc(
        &mut owner,
        "flash.erase",
        erase(serde_json::json!({"accept_failed_checks": accept})),
    )
    .await
    .error
    .expect("refused without token");
    assert_gate_refused(&error, "erase_token_mismatch");
    let erased = rpc(
        &mut owner,
        "flash.erase",
        erase(serde_json::json!({"erase_token": token, "accept_failed_checks": accept})),
    )
    .await;
    assert!(erased.result.is_some(), "{erased:?}");
    for _ in 0..2 {
        let programmed = rpc(
            &mut owner,
            "flash.program",
            program(serde_json::json!({"accept_failed_checks": accept})),
        )
        .await;
        assert!(programmed.result.is_some(), "{programmed:?}");
    }
    assert_eq!(logged_commands(&log, "flash_erase"), 1);
    assert_eq!(logged_commands(&log, "flash_program"), 2);
    let lines = accepted_lines();
    let methods: Vec<&str> = lines
        .iter()
        .map(|line| line.rsplit(" method ").next().unwrap())
        .collect();
    assert_eq!(
        methods,
        ["flash.erase", "flash.program", "flash.program"],
        "{lines:?}"
    );
    let session = session.as_str().unwrap();
    for line in &lines {
        assert!(
            line.contains(&format!(
                "user file check accepted: session {session} client "
            )),
            "{line}"
        );
        assert!(
            line.contains(" target STM32F072RB checks regions_overlap file "),
            "{line}"
        );
        assert!(
            line.contains("stm32f0-correction.yaml method flash."),
            "{line}"
        );
    }
    drop(hub);
    let _ = std::fs::remove_dir_all(dir);
}

// Correction holding only family algorithm stm32f0xx_256_2k, first
// sector not at 0, so each variant naming it fails sectors_do_not_tile
const ALGORITHM_CORRECTION: &str = "name: STM32F0 Series
variants: []
flash_algorithms:
  - name: stm32f0xx_256_2k
    description: check
    default: true
    instructions: AAAAAAAAAAA=
    pc_init: 0x1
    pc_uninit: 0x3
    pc_program_page: 0x5
    pc_erase_sector: 0x7
    data_section_offset: 0x20
    flash_properties:
      address_range: {start: 0x8000000, end: 0x8040000}
      page_size: 0x400
      erased_byte_value: 0xff
      program_page_timeout: 100
      erase_sector_timeout: 3000
      sectors:
        - {size: 0x800, address: 0x400}
    cores: []
";

// Corrected STM32F072RB algorithm: program refused -32019 before worker
// Runs once accepted, one hub log line
#[tokio::test(flavor = "multi_thread")]
async fn a_corrected_algorithm_refuses_program_of_a_variant_naming_it_until_accepted() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("user-file-algorithm-gate");
    let log = dir.join("commands.log");
    let user_targets = dir.join("user-targets");
    std::fs::create_dir_all(&user_targets).unwrap();
    let file = user_targets.join("stm32f0-algorithm.yaml");
    std::fs::write(&file, ALGORITHM_CORRECTION).unwrap();
    let args = ["success", "--command-log", log.to_str().unwrap()];
    let hub = StopHub::start_env(
        "a_corrected_algorithm_refuses_program_of_a_variant_naming_it_until_accepted",
        &dir,
        &args,
        None,
        vec![(STOP_CHILD_USER_TARGETS, user_targets.as_os_str().to_owned())],
    );
    let mut owner = hub.client().await;
    let attached = attach(&mut owner, serde_json::json!({"target": "STM32F072RB"})).await;
    let status = attached.result.expect("attached")["status"].clone();
    let session = status["session_id"].clone();
    let program = |extra: serde_json::Value| {
        let mut params = serde_json::json!({"session_id": session, "client_id": "cli", "format": "raw",
                                            "image": "AA==", "base_address": 0x0800_0000_u32});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    let error = rpc(&mut owner, "flash.program", program(serde_json::json!({})))
        .await
        .error
        .expect("program refused");
    assert_user_file_refused(&error, &["sectors_do_not_tile"], &file);
    assert_eq!(logged_commands(&log, "flash_program"), 0);
    let accept = serde_json::json!({"target": "STM32F072RB", "checks": ["sectors_do_not_tile"]});
    let programmed = rpc(
        &mut owner,
        "flash.program",
        program(serde_json::json!({"accept_failed_checks": accept})),
    )
    .await;
    assert!(programmed.result.is_some(), "{programmed:?}");
    assert_eq!(logged_commands(&log, "flash_program"), 1);
    let lines: Vec<String> = hub
        .hub_log()
        .lines()
        .filter(|line| line.contains("user file check accepted: "))
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains(" target STM32F072RB checks sectors_do_not_tile file "),
        "{lines:?}"
    );
    assert!(
        lines[0].ends_with("stm32f0-algorithm.yaml method flash.program"),
        "{lines:?}"
    );
    drop(hub);
    let _ = std::fs::remove_dir_all(dir);
}

// Detected user target, one flash-capable user family

const USER_FLASH: &str =
    include_str!("../../opi-target-catalog/tests/fixtures/catalog/user-flash-capable.yaml");

// User folder holding one flash-capable family of target OPI-COPY-A
fn user_copy_targets(dir: &Path) -> PathBuf {
    let user_targets = dir.join("user-targets");
    std::fs::create_dir_all(&user_targets).unwrap();
    let copy = USER_FLASH
        .replacen(
            "name: OPI User Flash Family\n",
            "name: OPI-COPY-A Family\n",
            1,
        )
        .replacen("  - name: OPI-USER-FLASH\n", "  - name: OPI-COPY-A\n", 1);
    std::fs::write(user_targets.join("a.yaml"), copy).unwrap();
    user_targets
}

// Detection the scripted worker reports at its next attach (None: no file)
fn script_detection(file: &Path, line: Option<&str>) {
    match line {
        Some(line) => std::fs::write(file, format!("{line}\n")).unwrap(),
        None => {
            let _ = std::fs::remove_file(file);
        }
    }
}

// Hub log lines of unverified user-target attaches
fn user_target_lines(log: &str) -> Vec<String> {
    log.lines()
        .filter(|line| line.contains(" (user target file): "))
        .map(str::to_owned)
        .collect()
}

// Attached status of one session.attach (panics on a refusal)
async fn attached_status(
    socket: &mut Socket,
    target: &str,
    under_reset: bool,
) -> serde_json::Value {
    attached_status_unnamed(
        socket,
        serde_json::json!({"target": target, "under_reset": under_reset}),
    )
    .await
}

async fn detach_session(socket: &mut Socket, status: &serde_json::Value) {
    let detached = rpc(
        socket,
        "session.detach",
        serde_json::json!({"session_id": status["session_id"]}),
    )
    .await;
    assert!(detached.result.is_some(), "{detached:?}");
}

fn identity_of(status: &serde_json::Value) -> (serde_json::Value, serde_json::Value) {
    let target = &status["target"];
    (
        target["identity_confidence"].clone(),
        target
            .get("identity_warning")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
}

// Program and erase params of a session, with extra members
fn flash_params(
    session: &serde_json::Value,
    erase: bool,
    extra: serde_json::Value,
) -> serde_json::Value {
    let mut params = if erase {
        serde_json::json!({"session_id": session, "client_id": "cli", "region": "main"})
    } else {
        serde_json::json!({"session_id": session, "client_id": "cli", "format": "raw",
                           "image": "AA==", "base_address": 0x0800_0000_u32})
    };
    let serde_json::Value::Object(extra) = extra else {
        panic!("extra params are not an object: {extra}");
    };
    params.as_object_mut().unwrap().extend(extra);
    params
}

// Command log lines since before, once shutdowns lines are logged
// A refused attach or a detect shuts its worker down
async fn lines_after(log: &Path, before: usize, shutdowns: usize) -> Vec<String> {
    logged_at_least(log, "shutdown", shutdowns).await;
    logged(log)[before..].to_vec()
}

// -32015 not_detected, detail is text plus the name-a-target hint
fn assert_not_detected(response: RpcResponse, text: &str) {
    let error = response
        .error
        .unwrap_or_else(|| panic!("{:?}", response.result));
    assert_eq!(error.code, -32015, "{error:?}");
    let data = error.data.unwrap();
    assert_eq!(data["code"], "not_detected", "{data}");
    assert_eq!(data["detail"], format!("{text}; name a target"), "{data}");
}

// Failed open answers driver with worker text, no name asked
fn assert_open_failed(response: RpcResponse, code: i32) {
    let error = response
        .error
        .unwrap_or_else(|| panic!("{:?}", response.result));
    assert_eq!(error.code, code, "{error:?}");
    let data = error.data.unwrap();
    assert_eq!(data["code"], "driver", "{data}");
    assert_eq!(data["detail"], "scripted probe_open_failed", "{data}");
    assert!(
        error.message.ends_with("scripted probe_open_failed"),
        "{}",
        error.message
    );
    assert!(
        !error.message.contains("name a target"),
        "{}",
        error.message
    );
    assert!(
        !data["detail"]
            .as_str()
            .unwrap_or("")
            .contains("name a target"),
        "{data}"
    );
}

// Unnamed attach and resolve take each scripted detection answer
// Refusal leaves no session, worker shut down after one attach or detect
#[tokio::test(flavor = "multi_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "one ordered scenario: the worker shutdown count runs across the cases"
)]
async fn an_unnamed_attach_on_the_scripted_worker_answers_the_detection_over_the_worker() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("unnamed-detection");
    let log = dir.join("commands.log");
    let detection = dir.join("detection.txt");
    let user_targets = user_copy_targets(&dir);
    let args = [
        "success",
        "--command-log",
        log.to_str().unwrap(),
        "--detection-file",
        detection.to_str().unwrap(),
    ];
    let hub = StopHub::start_env(
        "an_unnamed_attach_on_the_scripted_worker_answers_the_detection_over_the_worker",
        &dir,
        &args,
        None,
        vec![(STOP_CHILD_USER_TARGETS, user_targets.as_os_str().to_owned())],
    );
    let mut client = hub.client().await;
    let refused_attach = ["hello", "attach", "attach - auto true", "shutdown"];
    let mut shutdowns = 0;

    // No detection file: STM32F072RB on SWD, resolved
    script_detection(&detection, None);
    let before = logged(&log).len();
    let status = attached_status_unnamed(&mut client, serde_json::json!({})).await;
    assert_eq!(status["target"], detected_target("swd"));
    assert_eq!(
        logged(&log)[before..],
        ["hello", "attach", "attach - auto true", "status"]
    );
    detach_session(&mut client, &status).await;
    shutdowns += 1;

    // Refusals, each with no session and its worker shut down
    each_detection_refusal(
        &mut client,
        &log,
        &detection,
        &mut shutdowns,
        false,
        &refused_attach,
    )
    .await;

    // An asked clock rides on the one unnamed attach
    script_detection(&detection, Some("detected STM32F072RB"));
    let before = logged(&log).len();
    let status = attached_status_unnamed(&mut client, serde_json::json!({"speed_khz": 1000})).await;
    assert_eq!(status["target"], detected_target("swd"));
    assert_eq!(
        logged(&log)[before..],
        ["hello", "attach", "attach - auto true speed 1000", "status"]
    );
    detach_session(&mut client, &status).await;
    shutdowns += 1;

    // target.resolve: the same answers through its detect
    script_detection(&detection, None);
    let before = logged(&log).len();
    let resolved = resolve_scripted(&mut client).await;
    let identity: TargetIdentity = serde_json::from_value(resolved.result.unwrap()).unwrap();
    assert_eq!(
        serde_json::to_value(&identity).unwrap(),
        detected_target("swd")
    );
    shutdowns += 1;
    assert_eq!(
        lines_after(&log, before, shutdowns).await,
        ["hello", "detect", "shutdown"]
    );
    each_detection_refusal(
        &mut client,
        &log,
        &detection,
        &mut shutdowns,
        true,
        &["hello", "detect", "shutdown"],
    )
    .await;

    // Detected user target: unverified, one user-target hub log line
    script_detection(&detection, Some("detected OPI-COPY-A"));
    let status = attached_status_unnamed(&mut client, serde_json::json!({})).await;
    assert_eq!(status["target"]["probe_rs_target"], "OPI-COPY-A");
    assert_eq!(status["target"]["provenance"], "user");
    assert_eq!(
        identity_of(&status),
        ("resolved".into(), "identity_unverified".into())
    );
    hub.logged("attached as detected; identity not verified")
        .await;
    let lines = user_target_lines(&hub.hub_log());
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].ends_with(
            " target OPI-COPY-A (user target file): attached as detected; identity not verified"
        ),
        "{lines:?}"
    );
    detach_session(&mut client, &status).await;
    drop(hub);
    let _ = std::fs::remove_dir_all(dir);
}

// Refused detection lines with not_detected detail, None if no open
const DETECTION_REFUSALS: [(&str, Option<&str>); 3] = [
    ("not_detected no chip answered", Some("no chip answered")),
    (
        "detected OPI-UNLISTED",
        Some("probe-rs detected OPI-UNLISTED, which target.list does not hold"),
    ),
    ("open_fails", None),
];

// Each detection refusal through unnamed attach or target.resolve
// Checks reply, worker log lines, then no session left
async fn each_detection_refusal(
    client: &mut Socket,
    log: &Path,
    detection: &Path,
    shutdowns: &mut usize,
    resolve: bool,
    expected: &[&str],
) {
    for (line, text) in DETECTION_REFUSALS {
        script_detection(detection, Some(line));
        let before = logged(log).len();
        let refused = if resolve {
            resolve_scripted(client).await
        } else {
            attach(client, serde_json::json!({})).await
        };
        match text {
            Some(text) => assert_not_detected(refused, text),
            None => assert_open_failed(refused, if resolve { -32015 } else { -32010 }),
        }
        *shutdowns += 1;
        assert_eq!(
            lines_after(log, before, *shutdowns).await,
            expected,
            "{line}"
        );
        let listed = rpc(client, "session.list", serde_json::Value::Null).await;
        assert_eq!(
            listed.result.unwrap()["sessions"],
            serde_json::json!([]),
            "{line}"
        );
    }
}

// target.resolve of the scripted probe
async fn resolve_scripted(socket: &mut Socket) -> RpcResponse {
    rpc(
        socket,
        "target.resolve",
        serde_json::json!({"probe": "scripted-probe"}),
    )
    .await
}

// Attached status of one unnamed session.attach (panics on a refusal)
async fn attached_status_unnamed(
    socket: &mut Socket,
    extra: serde_json::Value,
) -> serde_json::Value {
    let attached = attach(socket, extra.clone()).await;
    attached
        .result
        .unwrap_or_else(|| panic!("{extra}: {:?}", attached.error))["status"]
        .clone()
}

// Detection past attach deadline gives usual attach timeout, no session
// Scripted only, not run on the bench
#[tokio::test(flavor = "multi_thread")]
async fn a_detection_past_the_attach_deadline_times_the_attach_out_and_leaves_no_session() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("identity-detection-late");
    let log = dir.join("commands.log");
    let detection = dir.join("detection.txt");
    let user_targets = user_copy_targets(&dir);
    let past_deadline = STALL_CHILD.deadlines.attach * 3;
    script_detection(
        &detection,
        Some(&format!("delay {}", past_deadline.as_millis())),
    );
    let args = [
        "success",
        "--command-log",
        log.to_str().unwrap(),
        "--detection-file",
        detection.to_str().unwrap(),
    ];
    let hub = StopHub::start_env(
        "a_detection_past_the_attach_deadline_times_the_attach_out_and_leaves_no_session",
        &dir,
        &args,
        Some(&STALL_CHILD),
        vec![(STOP_CHILD_USER_TARGETS, user_targets.as_os_str().to_owned())],
    );
    let mut owner = hub.client().await;
    let failed = attach(&mut owner, serde_json::json!({"under_reset": false})).await;
    // Usual session worker attach timeout, worker_failure in rpc/reply.rs
    assert_failed(
        failed,
        -32023,
        serde_json::json!({"code": "deadline_exceeded", "action": "check_target", "target_state_uncertain": true}),
    );
    assert_eq!(attached_targets(&log), ["attach - auto false"]);
    let sessions = rpc(&mut owner, "session.list", serde_json::Value::Null).await;
    assert_eq!(sessions.result.unwrap()["sessions"], serde_json::json!([]));
    assert!(user_target_lines(&hub.hub_log()).is_empty());
    drop(hub);
    let _ = std::fs::remove_dir_all(dir);
}

// Replacement worker repeats unnamed attach with detected name and
// sent transport, reply checked against session, no detect
#[tokio::test(flavor = "multi_thread")]
async fn a_detected_session_repeats_its_attach_with_the_detected_name() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("detected-recovery");
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("commands.log");
    let detection = dir.join("detection.txt");
    script_detection(&detection, Some("detected STM32F072RB"));
    let args = [
        "crash-on-first-flash",
        "--command-log",
        log.to_str().unwrap(),
        "--detection-file",
        detection.to_str().unwrap(),
    ];
    let hub = StopHub::start_env(
        "a_detected_session_repeats_its_attach_with_the_detected_name",
        &dir,
        &args,
        None,
        Vec::new(),
    );
    let mut owner = hub.client().await;
    let status =
        attached_status_unnamed(&mut owner, serde_json::json!({"under_reset": false})).await;
    assert_eq!(status["target"], detected_target("swd"));
    let session = status["session_id"].clone();
    // The repeated attach must not read the detection again
    script_detection(&detection, Some("not_detected detection read again"));
    let lost = rpc(
        &mut owner,
        "flash.program",
        flash_params(&session, false, serde_json::json!({})),
    )
    .await;
    let error = lost.error.expect("the first flash was not lost");
    assert_eq!(error.code, -32025, "{error:?}");
    logged_at_least(&log, "attach", 2).await;
    assert_eq!(
        attached_targets(&log),
        ["attach - auto false", "attach STM32F072RB auto false"]
    );
    assert_eq!(logged_commands(&log, "detect"), 0, "{:?}", logged(&log));
    let acquired = rpc(
        &mut owner,
        "session.acquire_control",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert!(acquired.result.is_some(), "{acquired:?}");
    let programmed = rpc(
        &mut owner,
        "flash.program",
        flash_params(&session, false, serde_json::json!({})),
    )
    .await;
    assert!(programmed.result.is_some(), "{programmed:?}");
    let status = rpc(
        &mut owner,
        "session.status",
        serde_json::json!({"session_id": session}),
    )
    .await;
    assert_eq!(status.result.unwrap()["target"], detected_target("swd"));
    drop(hub);
    let _ = std::fs::remove_dir_all(dir);
}

// Clock the scripted worker reports in the status and read-deadline cases
const STATUS_CLOCK_KHZ: u32 = 400;
// Clock whose memory class 65551 x 29 / 91 = 20.9 s passes frozen 16 s
const SLOW_CLOCK_KHZ: u32 = 91;
// Clock whose stop chunk wait 1024 x 29 / 1 = 29.7 s passes 2 s floor
const STOP_CLOCK_KHZ: u32 = 1;

// Budget of method in a wire budgets table
fn budget_ms(budgets: &serde_json::Value, method: &str) -> u64 {
    budgets["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["method"] == method)
        .unwrap_or_else(|| panic!("no {method} entry"))["budget_ms"]
        .as_u64()
        .unwrap()
}

// Frozen budgets at a clock, no scan bytes, so memory class only
fn budgets_at(speed_khz: Option<u32>) -> serde_json::Value {
    let clock = opi_protocol::TransferClock {
        speed_khz,
        scan_bytes: 0,
    };
    serde_json::to_value(opi_protocol::HubBounds::FROZEN.at_clock(clock).budgets()).unwrap()
}

// Attach on worker reporting its clock shows it and budgets in status
#[tokio::test]
async fn a_scripted_attach_with_a_reported_clock_shows_it_in_the_status() {
    let log = command_log("reported-clock");
    let reported = STATUS_CLOCK_KHZ.to_string();
    let task = progress_server(
        "success",
        &["--report-speed-khz", &reported],
        &log,
        CommandDeadlines::FROZEN,
    )
    .await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert_eq!(status["speed_khz"], STATUS_CLOCK_KHZ, "{status}");
    let budgets = status["call_budgets"].clone();
    assert!(
        serde_json::from_value::<opi_protocol::MethodBudgets>(budgets).is_ok(),
        "{status}"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Slow-read server at slow clock, reads held until release file exists
async fn held_read_server(
    label: &str,
    deadlines: CommandDeadlines,
) -> (HubServerTask, PathBuf, PathBuf) {
    let log = command_log(label);
    let release = log.with_extension("release");
    let reported = SLOW_CLOCK_KHZ.to_string();
    let hold = release.to_str().unwrap();
    let extra = ["--hold-read", hold, "--report-speed-khz", &reported];
    let task = progress_server("slow-read", &extra, &log, deadlines).await;
    (task, log, release)
}

// Read whose hold ends after the given time, with how long it took
async fn read_released_after(
    owner: &mut Socket,
    session: &serde_json::Value,
    release: &Path,
    after: Duration,
) -> (RpcResponse, Duration) {
    let releaser = {
        let release = release.to_path_buf();
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            std::fs::write(&release, b"go").unwrap();
        })
    };
    let started = Instant::now();
    let answered = read_memory(owner, session).await;
    let took = started.elapsed();
    releaser.await.unwrap();
    (answered, took)
}

// Read held past base memory class answered inside scaled deadline
// Status budgets cover it, no clock gives no status budgets
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_at_a_reported_clock_gets_a_read_answered_inside_its_scaled_deadline() {
    const BASE_MEMORY: Duration = Duration::from_secs(1);
    const RELEASE_AFTER: Duration = Duration::from_millis(1500);
    let deadlines = CommandDeadlines {
        memory: BASE_MEMORY,
        ..CommandDeadlines::FROZEN
    };
    let scaled = deadlines.at_clock(Some(SLOW_CLOCK_KHZ)).memory;
    assert!(
        RELEASE_AFTER > BASE_MEMORY && RELEASE_AFTER < scaled,
        "{scaled:?}"
    );
    let (task, log, release) = held_read_server("clock-read", deadlines).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    let session = status["session_id"].clone();
    let budgets = &status["call_budgets"];
    let negotiate = budgets_at(None);
    let expected = budgets_at(Some(SLOW_CLOCK_KHZ));
    let read = "debug.read_memory";
    assert_eq!(
        budget_ms(budgets, read),
        budget_ms(&expected, read),
        "{status}"
    );
    assert!(
        budget_ms(budgets, read) > budget_ms(&negotiate, read),
        "{status}"
    );
    let worst = CommandDeadlines::FROZEN
        .at_clock(Some(SLOW_CLOCK_KHZ))
        .memory;
    assert!(
        u128::from(budget_ms(budgets, read)) > worst.as_millis(),
        "{status}"
    );
    let subscribe = "rtt.subscribe";
    assert!(
        budget_ms(budgets, subscribe) >= budget_ms(&negotiate, subscribe),
        "{status}"
    );
    let (answered, took) = read_released_after(&mut owner, &session, &release, RELEASE_AFTER).await;
    assert!(answered.result.is_some(), "{answered:?}");
    assert!(took > BASE_MEMORY, "{took:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_file(release);
    // No clock reported: no budgets, client keeps the negotiated ones
    let task = progress_server("success", &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let status = attached.result.unwrap()["status"].clone();
    assert!(status.get("call_budgets").is_none(), "{status}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// At 91 kHz a read is answered past frozen 16 s, one held to 22 s, past
// scaled 20.9 s deadline, is lost as deadline error, session rebuilt
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_at_91_khz_is_answered_past_16_s_and_lost_past_its_scaled_deadline() {
    const FIRST_RELEASE: Duration = Duration::from_secs(18);
    const SECOND_NOT_BEFORE: Duration = Duration::from_secs(22);
    let frozen = CommandDeadlines::FROZEN;
    let scaled = frozen.at_clock(Some(SLOW_CLOCK_KHZ)).memory;
    assert!(
        FIRST_RELEASE > frozen.memory && FIRST_RELEASE < scaled,
        "{scaled:?}"
    );
    assert!(SECOND_NOT_BEFORE > scaled, "{scaled:?}");
    let (task, log, release) = held_read_server("clock-78", frozen).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let (answered, took) = read_released_after(&mut owner, &session, &release, FIRST_RELEASE).await;
    assert!(answered.result.is_some(), "{answered:?}");
    assert!(took > frozen.memory, "{took:?}");
    std::fs::remove_file(&release).unwrap();
    let (lost, took) = read_released_after(&mut owner, &session, &release, SECOND_NOT_BEFORE).await;
    assert!(took >= scaled, "{took:?}");
    let error = lost.error.expect("a read past its scaled deadline");
    assert_eq!(error.code, -32023, "{error:?}");
    assert_eq!(error.data.unwrap()["code"], "deadline_exceeded");
    assert_eq!(attach_lines(&log).len(), 2, "{:?}", logged(&log));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(release);
}

fn base64_text(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

// Bytes with ELF magic (scripted worker loads them) as base64
fn elf_text(len: usize) -> String {
    let mut elf = b"\x7fELF".to_vec();
    elf.resize(len, 0x3c);
    base64_text(&elf)
}

fn load_params(session: &serde_json::Value, elf: &str) -> serde_json::Value {
    session_params(
        "debug.load_debug_info",
        session,
        &serde_json::json!({"elf": elf}),
    )
}

// Load answering a result, its elf_bytes
async fn loaded(owner: &mut Socket, session: &serde_json::Value, elf: &str) -> u64 {
    let answer = rpc(owner, "debug.load_debug_info", load_params(session, elf)).await;
    let result = answer
        .result
        .unwrap_or_else(|| panic!("the load failed: {:?}", answer.error));
    result["elf_bytes"].as_u64().unwrap()
}

// Each load or reload leaves one file, refused ones keep it, bad
// base64 stages nothing, and detach empties image folder
#[tokio::test]
async fn a_debug_info_load_keeps_one_file_until_reload_or_detach() {
    let log = command_log("debug-info-file-life");
    let state_dir = scratch("debug-info-file-life");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;

    let refused = rpc(
        &mut owner,
        "debug.load_debug_info",
        load_params(&session, "AA!A"),
    )
    .await;
    assert_eq!(refused_code(&refused), -32012, "{refused:?}");
    assert_eq!(
        refusal_code(&refused),
        "invalid_image_encoding",
        "{refused:?}"
    );
    assert_eq!(image_files(&state_dir), Vec::<PathBuf>::new());

    assert_eq!(loaded(&mut owner, &session, &elf_text(1004)).await, 1004);
    let first = image_files(&state_dir);
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(std::fs::metadata(&first[0]).unwrap().len(), 1004);

    assert_eq!(loaded(&mut owner, &session, &elf_text(2004)).await, 2004);
    let second = image_files(&state_dir);
    assert_eq!(second.len(), 1, "{second:?}");
    assert_ne!(second, first);
    assert_eq!(std::fs::metadata(&second[0]).unwrap().len(), 2004);

    let junk = base64_text(b"not an ELF");
    let refused = rpc(
        &mut owner,
        "debug.load_debug_info",
        load_params(&session, &junk),
    )
    .await;
    assert_eq!(refused_code(&refused), -32012, "{refused:?}");
    assert_eq!(refusal_code(&refused), "invalid_debug_info", "{refused:?}");
    assert_eq!(image_files(&state_dir), second);
    let refused = rpc(
        &mut owner,
        "debug.load_debug_info",
        load_params(&session, "AA!A"),
    )
    .await;
    assert_eq!(
        refusal_code(&refused),
        "invalid_image_encoding",
        "{refused:?}"
    );
    assert_eq!(image_files(&state_dir), second);

    let read = rpc(
        &mut owner,
        "debug.read_memory",
        session_params(
            "debug.read_memory",
            &session,
            &serde_json::json!({"address": 0x2000_0000_u32, "length": 4}),
        ),
    )
    .await;
    assert!(read.result.is_some(), "{read:?}");
    // Two good loads and non-ELF one reach worker, bad base64 never does
    assert_eq!(logged_commands(&log, "load_debug_info"), 3);

    let detached = rpc(
        &mut owner,
        "session.detach",
        session_params("session.detach", &session, &serde_json::json!({})),
    )
    .await;
    assert!(detached.result.is_some(), "{detached:?}");
    assert_eq!(image_files(&state_dir), Vec::<PathBuf>::new());

    let session = flash_session(&mut owner).await;
    assert_eq!(loaded(&mut owner, &session, &elf_text(64)).await, 64);
    assert_eq!(image_files(&state_dir).len(), 1);
    task.shutdown().await;
    // Hub stop drops kept file
    assert_eq!(image_files(&state_dir), Vec::<PathBuf>::new());
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Worker crash on a later command drops kept debug info file
#[tokio::test]
async fn a_crashed_worker_drops_the_kept_debug_info_file() {
    let log = command_log("debug-info-crash");
    let state_dir = scratch("debug-info-crash");
    let task = image_server("crash-on-read", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    assert_eq!(loaded(&mut owner, &session, &elf_text(100)).await, 100);
    assert_eq!(image_files(&state_dir).len(), 1);
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        session_params(
            "debug.read_memory",
            &session,
            &serde_json::json!({"address": 0x2000_0000_u32, "length": 4}),
        ),
    )
    .await;
    assert!(read.error.is_some(), "{read:?}");
    assert_eq!(image_files(&state_dir), Vec::<PathBuf>::new());
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Observer load gets plain observer refusal, stages nothing
#[tokio::test]
async fn a_debug_info_load_from_an_observer_stages_nothing() {
    let log = command_log("debug-info-observer");
    let state_dir = scratch("debug-info-observer");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"target": "stm32f030c8"})).await;
    let session = attached
        .result
        .unwrap_or_else(|| panic!("{:?}", attached.error))["status"]["session_id"]
        .clone();
    let mut observer = negotiated(&task).await;
    let joined = rpc(
        &mut observer,
        "session.attach",
        serde_json::json!({"client_id": "watch", "probe": "scripted-probe", "hold": false}),
    )
    .await;
    assert!(joined.result.is_some(), "{joined:?}");
    let load = rpc(
        &mut observer,
        "debug.load_debug_info",
        as_client(&session, "watch", serde_json::json!({"elf": elf_text(64)})),
    )
    .await;
    let plain = rpc(
        &mut observer,
        "debug.halt",
        as_client(&session, "watch", serde_json::json!({})),
    )
    .await;
    assert!(load.error.is_some(), "{load:?}");
    assert_eq!(refused_code(&load), refused_code(&plain), "{load:?}");
    assert_eq!(refusal_code(&load), refusal_code(&plain), "{load:?}");
    assert_eq!(logged_commands(&log, "load_debug_info"), 0);
    assert_eq!(image_files(&state_dir), Vec::<PathBuf>::new());
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Wait for kept files to settle after a reply (driver reads its keep)
const KEEP_SETTLE_BOUND: Duration = Duration::from_secs(5);

// Image files once they equal want, or as last seen at the bound
async fn settled_files(state_dir: &Path, want: &[PathBuf]) -> Vec<PathBuf> {
    let started = Instant::now();
    loop {
        let files = image_files(state_dir);
        if files == want || started.elapsed() > KEEP_SETTLE_BOUND {
            return files;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// Refused reload keeps earlier file, refused file deleted
#[tokio::test]
async fn a_refused_reload_keeps_the_earlier_file() {
    let log = command_log("debug-info-refused-reload");
    let state_dir = scratch("debug-info-refused-reload");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    assert_eq!(loaded(&mut owner, &session, &elf_text(1004)).await, 1004);
    let first = image_files(&state_dir);
    assert_eq!(first.len(), 1, "{first:?}");
    let junk = base64_text(b"not an ELF");
    let refused = rpc(
        &mut owner,
        "debug.load_debug_info",
        load_params(&session, &junk),
    )
    .await;
    assert_eq!(refusal_code(&refused), "invalid_debug_info", "{refused:?}");
    assert_eq!(settled_files(&state_dir, &first).await, first);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Load over the WebSocket frame limit ends only its own connection
// Owner session, connection and kept file stay
#[tokio::test]
async fn a_load_over_the_frame_limit_ends_only_its_own_connection() {
    const OVER_FRAME_LIMIT_BYTES: usize = 13 << 20;
    let log = command_log("debug-info-over-frame");
    let state_dir = scratch("debug-info-over-frame");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    assert_eq!(loaded(&mut owner, &session, &elf_text(64)).await, 64);
    let kept = image_files(&state_dir);
    let mut other = negotiated(&task).await;
    let params = load_params(&session, &base64_text(&vec![0; OVER_FRAME_LIMIT_BYTES]));
    let request = serde_json::json!({"jsonrpc": "2.0", "id": 99,
        "method": "debug.load_debug_info", "params": params});
    let _ = other.send(Message::Text(request.to_string().into())).await;
    let ended = tokio::time::timeout(KEEP_SETTLE_BOUND, other.next()).await;
    assert!(
        matches!(ended, Ok(None | Some(Err(_) | Ok(Message::Close(_))))),
        "{ended:?}"
    );
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        session_params(
            "debug.read_memory",
            &session,
            &serde_json::json!({"address": 0x2000_0000_u32, "length": 4}),
        ),
    )
    .await;
    assert!(read.result.is_some(), "{read:?}");
    assert_eq!(image_files(&state_dir), kept);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// hub.status request text padded with trailing spaces to len bytes
fn padded_status(id: u64, len: usize) -> String {
    let mut text =
        serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "hub.status"}).to_string();
    assert!(text.len() <= len);
    text.push_str(&" ".repeat(len - text.len()));
    text
}

// Next reply to id on socket (notifications skipped), None once it ends
async fn reply_to(socket: &mut Socket, id: u64) -> Option<serde_json::Value> {
    loop {
        match tokio::time::timeout(KEEP_SETTLE_BOUND, socket.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
                if frame["id"] == id {
                    return Some(frame);
                }
            }
            Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) => return None,
            Ok(Some(Ok(_))) => {}
            Err(elapsed) => panic!("neither a reply nor an end: {elapsed}"),
        }
    }
}

// Request of exactly the limit is answered, one byte more ends only
// its connection, and owner session and kept file stay
#[tokio::test]
async fn a_request_of_exactly_the_limit_is_answered_and_one_byte_more_ends_only_its_connection() {
    use opi_protocol::MAX_REQUEST_MESSAGE_BYTES;
    let log = command_log("request-limit-exact");
    let state_dir = scratch("request-limit-exact");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    assert_eq!(loaded(&mut owner, &session, &elf_text(64)).await, 64);
    let kept = image_files(&state_dir);

    let mut at_limit = negotiated(&task).await;
    let text = padded_status(71, MAX_REQUEST_MESSAGE_BYTES);
    at_limit.send(Message::Text(text.into())).await.unwrap();
    let answered = reply_to(&mut at_limit, 71).await;
    assert!(
        answered
            .as_ref()
            .is_some_and(|reply| reply.get("result").is_some()),
        "{answered:?}"
    );

    let mut over = negotiated(&task).await;
    let text = padded_status(72, MAX_REQUEST_MESSAGE_BYTES + 1);
    let _ = over.send(Message::Text(text.into())).await;
    assert_eq!(reply_to(&mut over, 72).await, None);

    let status = rpc(&mut at_limit, "hub.status", serde_json::Value::Null).await;
    assert!(status.result.is_some(), "{status:?}");
    let read = rpc(
        &mut owner,
        "debug.read_memory",
        session_params(
            "debug.read_memory",
            &session,
            &serde_json::json!({"address": 0x2000_0000_u32, "length": 4}),
        ),
    )
    .await;
    assert!(read.result.is_some(), "{read:?}");
    assert_eq!(image_files(&state_dir), kept);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Message over the limit built from frames each under it ends its
// connection (message limit, not only the frame limit)
#[tokio::test]
async fn a_message_over_the_limit_in_several_frames_ends_its_connection() {
    use opi_protocol::MAX_REQUEST_MESSAGE_BYTES;
    use tokio_tungstenite::tungstenite::protocol::frame::Frame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};
    let log = command_log("request-limit-frames");
    let task = resolve_server("success", &log, STOPPED_COMMAND_TIMEOUT).await;
    let mut socket = negotiated(&task).await;
    let text = padded_status(73, MAX_REQUEST_MESSAGE_BYTES + 2).into_bytes();
    let half = text.len() / 2;
    let first = Frame::message(text[..half].to_vec(), OpCode::Data(Data::Text), false);
    let rest = Frame::message(text[half..].to_vec(), OpCode::Data(Data::Continue), true);
    let _ = socket.send(Message::Frame(first)).await;
    let _ = socket.send(Message::Frame(rest)).await;
    assert_eq!(reply_to(&mut socket, 73).await, None);
    // Same text cut in two frames at the limit is read
    let mut fits = negotiated(&task).await;
    let text = padded_status(74, MAX_REQUEST_MESSAGE_BYTES).into_bytes();
    let half = text.len() / 2;
    let first = Frame::message(text[..half].to_vec(), OpCode::Data(Data::Text), false);
    let rest = Frame::message(text[half..].to_vec(), OpCode::Data(Data::Continue), true);
    fits.send(Message::Frame(first)).await.unwrap();
    fits.send(Message::Frame(rest)).await.unwrap();
    let answered = reply_to(&mut fits, 74).await;
    assert!(
        answered
            .as_ref()
            .is_some_and(|reply| reply.get("result").is_some()),
        "{answered:?}"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

async fn stack_trace(
    caller: &mut Socket,
    session: &serde_json::Value,
    label: &str,
    extra: serde_json::Value,
) -> RpcResponse {
    rpc(
        caller,
        "debug.stack_trace",
        as_client(session, label, extra),
    )
    .await
}

// No load is told before a running core, a halted one gives its frames
// to an observer too, and a detach drops the load
#[tokio::test]
async fn a_stack_trace_needs_a_load_and_a_halt_but_no_lease() {
    let none = || serde_json::json!({});
    let log = command_log("stack-trace");
    let state_dir = scratch("stack-trace");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let run = as_client(&session, "cli", none());
    assert!(rpc(&mut owner, "debug.run", run).await.error.is_none());

    let refused = stack_trace(&mut owner, &session, "cli", none()).await;
    assert_eq!(refused_code(&refused), -32012, "{refused:?}");
    assert_eq!(refusal_code(&refused), "no_debug_info", "{refused:?}");
    loaded(&mut owner, &session, &elf_text(64)).await;
    let refused = stack_trace(&mut owner, &session, "cli", none()).await;
    assert_eq!(refused_code(&refused), -32012, "{refused:?}");
    assert_eq!(refusal_code(&refused), "core_not_halted", "{refused:?}");

    let halt = as_client(&session, "cli", none());
    assert!(rpc(&mut owner, "debug.halt", halt).await.error.is_none());
    let mut observer = negotiated(&task).await;
    let watch = serde_json::json!({
        "client_id": "watch", "probe": "scripted-probe", "hold": false
    });
    let joined = rpc(&mut observer, "session.attach", watch).await;
    assert!(joined.result.is_some(), "{joined:?}");
    let whole = stack_trace(&mut owner, &session, "cli", none()).await;
    let whole = whole.result.unwrap_or_else(|| panic!("{:?}", whole.error));
    let frames = whole["frames"].as_array().unwrap();
    let names: Vec<_> = frames.iter().map(|frame| &frame["function"]).collect();
    assert_eq!(names, ["scripted_leaf", "scripted_inline", "scripted_main"]);
    let inlined: Vec<_> = frames.iter().map(|frame| &frame["inlined"]).collect();
    assert_eq!(inlined, [false, true, false]);
    assert!(frames[0]["location"]["column"].is_u64(), "{whole}");
    assert!(frames[1]["location"].get("column").is_none(), "{whole}");
    assert!(frames[2].get("location").is_none(), "{whole}");
    assert_eq!(whole["truncated"], false);
    for (max_frames, truncated) in [(256, false), (3, true), (2, true)] {
        let asked = serde_json::json!({"max_frames": max_frames});
        let answer = stack_trace(&mut observer, &session, "watch", asked).await;
        let answer = answer
            .result
            .unwrap_or_else(|| panic!("{:?}", answer.error));
        let kept = max_frames.min(3);
        assert_eq!(answer["frames"], serde_json::json!(frames[..kept]));
        assert_eq!(answer["truncated"], truncated, "{max_frames}");
    }

    let sent = logged_commands(&log, "stack_trace");
    for max_frames in [0, 257] {
        let asked = serde_json::json!({"max_frames": max_frames});
        let refused = stack_trace(&mut owner, &session, "cli", asked).await;
        assert_eq!(refused_code(&refused), -32602, "{refused:?}");
    }
    assert_eq!(logged_commands(&log, "stack_trace"), sent);

    let detach = as_client(&session, "cli", none());
    let detached = rpc(&mut owner, "session.detach", detach).await;
    assert!(detached.result.is_some(), "{detached:?}");
    let session = flash_session(&mut owner).await;
    let refused = stack_trace(&mut owner, &session, "cli", none()).await;
    assert_eq!(refusal_code(&refused), "no_debug_info", "{refused:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Uploads

// Flash base the upload rows program at
const UPLOAD_BASE: u32 = 0x0800_0000;

// Bytes that differ by position (period 251, prime to any piece size)
fn patterned(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|at| u8::try_from((at + usize::from(seed)) % 251).unwrap())
        .collect()
}

async fn upload_created(socket: &mut Socket) -> u64 {
    let created = rpc(socket, "upload.create", serde_json::json!({})).await;
    let result = created
        .result
        .unwrap_or_else(|| panic!("upload.create failed: {:?}", created.error));
    result["upload_id"].as_u64().unwrap()
}

async fn append(socket: &mut Socket, id: u64, offset: usize, bytes: &[u8]) -> RpcResponse {
    let params = serde_json::json!({"upload_id": id, "offset": offset, "data": base64_text(bytes)});
    rpc(socket, "upload.append", params).await
}

// Upload length after a piece the hub took
async fn appended_length(socket: &mut Socket, id: u64, offset: usize, bytes: &[u8]) -> u64 {
    let answer = append(socket, id, offset, bytes).await;
    let result = answer
        .result
        .unwrap_or_else(|| panic!("the piece at {offset} failed: {:?}", answer.error));
    result["length"].as_u64().unwrap()
}

// Upload of these bytes in one piece
async fn uploaded(socket: &mut Socket, bytes: &[u8]) -> u64 {
    let id = upload_created(socket).await;
    let length = appended_length(socket, id, 0, bytes).await;
    assert_eq!(length, u64::try_from(bytes.len()).unwrap());
    id
}

async fn discard(socket: &mut Socket, id: u64) -> RpcResponse {
    rpc(
        socket,
        "upload.discard",
        serde_json::json!({"upload_id": id}),
    )
    .await
}

fn program_by_upload(session: &serde_json::Value, id: u64) -> serde_json::Value {
    let program = serde_json::json!({"format": "raw", "upload": id, "base_address": UPLOAD_BASE});
    session_params("flash.program", session, &program)
}

fn load_by_upload(session: &serde_json::Value, id: u64) -> serde_json::Value {
    session_params(
        "debug.load_debug_info",
        session,
        &serde_json::json!({"upload": id}),
    )
}

// Refusal of an id this connection does not hold
fn assert_no_upload(answer: &RpcResponse, id: u64, what: &str) {
    let error = answer
        .error
        .as_ref()
        .unwrap_or_else(|| panic!("{what}: upload {id} was taken: {:?}", answer.result));
    assert_eq!(error.code, -32602, "{what}: {error:?}");
    assert!(
        error
            .message
            .contains(&format!("no upload {id} on this connection")),
        "{what}: {error:?}"
    );
}

// Three pieces land in one file of the image folder, each on disk before
// the next is sent, and the file is byte-equal to the pieces in order
#[tokio::test]
async fn three_upload_pieces_land_byte_equal_in_one_file_written_piece_by_piece() {
    let log = command_log("upload-pieces");
    let state_dir = scratch("upload-pieces");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let id = upload_created(&mut owner).await;
    let mut sent = Vec::new();
    for (seed, len) in [(1, 1000), (2, 1), (3, 4097)] {
        let piece = patterned(len, seed);
        let length = appended_length(&mut owner, id, sent.len(), &piece).await;
        sent.extend_from_slice(&piece);
        assert_eq!(length, u64::try_from(sent.len()).unwrap());
        let files = image_files(&state_dir);
        assert_eq!(files.len(), 1, "{files:?}");
        assert_eq!(std::fs::read(&files[0]).unwrap(), sent, "after {len} bytes");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Piece at an offset other than the length, or not base64, is refused
// -32602 and leaves the file as it was; the right offset still appends
#[tokio::test]
async fn a_piece_at_a_wrong_offset_or_not_base64_is_refused_and_changes_nothing() {
    let log = command_log("upload-offset");
    let state_dir = scratch("upload-offset");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let first = patterned(8, 1);
    let id = uploaded(&mut owner, &first).await;
    let file = image_files(&state_dir).remove(0);
    let other = patterned(8, 9);
    for offset in [0, 4, 7, 9, 16] {
        let refused = append(&mut owner, id, offset, &other).await;
        let error = refused
            .error
            .as_ref()
            .unwrap_or_else(|| panic!("a piece at {offset} was taken"));
        assert_eq!(error.code, -32602, "{offset}: {error:?}");
        assert!(
            error
                .message
                .contains("offset must be 8, the upload's length"),
            "{offset}: {error:?}"
        );
        assert_eq!(std::fs::read(&file).unwrap(), first, "{offset}");
    }
    let refused = rpc(
        &mut owner,
        "upload.append",
        serde_json::json!({"upload_id": id, "offset": 8, "data": "AA!A"}),
    )
    .await;
    assert_eq!(refused_code(&refused), -32602, "{refused:?}");
    assert_eq!(std::fs::read(&file).unwrap(), first);
    assert_eq!(appended_length(&mut owner, id, 8, &other).await, 16);
    assert_eq!(std::fs::read(&file).unwrap(), [first, other].concat());
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Another connection naming an upload is refused -32602 on append,
// discard, program and load; the owner's upload is untouched and works
#[tokio::test]
async fn another_connection_cannot_name_an_upload_and_the_owner_keeps_it() {
    let log = command_log("upload-other-connection");
    let state_dir = scratch("upload-other-connection");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let bytes = b"\x7fELF\x01\x01\x01\x00".to_vec();
    let id = uploaded(&mut owner, &bytes).await;
    let file = image_files(&state_dir).remove(0);
    let mut other = negotiated(&task).await;
    let program = serde_json::json!({"format": "raw", "upload": id, "base_address": UPLOAD_BASE});
    for (method, params) in [
        (
            "upload.append",
            serde_json::json!({"upload_id": id, "offset": 8, "data": base64_text(&[1])}),
        ),
        ("upload.discard", serde_json::json!({"upload_id": id})),
        ("flash.program", as_client(&session, "other", program)),
        (
            "debug.load_debug_info",
            as_client(&session, "other", serde_json::json!({"upload": id})),
        ),
    ] {
        let answer = rpc(&mut other, method, params).await;
        assert_no_upload(&answer, id, method);
    }
    assert_eq!(logged_commands(&log, "flash_program"), 0);
    assert_eq!(logged_commands(&log, "load_debug_info"), 0);
    assert_eq!(image_files(&state_dir), vec![file.clone()]);
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    assert_eq!(appended_length(&mut owner, id, 8, &[1]).await, 9);
    let discarded = discard(&mut owner, id).await;
    assert!(discarded.result.is_some(), "{discarded:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Closing a connection deletes its uploads' files; another connection's
// upload stays and still takes pieces
#[tokio::test]
async fn closing_a_connection_removes_its_uploads_and_leaves_other_connections_uploads() {
    let log = command_log("upload-close");
    let state_dir = scratch("upload-close");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut leaving = negotiated(&task).await;
    let mut staying = negotiated(&task).await;
    for seed in [1, 2] {
        uploaded(&mut leaving, &patterned(16, seed)).await;
    }
    let kept = patterned(16, 3);
    let id = uploaded(&mut staying, &kept).await;
    let files = image_files(&state_dir);
    assert_eq!(files.len(), 3, "{files:?}");
    let kept_file: Vec<PathBuf> = files
        .into_iter()
        .filter(|file| std::fs::read(file).unwrap() == kept)
        .collect();
    assert_eq!(kept_file.len(), 1);
    drop(leaving);
    let by = Instant::now() + LIVENESS_BOUND;
    while image_files(&state_dir) != kept_file {
        assert!(Instant::now() < by, "{:?}", image_files(&state_dir));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(appended_length(&mut staying, id, 16, &[0]).await, 17);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// upload.discard answers its id and deletes the file; the id is then
// unknown to append and discard
#[tokio::test]
async fn a_discarded_upload_loses_its_file_and_its_id() {
    let log = command_log("upload-discard");
    let state_dir = scratch("upload-discard");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let id = uploaded(&mut owner, &patterned(32, 1)).await;
    assert_eq!(image_files(&state_dir).len(), 1);
    let discarded = discard(&mut owner, id).await;
    let result = discarded
        .result
        .unwrap_or_else(|| panic!("{:?}", discarded.error));
    assert_eq!(result["upload_id"], id, "{result}");
    assert_eq!(image_files(&state_dir), Vec::<PathBuf>::new());
    let answer = append(&mut owner, id, 32, &[1]).await;
    assert_no_upload(&answer, id, "append after discard");
    assert_no_upload(&discard(&mut owner, id).await, id, "second discard");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Fifth open upload on a connection is refused -32602 naming the cap;
// another connection may still open one, and a discard frees a slot
#[tokio::test]
async fn a_fifth_open_upload_is_refused_until_one_is_discarded() {
    const CAP_MESSAGE: &str = "at most 4 uploads may be open on one connection; discard one first";
    let log = command_log("upload-cap");
    let state_dir = scratch("upload-cap");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let mut ids = Vec::new();
    for _ in 0..4 {
        ids.push(upload_created(&mut owner).await);
    }
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 4, "{ids:?}");
    for round in ["before", "after"] {
        let refused = rpc(&mut owner, "upload.create", serde_json::json!({})).await;
        let error = refused
            .error
            .unwrap_or_else(|| panic!("{round}: a fifth upload opened"));
        assert_eq!(error.code, -32602, "{round}: {error:?}");
        assert!(error.message.contains(CAP_MESSAGE), "{round}: {error:?}");
        if round == "before" {
            let mut other = negotiated(&task).await;
            upload_created(&mut other).await;
            let discarded = discard(&mut owner, ids[0]).await;
            assert!(discarded.result.is_some(), "{discarded:?}");
            upload_created(&mut owner).await;
        }
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Six flashes by upload on one connection, each upload discarded after,
// all succeed and leave the image folder empty
#[tokio::test]
async fn six_flashes_by_upload_each_discarded_after_all_succeed_and_leave_no_file() {
    const FLASHES: u8 = 6;
    let log = command_log("upload-six-flashes");
    let state_dir = scratch("upload-six-flashes");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    for round in 0..FLASHES {
        let bytes = patterned(64 + usize::from(round), round);
        let id = uploaded(&mut owner, &bytes).await;
        let programmed = rpc(&mut owner, "flash.program", program_by_upload(&session, id)).await;
        let result = programmed
            .result
            .unwrap_or_else(|| panic!("flash {round} failed: {:?}", programmed.error));
        assert_eq!(result["bytes_written"], bytes.len(), "{round}: {result}");
        let discarded = discard(&mut owner, id).await;
        let result = discarded
            .result
            .unwrap_or_else(|| panic!("discard {round}: {:?}", discarded.error));
        assert_eq!(result["upload_id"], id, "{round}");
        assert_eq!(image_files(&state_dir), Vec::<PathBuf>::new(), "{round}");
    }
    assert_eq!(logged_commands(&log, "flash_program"), usize::from(FLASHES));
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// FlashResult or subscriber event without its operation id
fn without_operation_id(mut value: serde_json::Value) -> serde_json::Value {
    value.as_object_mut().unwrap().remove("operation_id");
    value
}

// Program by upload answers and tells subscribers what the same bytes
// inline do (worker line a path); the upload stays for a second program
#[tokio::test]
async fn a_program_by_upload_gives_what_the_same_bytes_inline_give_and_keeps_the_upload() {
    const IMAGE_BYTES: usize = 3000;
    let log = command_log("upload-like-inline");
    let state_dir = scratch("upload-like-inline");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let mut watcher = negotiated(&task).await;
    subscribed_from(&mut watcher).await;
    let bytes = patterned(IMAGE_BYTES, 5);
    let program = serde_json::json!({"format": "raw", "image": base64_text(&bytes),
        "base_address": UPLOAD_BASE});
    let inline = rpc(
        &mut owner,
        "flash.program",
        session_params("flash.program", &session, &program),
    )
    .await;
    let inline = inline
        .result
        .unwrap_or_else(|| panic!("inline: {:?}", inline.error));
    let inline_events = next_operation(&mut watcher).await;
    let id = uploaded(&mut owner, &bytes).await;
    for round in ["first", "again"] {
        let programmed = rpc(&mut owner, "flash.program", program_by_upload(&session, id)).await;
        let result = programmed
            .result
            .unwrap_or_else(|| panic!("{round}: {:?}", programmed.error));
        assert_eq!(
            without_operation_id(result),
            without_operation_id(inline.clone()),
            "{round}"
        );
        let events = next_operation(&mut watcher).await;
        assert_eq!(events.len(), inline_events.len(), "{round}: {events:?}");
        assert_eq!(
            events[0]["summary"], inline_events[0]["summary"],
            "{round}: {events:?}"
        );
    }
    assert_eq!(
        inline_events[0]["summary"]["image_bytes"], IMAGE_BYTES,
        "{inline_events:?}"
    );
    let lines = line_bytes(&log);
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(
        lines.iter().all(|line| *line < PATH_LINE_BOUND),
        "{lines:?}"
    );
    assert_eq!(image_files(&state_dir).len(), 1);
    let discarded = discard(&mut owner, id).await;
    assert!(discarded.result.is_some(), "{discarded:?}");
    assert_eq!(image_files(&state_dir), Vec::<PathBuf>::new());
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Program or load with both the bytes and an upload, or neither, is
// refused -32602 before the worker and stages nothing
#[tokio::test]
async fn a_program_or_load_with_both_or_neither_of_bytes_and_upload_is_invalid_params() {
    let log = command_log("upload-one-of");
    let state_dir = scratch("upload-one-of");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let elf = b"\x7fELF\x01\x01\x01\x00".to_vec();
    let id = uploaded(&mut owner, &elf).await;
    let staged = image_files(&state_dir);
    let text = base64_text(&elf);
    let program = |extra: serde_json::Value| {
        let mut program = serde_json::json!({"format": "raw", "base_address": UPLOAD_BASE});
        program
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        session_params("flash.program", &session, &program)
    };
    let load = |extra: serde_json::Value| session_params("debug.load_debug_info", &session, &extra);
    for (method, params) in [
        (
            "flash.program",
            program(serde_json::json!({"image": text, "upload": id})),
        ),
        ("flash.program", program(serde_json::json!({}))),
        (
            "debug.load_debug_info",
            load(serde_json::json!({"elf": text, "upload": id})),
        ),
        ("debug.load_debug_info", load(serde_json::json!({}))),
    ] {
        let refused = rpc(&mut owner, method, params.clone()).await;
        assert_eq!(refused_code(&refused), -32602, "{method} {params}");
        assert_eq!(
            refusal_code(&refused),
            "invalid_params",
            "{method} {params}"
        );
        if method == "flash.program" {
            let message = &refused.error.as_ref().unwrap().message;
            assert!(
                message.contains("give exactly one of image or upload"),
                "{params}: {message}"
            );
        }
    }
    assert_eq!(logged_commands(&log, "flash_program"), 0);
    assert_eq!(logged_commands(&log, "load_debug_info"), 0);
    assert_eq!(image_files(&state_dir), staged);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Program or load naming an upload this connection never had is refused
// -32602 with nothing sent to the worker and the session as it was
#[tokio::test]
async fn an_unknown_upload_on_program_or_load_is_invalid_params_and_leaves_the_session_untouched() {
    const NEVER_MADE: u64 = 99;
    let log = command_log("upload-unknown");
    let state_dir = scratch("upload-unknown");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    assert_eq!(loaded(&mut owner, &session, &elf_text(64)).await, 64);
    let kept = image_files(&state_dir);
    let status = status_of(&mut owner, &session).await;
    let sent = logged(&log);
    for (method, params) in [
        ("flash.program", program_by_upload(&session, NEVER_MADE)),
        (
            "debug.load_debug_info",
            load_by_upload(&session, NEVER_MADE),
        ),
    ] {
        let answer = rpc(&mut owner, method, params).await;
        assert_no_upload(&answer, NEVER_MADE, method);
    }
    assert_eq!(logged(&log), sent);
    assert_eq!(status_of(&mut owner, &session).await, status);
    assert_eq!(image_files(&state_dir), kept);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Load by upload the worker refuses leaves the upload open; one that
// loads uses it up (worker keeps its file), its id unknown, slot free
#[tokio::test]
async fn a_debug_info_load_uses_its_upload_up_only_when_it_loads() {
    let log = command_log("upload-load");
    let state_dir = scratch("upload-load");
    let task = image_server("fill-progress", &[], &log, &state_dir).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let junk = b"not an ELF";
    let refused_id = uploaded(&mut owner, junk).await;
    let refused = rpc(
        &mut owner,
        "debug.load_debug_info",
        load_by_upload(&session, refused_id),
    )
    .await;
    assert_eq!(refusal_code(&refused), "invalid_debug_info", "{refused:?}");
    assert_eq!(
        appended_length(&mut owner, refused_id, junk.len(), b"!").await,
        11
    );

    let mut elf = b"\x7fELF".to_vec();
    elf.extend(patterned(996, 4));
    let loaded_id = uploaded(&mut owner, &elf).await;
    let answer = rpc(
        &mut owner,
        "debug.load_debug_info",
        load_by_upload(&session, loaded_id),
    )
    .await;
    let result = answer
        .result
        .unwrap_or_else(|| panic!("the load failed: {:?}", answer.error));
    assert_eq!(result["elf_bytes"], 1000, "{result}");
    let kept: Vec<PathBuf> = image_files(&state_dir)
        .into_iter()
        .filter(|file| std::fs::read(file).unwrap() == elf)
        .collect();
    assert_eq!(kept.len(), 1, "the loaded file is gone");
    assert_no_upload(
        &discard(&mut owner, loaded_id).await,
        loaded_id,
        "discard after load",
    );
    assert_no_upload(
        &append(&mut owner, loaded_id, elf.len(), b"!").await,
        loaded_id,
        "append after load",
    );
    // The refused one and three more make four open
    for _ in 0..3 {
        upload_created(&mut owner).await;
    }
    let fifth = rpc(&mut owner, "upload.create", serde_json::json!({})).await;
    assert_eq!(refused_code(&fifth), -32602, "{fifth:?}");
    assert_eq!(logged_commands(&log, "load_debug_info"), 2);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(state_dir);
}

// Program by upload refused by a failing user file check is resent with
// the checks accepted naming the same upload, and runs once
#[tokio::test(flavor = "multi_thread")]
async fn a_program_by_upload_refused_by_a_user_file_check_is_resent_accepted_with_the_same_upload()
{
    const IMAGE_BYTES: usize = 256;
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let dir = command_log("upload-accepted-resend");
    let log = dir.join("commands.log");
    let user_targets = dir.join("user-targets");
    std::fs::create_dir_all(&user_targets).unwrap();
    let file = user_targets.join("stm32f0-algorithm.yaml");
    std::fs::write(&file, ALGORITHM_CORRECTION).unwrap();
    let args = ["success", "--command-log", log.to_str().unwrap()];
    let hub = StopHub::start_env(
        "a_program_by_upload_refused_by_a_user_file_check_is_resent_accepted_with_the_same_upload",
        &dir,
        &args,
        None,
        vec![(STOP_CHILD_USER_TARGETS, user_targets.as_os_str().to_owned())],
    );
    let mut owner = hub.client().await;
    let attached = attach(&mut owner, serde_json::json!({"target": "STM32F072RB"})).await;
    let session = attached.result.expect("attached")["status"]["session_id"].clone();
    let id = uploaded(&mut owner, &patterned(IMAGE_BYTES, 6)).await;
    let error = rpc(&mut owner, "flash.program", program_by_upload(&session, id))
        .await
        .error
        .expect("program refused");
    assert_user_file_refused(&error, &["sectors_do_not_tile"], &file);
    assert_eq!(logged_commands(&log, "flash_program"), 0);
    let mut resend = program_by_upload(&session, id);
    resend["accept_failed_checks"] =
        serde_json::json!({"target": "STM32F072RB", "checks": ["sectors_do_not_tile"]});
    let programmed = rpc(&mut owner, "flash.program", resend).await;
    let result = programmed
        .result
        .unwrap_or_else(|| panic!("the resend failed: {:?}", programmed.error));
    assert_eq!(result["bytes_written"], IMAGE_BYTES, "{result}");
    assert_eq!(logged_commands(&log, "flash_program"), 1);
    let discarded = discard(&mut owner, id).await;
    assert!(discarded.result.is_some(), "{discarded:?}");
    drop(hub);
    let _ = std::fs::remove_dir_all(dir);
}

// Bound for a scripted semihosting run to reach its exit
const SEMIHOSTING_RUN_BOUND: Duration = Duration::from_secs(10);

// Attach under reset with or without semihosting (session id)
async fn semihosting_attach(owner: &mut Socket, on: bool) -> serde_json::Value {
    let extra = if on {
        serde_json::json!({"semihosting": true})
    } else {
        serde_json::json!({})
    };
    let attached = attach(owner, extra).await;
    attached.result.expect("attach")["status"]["session_id"].clone()
}

async fn semihosting_read(
    reader: &mut Socket,
    session: &serde_json::Value,
    from: u64,
) -> serde_json::Value {
    let params = serde_json::json!({
        "session_id": session, "from": from, "max_bytes": 65536, "wait_ms": 100
    });
    let read = rpc(reader, "semihosting.read", params).await;
    read.result.unwrap_or_else(|| panic!("{:?}", read.error))
}

// Text by stream from an offset until the exit shows, and last result
async fn semihosting_until_exit(
    reader: &mut Socket,
    session: &serde_json::Value,
    mut from: u64,
) -> (Vec<(String, String)>, serde_json::Value) {
    let started = Instant::now();
    let mut pieces: Vec<(String, String)> = Vec::new();
    loop {
        let result = semihosting_read(reader, session, from).await;
        assert_eq!(result["lost"], 0, "{result}");
        let text = result["text"].as_str().unwrap().to_owned();
        let stream = result["stream"].as_str().unwrap().to_owned();
        from = result["next"].as_u64().unwrap();
        if text.is_empty() && result.get("exit").is_some() {
            return (pieces, result);
        }
        match pieces.last_mut() {
            _ if text.is_empty() => {}
            Some((last, joined)) if *last == stream => joined.push_str(&text),
            _ => pieces.push((stream, text)),
        }
        assert!(
            started.elapsed() < SEMIHOSTING_RUN_BOUND,
            "no exit: {pieces:?} {result}"
        );
    }
}

async fn semihosting_command(
    owner: &mut Socket,
    method: &str,
    session: &serde_json::Value,
    extra: serde_json::Value,
) {
    let done = rpc(owner, method, session_params(method, session, &extra)).await;
    assert!(done.result.is_some(), "{method} {done:?}");
}

async fn semihosting_run(owner: &mut Socket, session: &serde_json::Value) {
    semihosting_command(owner, "debug.run", session, serde_json::json!({})).await;
}

// Option off: first call halts as a breakpoint, the read is refused
#[tokio::test]
async fn a_session_without_semihosting_halts_at_the_first_call_as_a_breakpoint() {
    let log = command_log("semihosting-off");
    let task = polled_server("semihosting-console", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let session = semihosting_attach(&mut owner, false).await;
    semihosting_run(&mut owner, &session).await;
    let started = Instant::now();
    let status = loop {
        let status = status_of(&mut owner, &session).await;
        if status["run_state"] != "running" {
            break status;
        }
        assert!(started.elapsed() < SEMIHOSTING_RUN_BOUND, "{status}");
    };
    assert_eq!(status["run_state"], "halted", "{status}");
    assert_eq!(status["stop_reason"], "breakpoint", "{status}");
    let params = serde_json::json!({"session_id": session, "from": 0, "max_bytes": 64});
    let error = rpc(&mut owner, "semihosting.read", params)
        .await
        .error
        .expect("read on a session without the option");
    assert_eq!(error.code, -32602, "{error:?}");
    assert!(
        error
            .message
            .contains("semihosting is off for this session"),
        "{error:?}"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Option on: both streams, three refused calls counted, session runs
// until the exit halts it with its own stop reason
#[tokio::test]
async fn console_text_arrives_by_stream_and_the_exit_halts_with_its_status() {
    let log = command_log("semihosting-console");
    let task = polled_server("semihosting-console", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let mut watcher = negotiated(&task).await;
    let session = semihosting_attach(&mut owner, true).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    semihosting_run(&mut owner, &session).await;
    let (pieces, last) = semihosting_until_exit(&mut owner, &session, 0).await;
    let has = |stream: &str| pieces.iter().any(|(name, _)| name == stream);
    assert!(has("stdout") && has("stderr"), "{pieces:?}");
    assert_eq!(pieces[0].0, "stdout", "{pieces:?}");
    assert_eq!(last["unsupported"], 3, "{last}");
    // Success has no code
    assert_eq!(last["exit"], serde_json::json!({"success": true}), "{last}");
    let running = next_state_change(&mut watcher).await;
    assert_eq!(running["status"]["run_state"], "running", "{running}");
    // No halt was seen between the run and the exit
    let halted = next_state_change(&mut watcher).await;
    assert_eq!(halted["status"]["run_state"], "halted", "{halted}");
    assert_eq!(halted["status"]["stop_reason"], "semihosting_exit");
    let status = status_of(&mut owner, &session).await;
    assert_eq!(status["stop_reason"], "semihosting_exit", "{status}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Start-up and first printf calls the hub does not serve are counted
#[tokio::test]
async fn an_rdimon_program_runs_to_its_exit_with_its_unserved_calls_counted() {
    let log = command_log("semihosting-rdimon");
    let task = polled_server("semihosting-rdimon", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let session = semihosting_attach(&mut owner, true).await;
    semihosting_run(&mut owner, &session).await;
    let (pieces, last) = semihosting_until_exit(&mut owner, &session, 0).await;
    assert!(
        matches!(&pieces[..], [(stream, text)] if stream == "stdout" && !text.is_empty()),
        "{pieces:?}"
    );
    assert_eq!(last["unsupported"], 9, "{last}");
    assert_eq!(last["exit"]["success"], true, "{last}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Run cut by a client halt gives the text of an uncut run, once
#[tokio::test]
async fn a_client_halt_in_a_semihosting_run_loses_and_repeats_no_text() {
    let mut told = Vec::new();
    for cut in [false, true] {
        let log = command_log("semihosting-halted");
        let task = polled_server("semihosting-console", &[], &log).await;
        let mut owner = negotiated(&task).await;
        let session = semihosting_attach(&mut owner, true).await;
        semihosting_run(&mut owner, &session).await;
        if cut {
            semihosting_command(&mut owner, "debug.halt", &session, serde_json::json!({})).await;
            // Polls and status requests leave a held core halted
            tokio::time::sleep(STATUS_POLL_INTERVAL * 3).await;
            let status = status_of(&mut owner, &session).await;
            assert_eq!(status["run_state"], "halted", "{status}");
            assert_ne!(status["stop_reason"], "semihosting_exit", "{status}");
            semihosting_run(&mut owner, &session).await;
        }
        let (pieces, last) = semihosting_until_exit(&mut owner, &session, 0).await;
        told.push((pieces, last["unsupported"].clone()));
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
    assert_eq!(told[0], told[1]);
}

// Join asking for it on a session without it is refused, a plain join
// of either session is not and keeps the option of the session
#[tokio::test]
async fn a_join_cannot_turn_semihosting_on() {
    for on in [false, true] {
        let log = command_log("semihosting-join");
        let task = polled_server("semihosting-console", &[], &log).await;
        let mut owner = negotiated(&task).await;
        let session = semihosting_attach(&mut owner, on).await;
        let mut second = negotiated(&task).await;
        let asking = serde_json::json!({
            "client_id": "other", "hold": false, "under_reset": false, "semihosting": true
        });
        let asked = attach(&mut second, asking).await;
        if on {
            assert!(asked.error.is_none(), "{asked:?}");
        } else {
            let error = asked.error.expect("join asking for semihosting");
            assert_eq!(error.code, -32602, "{error:?}");
        }
        let plain = serde_json::json!({
            "client_id": "other", "hold": false, "under_reset": false
        });
        let plain = attach(&mut second, plain).await;
        let joined = plain.result.expect("plain join")["status"]["session_id"].clone();
        assert_eq!(joined, session);
        let params = serde_json::json!({"session_id": session, "from": 0, "max_bytes": 64});
        let read = rpc(&mut second, "semihosting.read", params).await;
        assert_eq!(read.result.is_some(), on, "{read:?}");
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// Exit read over the wire is gone after a reset, the text is not
#[tokio::test]
async fn a_reset_clears_the_exit_a_client_reads_and_keeps_the_text() {
    let log = command_log("semihosting-exit-reset");
    let task = polled_server("semihosting-console", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let session = semihosting_attach(&mut owner, true).await;
    semihosting_run(&mut owner, &session).await;
    let (first, last) = semihosting_until_exit(&mut owner, &session, 0).await;
    let within = serde_json::json!({"timeout_ms": 100});
    semihosting_command(&mut owner, "debug.reset_halt", &session, within).await;
    let read = semihosting_read(&mut owner, &session, 0).await;
    assert!(read.get("exit").is_none(), "{read}");
    assert!(
        first[0].1.starts_with(read["text"].as_str().unwrap()) && read["text"] != "",
        "{read} {first:?}"
    );
    assert_eq!(read["unsupported"], last["unsupported"]);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}
