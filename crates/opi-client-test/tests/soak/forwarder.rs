//! Worker IPC forwarder: pass-through, seeded holds, exits, opi-hub on it
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use opi_hub::SupervisorConfig;
use opi_protocol::{
    CommandDeadlines, CommandEnvelope, ReplyEnvelope, TIMING_ENV, TargetTransport,
    WORKER_IPC_VERSION, WORKER_START_BOUND, WorkerCommand, WorkerReply,
};
#[cfg(target_os = "linux")]
use opi_spawn::signal_pid;
use opi_spawn::{
    Ended, WorkerProcess, WorkerProgram, ipc_forwarder, process_gone, scripted_worker,
};

use super::rtt::{HOLD_POLL, held_pids, stray_workers};
use super::{CALL_DEADLINE, Client, MockHub, json};

// Hold the forwarder puts on every delayed reply
const DELAY: Duration = Duration::from_millis(300);
// Freeze holds in order (ms, as the fault log writes them)
const FIRST_FREEZE_MS: u64 = 5_000;
const SECOND_FREEZE_MS: u64 = 30_000;
// Seeded freeze index bounds (fewest replies, then their spread)
const FREEZE_AFTER_MIN: u64 = 20;
const FREEZE_SPAN: u64 = 40;
const SEED: &str = "7";
// Scripted worker under the production worker name
const WORKER_NAME: &str = "opi-probe-rs-worker";
const FORWARDER_NAME: &str = "opi-ipc-forwarder";
// Arguments file the scripted worker reads beside its exe
const WORKER_ARGS_FILE: &str = "opi-scripted-worker.args";
const SCENARIO: &str = "success";
const TARGET: &str = "STM32F072RB";
const SCRATCH: u64 = 0x2000_3C00;
const READ_LENGTH: usize = 4;
// One reply or stderr line (a held one is far shorter)
const LINE_BOUND: Duration = Duration::from_secs(10);
// Forwarder exit after its output ends
const EXIT_BOUND: Duration = Duration::from_secs(5);
// Fault log or hold file poll
const FILE_POLL: Duration = Duration::from_millis(5);
// Replies sent before giving up on a freeze (past the latest index)
const FREEZE_SEARCH: u64 = FREEZE_AFTER_MIN + FREEZE_SPAN + 5;
// Ignored-shutdown worker lifetime is 5 s
const WORKER_GONE_BOUND: Duration = Duration::from_secs(15);
// opi-hub children (the freeze run waits out one 5 s hold and two stops)
const HUB_CHILD_BOUND: Duration = Duration::from_mins(3);
const FREEZE_RUN_BOUND: Duration = Duration::from_secs(150);
// Child variable naming its directory
const CHILD_DIR: &str = "OPI_FORWARDER_TEST_DIR";
// Killed parent test child variable naming the forwarder parent
#[cfg(target_os = "linux")]
const PARENT_KIND: &str = "OPI_FORWARDER_TEST_PARENT";
#[cfg(target_os = "linux")]
const KILLED_PARENT_TEST: &str = "forwarder::a_killed_parent_leaves_no_forwarder_or_worker";
#[cfg(target_os = "linux")]
const DRIVEN_PARENT: &str = "driven";
#[cfg(target_os = "linux")]
const HUB_PARENT: &str = "hub";
// File the killed parent test child writes once its forwarder runs
#[cfg(target_os = "linux")]
const READY_FILE: &str = "ready";
const FREEZE_TEST: &str =
    "forwarder::a_hub_over_the_forwarder_restarts_its_worker_after_each_freeze";
const DELAY_TEST: &str = "forwarder::hub_exchange_times_carry_the_forwarder_delay";
const TIMED_OUT_CALLS: &str = "FORWARDER TIMED OUT CALLS: ";
const OPERATION_TIMEOUT: i32 = opi_protocol::ErrorCode::OperationTimeout.code();
// Delayed reply every this many in the hub run
const HUB_DELAY_EVERY: u64 = 4;
const HUB_HALTS: u64 = 12;
// Scripted worker abrupt exit code (crash scenarios)
const WORKER_CRASH_CODE: i32 = 19;
// Forwarder exit for a worker ended by a signal is 128 plus its number
#[cfg(target_os = "linux")]
const SIGNAL_EXIT_BASE: i32 = 128;
#[cfg(target_os = "linux")]
const SIGKILL: i32 = 9;

#[derive(Debug)]
enum Line {
    Out(Vec<u8>),
    Err(String),
    Closed,
}

// Forwarder or worker driven over its pipes, every line time stamped
struct Driven {
    process: Option<WorkerProcess>,
    lines: mpsc::Receiver<(Instant, Line)>,
    stderr: Vec<(Instant, String)>,
    next_id: u64,
}

impl Driven {
    fn start(program: &WorkerProgram) -> Self {
        let (sender, lines) = mpsc::channel();
        let errors = sender.clone();
        let (process, output) = WorkerProcess::start_with_stderr(program, move |_, line| {
            let _ = errors.send((Instant::now(), Line::Err(line.to_owned())));
            Ok(())
        })
        .expect("process starts");
        std::thread::spawn(move || {
            let mut output = BufReader::new(output);
            loop {
                let mut line = Vec::new();
                match output.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let _ = sender.send((Instant::now(), Line::Out(line)));
                    }
                }
            }
            let _ = sender.send((Instant::now(), Line::Closed));
        });
        Self {
            process: Some(process),
            lines,
            stderr: Vec::new(),
            next_id: 0,
        }
    }

    fn pid(&self) -> u32 {
        self.process.as_ref().expect("stdin open").id()
    }

    // Write one command, returns its request id and write time
    fn send(&mut self, body: WorkerCommand) -> (u64, Instant) {
        self.send_at(WORKER_IPC_VERSION, body)
    }

    fn send_at(&mut self, version: u16, body: WorkerCommand) -> (u64, Instant) {
        let request_id = self.next_id;
        self.next_id += 1;
        let envelope = CommandEnvelope {
            version,
            generation: 1,
            request_id,
            body,
        };
        let mut line = serde_json::to_vec(&envelope).unwrap();
        line.push(b'\n');
        let sent = Instant::now();
        self.process
            .as_mut()
            .expect("stdin open")
            .send(&line)
            .expect("command written");
        (request_id, sent)
    }

    // Next line within bound (stderr lines kept as they pass)
    fn next(&mut self, bound: Duration) -> Option<(Instant, Line)> {
        let (at, line) = self.lines.recv_timeout(bound).ok()?;
        if let Line::Err(text) = &line {
            self.stderr.push((at, text.clone()));
        }
        Some((at, line))
    }

    // Next stdout line, panics on close or past the bound
    fn reply(&mut self) -> (Instant, Vec<u8>) {
        loop {
            match self.next(LINE_BOUND) {
                Some((at, Line::Out(bytes))) => return (at, bytes),
                Some((_, Line::Err(_))) => {}
                other => panic!("no reply: {other:?}, stderr {:?}", self.stderr),
            }
        }
    }

    // Stdout lines up to the close
    fn rest(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            match self.next(LINE_BOUND) {
                Some((_, Line::Out(bytes))) => out.push(bytes),
                Some((_, Line::Err(_))) => {}
                Some((_, Line::Closed)) => return out,
                None => panic!("output never closed, stderr {:?}", self.stderr),
            }
        }
    }

    // Wait for the exit, then keep every stderr line it drained
    fn finish(&mut self) -> Ended {
        let ended = self
            .process
            .as_mut()
            .expect("stdin open")
            .reap_by(Instant::now() + EXIT_BOUND)
            .expect("reaped");
        while self.next(Duration::ZERO).is_some() {}
        ended
    }

    // Exit status once finished
    fn exit_status(&mut self) -> std::process::ExitStatus {
        self.process
            .as_mut()
            .expect("stdin open")
            .exit_status()
            .expect("status read")
            .expect("process ended")
    }

    // Close stdin with no Shutdown (forwarder exits at once)
    fn close_stdin(&mut self) {
        self.process = None;
    }

    fn stderr_lines(&self) -> Vec<&str> {
        self.stderr.iter().map(|(_, line)| line.as_str()).collect()
    }
}

fn reply_of(bytes: &[u8]) -> ReplyEnvelope {
    serde_json::from_slice(bytes).unwrap_or_else(|error| {
        panic!("{error}: {}", String::from_utf8_lossy(bytes));
    })
}

fn hello() -> WorkerCommand {
    WorkerCommand::Hello {
        parent_pid: std::process::id(),
    }
}

fn attach() -> WorkerCommand {
    WorkerCommand::Attach {
        target: Some(TARGET.into()),
        transport: Some(TargetTransport::Swd),
        under_reset: false,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    }
}

fn read() -> WorkerCommand {
    WorkerCommand::ReadMemory {
        address: SCRATCH,
        length: READ_LENGTH,
        access_width: None,
    }
}

// Fresh dir under the cargo temp dir (the volume of the programs)
fn test_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "opi-forwarder-{name}-{}-{}",
        std::process::id(),
        super::rtt::unix_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// Path of a program placed in dir under name
fn program_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

// Hard link program into dir (no write handle for exec)
fn place_program(original: &Path, dir: &Path, name: &str) {
    let placed = program_path(dir, name);
    match std::fs::hard_link(original, &placed) {
        Ok(()) => {}
        // A copy onto the link would truncate the original
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            panic!("{} is placed twice", placed.display())
        }
        Err(error) => {
            eprintln!("forwarder test: {name} copied, not linked: {error}");
            std::fs::copy(original, &placed).unwrap();
        }
    }
}

// Fresh dir with the forwarder, and the scripted worker beside it
// under the production name when worker args are given
fn program_dir(name: &str, worker_args: Option<&[&str]>) -> PathBuf {
    let dir = test_dir(name);
    place_program(&ipc_forwarder(), &dir, FORWARDER_NAME);
    if let Some(args) = worker_args {
        place_program(&scripted_worker(), &dir, WORKER_NAME);
        std::fs::write(dir.join(WORKER_ARGS_FILE), args.join("\n") + "\n").unwrap();
    }
    dir
}

fn forwarder(dir: &Path, args: &[&str]) -> WorkerProgram {
    WorkerProgram::scripted(program_path(dir, FORWARDER_NAME), args)
}

fn path_arg(path: &Path) -> &str {
    path.to_str().expect("temp paths are UTF-8")
}

// One fault log line (index counts command replies from 1)
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fault {
    index: u64,
    kind: String,
    hold_ms: u64,
    request_id: u64,
    command: String,
}

fn faults(log: &Path) -> Vec<Fault> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(
            |line| match line.split_whitespace().collect::<Vec<_>>()[..] {
                [index, kind, hold_ms, request_id, command] => Fault {
                    index: index.parse().unwrap(),
                    kind: kind.to_owned(),
                    hold_ms: hold_ms.parse().unwrap(),
                    request_id: request_id.parse().unwrap(),
                    command: command.to_owned(),
                },
                _ => panic!("fault log line {line:?}"),
            },
        )
        .collect()
}

fn wait_for<T>(bound: Duration, mut found: impl FnMut() -> Option<T>) -> Option<T> {
    let started = Instant::now();
    loop {
        if let Some(value) = found() {
            return Some(value);
        }
        if started.elapsed() > bound {
            return None;
        }
        std::thread::sleep(FILE_POLL);
    }
}

#[test]
fn with_no_faults_the_forwarder_passes_replies_unchanged_and_worker_stderr_at_once() {
    // Command at another IPC version makes the worker write a stderr line
    let other_version = WORKER_IPC_VERSION + 1;
    let run = |program: &WorkerProgram| {
        let mut driven = Driven::start(program);
        let mut out = Vec::new();
        for body in [
            hello(),
            attach(),
            read(),
            WorkerCommand::Halt { timeout_ms: 1000 },
            WorkerCommand::ReadRegister { name: "pc".into() },
            WorkerCommand::Run,
        ] {
            driven.send(body);
            out.push(driven.reply().1);
        }
        driven.send_at(other_version, read());
        out.push(driven.reply().1);
        driven.send(WorkerCommand::Detach);
        out.push(driven.reply().1);
        driven.send(WorkerCommand::Shutdown);
        out.extend(driven.rest());
        assert_eq!(driven.finish(), Ended::Exited);
        let stderr: Vec<String> = driven.stderr_lines().into_iter().map(Into::into).collect();
        (out, stderr)
    };
    let (direct, direct_stderr) = run(&WorkerProgram::scripted(scripted_worker(), &[SCENARIO]));
    let dir = program_dir("plain", Some(&[SCENARIO]));
    let (forwarded, forwarded_stderr) = run(&forwarder(&dir, &["--delay-every", "0"]));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(direct.len(), 9);
    assert_eq!(
        forwarded,
        direct,
        "forwarded {:?}",
        forwarded
            .iter()
            .map(|line| String::from_utf8_lossy(line))
            .collect::<Vec<_>>()
    );
    let refusal = format!("a command came at version {other_version}");
    assert!(
        direct_stderr.iter().any(|line| line.contains(&refusal)),
        "{direct_stderr:?}"
    );
    assert_eq!(forwarded_stderr, direct_stderr);
}

#[test]
fn every_nth_reply_is_delayed_300_ms_and_logged_the_others_pass_at_once() {
    const EVERY: u64 = 3;
    const COMMANDS: u64 = 10;
    let dir = program_dir("delay", Some(&[SCENARIO]));
    let log = dir.join("faults");
    let mut driven = Driven::start(&forwarder(
        &dir,
        &[
            "--delay-every",
            &EVERY.to_string(),
            "--fault-log",
            path_arg(&log),
        ],
    ));
    driven.send(hello());
    driven.reply();
    // Reply index counts from the first reply after Ready
    let mut held = Vec::new();
    for index in 1..=COMMANDS {
        let (_, sent) = driven.send(if index == 1 { attach() } else { read() });
        let (at, _) = driven.reply();
        held.push((index, at - sent));
    }
    driven.send(WorkerCommand::Shutdown);
    driven.rest();
    driven.finish();
    let logged = faults(&log);
    let _ = std::fs::remove_dir_all(&dir);
    // Request ids start at 0 with Hello, so each equals its reply index
    let expected: Vec<Fault> = (1..=COMMANDS)
        .filter(|index| index.is_multiple_of(EVERY))
        .map(|index| Fault {
            index,
            kind: "delay".to_owned(),
            hold_ms: DELAY.as_millis() as u64,
            request_id: index,
            command: "ReadMemory".to_owned(),
        })
        .collect();
    assert_eq!(logged, expected);
    for (index, took) in held {
        if index.is_multiple_of(EVERY) {
            assert!(took >= DELAY, "reply {index} came after {took:?}");
        } else {
            assert!(took < DELAY, "reply {index} held {took:?}");
        }
    }
}

#[test]
fn a_command_reaches_the_worker_while_an_earlier_reply_is_held() {
    let dir = program_dir("pass", Some(&[SCENARIO]));
    let log = dir.join("faults");
    let mut driven = Driven::start(&forwarder(
        &dir,
        &["--delay-every", "2", "--fault-log", path_arg(&log)],
    ));
    driven.send(hello());
    driven.reply();
    driven.send(attach());
    driven.reply();
    // Reply 2 is held from its log line on
    let (held_id, _) = driven.send(read());
    wait_for(LINE_BOUND, || (!faults(&log).is_empty()).then_some(())).expect("reply 2 never held");
    let other_version = WORKER_IPC_VERSION + 1;
    driven.send_at(other_version, read());
    // Worker reads the next command and writes its refusal on stderr
    // before the held reply leaves, so the command was not held
    let refusal = format!("a command came at version {other_version}");
    let mut refused = None;
    let released = loop {
        match driven.next(LINE_BOUND) {
            Some((at, Line::Err(line))) if line.contains(&refusal) => refused = Some(at),
            Some((at, Line::Out(bytes))) if reply_of(&bytes).request_id == held_id => break at,
            Some((_, Line::Err(_) | Line::Out(_))) => {}
            other => panic!("held reply never came: {other:?}"),
        }
    };
    driven.send(WorkerCommand::Shutdown);
    driven.rest();
    driven.finish();
    let _ = std::fs::remove_dir_all(&dir);
    let refused = refused.expect("next command did not reach the worker while a reply was held");
    assert!(refused < released);
}

// Drive one forwarder until its first freeze line, then close its stdin
// return: fault log lines written by this run
fn first_freeze(dir: &Path, log: &Path) -> Vec<Fault> {
    let before = faults(log).len();
    let hold_file = dir.join("holds");
    let mut driven = Driven::start(&forwarder(
        dir,
        &[
            "--seed",
            SEED,
            "--freezes",
            "--fault-log",
            path_arg(log),
            "--hold-file",
            path_arg(&hold_file),
        ],
    ));
    driven.send(hello());
    driven.reply();
    let mut frozen = false;
    for index in 1..=FREEZE_SEARCH {
        driven.send(if index == 1 {
            attach()
        } else {
            WorkerCommand::ReadRegister { name: "pc".into() }
        });
        // Reply or freeze line, whichever comes first
        frozen = wait_for(LINE_BOUND, || {
            if faults(log).len() > before {
                return Some(true);
            }
            match driven.lines.try_recv() {
                Ok((_, Line::Out(_))) => Some(false),
                Ok((_, Line::Closed)) => panic!("forwarder output closed"),
                Ok((_, Line::Err(_))) | Err(_) => None,
            }
        })
        .expect("no reply and no freeze");
        if frozen {
            break;
        }
    }
    assert!(frozen, "no freeze in {FREEZE_SEARCH} replies");
    // Exits at once, not after the hold
    driven.close_stdin();
    let started = Instant::now();
    while !matches!(driven.next(LINE_BOUND), Some((_, Line::Closed)) | None) {}
    assert!(started.elapsed() < EXIT_BOUND, "exit waited for the hold");
    let worker = held_pids(&hold_file)
        .last()
        .copied()
        .expect("worker pid held");
    assert!(
        wait_for(WORKER_GONE_BOUND, || process_gone(worker)
            .unwrap_or(false)
            .then_some(()))
        .is_some(),
        "worker {worker} still runs"
    );
    faults(log)[before..].to_vec()
}

#[test]
fn freezes_follow_the_seed_and_a_logged_freeze_is_not_applied_again() {
    let dir = program_dir("freeze", Some(&[SCENARIO]));
    let first = first_freeze(&dir, &dir.join("faults-a"));
    let second = first_freeze(&dir, &dir.join("faults-b"));
    assert_eq!(first.len(), 1, "{first:?}");
    let freeze = &first[0];
    assert_eq!(
        (
            freeze.kind.as_str(),
            freeze.hold_ms,
            freeze.command.as_str()
        ),
        ("freeze", FIRST_FREEZE_MS, "ReadRegister")
    );
    assert!(
        (FREEZE_AFTER_MIN..FREEZE_AFTER_MIN + FREEZE_SPAN).contains(&freeze.index),
        "{freeze:?}"
    );
    assert_eq!(second, first);
    // Log already holding one freeze: only the 30 s one is left
    let log = dir.join("faults-c");
    std::fs::write(
        &log,
        format!(
            "{} freeze {FIRST_FREEZE_MS} {} {}\n",
            freeze.index, freeze.request_id, freeze.command
        ),
    )
    .unwrap();
    let after = first_freeze(&dir, &log);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(after.len(), 1, "{after:?}");
    assert_eq!(
        (after[0].kind.as_str(), after[0].hold_ms),
        ("freeze", SECOND_FREEZE_MS)
    );
}

#[test]
fn after_shutdown_every_held_reply_is_written_before_the_forwarder_exits() {
    let dir = program_dir("shutdown", Some(&[SCENARIO]));
    let mut driven = Driven::start(&forwarder(&dir, &["--delay-every", "1"]));
    driven.send(hello());
    driven.reply();
    // Worker exits while replies before Shutdown are held
    let commands = [attach(), read(), read(), WorkerCommand::Shutdown];
    let ids: Vec<u64> = commands
        .into_iter()
        .map(|body| driven.send(body).0)
        .collect();
    let replies: Vec<ReplyEnvelope> = driven.rest().iter().map(|line| reply_of(line)).collect();
    let ended = driven.finish();
    let code = driven.exit_status().code();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        replies
            .iter()
            .map(|reply| reply.request_id)
            .collect::<Vec<_>>(),
        ids
    );
    assert_eq!(replies.last().unwrap().body, WorkerReply::Shutdown);
    assert_eq!(ended, Ended::Exited);
    assert_eq!(code, Some(0));
    let stderr = driven.stderr_lines();
    assert!(
        !stderr
            .iter()
            .any(|line| line.starts_with("forwarder: worker")),
        "{stderr:?}"
    );
}

#[test]
fn replies_to_shutdown_and_cancel_are_counted_but_never_held() {
    const EVERY: u64 = 3;
    // Request ids start at 0 with Hello (id equals reply index)
    const CANCEL_AT: u64 = 3;
    const SHUTDOWN_AT: u64 = 9;
    let dir = program_dir("never-held", Some(&[SCENARIO]));
    let log = dir.join("faults");
    let mut driven = Driven::start(&forwarder(
        &dir,
        &[
            "--delay-every",
            &EVERY.to_string(),
            "--fault-log",
            path_arg(&log),
        ],
    ));
    driven.send(hello());
    driven.reply();
    // One at a time (runtime answers Cancel out of band)
    let mut took = Vec::new();
    for index in 1..=SHUTDOWN_AT {
        let body = match index {
            1 => attach(),
            CANCEL_AT => WorkerCommand::Cancel {
                target_request_id: CANCEL_AT - 1,
            },
            SHUTDOWN_AT => WorkerCommand::Shutdown,
            _ => read(),
        };
        let (request_id, sent) = driven.send(body);
        let (at, bytes) = driven.reply();
        assert_eq!(reply_of(&bytes).request_id, request_id);
        took.push((index, reply_of(&bytes).body, at - sent));
    }
    driven.rest();
    driven.finish();
    let logged = faults(&log);
    let _ = std::fs::remove_dir_all(&dir);
    // Cancel still counted (later replies keep their index)
    let expected: Vec<u64> = (1..=SHUTDOWN_AT)
        .filter(|index| index.is_multiple_of(EVERY) && ![CANCEL_AT, SHUTDOWN_AT].contains(index))
        .collect();
    assert_eq!(
        logged.iter().map(|fault| fault.index).collect::<Vec<_>>(),
        expected,
        "{logged:?}"
    );
    assert!(
        logged.iter().all(|fault| fault.request_id == fault.index),
        "{logged:?}"
    );
    for (index, body, took) in took {
        match index {
            CANCEL_AT => {
                assert!(matches!(body, WorkerReply::CancelAck { .. }), "{body:?}");
                assert!(took < DELAY, "Cancel reply held {took:?}");
            }
            SHUTDOWN_AT => {
                assert_eq!(body, WorkerReply::Shutdown);
                assert!(took < DELAY, "Shutdown reply held {took:?}");
            }
            _ if index.is_multiple_of(EVERY) => {
                assert!(took >= DELAY, "reply {index} came after {took:?}");
            }
            _ => assert!(took < DELAY, "reply {index} held {took:?}"),
        }
    }
}

#[test]
fn a_freeze_due_on_a_cancel_reply_falls_on_the_next_core_reply() {
    let dir = program_dir("cancel-freeze", Some(&[SCENARIO]));
    let due = first_freeze(&dir, &dir.join("faults-a"))[0].index;
    let log = dir.join("faults-b");
    let mut driven = Driven::start(&forwarder(
        &dir,
        &["--seed", SEED, "--freezes", "--fault-log", path_arg(&log)],
    ));
    driven.send(hello());
    driven.reply();
    // Same replies as the seeded run up to the freeze index
    for index in 1..due {
        driven.send(if index == 1 {
            attach()
        } else {
            WorkerCommand::ReadRegister { name: "pc".into() }
        });
        driven.reply();
    }
    // Cancel (core class) takes the freeze index
    let (_, sent) = driven.send(WorkerCommand::Cancel {
        target_request_id: due - 1,
    });
    let (at, bytes) = driven.reply();
    let body = reply_of(&bytes).body;
    assert!(matches!(body, WorkerReply::CancelAck { .. }), "{body:?}");
    assert!(at - sent < DELAY, "Cancel reply held {:?}", at - sent);
    driven.send(WorkerCommand::ReadRegister { name: "pc".into() });
    let logged = wait_for(LINE_BOUND, || {
        let logged = faults(&log);
        (!logged.is_empty()).then_some(logged)
    })
    .expect("no freeze");
    // Exits at once (not after the hold)
    driven.close_stdin();
    while !matches!(driven.next(LINE_BOUND), Some((_, Line::Closed)) | None) {}
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        logged
            .iter()
            .map(|fault| (fault.kind.as_str(), fault.index, fault.request_id))
            .collect::<Vec<_>>(),
        [("freeze", due + 1, due + 1)]
    );
}

#[test]
fn the_forwarder_ends_when_its_worker_dies_mid_run() {
    let dir = program_dir("crash", Some(&["crash-on-read"]));
    let mut driven = Driven::start(&forwarder(&dir, &["--delay-every", "0"]));
    driven.send(hello());
    driven.reply();
    driven.send(attach());
    let (_, attached) = driven.reply();
    assert!(matches!(
        reply_of(&attached).body,
        WorkerReply::Attached { .. }
    ));
    driven.send(read());
    assert!(driven.rest().is_empty());
    let ended = driven.finish();
    let code = driven.exit_status().code();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(ended, Ended::Exited);
    assert_eq!(code, Some(WORKER_CRASH_CODE));
    let stderr = driven.stderr_lines();
    let said = format!("forwarder: worker exited with code {WORKER_CRASH_CODE}");
    assert!(stderr.contains(&said.as_str()), "{stderr:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_worker_ended_by_kill_ends_the_forwarder_with_137_and_names_the_signal() {
    let dir = program_dir("killed", Some(&[SCENARIO]));
    let hold_file = dir.join("holds");
    let mut driven = Driven::start(&forwarder(&dir, &["--hold-file", path_arg(&hold_file)]));
    driven.send(hello());
    driven.reply();
    let worker =
        wait_for(LINE_BOUND, || held_pids(&hold_file).first().copied()).expect("no pid held");
    signal_pid(worker, "KILL").expect("worker killed");
    assert!(driven.rest().is_empty());
    let ended = driven.finish();
    let code = driven.exit_status().code();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(ended, Ended::Exited);
    assert_eq!(code, Some(SIGNAL_EXIT_BASE + SIGKILL));
    let stderr = driven.stderr_lines();
    let said = format!("forwarder: worker ended by signal {SIGKILL}");
    assert!(stderr.contains(&said.as_str()), "{stderr:?}");
}

#[test]
fn with_no_worker_beside_it_the_forwarder_says_the_worker_did_not_start() {
    let dir = program_dir("no-worker", None);
    let mut driven = Driven::start(&forwarder(&dir, &[]));
    assert!(driven.rest().is_empty());
    let ended = driven.finish();
    let code = driven.exit_status().code();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(ended, Ended::Exited);
    assert_eq!(code, Some(1));
    let stderr = driven.stderr_lines();
    assert!(
        stderr
            .iter()
            .any(|line| line.starts_with("forwarder: worker did not start: ")),
        "{stderr:?}"
    );
}

#[test]
fn the_hold_file_holds_the_worker_pid_not_the_forwarder_pid() {
    // This scenario logs its own pid at start
    let dir = program_dir("hold", None);
    let commands = dir.join("commands");
    place_program(&scripted_worker(), &dir, WORKER_NAME);
    std::fs::write(
        dir.join(WORKER_ARGS_FILE),
        format!("ignore-shutdown\n--command-log\n{}\n", path_arg(&commands)),
    )
    .unwrap();
    let hold_file = dir.join("holds");
    let mut driven = Driven::start(&forwarder(&dir, &["--hold-file", path_arg(&hold_file)]));
    let logged = wait_for(LINE_BOUND, || {
        std::fs::read_to_string(&commands)
            .unwrap_or_default()
            .lines()
            .find_map(|line| line.strip_prefix("pid ")?.trim().parse::<u32>().ok())
    })
    .expect("worker logged no pid");
    let held =
        wait_for(LINE_BOUND, || held_pids(&hold_file).first().copied()).expect("no pid held");
    let forwarder_pid = driven.pid();
    driven.close_stdin();
    driven.rest();
    let gone = wait_for(WORKER_GONE_BOUND, || {
        process_gone(logged).unwrap_or(false).then_some(())
    });
    let lines = held_pids(&hold_file).len();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(lines, 1);
    assert_eq!(held, logged);
    assert_ne!(held, forwarder_pid);
    assert!(gone.is_some(), "worker {logged} still runs");
}

// Forwarder and the scenario worker beside it in this dir
fn install_programs(dir: &Path) {
    place_program(&ipc_forwarder(), dir, FORWARDER_NAME);
    place_program(&scripted_worker(), dir, WORKER_NAME);
    std::fs::write(dir.join(WORKER_ARGS_FILE), format!("{SCENARIO}\n")).unwrap();
}

// Each placed program is the file of its original (no copy)
#[cfg(target_os = "linux")]
#[test]
fn each_placed_program_is_a_link_of_its_original() {
    use std::os::unix::fs::MetadataExt;

    let installed = test_dir("links-installed");
    install_programs(&installed);
    let listed = program_dir("links-listed", Some(&[SCENARIO]));
    let mut unlinked = Vec::new();
    for dir in [&listed, &installed] {
        for (name, original) in [
            (FORWARDER_NAME, ipc_forwarder()),
            (WORKER_NAME, scripted_worker()),
        ] {
            let placed = program_path(dir, name);
            let file = std::fs::metadata(&placed).unwrap();
            let source = std::fs::metadata(&original).unwrap();
            if (file.dev(), file.ino()) != (source.dev(), source.ino()) {
                unlinked.push(format!("{} vs {}", placed.display(), original.display()));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&listed);
    let _ = std::fs::remove_dir_all(&installed);
    assert!(
        unlinked.is_empty(),
        "not links of the original: {unlinked:?}"
    );
}

// opi-hub over the forwarder in this dir with these forwarder flags
async fn hub_over_forwarder(dir: &Path, args: &[&str]) -> MockHub {
    install_programs(dir);
    MockHub::with_config(
        "forwarder",
        SupervisorConfig {
            program: forwarder(dir, args),
            queue_capacity: SupervisorConfig::QUEUE_CAPACITY,
            startup_timeout: WORKER_START_BOUND,
            deadlines: CommandDeadlines::FROZEN,
            max_restarts: SupervisorConfig::MAX_RESTARTS,
            discovery_deadline: SupervisorConfig::DISCOVERY_DEADLINE,
        },
    )
    .await
}

// Attached session id on a scripted probe
async fn attached(client: &mut Client) -> super::Value {
    let response = client
        .call(
            "session.attach",
            json!({"client_id": "forwarder", "probe": "scripted-probe", "under_reset": false}),
            super::ATTACH_DEADLINE,
        )
        .await
        .unwrap_or_else(|error| panic!("attach: {}", error.describe()));
    let result = response.result.expect("attached");
    result["status"]["session_id"].clone()
}

// Halt on the session (core class, so a freeze overruns its deadline)
// return: error code, none on success
async fn halt(client: &mut Client, session: &super::Value) -> Option<i32> {
    let response = client
        .call("debug.halt", json!({"session_id": session}), CALL_DEADLINE)
        .await
        .unwrap_or_else(|error| panic!("halt: {}", error.describe()));
    response.error.map(|error| error.code)
}

// Rerun one hub test as a child with timing on, in a fresh dir
// return: child stdout, child stderr and the dir
fn hub_child(test: &str, name: &str) -> (String, String, PathBuf) {
    let dir = test_dir(name);
    let child = opi_spawn::rerun_watched(
        test,
        &[
            (CHILD_DIR, dir.as_os_str()),
            (TIMING_ENV, std::ffi::OsStr::new("1")),
        ],
    )
    .unwrap();
    let output =
        opi_spawn::wait_rerun(child, HUB_CHILD_BOUND).expect("the opi-hub child did not finish");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{stdout}\n{stderr}");
    (stdout, stderr, dir)
}

// TIMING lines of one kind (libtest may print before a line)
fn timing<'a>(stderr: &'a str, kind: &str) -> Vec<&'a str> {
    stderr
        .lines()
        .filter_map(|line| line.find("TIMING ").map(|at| &line[at..]))
        .filter(|line| line.split_whitespace().nth(1) == Some(kind))
        .collect()
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    line.split_whitespace()
        .find_map(|part| part.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or_else(|| panic!("no {key} in {line}"))
}

// Halt until both freezes passed and a halt succeeds after the second
async fn freeze_child(dir: &Path) {
    let log = dir.join("faults");
    let hold_file = dir.join("holds");
    let hub = hub_over_forwarder(
        dir,
        &[
            "--seed",
            SEED,
            "--freezes",
            "--fault-log",
            path_arg(&log),
            "--hold-file",
            path_arg(&hold_file),
        ],
    )
    .await;
    let stop = Arc::new(AtomicBool::new(false));
    let watch = {
        let (stop, hold_file) = (stop.clone(), hold_file.clone());
        std::thread::spawn(move || stray_workers(&hold_file, &stop))
    };
    let mut client = Client::connect(&hub.at()).await.unwrap();
    let session = attached(&mut client).await;
    let started = Instant::now();
    let mut timed_out = 0;
    loop {
        assert!(started.elapsed() < FREEZE_RUN_BOUND, "{:?}", faults(&log));
        let both = faults(&log).len() == 2;
        match halt(&mut client, &session).await {
            Some(OPERATION_TIMEOUT) => timed_out += 1,
            None if both => break,
            _ => {}
        }
    }
    hub.task.shutdown().await;
    // Wait out the last restart watch window
    tokio::time::sleep(HOLD_POLL * 2).await;
    stop.store(true, Ordering::Relaxed);
    let strays = watch.join().unwrap();
    assert!(strays.is_empty(), "earlier workers still alive: {strays:?}");
    println!("{TIMED_OUT_CALLS}{timed_out}");
}

#[tokio::test]
async fn a_hub_over_the_forwarder_restarts_its_worker_after_each_freeze() {
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        opi_spawn::exit_with_parent();
        return freeze_child(Path::new(&dir)).await;
    }
    let (stdout, stderr, dir) = hub_child(FREEZE_TEST, "hub-freeze");
    let logged = faults(&dir.join("faults"));
    let _ = std::fs::remove_dir_all(&dir);
    let holds: Vec<u64> = logged.iter().map(|fault| fault.hold_ms).collect();
    assert_eq!(holds, [FIRST_FREEZE_MS, SECOND_FREEZE_MS], "{logged:?}");
    for fault in &logged {
        assert_eq!(fault.command, "Halt", "{fault:?}");
    }
    // Each freeze: one exchange past its deadline, one counted restart
    let timeouts: Vec<&str> = timing(&stderr, "hub-worker")
        .into_iter()
        .filter(|line| field(line, "outcome") == "timeout")
        .collect();
    assert_eq!(timeouts.len(), 2, "{stderr}");
    let restarts = timing(&stderr, "hub-worker-restart");
    assert_eq!(restarts.len(), 2, "{stderr}");
    for line in &restarts {
        assert_eq!(field(line, "cause"), "timeout", "{line}");
        assert_eq!(field(line, "outcome"), "ok", "{line}");
    }
    // Each freeze lands on a core-class client call, never a status poll,
    // and that call gets the core deadline error
    for line in &timeouts {
        assert_ne!(field(line, "command"), "Status", "{line}");
    }
    let timed_out: usize = stdout
        .lines()
        .find_map(|line| line.find(TIMED_OUT_CALLS).map(|at| &line[at..]))
        .and_then(|line| line[TIMED_OUT_CALLS.len()..].trim().parse().ok())
        .expect("child reported no timed out calls");
    assert_eq!(timed_out, timeouts.len(), "{stderr}");
    // Stops after a deadline (class is not none) are core-class stops
    // The hub stop may abort a status poll in flight: its line is not one
    let before_hub_stop = stderr
        .find("stop: committed ")
        .map_or(stderr.as_str(), |at| &stderr[..at]);
    let stops: Vec<&str> = before_hub_stop
        .lines()
        .filter_map(|line| line.find("stop: worker generation ").map(|at| &line[at..]))
        .filter(|line| !line.contains("class=none"))
        .collect();
    assert_eq!(stops.len(), 2, "{stderr}");
    for stop in &stops {
        assert!(stop.contains("class=core"), "{stop}");
    }
    // 5 s hold ends inside the 5 s release bound: hub Shutdown answered
    // 30 s hold outlasts it and is killed
    let words: Vec<&str> = stops
        .iter()
        .map(|stop| stop.split_whitespace().nth(4).unwrap_or_default())
        .collect();
    assert_eq!(words, ["released", "killed"], "{stops:?}");
    let workers = timing(&stderr, "worker");
    assert!(!workers.is_empty(), "no worker timing line: {stderr}");
    for line in workers {
        assert_eq!(field(line, "engine"), "scripted", "{line}");
    }
}

// Killed parent test child starts the forwarder by the named parent
// then wait to be killed
#[cfg(target_os = "linux")]
async fn killed_parent_child(dir: &Path) {
    let hold_file = dir.join("holds");
    let args = ["--hold-file", path_arg(&hold_file)];
    let kind = std::env::var(PARENT_KIND).unwrap();
    if kind == DRIVEN_PARENT {
        install_programs(dir);
        let _driven = Driven::start(&forwarder(dir, &args));
        std::fs::write(dir.join(READY_FILE), "").unwrap();
        std::thread::sleep(HUB_CHILD_BOUND);
    } else if kind == HUB_PARENT {
        let hub = hub_over_forwarder(dir, &args).await;
        let mut client = Client::connect(&hub.at()).await.unwrap();
        attached(&mut client).await;
        std::fs::write(dir.join(READY_FILE), "").unwrap();
        tokio::time::sleep(HUB_CHILD_BOUND).await;
    } else {
        panic!("unknown parent kind {kind}");
    }
}

// Kill a watched child whose forwarder holds a worker, then wait
// until neither runs
#[cfg(target_os = "linux")]
fn kill_forwarder_parent(kind: &str) {
    let dir = test_dir(&format!("killed-{kind}"));
    let hold_file = dir.join("holds");
    let mut middle = opi_spawn::rerun_watched(
        KILLED_PARENT_TEST,
        &[
            (CHILD_DIR, dir.as_os_str()),
            (PARENT_KIND, std::ffi::OsStr::new(kind)),
        ],
    )
    .unwrap();
    let ready = wait_for(LINE_BOUND, || dir.join(READY_FILE).exists().then_some(()));
    // Newest held worker whose forwarder the middle started
    let held = wait_for(LINE_BOUND, || {
        held_pids(&hold_file).into_iter().rev().find_map(|worker| {
            let forwarder = opi_spawn::parent_pid(worker)?;
            (opi_spawn::parent_pid(forwarder)? == middle.id()).then_some([worker, forwarder])
        })
    });
    let pids = held.map_or_else(Vec::new, Vec::from);
    let started = opi_spawn::process_start_times(&pids).unwrap();
    let live = started.iter().all(Option::is_some);
    middle.kill().unwrap();
    middle.wait().unwrap();
    let gone = wait_for(WORKER_GONE_BOUND, || {
        let now = opi_spawn::process_start_times(&pids).unwrap();
        let ended = now
            .iter()
            .zip(&started)
            .all(|(now, then)| now.is_none() || now != then);
        ended.then_some(())
    });
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ready.is_some(), "{kind}: the child never got ready");
    assert!(
        held.is_some(),
        "{kind}: no held worker under a forwarder of the child"
    );
    assert!(live, "{kind}: forwarder or worker ended before the kill");
    assert!(
        gone.is_some(),
        "{kind}: forwarder or worker still runs: {pids:?}"
    );
}

// Forwarder and worker end once the process that started them dies
// (driven by the test code or supervised by a hub)
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_killed_parent_leaves_no_forwarder_or_worker() {
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        opi_spawn::exit_with_parent();
        return killed_parent_child(Path::new(&dir)).await;
    }
    for kind in [DRIVEN_PARENT, HUB_PARENT] {
        kill_forwarder_parent(kind);
    }
}

async fn delay_child(dir: &Path) {
    let log = dir.join("faults");
    let hub = hub_over_forwarder(
        dir,
        &[
            "--delay-every",
            &HUB_DELAY_EVERY.to_string(),
            "--fault-log",
            path_arg(&log),
        ],
    )
    .await;
    let mut client = Client::connect(&hub.at()).await.unwrap();
    let session = attached(&mut client).await;
    for _ in 0..HUB_HALTS {
        assert_eq!(halt(&mut client, &session).await, None);
    }
    hub.task.shutdown().await;
}

#[tokio::test]
async fn hub_exchange_times_carry_the_forwarder_delay() {
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        opi_spawn::exit_with_parent();
        return delay_child(Path::new(&dir)).await;
    }
    let (_, stderr, dir) = hub_child(DELAY_TEST, "hub-delay");
    let logged = faults(&dir.join("faults"));
    let _ = std::fs::remove_dir_all(&dir);
    // Exchange time by request id (one worker, so ids are unique)
    let exchanges: Vec<(u64, u128)> = timing(&stderr, "hub-worker")
        .into_iter()
        .map(|line| {
            (
                field(line, "request_id").parse().unwrap(),
                field(line, "exchange_us").parse().unwrap(),
            )
        })
        .collect();
    assert!(exchanges.len() as u64 > HUB_HALTS, "{stderr}");
    // Every Nth reply held (final Shutdown reply counted, never held)
    let indexes: Vec<u64> = logged.iter().map(|fault| fault.index).collect();
    let expected: Vec<u64> = (1..=indexes.len() as u64)
        .map(|nth| nth * HUB_DELAY_EVERY)
        .collect();
    assert_eq!(indexes, expected, "{logged:?}");
    let delayed: Vec<u64> = logged
        .iter()
        .map(|fault| {
            assert_eq!(fault.kind, "delay", "{fault:?}");
            fault.request_id
        })
        .collect();
    let delay_us = DELAY.as_micros();
    let (held, passed): (Vec<_>, Vec<_>) = exchanges
        .iter()
        .partition(|(request_id, _)| delayed.contains(request_id));
    assert!(
        held.len() as u64 >= HUB_HALTS / HUB_DELAY_EVERY,
        "{logged:?}"
    );
    let floor = passed.iter().map(|(_, us)| us).min().copied().unwrap();
    for (request_id, us) in passed {
        assert!(us < delay_us, "request {request_id} took {us} us");
    }
    for (request_id, us) in held {
        assert!(us >= floor + delay_us, "request {request_id} took {us} us");
    }
}

// Seed whose freeze indexes are pinned below
const PINNED_SEED: &str = "1";
// Index FREEZE_AFTER_MIN + SplitMix64 draw % FREEZE_SPAN, from arm point
// Seed 1 first draw 0x910a_2dec_8902_5cc1 gives 45, reseed 2 gives 50
const PINNED_FIRST_FREEZE: u64 = 45;
const PINNED_SECOND_FREEZE: u64 = 50;
// Replies read before the armed run creates its arm file
const ARM_AFTER: u64 = 10;

// Attach first, then pc reads up to count command replies
fn core_commands(count: u64) -> Vec<WorkerCommand> {
    (1..=count)
        .map(|index| {
            if index == 1 {
                attach()
            } else {
                WorkerCommand::ReadRegister { name: "pc".into() }
            }
        })
        .collect()
}

// Seeded freeze run after Hello, stdin closed at first freeze or end
// return: fault log lines written by this run
fn freeze_run(dir: &Path, log: &Path, commands: Vec<WorkerCommand>) -> Vec<Fault> {
    armed_freeze_run(dir, log, None, commands)
}

// Freeze run plus arm file, created after the given replies
// None means the run never creates it
fn armed_freeze_run(
    dir: &Path,
    log: &Path,
    arm: Option<(&Path, Option<u64>)>,
    commands: Vec<WorkerCommand>,
) -> Vec<Fault> {
    let before = faults(log).len();
    let mut args = vec![
        "--seed",
        PINNED_SEED,
        "--freezes",
        "--fault-log",
        path_arg(log),
    ];
    if let Some((file, _)) = arm {
        args.extend(["--arm-file", path_arg(file)]);
    }
    let mut driven = Driven::start(&forwarder(dir, &args));
    driven.send(hello());
    driven.reply();
    'commands: for (answered, body) in (0_u64..).zip(commands) {
        if let Some((file, Some(after))) = arm
            && answered == after
        {
            std::fs::write(file, "").unwrap();
        }
        let (request_id, sent) = driven.send(body);
        // Final reply of this command or a freeze line, whichever comes first
        loop {
            if faults(log).len() > before {
                break 'commands;
            }
            assert!(
                sent.elapsed() < LINE_BOUND,
                "no reply to {request_id} and no freeze"
            );
            match driven.next(FILE_POLL) {
                Some((_, Line::Out(bytes))) => {
                    let reply = reply_of(&bytes);
                    if reply.request_id == request_id
                        && !matches!(reply.body, WorkerReply::FlashProgress { .. })
                    {
                        break;
                    }
                }
                Some((_, Line::Closed)) => panic!("forwarder output closed"),
                Some((_, Line::Err(_))) | None => {}
            }
        }
    }
    driven.close_stdin();
    while !matches!(driven.next(LINE_BOUND), Some((_, Line::Closed)) | None) {}
    faults(log)[before..].to_vec()
}

fn freeze(index: u64, hold_ms: u64, request_id: u64, command: &str) -> Fault {
    Fault {
        index,
        kind: "freeze".to_owned(),
        hold_ms,
        request_id,
        command: command.to_owned(),
    }
}

#[test]
fn seed_1_freezes_reply_45_then_reply_50_once_one_freeze_is_logged() {
    let dir = program_dir("pinned", Some(&[SCENARIO]));
    let first = freeze_run(&dir, &dir.join("faults-a"), core_commands(FREEZE_SEARCH));
    // Log already holding one freeze: the 30 s one, reseeded
    let log = dir.join("faults-b");
    std::fs::write(
        &log,
        format!(
            "{PINNED_FIRST_FREEZE} freeze {FIRST_FREEZE_MS} {PINNED_FIRST_FREEZE} ReadRegister\n"
        ),
    )
    .unwrap();
    let second = freeze_run(&dir, &log, core_commands(FREEZE_SEARCH));
    let _ = std::fs::remove_dir_all(&dir);
    // Request ids start at 0 with Hello, so each equals its reply index
    assert_eq!(
        first,
        [freeze(
            PINNED_FIRST_FREEZE,
            FIRST_FREEZE_MS,
            PINNED_FIRST_FREEZE,
            "ReadRegister"
        )]
    );
    assert_eq!(
        second,
        [freeze(
            PINNED_SECOND_FREEZE,
            SECOND_FREEZE_MS,
            PINNED_SECOND_FREEZE,
            "ReadRegister"
        )]
    );
}

#[test]
fn an_armed_forwarder_freezes_nothing_while_its_arm_file_is_absent() {
    let dir = program_dir("unarmed", Some(&[SCENARIO]));
    let arm = dir.join("armed");
    let logged = armed_freeze_run(
        &dir,
        &dir.join("faults"),
        Some((&arm, None)),
        core_commands(FREEZE_SEARCH),
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(logged.is_empty(), "{logged:?}");
}

#[test]
fn seed_1_armed_after_reply_10_freezes_reply_55() {
    let dir = program_dir("armed", Some(&[SCENARIO]));
    let arm = dir.join("armed");
    let logged = armed_freeze_run(
        &dir,
        &dir.join("faults"),
        Some((&arm, Some(ARM_AFTER))),
        core_commands(ARM_AFTER + FREEZE_SEARCH),
    );
    let _ = std::fs::remove_dir_all(&dir);
    let at = ARM_AFTER + PINNED_FIRST_FREEZE;
    assert_eq!(logged, [freeze(at, FIRST_FREEZE_MS, at, "ReadRegister")]);
}

#[test]
fn seed_1_with_its_arm_file_there_freezes_reply_45_then_reply_50_once_one_freeze_is_logged() {
    let dir = program_dir("arm-there", Some(&[SCENARIO]));
    let arm = dir.join("armed");
    std::fs::write(&arm, "").unwrap();
    let first = armed_freeze_run(
        &dir,
        &dir.join("faults-a"),
        Some((&arm, None)),
        core_commands(FREEZE_SEARCH),
    );
    // Restarted worker forwarder: arm file there, one freeze logged
    let log = dir.join("faults-b");
    std::fs::write(
        &log,
        format!(
            "{PINNED_FIRST_FREEZE} freeze {FIRST_FREEZE_MS} {PINNED_FIRST_FREEZE} ReadRegister\n"
        ),
    )
    .unwrap();
    let second = armed_freeze_run(&dir, &log, Some((&arm, None)), core_commands(FREEZE_SEARCH));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        (first, second),
        (
            vec![freeze(
                PINNED_FIRST_FREEZE,
                FIRST_FREEZE_MS,
                PINNED_FIRST_FREEZE,
                "ReadRegister"
            )],
            vec![freeze(
                PINNED_SECOND_FREEZE,
                SECOND_FREEZE_MS,
                PINNED_SECOND_FREEZE,
                "ReadRegister"
            )]
        )
    );
}

#[test]
fn a_freeze_due_on_a_status_poll_lands_on_the_next_core_command() {
    let dir = program_dir("status-poll", Some(&[SCENARIO]));
    let log = dir.join("faults");
    // Reply 45 answers a status poll (not core), reply 46 a register read
    let mut commands = core_commands(PINNED_FIRST_FREEZE - 1);
    commands.push(WorkerCommand::Status);
    commands.extend(core_commands(FREEZE_SEARCH).into_iter().skip(1));
    let logged = freeze_run(&dir, &log, commands);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        logged,
        [freeze(
            PINNED_FIRST_FREEZE + 1,
            FIRST_FREEZE_MS,
            PINNED_FIRST_FREEZE + 1,
            "ReadRegister"
        )]
    );
}

#[test]
fn flash_progress_lines_past_the_first_are_never_frozen() {
    let dir = program_dir("progress", Some(&[SCENARIO]));
    let log = dir.join("faults");
    // Scripted worker reads the image length
    let image = dir.join("image.hex");
    std::fs::write(&image, [0]).unwrap();
    // Flash first line is reply 44, its later progress and result lines
    // answer no command the forwarder still holds
    let flash_id = PINNED_FIRST_FREEZE - 1;
    let mut commands = core_commands(flash_id - 1);
    commands.push(WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: path_arg(&image).into(),
        format: opi_protocol::ImageFormat::Hex,
        base_address: None,
        verify: false,
        runs: Vec::new(),
        reset: opi_protocol::ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    });
    commands.extend(core_commands(FREEZE_SEARCH).into_iter().skip(1));
    let logged = freeze_run(&dir, &log, commands);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(logged.len(), 1, "{logged:?}");
    let landed = &logged[0];
    // First read after the flash (request id follows the flash id)
    assert_eq!(
        (
            landed.kind.as_str(),
            landed.hold_ms,
            landed.request_id,
            landed.command.as_str()
        ),
        ("freeze", FIRST_FREEZE_MS, flash_id + 1, "ReadRegister"),
        "{landed:?}"
    );
    // Past flash lines: at least two progress lines, then its result
    assert!(landed.index > PINNED_FIRST_FREEZE + 1, "{landed:?}");
}
