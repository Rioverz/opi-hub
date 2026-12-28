use std::sync::Arc;
use std::time::Duration;

use opi_protocol::{
    CommandDeadlines, IdentityConfidence, TargetProvenance, TargetTransport, WorkerErrorCode,
};

use super::flow::{LossExchange, loss_line, recover_line};
use super::test_driver::{self, TestHub};
use super::*;
use crate::test_child::child_stderr;
use crate::worker::SupervisorConfig;

// Child runs the cases, the parent reads its opi-hub lines
const CHILD: &str = "OPI_HUB_TEST_LOG_LINES_CHILD";
// Hang stop only (each child starts real workers or none)
const CHILD_BOUND: Duration = Duration::from_mins(2);
// Scripted worker start (as the rpc tests take it under load)
const SCRIPTED_START: Duration = Duration::from_secs(27);
const LOST: &str = "scripted lost command";

fn probe(selector: &str) -> ProbeRecord {
    ProbeRecord {
        selector: selector.into(),
        serial: Some(selector.to_uppercase()),
        firmware: None,
        capabilities: vec!["cmsis-dap".into()],
        connection_state: ConnectionState::Available,
    }
}

fn test_hub() -> TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory> {
    TestHub::new(
        ScriptedDiscoverySource::probes(vec![probe("a")]),
        ScriptedWorkerFactory::default(),
    )
    .with_session_ids(Box::new(crate::coordinator::SequentialSessionIds::default()))
}

fn attach_command() -> WorkerCommand {
    WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: false,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    }
}

// Exact F072 target, so flash is allowed
fn f072() -> TargetIdentity {
    TargetIdentity {
        probe_rs_target: "STM32F072RB".into(),
        transport: TargetTransport::Swd.into(),
        provenance: TargetProvenance::Builtin,
        identity_confidence: Some(IdentityConfidence::Resolved),
        identity_warning: None,
    }
}

// Session on probe a, attached to the F072
fn attached(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
) -> SessionId {
    let reservation = test_driver::reserve_probe(&mut *hub, "a").unwrap();
    let record = probe("a");
    let worker = test_driver::start_reserved_worker(&mut *hub, &reservation, &record).unwrap();
    let reply = worker.execute(attach_command()).unwrap();
    let attachment = Attachment {
        target: Some(f072()),
        command: Some(attach_command()),
        facts: SessionFacts::from_attached(&attach_command(), &reply),
        reported: None,
    };
    hub.install_reserved(reservation, record, attachment, worker, owner, true)
        .unwrap()
}

fn read_command() -> WorkerCommand {
    WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    }
}

fn program_command() -> WorkerCommand {
    WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: "image.bin".into(),
        format: opi_protocol::ImageFormat::Raw,
        base_address: Some(0x0800_0000),
        verify: true,
        runs: Vec::new(),
        reset: opi_protocol::ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    }
}

// Access that closes the session as the rebuild starts its replacement
struct ClosesOnStart<'a> {
    hub: &'a mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    session: SessionId,
}

impl HubAccess<ScriptedWorker> for ClosesOnStart<'_> {
    type Door = NoDoor;

    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<ScriptedWorker>) -> R) -> R {
        (&mut *self.hub).with(f)
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        (&mut *self.hub).discover()
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<ScriptedWorker, WorkerError> {
        let session = self.session;
        (&mut *self.hub).with(|h| drop(h.close_session(session).unwrap()));
        (&mut *self.hub).start(probe)
    }

    fn wait_deadlines(&self) -> WaitDeadlines {
        self.hub.wait_deadlines
    }
}

// Case: name, loss line after session id (None for no line), word
const CASES: [(&str, Option<&str>, &str); 5] = [
    (
        "typed-read",
        Some("command failed: access_fault: scripted lost command"),
        "rebuilt",
    ),
    (
        "status-typed",
        Some("post-flash status failed: core_state_unknown: scripted lost command"),
        "rebuilt",
    ),
    (
        "status-timeout",
        Some("post-flash status failed: timeout"),
        "detached",
    ),
    (
        "start-failed",
        Some("command failed: access_fault: scripted lost command"),
        "start-failed",
    ),
    ("closed", None, "closed"),
];

// Child half: each case on its own hub, between case marker lines
fn run_cases() {
    for (name, _, _) in CASES {
        let mut hub = test_hub();
        let owner = ConnectionCredential::issue();
        let session = attached(&mut hub, &owner);
        let script = Arc::clone(hub.workers.script());
        eprintln!("case {name} session {session}");
        match name {
            "typed-read" | "start-failed" => {
                script.set_lose_commands(true);
                script.set_start_fails(name == "start-failed");
                let read = test_driver::execute_command(
                    &mut hub,
                    session,
                    &owner,
                    Method::DebugReadMemory,
                    read_command(),
                );
                assert!(read.is_err(), "{name}: {read:?}");
            }
            "status-typed" | "status-timeout" => {
                if name == "status-typed" {
                    script.lose_next_status();
                } else {
                    script.set_status(Err(WorkerError::Timeout));
                }
                let flashed = test_driver::execute_command(
                    &mut hub,
                    session,
                    &owner,
                    Method::FlashProgram,
                    program_command(),
                );
                assert!(flashed.is_ok(), "{name}: {flashed:?}");
            }
            _ => {
                let access = ClosesOnStart {
                    hub: &mut hub,
                    session,
                };
                let _ = test_driver::handle_loss(access, session, HubLoss::WorkerCrashed);
            }
        }
        eprintln!("case {name} done");
    }
}

// Lines from head on (libtest may print first on a line)
fn lines_from<'a>(text: &'a str, head: &str) -> Vec<&'a str> {
    text.lines()
        .filter_map(|line| line.find(head).map(|at| &line[at..]))
        .collect()
}

// Text between the case markers, and the case session id
fn case_part<'a>(stderr: &'a str, name: &str) -> (&'a str, String) {
    let head = format!("case {name} session ");
    let start = stderr.find(&head).unwrap_or_else(|| panic!("{stderr}"));
    let end = stderr
        .find(&format!("case {name} done"))
        .unwrap_or_else(|| panic!("{stderr}"));
    let part = &stderr[start..end];
    let session = part.lines().next().unwrap()[head.len()..].trim().to_owned();
    (part, session)
}

// Word of a recover line for session, its time checked as whole ms
fn recover_word<'a>(line: &'a str, session: &str) -> &'a str {
    let rest = line
        .strip_prefix(&format!("recover: session {session}: "))
        .unwrap_or_else(|| panic!("{line}"));
    let (word, ms) = rest.split_once(" in ").unwrap_or_else(|| panic!("{line}"));
    let ms = ms.strip_suffix(" ms").unwrap_or_else(|| panic!("{line}"));
    assert!(ms.parse::<u64>().is_ok(), "{line}");
    word
}

// Each loss logs one loss line (exchange, error) before its recover line
// Timing on or off, with timing on the recover word is hub-rebuild word
#[test]
fn a_loss_writes_its_loss_line_then_one_recover_line() {
    const TEST: &str =
        "sessions::log_lines_tests::a_loss_writes_its_loss_line_then_one_recover_line";
    if std::env::var_os(CHILD).is_some() {
        run_cases();
        return;
    }
    for timing in [false, true] {
        let stderr = child_stderr(TEST, CHILD, CHILD_BOUND, timing);
        for (name, loss, word) in CASES {
            let (part, session) = case_part(&stderr, name);
            let losses = lines_from(part, "loss: session ");
            let expected: Vec<String> = loss
                .map(|loss| format!("loss: session {session}: {loss}"))
                .into_iter()
                .collect();
            assert_eq!(losses, expected, "{name} timing {timing}: {stderr}");
            let recovers = lines_from(part, "recover: session ");
            assert_eq!(recovers.len(), 1, "{name} timing {timing}: {stderr}");
            assert_eq!(recover_word(recovers[0], &session), word, "{name}");
            if let Some(loss) = losses.first() {
                assert!(
                    part.find(loss).unwrap() < part.find(recovers[0]).unwrap(),
                    "{name}: {part}"
                );
            }
            let rebuilds = lines_from(part, "TIMING hub-rebuild ");
            if timing {
                assert_eq!(rebuilds.len(), 1, "{name}: {part}");
                assert!(
                    rebuilds[0].ends_with(&format!(" outcome={word}")),
                    "{name}: {}",
                    rebuilds[0]
                );
            } else {
                assert_eq!(rebuilds, Vec::<&str>::new(), "{name}");
            }
        }
    }
}

// Detail of every worker error a loss line can name
#[test]
fn the_loss_line_names_the_exchange_and_the_worker_error() {
    let session = SessionId::from_be_bytes(7_u128.to_be_bytes());
    let typed = |code| WorkerError::Typed {
        code,
        message: LOST.into(),
        target_state_uncertain: TargetStateKnowledge::Uncertain,
        flash_unchanged: false,
        verify_effect: None,
    };
    let errors = [
        (WorkerError::Timeout, "timeout".to_owned()),
        (
            typed(WorkerErrorCode::AccessFault),
            format!("access_fault: {LOST}"),
        ),
        (
            WorkerError::WriteFault {
                code: WorkerErrorCode::AccessFault,
                message: LOST.into(),
                target_state_uncertain: TargetStateKnowledge::Uncertain,
                address: 0x2000_0010,
                completed_bytes: 16,
            },
            format!("access_fault: {LOST}"),
        ),
        (
            WorkerError::ReadFault {
                code: WorkerErrorCode::CoreStateUnknown,
                message: LOST.into(),
                target_state_uncertain: TargetStateKnowledge::Uncertain,
                address: 0x2000_0010,
            },
            format!("core_state_unknown: {LOST}"),
        ),
        (
            WorkerError::Crashed,
            "worker exited before replying".to_owned(),
        ),
        (
            WorkerError::Ipc("pipe closed".into()),
            "worker IPC failed: pipe closed".to_owned(),
        ),
        (WorkerError::QueueFull, "worker queue is full".to_owned()),
        (WorkerError::Stopped, "supervisor is stopped".to_owned()),
        (
            WorkerError::Aborted,
            "worker request was aborted".to_owned(),
        ),
    ];
    for (exchange, word) in [
        (LossExchange::Command, "command"),
        (LossExchange::PostFlashStatus, "post-flash status"),
    ] {
        for (error, detail) in &errors {
            assert_eq!(
                loss_line(session, exchange, error),
                format!("loss: session {session}: {word} failed: {detail}"),
                "{error:?}"
            );
        }
    }
}

// Every outcome word of the recover line is the hub-rebuild word
#[test]
fn every_recover_word_is_the_rebuild_line_word() {
    let session = SessionId::from_be_bytes(7_u128.to_be_bytes());
    let total = Duration::from_micros(12_345_678);
    for outcome in [
        RebuildOutcome::Rebuilt,
        RebuildOutcome::Detached,
        RebuildOutcome::Failed,
        RebuildOutcome::StartFailed,
        RebuildOutcome::Closed,
        RebuildOutcome::Retrying,
    ] {
        let timing_line = rebuild_line(
            0,
            HubLoss::WorkerCrashed,
            &RebuildTiming::default(),
            total,
            outcome,
        );
        let timing_word = timing_line.rsplit_once(" outcome=").unwrap().1;
        assert_eq!(
            recover_line(session, outcome, total),
            format!("recover: session {session}: {timing_word} in 12345 ms")
        );
    }
}

// Real supervisor over scripted worker, two probes, one serial each
fn two_probe_state() -> crate::RpcState {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(
            opi_spawn::scripted_worker(),
            &["--scripted-probes", "success,success"],
        ),
        queue_capacity: 4,
        startup_timeout: SCRIPTED_START,
        deadlines: CommandDeadlines::uniform(Duration::from_secs(1)),
        max_restarts: 0,
        discovery_deadline: SCRIPTED_START,
    };
    crate::RpcState::with_supervisor(config, Arc::new(crate::StaticTargetCatalog::default()))
}

// Pid of a stop or start line
fn pid_of(line: &str) -> u32 {
    let pid = line
        .split_whitespace()
        .find_map(|part| part.strip_prefix("pid="))
        .or_else(|| line.rsplit_once("worker pid ").map(|(_, pid)| pid))
        .unwrap_or_else(|| panic!("no pid in {line}"));
    pid.trim().parse().unwrap()
}

// Two sessions, one rebuilt: its id keys old stop, new start, recover
// The other session keys none of these lines
#[test]
fn a_rebuild_is_read_by_its_session_id_alone() {
    const TEST: &str = "sessions::log_lines_tests::a_rebuild_is_read_by_its_session_id_alone";
    if std::env::var_os(CHILD).is_some() {
        let state = two_probe_state();
        let owner = ConnectionCredential::issue();
        eprintln!("case keyed begin");
        let attach =
            |probe| test_driver::attach_target(&state, probe, &owner, attach_command()).unwrap();
        let rebuilt = attach("scripted-probe-0");
        let other = attach("scripted-probe-1");
        eprintln!("case keyed sessions {rebuilt} {other}");
        test_driver::handle_loss(&state, rebuilt, HubLoss::OutcomeUncertain).unwrap();
        eprintln!("case keyed done");
        return;
    }
    let stderr = child_stderr(TEST, CHILD, CHILD_BOUND, false);
    let start = stderr
        .find("case keyed begin")
        .unwrap_or_else(|| panic!("{stderr}"));
    let end = stderr
        .find("case keyed done")
        .unwrap_or_else(|| panic!("{stderr}"));
    let part = &stderr[start..end];
    let ids =
        lines_from(part, "case keyed sessions ")[0]["case keyed sessions ".len()..].to_owned();
    let (rebuilt, other) = ids.trim().split_once(' ').unwrap();
    let keyed = |session: &str| -> Vec<&str> {
        part.lines()
            .filter_map(|line| {
                [
                    "stop: worker generation ",
                    "start: session ",
                    "recover: session ",
                ]
                .iter()
                .find_map(|head| line.find(head).map(|at| &line[at..]))
            })
            .filter(|line| {
                line.contains(&format!(" session={session}"))
                    || line.starts_with(&format!("start: session {session}:"))
                    || line.starts_with(&format!("recover: session {session}:"))
            })
            .collect()
    };
    let lines = keyed(rebuilt);
    assert_eq!(lines.len(), 4, "{part}");
    assert!(
        lines[0].starts_with(&format!("start: session {rebuilt}: worker pid ")),
        "{part}"
    );
    assert!(lines[1].starts_with("stop: worker generation "), "{part}");
    assert!(
        lines[2].starts_with(&format!("start: session {rebuilt}: worker pid ")),
        "{part}"
    );
    assert_eq!(recover_word(lines[3], rebuilt), "rebuilt", "{part}");
    // Old worker stopped, replacement a new process
    let (first, stopped, replacement) = (pid_of(lines[0]), pid_of(lines[1]), pid_of(lines[2]));
    assert_eq!(first, stopped, "{part}");
    assert_ne!(stopped, replacement, "{part}");
    // The other session: only its own start line, its own worker
    let others = keyed(other);
    assert_eq!(others.len(), 1, "{part}");
    assert!(
        others[0].starts_with(&format!("start: session {other}: worker pid ")),
        "{part}"
    );
    assert!(![first, replacement].contains(&pid_of(others[0])), "{part}");
}

// Attach by user target file logs one user-target line naming it
// A built-in attach logs none
#[test]
fn a_user_target_attach_logs_one_user_file_line_and_a_builtin_none() {
    const TEST: &str = "sessions::log_lines_tests::a_user_target_attach_logs_one_user_file_line_and_a_builtin_none";
    if std::env::var_os(CHILD).is_some() {
        crate::rpc::tests::user_and_builtin_attaches();
        return;
    }
    let stderr = child_stderr(TEST, CHILD, CHILD_BOUND, false);
    let user_lines = lines_from(&stderr, "session ")
        .into_iter()
        .filter(|line| line.contains(" (user target file): "))
        .collect::<Vec<_>>();
    let head = "case OPI-USER-DEBUG session ";
    let session = stderr
        .lines()
        .find_map(|line| line.find(head).map(|at| line[at + head.len()..].trim()))
        .unwrap_or_else(|| panic!("{stderr}"));
    assert_eq!(
        user_lines,
        [format!(
            "session {session}: target OPI-USER-DEBUG (user target file): attached as named; identity not verified"
        )],
        "{stderr}"
    );
    let builtin = &stderr[stderr.find("case STM32F030C8 start").unwrap()..];
    assert!(!builtin.contains(" (user target file): "), "{builtin}");
}

// The sentence a failed hot re-attach of an under-reset session adds
const UNDER_RESET_HINT: &str = "the automatic re-attach after the worker was lost ran without reset and failed, so attach again under reset";

// Case: name, attached under reset, replacement fails to start
const HINT_CASES: [(&str, bool, bool); 3] = [
    ("under-reset", true, false),
    ("hot", false, false),
    ("under-reset-start-failed", true, true),
];

// Child half: attach, lose the worker, fail the re-attach, then read
fn run_hint_cases() {
    for (name, under_reset, start_fails) in HINT_CASES {
        let mut hub = test_hub();
        let owner = ConnectionCredential::issue();
        let command = WorkerCommand::Attach {
            target: Some("STM32F072RB".into()),
            transport: Some(opi_protocol::TargetTransport::Swd),
            under_reset,
            speed_khz: None,
            semihosting: false,
            client_running: false,
        };
        let reservation = test_driver::reserve_probe(&mut hub, "a").unwrap();
        let record = probe("a");
        let worker = test_driver::start_reserved_worker(&mut hub, &reservation, &record).unwrap();
        let reply = worker.execute(command.clone()).unwrap();
        let attachment = Attachment {
            target: Some(f072()),
            command: Some(command.clone()),
            facts: SessionFacts::from_attached(&command, &reply),
            reported: None,
        };
        let session = hub
            .install_reserved(reservation, record, attachment, worker, &owner, true)
            .unwrap();
        let script = Arc::clone(hub.workers.script());
        eprintln!("case {name} session {session}");
        script.set_start_fails(start_fails);
        script.fail_next_attaches(1, WorkerErrorCode::AccessFault);
        let _ = test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed);
        let read = test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugReadMemory,
            read_command(),
        );
        let error = read.expect_err(name);
        eprintln!("refusal {error}");
        let Err(feed) = hub.semihosting_feed(session) else {
            panic!("{name}: semihosting.read served a detached session");
        };
        eprintln!("semihosting.read refused: {feed}");
        eprintln!("case {name} done");
    }
}

// A failed hot re-attach of an under-reset session says to attach again
// under reset, on the refusals (semihosting.read too) and in the hub log; a hot session and a
// replacement that does not start keep today's refusal and no hint line
#[test]
fn a_failed_hot_reattach_of_an_under_reset_session_says_attach_under_reset() {
    const TEST: &str = "sessions::log_lines_tests::a_failed_hot_reattach_of_an_under_reset_session_says_attach_under_reset";
    if std::env::var_os(CHILD).is_some() {
        run_hint_cases();
        return;
    }
    let stderr = child_stderr(TEST, CHILD, CHILD_BOUND, false);
    for (name, under_reset, start_fails) in HINT_CASES {
        let (part, session) = case_part(&stderr, name);
        let hinted = under_reset && !start_fails;
        let refusal = if hinted {
            format!("session is detached; {UNDER_RESET_HINT}")
        } else {
            "session is detached; attach again".to_owned()
        };
        assert_eq!(
            lines_from(part, "refusal "),
            [format!("refusal {refusal}")],
            "{name}: {part}"
        );
        // semihosting.read refuses with the same text
        let feed = "semihosting.read refused: ";
        assert_eq!(
            lines_from(part, feed),
            [format!("{feed}{refusal}")],
            "{name}: {part}"
        );
        let expected = if hinted {
            vec![format!("rebuild: {session}: {UNDER_RESET_HINT}")]
        } else {
            Vec::new()
        };
        // Only the hint line has "rebuild: <session>: "
        let hint_head = format!("rebuild: {session}: ");
        assert_eq!(lines_from(part, &hint_head), expected, "{name}: {part}");
        // The hint is on the two refusals and the log line only
        let hints = part.matches(UNDER_RESET_HINT).count();
        assert_eq!(hints, if hinted { 3 } else { 0 }, "{name}: {part}");
        // The session detaches once; the hint line follows its detach line
        let recovers = lines_from(part, "recover: session ");
        assert_eq!(recovers.len(), 1, "{name}: {part}");
        if let Some(hint) = expected.first() {
            let detach = format!("rebuild: session {session} detached ");
            let detached = part.find(detach.as_str()).expect(&detach);
            assert!(
                detached < part.find(hint.as_str()).unwrap(),
                "{name}: {part}"
            );
        }
    }
}
