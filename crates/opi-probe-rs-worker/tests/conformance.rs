// Production and opi-hub test scripted worker answer alike, no hardware
// Compares kind, code and knowledge of runtime and pre-attach replies
//
// Known differences (kept, not compared)
//   target loss: scripted says state known, production says uncertain
//   (opi-hub answers the two with different codes, still open)
//   attach facts: scripted sends fixture capabilities
//   (opi-hub tests need them, production sends its target's own)
//   detach: scripted cannot read target (always unknown result state)
//   fixture data: reads return zeros, program writes one byte

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use opi_protocol::{
    BreakpointKind, CommandEnvelope, FlashRegion, ImageFormat, ReplyEnvelope, RttReadBytes,
    RttScan, RttWriteData, TargetStateKnowledge, WORKER_IPC_VERSION, WatchAccess, WorkerCommand,
    WorkerErrorCode, WorkerReply,
};
use opi_spawn::{WorkerProcess, WorkerProgram, scripted_worker};

// Reply deadline (every row answered without hardware)
const REPLY_DEADLINE: Duration = Duration::from_secs(10);

fn production_worker() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_opi-probe-rs-worker"))
}

// Compared reply shape (kind, error code, state knowledge, will_stop)
#[derive(Debug, PartialEq, Eq)]
struct Shape {
    kind: String,
    error: Option<(WorkerErrorCode, TargetStateKnowledge)>,
    will_stop: Option<bool>,
}

fn shape(reply: &ReplyEnvelope) -> Shape {
    let kind = serde_json::to_value(&reply.body).unwrap()["reply"]
        .as_str()
        .unwrap()
        .to_owned();
    let error = match &reply.body {
        WorkerReply::Error {
            code,
            target_state_uncertain,
            ..
        } => Some((*code, *target_state_uncertain)),
        _ => None,
    };
    let will_stop = match reply.body {
        WorkerReply::CancelAck { will_stop, .. } => Some(will_stop),
        _ => None,
    };
    Shape {
        kind,
        error,
        will_stop,
    }
}

// One command to both workers (worker IPC version unless set)
struct Row {
    name: &'static str,
    version: u16,
    command: WorkerCommand,
}

fn row(name: &'static str, command: WorkerCommand) -> Row {
    Row {
        name,
        version: WORKER_IPC_VERSION,
        command,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one row per worker command, read as a table"
)]
fn rows() -> Vec<Row> {
    let erase = |region, authorize_destructive| WorkerCommand::FlashErase {
        erase_all: false,
        region,
        authorize_destructive,
        range: None,
        restore_unwritten: false,
    };
    let mut rows = vec![
        // Shared runtime answers (cancel of nothing answers at once, stops none)
        row(
            "hello",
            WorkerCommand::Hello {
                parent_pid: std::process::id(),
            },
        ),
        Row {
            name: "a command at another IPC version",
            version: WORKER_IPC_VERSION + 1,
            command: WorkerCommand::Status,
        },
        row(
            "cancel",
            WorkerCommand::Cancel {
                target_request_id: 1,
            },
        ),
        // Adapter answers before any attach
        row("status", WorkerCommand::Status),
        row("halt", WorkerCommand::Halt { timeout_ms: 100 }),
        row("run", WorkerCommand::Run),
        row("step", WorkerCommand::Step),
        row("reset", WorkerCommand::Reset),
        row("reset halt", WorkerCommand::ResetHalt { timeout_ms: 100 }),
        row(
            "read memory",
            WorkerCommand::ReadMemory {
                address: 0x2000_0000,
                length: 4,
                access_width: None,
            },
        ),
        row(
            "write memory",
            WorkerCommand::WriteMemory {
                address: 0x2000_0000,
                data: vec![0; 4],
                access_width: None,
            },
        ),
        row(
            "read register",
            WorkerCommand::ReadRegister { name: "pc".into() },
        ),
        row(
            "write register",
            WorkerCommand::WriteRegister {
                name: "r0".into(),
                value: 1,
            },
        ),
        row("list registers", WorkerCommand::ListRegisters),
        row("describe target", WorkerCommand::DescribeTarget),
        row(
            "set breakpoint",
            WorkerCommand::BreakpointSet {
                address: 0x0800_0000,
                kind: BreakpointKind::Hardware,
            },
        ),
        row(
            "clear breakpoint",
            WorkerCommand::BreakpointClear {
                address: 0x0800_0000,
            },
        ),
        row(
            "set watchpoint",
            WorkerCommand::WatchpointSet {
                address: 0x2000_0000,
                access: WatchAccess::Write,
                length: 4,
            },
        ),
        row(
            "clear watchpoint",
            WorkerCommand::WatchpointClear {
                address: 0x2000_0000,
            },
        ),
        row(
            "program",
            WorkerCommand::FlashProgram {
                chip_erase: false,
                image_path: String::new(),
                format: ImageFormat::Raw,
                base_address: Some(0x0800_0000),
                verify: true,
                runs: Vec::new(),
                reset: opi_protocol::ResetAfterProgram::Run,
                skip_erase: false,
                restore_unwritten: false,
                preverify: false,
                disable_double_buffering: false,
                skip_sections: Vec::new(),
            },
        ),
        row("authorised erase", erase(FlashRegion::Main, true)),
        // Erase authorisation and region refused before attachment check
        row("unauthorised erase", erase(FlashRegion::Main, false)),
        row("erase of another region", erase(FlashRegion::Option, true)),
    ];
    rows.extend(rtt_rows());
    rows.push(row("shutdown", WorkerCommand::Shutdown));
    rows
}

// RTT commands before any attach
fn rtt_rows() -> [Row; 3] {
    [
        row(
            "rtt attach",
            WorkerCommand::RttAttach { scan: RttScan::Ram },
        ),
        row(
            "rtt poll",
            WorkerCommand::RttPoll {
                channel: 0,
                max_bytes: RttReadBytes::new(16).unwrap(),
            },
        ),
        row(
            "rtt write",
            WorkerCommand::RttWrite {
                channel: 0,
                data: RttWriteData::new(vec![0x41]).unwrap(),
            },
        ),
    ]
}

fn frame(request_id: u64, row: &Row) -> Vec<u8> {
    let command = CommandEnvelope {
        version: row.version,
        generation: 1,
        request_id,
        body: row.command.clone(),
    };
    let mut frame = serde_json::to_vec(&command).unwrap();
    frame.push(b'\n');
    frame
}

fn start(program: PathBuf, args: &[&str]) -> (WorkerProcess, Receiver<String>) {
    let (process, output) = WorkerProcess::start(&WorkerProgram::scripted(program, args)).unwrap();
    let (lines, received) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines() {
            let Ok(line) = line else { break };
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    (process, received)
}

// Reply shape of every row from one worker (row order)
fn shapes(program: PathBuf, args: &[&str], rows: &[Row]) -> Vec<Shape> {
    let (mut process, lines) = start(program, args);
    let shapes = (1..)
        .zip(rows)
        .map(|(request_id, row)| {
            process.send(&frame(request_id, row)).unwrap();
            let line = lines
                .recv_timeout(REPLY_DEADLINE)
                .unwrap_or_else(|_| panic!("no reply to `{}`", row.name));
            let reply: ReplyEnvelope = serde_json::from_str(&line).unwrap();
            assert_eq!(reply.request_id, request_id, "`{}`", row.name);
            assert_eq!(reply.version, WORKER_IPC_VERSION, "`{}`", row.name);
            shape(&reply)
        })
        .collect();
    let _ = process.terminate();
    shapes
}

#[test]
fn both_workers_answer_alike_where_no_hardware_is_needed() {
    let rows = rows();
    let production = shapes(production_worker(), &[], &rows);
    let scripted = shapes(scripted_worker(), &["success"], &rows);
    let differing: Vec<String> = rows
        .iter()
        .zip(production.iter().zip(&scripted))
        .filter(|(_, (production, scripted))| production != scripted)
        .map(|(row, (production, scripted))| {
            format!(
                "`{}`: production {production:?}, scripted {scripted:?}",
                row.name
            )
        })
        .collect();
    assert!(differing.is_empty(), "{}", differing.join("\n"));
    // RTT needs a session first (no session, so not an RTT code)
    for name in ["rtt attach", "rtt poll", "rtt write"] {
        let at = rows.iter().position(|row| row.name == name).unwrap();
        assert_eq!(
            production[at].error,
            Some((WorkerErrorCode::NotAttached, TargetStateKnowledge::Known)),
            "`{name}`"
        );
    }
    let cancel = rows.iter().position(|row| row.name == "cancel").unwrap();
    assert_eq!(
        production[cancel],
        Shape {
            kind: "cancel_ack".into(),
            error: None,
            will_stop: Some(false),
        }
    );
}
