// Worker flags and IPC from outside, every start via opi-spawn
// No real probe opened: attach matches none, other tests skip all

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use opi_protocol::{
    CommandEnvelope, ReplyEnvelope, TargetTransport, WORKER_IPC_VERSION, WorkerCommand,
    WorkerErrorCode, WorkerReply,
};
use opi_spawn::{WorkerProcess, WorkerProgram, discover_probes};
use serde_json::Value;

// First line deadline (mutant serving IPC fails here, not hangs)
const DEADLINE: Duration = Duration::from_secs(10);
// Discovery hang guard only (closed stdin, no mutant needs it)
// (loaded machine listing USB in parallel can take seconds)
const DISCOVERY_DEADLINE: Duration = Duration::from_mins(1);

const TIMING_TEST: &str = "a_hello_after_an_attach_shows_no_probe_time";
const TIMING_CHILD: &str = "OPI_PROBE_RS_WORKER_TIMING_CHILD";
// Hang stop only (child waits bounded by DEADLINE)
const TIMING_CHILD_BOUND: Duration = Duration::from_secs(30);
// Vendor and product 0000 match no probe (attach lists, opens none)
const NO_SUCH_PROBE: &str = "usb:0000:0000:opi-no-such-probe:-";

fn worker() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_opi-probe-rs-worker"))
}

// Pinned probe-rs version and fork rev (root manifest probe-rs line)
fn pinned() -> (String, String) {
    let manifest = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"));
    let line = manifest
        .lines()
        .find(|line| line.starts_with("probe-rs = {"))
        .unwrap();
    let field = |name: &str| {
        let key = format!("{name} = \"");
        let start = line.find(&key).unwrap() + key.len();
        line[start..].split('"').next().unwrap().to_owned()
    };
    (
        field("version").trim_start_matches('=').to_owned(),
        field("rev"),
    )
}

// Every listed probe as selector (passed as skips)
fn held() -> Vec<String> {
    probe_rs::probe::list::Lister::new()
        .list_all()
        .iter()
        .filter_map(|probe| {
            let probe_rs::probe::ProbeTransport::Usb(probe) = &probe.transport else {
                return None;
            };
            Some(format!(
                "usb:{:04x}:{:04x}:{}:{}",
                probe.vendor_id,
                probe.product_id,
                probe.serial_number.as_deref().unwrap_or("-"),
                probe
                    .interface
                    .map_or_else(|| "-".into(), |value| value.to_string()),
            ))
        })
        .collect()
}

fn with_skips(args: &[&str], held: &[String]) -> Vec<String> {
    let mut all: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    for selector in held {
        all.extend(["--skip-selector".to_owned(), selector.clone()]);
    }
    all
}

// Start worker and forward each stdout line
fn start(args: &[String]) -> (WorkerProcess, Receiver<String>) {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (process, output) =
        WorkerProcess::start(&WorkerProgram::scripted(worker(), &args)).unwrap();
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

// First stdout line or None by deadline (worker stopped before asserts)
fn first_line(args: &[String], frame: Option<&[u8]>) -> Option<String> {
    let (mut process, lines) = start(args);
    if let Some(frame) = frame {
        process.send(frame).unwrap();
    }
    let line = lines.recv_timeout(DEADLINE).ok();
    process.terminate().unwrap();
    line
}

#[test]
fn identity_names_the_pinned_probe_rs_version_and_fork_revision() {
    let (version, revision) = pinned();
    let line = first_line(&["--identity".to_owned()], None);
    assert_eq!(
        line.as_deref(),
        Some(format!("ProbeRsAdapter probe-rs {version} {revision}").as_str())
    );
}

#[test]
fn discover_prints_one_json_array_line() {
    let done = discover_probes(
        &WorkerProgram::scripted(worker(), &[]),
        &held(),
        DISCOVERY_DEADLINE,
    )
    .unwrap();
    let stdout = String::from_utf8(done.stdout).unwrap();
    assert!(done.success, "{:?}: {stdout:?}", done.status_code);
    assert!(stdout.ends_with('\n'), "{stdout:?}");
    assert_eq!(stdout.lines().count(), 1, "{stdout:?}");
    let records: Value = serde_json::from_str(stdout.trim_end()).unwrap();
    let records = records
        .as_array()
        .unwrap_or_else(|| panic!("not an array: {stdout:?}"));
    assert!(records.iter().all(Value::is_object), "{stdout:?}");
}

fn builtin_target_info(target: &str) -> Value {
    let line = first_line(&with_skips(&["--target-info", target], &held()), None)
        .expect("no target info before the deadline");
    serde_json::from_str(&line).unwrap()
}

#[test]
fn target_info_prints_the_nvm_regions_of_a_builtin_target() {
    assert_eq!(
        builtin_target_info("STM32F072RB"),
        serde_json::json!({
            "target": "STM32F072RB",
            "nvm_regions": [
                {"name": "BANK_1", "start": 134_217_728, "end": 134_348_800, "is_alias": false},
                {"name": "synthesized for stm32f0xx_opt", "start": 536_868_864, "end": 536_868_880, "is_alias": true}
            ],
            "ram_regions": [
                {"name": "SRAM", "start": 536_870_912, "end": 536_887_296, "is_alias": false, "cores": ["main"]}
            ],
            "cores": [{"name": "main", "type": "armv6m"}]
        })
    );
}

// Several RAM regions and NVM aliases from board flash algorithms
#[test]
fn target_info_prints_the_ram_regions_and_core_of_the_stm32h743vi() {
    assert_eq!(
        builtin_target_info("STM32H743VI"),
        serde_json::json!({
            "target": "STM32H743VI",
            "nvm_regions": [
                {"name": "BANK_1", "start": 134_217_728, "end": 135_266_304, "is_alias": false},
                {"name": "BANK_2", "start": 135_266_304, "end": 136_314_880, "is_alias": false},
                {"name": "synthesized for stm32h7b3i_eval_fmc-nor", "start": 1_610_612_736, "end": 1_677_721_600, "is_alias": true},
                {"name": "synthesized for mt25tl01g_stm32h747i-disco", "start": 2_415_919_104_u64, "end": 2_550_136_832_u64, "is_alias": true},
                {"name": "synthesized for mtfc4gacajcn_stm32h750b-disco", "start": 2_684_354_560_u64, "end": 3_221_225_472_u64, "is_alias": true}
            ],
            "ram_regions": [
                {"name": "ITCM", "start": 0, "end": 65_536, "is_alias": false, "cores": ["main"]},
                {"name": "DTCM", "start": 536_870_912, "end": 537_001_984, "is_alias": false, "cores": ["main"]},
                {"name": "AXISRAM", "start": 603_979_776, "end": 604_504_064, "is_alias": false, "cores": ["main"]},
                {"name": "SRAM1", "start": 805_306_368, "end": 805_437_440, "is_alias": false, "cores": ["main"]},
                {"name": "SRAM2", "start": 805_437_440, "end": 805_568_512, "is_alias": false, "cores": ["main"]},
                {"name": "SRAM3", "start": 805_568_512, "end": 805_601_280, "is_alias": false, "cores": ["main"]},
                {"name": "SRAM4", "start": 939_524_096, "end": 939_589_632, "is_alias": false, "cores": ["main"]}
            ],
            "cores": [{"name": "main", "type": "armv7em"}]
        })
    );
}

fn frame(request_id: u64, body: WorkerCommand) -> Vec<u8> {
    let command = CommandEnvelope {
        version: WORKER_IPC_VERSION,
        generation: 1,
        request_id,
        body,
    };
    let mut frame = serde_json::to_vec(&command).unwrap();
    frame.push(b'\n');
    frame
}

fn hello() -> WorkerCommand {
    WorkerCommand::Hello {
        parent_pid: std::process::id(),
    }
}

#[test]
fn a_worker_started_without_flags_answers_hello_with_the_pinned_engine() {
    let (version, _) = pinned();
    let frame = frame(1, hello());
    let line = first_line(&with_skips(&[], &held()), Some(&frame)).expect("no reply to hello");
    let reply: ReplyEnvelope = serde_json::from_str(&line).unwrap();
    assert_eq!(
        reply,
        ReplyEnvelope {
            version: WORKER_IPC_VERSION,
            generation: 1,
            request_id: 1,
            body: WorkerReply::Ready {
                engine: "probe-rs".into(),
                engine_version: version,
            },
        }
    );
}

// Runtime Hello has no probe time, probe-listing attach before it has
// Child test runs worker with OPI_HUB_TIMING=1, TIMING lines on stderr
#[test]
fn a_hello_after_an_attach_shows_no_probe_time() {
    if std::env::var_os(TIMING_CHILD).is_some() {
        let (mut process, received) =
            start(&["--probe-selector".to_owned(), NO_SUCH_PROBE.to_owned()]);
        let attach = WorkerCommand::Attach {
            target: Some("STM32F072RB".into()),
            transport: Some(TargetTransport::Swd),
            under_reset: false,
            speed_khz: None,
            semihosting: false,
        };
        process.send(&frame(1, attach)).unwrap();
        process.send(&frame(2, hello())).unwrap();
        let replies: Vec<_> = (0..2).map(|_| received.recv_timeout(DEADLINE)).collect();
        process.terminate().unwrap();
        let replies: Vec<ReplyEnvelope> = replies
            .into_iter()
            .map(|line| serde_json::from_str(&line.expect("no reply before the deadline")).unwrap())
            .collect();
        assert!(
            matches!(
                &replies[0].body,
                WorkerReply::Error {
                    code: WorkerErrorCode::ProbeSelectionRequired,
                    ..
                }
            ),
            "{:?}",
            replies[0]
        );
        assert!(
            matches!(&replies[1].body, WorkerReply::Ready { engine, .. } if engine == "probe-rs"),
            "{:?}",
            replies[1]
        );
        return;
    }
    let child = opi_spawn::rerun_test(
        TIMING_TEST,
        &[
            (TIMING_CHILD, std::ffi::OsStr::new("1")),
            ("OPI_HUB_TIMING", std::ffi::OsStr::new("1")),
        ],
    )
    .unwrap();
    let output =
        opi_spawn::wait_rerun(child, TIMING_CHILD_BOUND).expect("the timing child did not finish");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    let probe_us = |request_id: u64| {
        let line = stderr
            .lines()
            .find(|line| {
                line.starts_with("TIMING worker ")
                    && line
                        .split(' ')
                        .any(|token| token == format!("request_id={request_id}"))
            })
            .unwrap_or_else(|| panic!("no TIMING line for request {request_id}: {stderr}"));
        line.split(' ')
            .find_map(|token| token.strip_prefix("probe_us="))
            .unwrap_or_else(|| panic!("no probe_us: {line}"))
            .to_owned()
    };
    assert_eq!(probe_us(2), "0", "the Hello reported probe time: {stderr}");
    let hello = stderr
        .lines()
        .find(|line| line.starts_with("TIMING worker ") && line.contains(" request_id=2 "))
        .unwrap();
    assert!(
        hello.split(' ').any(|token| token == "probe_scopes=0"),
        "the Hello counted probe-rs scopes: {hello}"
    );
    let attach_us: u64 = probe_us(1).parse().unwrap();
    assert!(attach_us > 0, "the attach reported no probe time: {stderr}");
}

#[test]
fn target_voltage_of_no_such_probe_exits_1_with_one_stderr_line() {
    let done = opi_spawn::read_target_voltage(
        &WorkerProgram::scripted(worker(), &[]),
        NO_SUCH_PROBE,
        DISCOVERY_DEADLINE,
    )
    .unwrap();
    let stderr = String::from_utf8(done.stderr).unwrap();
    assert!(!done.success);
    assert_eq!(done.status_code, Some(1), "{stderr:?}");
    assert!(done.stdout.is_empty(), "{:?}", done.stdout);
    assert_eq!(stderr, "no single probe matches the selector\n");
}

// Started with the flag alone (opi-spawn always adds a selector)
// Exit code unread here, the no-such-probe test pins the exit 1 path
#[test]
fn target_voltage_without_a_selector_exits_before_any_listing() {
    let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = std::sync::Arc::clone(&lines);
    let (mut process, mut stdout) = WorkerProcess::start_with_stderr(
        &WorkerProgram::scripted(worker(), &["--target-voltage"]),
        move |_, line| {
            sink.lock().unwrap().push(line.to_owned());
            Ok(())
        },
    )
    .unwrap();
    let mut printed = Vec::new();
    std::io::Read::read_to_end(&mut stdout, &mut printed).unwrap();
    let ended = process
        .reap_by(std::time::Instant::now() + DEADLINE)
        .unwrap();
    assert_eq!(ended, opi_spawn::Ended::Exited);
    assert!(printed.is_empty(), "{printed:?}");
    assert_eq!(*lines.lock().unwrap(), ["no probe selector given"]);
}

// Families file: user and corrected families (catalog encoder)
const FAMILIES: &[u8] =
    include_bytes!("../../opi-target-catalog/tests/fixtures/catalog/target-families.bin");
const FAMILIES_CAUSE: &str = "opi-probe-rs-worker: target families ";

// Name the hub gives a families file holding these bytes
fn own_name(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    opi_protocol::families_file_name(&Sha256::digest(bytes).into())
}

// Fresh directory holding bytes under name, None: own hash name
fn families_file(label: &str, bytes: &[u8], name: Option<&str>) -> PathBuf {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("opi-worker-families-{label}-{unique}"));
    std::fs::create_dir_all(&directory).unwrap();
    let name = name.map_or_else(|| own_name(bytes), str::to_owned);
    let path = directory.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

struct Finished {
    ended: opi_spawn::Ended,
    stdout: Vec<String>,
    stderr: Vec<String>,
}

// Start via opi-spawn with families file, reap by bound, collect pipes
fn run_with_families(args: &[String], families: &std::path::Path, bound: Duration) -> Finished {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let program = WorkerProgram::scripted(worker(), &args).with_target_families(Some(families));
    let (errors, error_lines) = mpsc::channel();
    let started = std::time::Instant::now();
    let (mut process, output) = WorkerProcess::start_with_stderr(&program, move |_, line| {
        let _ = errors.send(line.to_owned());
        Ok(())
    })
    .unwrap();
    let (lines, received) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines() {
            let Ok(line) = line else { break };
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let ended = process.reap_by(started + bound).unwrap();
    Finished {
        ended,
        // Reader ends at pipe EOF after the reap
        stdout: std::iter::from_fn(|| received.recv_timeout(DEADLINE).ok()).collect(),
        stderr: error_lines.try_iter().collect(),
    }
}

fn target_info_with(target: &str, families: &std::path::Path) -> Finished {
    run_with_families(
        &with_skips(&["--target-info", target], &held()),
        families,
        DEADLINE,
    )
}

#[test]
fn target_info_finds_a_user_target_from_the_hub_families_file() {
    let file = families_file("user", FAMILIES, None);
    let done = target_info_with("OPI-USER-DEBUG", &file);
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    assert_eq!(done.ended, opi_spawn::Ended::Exited, "{:?}", done.stderr);
    assert_eq!(done.stdout.len(), 1, "{:?}", done.stdout);
    let info: Value = serde_json::from_str(&done.stdout[0]).unwrap();
    assert_eq!(
        info,
        serde_json::json!({
            "target": "OPI-USER-DEBUG",
            "nvm_regions": [],
            "ram_regions": [
                {"name": null, "start": 536_870_912, "end": 536_875_008, "is_alias": false, "cores": ["main"]}
            ],
            "cores": [{"name": "main", "type": "armv6m"}]
        })
    );
}

// Corrected family replaces built-in STM32F072RB (no flash bank left)
#[test]
fn target_info_reads_a_corrected_family_over_the_built_in_one() {
    let file = families_file("corrected", FAMILIES, None);
    let done = target_info_with("STM32F072RB", &file);
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    assert_eq!(done.ended, opi_spawn::Ended::Exited, "{:?}", done.stderr);
    assert_eq!(done.stdout.len(), 1, "{:?}", done.stdout);
    let info: Value = serde_json::from_str(&done.stdout[0]).unwrap();
    assert_eq!(
        info,
        serde_json::json!({
            "target": "STM32F072RB",
            "nvm_regions": [],
            "ram_regions": [
                {"name": null, "start": 536_870_912, "end": 536_887_296, "is_alias": false, "cores": ["main"]}
            ],
            "cores": [{"name": "main", "type": "armv6m"}]
        })
    );
}

// Each refused file: no stdout, one cause line naming it, process ended
#[test]
fn a_refused_families_file_ends_the_worker_with_one_cause_line() {
    let own = own_name(FAMILIES);
    let other_hash = own_name(b"other");
    let mut trailing = FAMILIES.to_vec();
    trailing.push(0);
    let garbage = [0xffu8; 16];
    let cases: Vec<(&str, PathBuf, String)> = vec![
        {
            let file = families_file("renamed", FAMILIES, Some(&other_hash));
            let cause = format!(
                "{}: sha256 {} does not match its name",
                file.display(),
                opi_protocol::families_file_digest(&own).unwrap()
            );
            ("renamed", file, cause)
        },
        {
            let file = families_file("shape", FAMILIES, Some("families.bin"));
            let cause = format!("{}: name is not a families file", file.display());
            ("not a families name", file, cause)
        },
        {
            let file = families_file("trailing", &trailing, None);
            let cause = format!("{}: 1 bytes follow the families", file.display());
            ("trailing byte", file, cause)
        },
    ];
    for (case, file, cause) in &cases {
        let done = target_info_with("STM32F072RB", file);
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
        assert_eq!(done.ended, opi_spawn::Ended::Exited, "{case}");
        assert!(done.stdout.is_empty(), "{case}: {:?}", done.stdout);
        assert_eq!(done.stderr, [format!("{FAMILIES_CAUSE}{cause}")], "{case}");
    }
    // Missing or undecodable file: OS and decoder texts vary, file named
    let missing = families_file("missing", FAMILIES, Some(&own));
    std::fs::remove_file(&missing).unwrap();
    let garbage_file = families_file("garbage", &garbage, None);
    for (case, file) in [("missing", &missing), ("garbage", &garbage_file)] {
        let done = target_info_with("STM32F072RB", file);
        assert_eq!(done.ended, opi_spawn::Ended::Exited, "{case}");
        assert!(done.stdout.is_empty(), "{case}: {:?}", done.stdout);
        assert_eq!(done.stderr.len(), 1, "{case}: {:?}", done.stderr);
        let prefix = format!("{FAMILIES_CAUSE}{}: ", file.display());
        assert!(
            done.stderr[0].starts_with(&prefix),
            "{case}: {:?}",
            done.stderr
        );
        assert!(
            done.stderr[0].len() > prefix.len(),
            "{case}: {:?}",
            done.stderr
        );
    }
    std::fs::remove_dir_all(missing.parent().unwrap()).unwrap();
    std::fs::remove_dir_all(garbage_file.parent().unwrap()).unwrap();
}

// Damaged hub-named file ends session worker before Hello, no hang
#[test]
fn a_session_worker_with_a_damaged_families_file_exits_before_hello() {
    let mut damaged = FAMILIES.to_vec();
    damaged.truncate(FAMILIES.len() / 2);
    let file = families_file("session", &damaged, None);
    let done = run_with_families(&[], &file, opi_protocol::WORKER_START_BOUND);
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    assert_eq!(done.ended, opi_spawn::Ended::Exited, "{:?}", done.stderr);
    assert!(done.stdout.is_empty(), "{:?}", done.stdout);
    assert_eq!(done.stderr.len(), 1, "{:?}", done.stderr);
    let prefix = format!("{FAMILIES_CAUSE}{}: ", file.display());
    assert!(done.stderr[0].starts_with(&prefix), "{:?}", done.stderr);
}
