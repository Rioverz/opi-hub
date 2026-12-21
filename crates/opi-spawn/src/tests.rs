use super::*;

#[test]
fn production_worker_is_the_sibling_probe_rs_worker() {
    let program = WorkerProgram::production().unwrap();
    let expected = if cfg!(windows) {
        "opi-probe-rs-worker.exe"
    } else {
        "opi-probe-rs-worker"
    };
    assert_eq!(
        program.executable,
        std::env::current_exe().unwrap().with_file_name(expected)
    );
    assert!(program.args.is_empty());
}

#[test]
fn probe_selector_is_the_only_added_argument() {
    let program = WorkerProgram::production()
        .unwrap()
        .with_probe_selector("DAP-0001");
    assert_eq!(
        program.args,
        [OsString::from("--probe-selector"), "DAP-0001".into()]
    );
    assert!(program.environment.is_empty());
}

#[test]
fn discovery_adds_only_the_held_probes_to_skip() {
    let program = WorkerProgram::production().unwrap();
    let args = |held: &[String]| -> Vec<OsString> {
        discover_command(&program, held)
            .get_args()
            .map(ToOwned::to_owned)
            .collect()
    };
    assert_eq!(args(&[]), [OsString::from("--discover")]);
    assert_eq!(
        args(&["usb:1:2:A:0".into(), "usb:1:2:B:0".into()]),
        [
            OsString::from("--discover"),
            "--skip-selector".into(),
            "usb:1:2:A:0".into(),
            "--skip-selector".into(),
            "usb:1:2:B:0".into()
        ]
    );
    assert!(discover_command(&program, &[]).get_envs().next().is_none());
    // Program arguments after skip selectors
    let mut scripted = program.clone();
    scripted.args = vec!["discover-hang".into()];
    assert_eq!(
        discover_command(&scripted, &["usb:1:2:A:0".into()])
            .get_args()
            .collect::<Vec<_>>(),
        [
            "--discover",
            "--skip-selector",
            "usb:1:2:A:0",
            "discover-hang"
        ]
    );
}

#[test]
fn a_production_worker_adds_no_environment() {
    let program = WorkerProgram::production()
        .unwrap()
        .with_probe_selector("DAP-0001");
    assert!(program.environment.is_empty());
    assert_eq!(program.args.len(), 2);
}

#[cfg(target_os = "linux")]
const GROUP_CHILD: &str = "tests::a_process_group_child";

// Process group of pid (3rd stat field after name with spaces)
#[cfg(target_os = "linux")]
fn process_group(pid: &str) -> String {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    stat_field(&stat, GROUP_FIELD).unwrap().to_owned()
}

// Child half of next test (prints process group, alone nothing)
#[cfg(target_os = "linux")]
#[test]
fn a_process_group_child() {
    if std::env::var(CHILD_MODE_ENV).as_deref() == Ok("group") {
        println!("\nGROUP={}", process_group("self"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn workers_and_discovery_children_start_in_their_own_process_group() {
    let own = process_group("self");
    let group = |printed: &str| {
        printed
            .lines()
            .find_map(|line| line.strip_prefix("GROUP="))
            .map(str::to_owned)
    };
    let args = [GROUP_CHILD, "--exact", "--nocapture", "--test-threads=1"].map(OsString::from);
    let mut program = WorkerProgram::production().unwrap();
    program.executable = std::env::current_exe().unwrap();
    program.args = args.to_vec();
    program.environment = vec![(CHILD_MODE_ENV.into(), "group".into())];
    let (mut process, mut output) = WorkerProcess::start(&program).unwrap();
    let mut printed = String::new();
    output.read_to_string(&mut printed).unwrap();
    process.terminate().unwrap();
    let worker = group(&printed).expect(&printed);
    assert_ne!(worker, own, "the worker shares the test's process group");

    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(&args).env(CHILD_MODE_ENV, "group");
    let discovery = run_with_deadline(command, OUTER_BOUND).unwrap();
    let printed = String::from_utf8_lossy(&discovery.stdout);
    let child = group(&printed).expect(&printed);
    assert_ne!(
        child, own,
        "the discovery child shares the test's process group"
    );
}

const DISCOVERY_CHILD: &str = "tests::discovery_child";
// Child mode (hang or print, unset does nothing)
const CHILD_MODE_ENV: &str = "OPI_SPAWN_TEST_CHILD";
// File a hanging child appends to while it runs
const HEARTBEAT_ENV: &str = "OPI_SPAWN_TEST_HEARTBEAT";
const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(20);
const CHILD_EXIT_CODE: i32 = 3;
// Parent wait before a deadline counts as broken
const OUTER_BOUND: Duration = Duration::from_secs(10);
// Allowed deadline overrun (startup and reaping included)
const DEADLINE_SLACK: Duration = Duration::from_secs(1);

#[cfg(windows)]
const CLASS_CHILD: &str = "tests::a_priority_class_child";

// Child half of next test (prints its own class when asked)
#[cfg(windows)]
#[test]
fn a_priority_class_child() {
    if std::env::var(CHILD_MODE_ENV).as_deref() == Ok("class") {
        let class = priority_class(std::process::id()).unwrap();
        println!("\nCLASS={class}");
    }
}

#[cfg(windows)]
#[test]
fn workers_start_above_normal_and_discovery_children_at_normal() {
    let own = priority_class(std::process::id()).unwrap();
    assert_eq!(own, "Normal", "the test process is not at normal");
    let class = |printed: &str| {
        printed
            .lines()
            .find_map(|line| line.strip_prefix("CLASS="))
            .map(str::to_owned)
    };
    let args = [CLASS_CHILD, "--exact", "--nocapture", "--test-threads=1"].map(OsString::from);
    let mut program = WorkerProgram::production().unwrap();
    program.executable = std::env::current_exe().unwrap();
    program.args = args.to_vec();
    program.environment = vec![(CHILD_MODE_ENV.into(), "class".into())];
    let (mut process, mut output) = WorkerProcess::start(&program).unwrap();
    let mut printed = String::new();
    output.read_to_string(&mut printed).unwrap();
    process.terminate().unwrap();
    assert_eq!(class(&printed).expect(&printed), "AboveNormal");

    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(&args).env(CHILD_MODE_ENV, "class");
    let discovery = run_with_deadline(command, OUTER_BOUND).unwrap();
    let printed = String::from_utf8_lossy(&discovery.stdout);
    assert_eq!(class(&printed).expect(&printed), "Normal");
}

// Child half of deadline tests (hang with heartbeat or print, exit)
#[test]
fn discovery_child() {
    match std::env::var(CHILD_MODE_ENV).as_deref() {
        Ok("hang") => {
            let heartbeat = std::env::var_os(HEARTBEAT_ENV).unwrap();
            loop {
                let mut file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&heartbeat)
                    .unwrap();
                writeln!(file, "beat").unwrap();
                thread::sleep(HEARTBEAT_INTERVAL);
            }
        }
        Ok("print") => {
            print!("to stdout");
            eprint!("to stderr");
            std::process::exit(CHILD_EXIT_CODE);
        }
        _ => {}
    }
}

fn child_command(mode: &str, heartbeat: &std::path::Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            DISCOVERY_CHILD,
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_MODE_ENV, mode)
        .env(HEARTBEAT_ENV, heartbeat);
    command
}

fn heartbeat_file(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("opi-spawn-{name}-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

// True when heartbeat file stops growing (writer gone)
fn heartbeat_stopped(path: &std::path::Path) -> bool {
    let length = || std::fs::metadata(path).map_or(0, |meta| meta.len());
    thread::sleep(HEARTBEAT_INTERVAL * 15);
    let before = length();
    thread::sleep(HEARTBEAT_INTERVAL * 15);
    before == length()
}

#[test]
fn a_hung_discovery_child_is_killed_at_its_deadline() {
    let heartbeat = heartbeat_file("hung");
    let command = child_command("hang", &heartbeat);
    let deadline = Duration::from_millis(500);
    let (sender, result) = mpsc::channel();
    let started = Instant::now();
    thread::spawn(move || {
        let _ = sender.send(run_with_deadline(command, deadline));
    });
    let result = result
        .recv_timeout(OUTER_BOUND)
        .expect("the discovery deadline was not kept");
    let elapsed = started.elapsed();
    assert_eq!(
        result.unwrap_err().kind(),
        io::ErrorKind::TimedOut,
        "a hung child must time out"
    );
    assert!(elapsed < deadline + DEADLINE_SLACK, "{elapsed:?}");
    assert!(heartbeat_stopped(&heartbeat), "the hung child still runs");
    let _ = std::fs::remove_file(heartbeat);
}

#[test]
fn a_child_with_closed_pipes_is_still_bounded_and_killed() {
    let heartbeat = heartbeat_file("closed");
    let mut child = child_command("hang", &heartbeat)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Duration::from_millis(300);
    let (sender, result) = mpsc::channel();
    let started = Instant::now();
    thread::spawn(move || {
        let waited = wait_until(&mut child, started + deadline);
        let _ = sender.send((child, waited));
    });
    let (mut child, waited) = result
        .recv_timeout(OUTER_BOUND)
        .expect("the wait after the pipes closed was not bounded");
    assert!(started.elapsed() < deadline + DEADLINE_SLACK);
    assert!(waited.unwrap().is_none(), "the endless child exited");
    kill_and_reap(&mut child).unwrap();
    assert!(child.try_wait().unwrap().is_some());
    assert!(heartbeat_stopped(&heartbeat), "the child still runs");
    let _ = std::fs::remove_file(heartbeat);
}

// Killed child turns zombie after kill returns (Linux reads until then)
const ENDED_READ_BOUND: Duration = Duration::from_secs(5);
const ENDED_READ_POLL: Duration = Duration::from_millis(10);

#[test]
fn a_running_child_keeps_one_start_time_and_reads_none_once_ended() {
    let heartbeat = heartbeat_file("start-time");
    let mut child = child_command("hang", &heartbeat)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let first = process_start_times(&[pid]).unwrap();
    let again = process_start_times(&[pid]).unwrap();
    assert!(first[0].is_some(), "a running child reads no start time");
    assert_eq!(first, again, "one process read two start times");
    child.kill().unwrap();
    if cfg!(unix) {
        let killed = Instant::now();
        while process_start_times(&[pid]).unwrap()[0].is_some() {
            assert!(
                killed.elapsed() < ENDED_READ_BOUND,
                "a killed child still reads a start time before wait"
            );
            thread::sleep(ENDED_READ_POLL);
        }
    }
    child.wait().unwrap();
    assert_eq!(process_start_times(&[pid]).unwrap(), [None]);
    assert!(process_start_times(&[]).unwrap().is_empty());
    let _ = std::fs::remove_file(heartbeat);
}

// Stat line whose command name holds parens and numbers
fn trap_stat(state: &str) -> String {
    format!(
        "42 ((a) 1 2 3 (b)) {state} 70 80 90 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 555 1000 24"
    )
}

#[test]
fn stat_fields_count_from_the_last_paren_of_the_command_name() {
    let running = trap_stat("S");
    assert_eq!(stat_field(&running, STATE_FIELD), Some("S"));
    assert_eq!(stat_field(&running, PARENT_FIELD), Some("70"));
    assert_eq!(stat_field(&running, GROUP_FIELD), Some("80"));
    assert_eq!(stat_start_time(&running), Some(555));
    assert!(!stat_ended(&running));

    let zombie = trap_stat("Z");
    assert!(stat_ended(&zombie));
    assert_eq!(stat_start_time(&zombie), None);
    assert!(stat_ended(&trap_stat("X")));

    let short = "42 (a) S 70";
    assert_eq!(stat_field(short, GROUP_FIELD), None);
    assert_eq!(stat_start_time(short), None);
}

// Stat read failing with ESRCH (reap raced the read) reads as gone
#[cfg(target_os = "linux")]
#[test]
fn a_stat_read_that_races_the_reap_reads_as_gone() {
    assert_eq!(
        stat_text(Err(io::Error::from_raw_os_error(3))).unwrap(),
        None
    );
}

// Missing stat file reads as gone, other read errors reach the caller
#[test]
fn a_missing_stat_reads_as_gone_and_other_read_errors_are_kept() {
    let stat = trap_stat("S");
    assert_eq!(stat_text(Ok(stat.clone())).unwrap(), Some(stat));
    let missing = io::Error::from(io::ErrorKind::NotFound);
    assert_eq!(stat_text(Err(missing)).unwrap(), None);
    let denied = io::Error::from(io::ErrorKind::PermissionDenied);
    let kept = stat_text(Err(denied)).unwrap_err();
    assert_eq!(kept.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn a_finished_discovery_child_returns_its_output_unchanged() {
    let heartbeat = heartbeat_file("print");
    let expected = child_command("print", &heartbeat).output().unwrap();
    let finished = run_with_deadline(child_command("print", &heartbeat), OUTER_BOUND).unwrap();
    assert_eq!(finished.status_code, Some(CHILD_EXIT_CODE));
    assert!(!finished.success);
    assert_eq!(finished.stdout, expected.stdout);
    assert_eq!(finished.stderr, expected.stderr);
    assert!(String::from_utf8_lossy(&finished.stdout).contains("to stdout"));
    assert!(String::from_utf8_lossy(&finished.stderr).contains("to stderr"));
}

// Killed child reaped within REAP_BOUND
#[test]
fn a_killed_child_is_reaped_within_the_bound() {
    let heartbeat = heartbeat_file("reaped");
    let mut child = child_command("hang", &heartbeat)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    kill_and_reap(&mut child).unwrap();
    assert!(started.elapsed() < REAP_BOUND, "{:?}", started.elapsed());
    assert!(
        child.try_wait().unwrap().is_some(),
        "the child was not reaped"
    );
    assert!(heartbeat_stopped(&heartbeat), "the killed child still runs");
    let _ = std::fs::remove_file(heartbeat);
}

// Reap keeps caller error kind and text (failed reap not testable)
#[test]
fn the_callers_error_survives_the_reap() {
    let heartbeat = heartbeat_file("reaped-error");
    let mut child = child_command("hang", &heartbeat)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let error = reaped(
        &mut child,
        io::Error::new(io::ErrorKind::BrokenPipe, "pipe read failed"),
    );
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(error.to_string(), "pipe read failed");
    assert!(
        child.try_wait().unwrap().is_some(),
        "the child was not reaped"
    );
    let _ = std::fs::remove_file(heartbeat);
}

// Check a failed start names the program only and keeps the OS error
fn names_the_program(error: &io::Error, program: &std::path::Path) {
    let source = std::error::Error::source(error)
        .and_then(|source| source.downcast_ref::<io::Error>())
        .unwrap_or_else(|| panic!("no OS error as source: {error:?}"));
    assert_eq!(error.kind(), source.kind(), "{error}");
    assert_eq!(
        error.to_string(),
        format!("cannot start {}: {source}", program.display())
    );
}

// Missing file in an existing folder
// A missing folder gives another OS error on Windows
fn missing_program() -> WorkerProgram {
    let mut program = WorkerProgram::production()
        .unwrap()
        .with_probe_selector("probe-selector");
    program.executable = std::env::temp_dir().join(format!(
        "opi-spawn-missing-worker-{}{}",
        std::process::id(),
        std::env::consts::EXE_SUFFIX
    ));
    assert!(
        !program.executable.exists(),
        "{}",
        program.executable.display()
    );
    program
}

// Not found as OS error 2, in the std wording for this OS
fn names_the_missing_program(error: &io::Error, program: &std::path::Path) {
    names_the_program(error, program);
    assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
    let source =
        std::error::Error::source(error).and_then(|source| source.downcast_ref::<io::Error>());
    assert_eq!(
        source.and_then(io::Error::raw_os_error),
        Some(2),
        "{error:?}"
    );
}

#[test]
fn a_discovery_worker_that_cannot_start_names_its_path() {
    let program = missing_program();
    let held = ["held-probe".to_owned()];
    let Err(error) = discover_probes(&program, &held, Duration::from_secs(5)) else {
        panic!("a missing worker ran");
    };
    names_the_missing_program(&error, &program.executable);
}

#[test]
fn a_session_worker_that_cannot_start_names_its_path() {
    let program = missing_program();
    let Err(error) = WorkerProcess::start_with_stderr(&program, |_, _| Ok(())) else {
        panic!("a missing worker started");
    };
    names_the_missing_program(&error, &program.executable);
}

// File present but no program (OS error kind kept, not NotFound)
#[test]
fn a_worker_that_cannot_be_run_keeps_its_os_error_kind() {
    let mut program = WorkerProgram::production().unwrap();
    program.executable = std::env::temp_dir().join(format!(
        "opi-spawn-not-a-program-{}{}",
        std::process::id(),
        std::env::consts::EXE_SUFFIX
    ));
    std::fs::write(&program.executable, b"not a program\n").unwrap();
    let discovered = discover_probes(&program, &[], Duration::from_secs(5)).map(|_| ());
    let started = WorkerProcess::start_with_stderr(&program, |_, _| Ok(())).map(|_| ());
    let _ = std::fs::remove_file(&program.executable);
    for failed in [discovered, started] {
        let error = failed.expect_err("a file that is no program ran");
        names_the_program(&error, &program.executable);
        assert_ne!(error.kind(), io::ErrorKind::NotFound, "{error}");
    }
}

// Source check of src but tests.rs (no test makes a kill-proof child)
#[test]
fn production_code_never_waits_on_a_child_without_a_bound() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_sources(&src, &mut files);
    files.retain(|path| *path != src.join("tests.rs"));
    files.sort();
    for known in ["lib.rs", "scripted.rs", "hub_run.rs", "rerun.rs"] {
        assert!(
            files.contains(&src.join(known)),
            "{known} not read under {}",
            src.display()
        );
    }
    for path in &files {
        let source = std::fs::read_to_string(path).unwrap();
        for call in [".wait()", ".wait_with_output()"] {
            assert!(!source.contains(call), "{call} in {}", path.display());
        }
    }
}

// Every .rs file under dir, subfolders included
fn rust_sources(dir: &std::path::Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_sources(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

const STDERR_CHILD: &str = "tests::stderr_child";
// What stderr child writes before exit
const FLOOD_BYTES: usize = 1024 * 1024;
const FLOOD_LINE_BYTES: usize = 1024;
const LAST_LINES: usize = 10;
const LONG_LINE_BYTES: usize = 3 * 1024;
// Slow sink (only bounded terminate wait delivers last lines)
const SLOW_SINK: Duration = Duration::from_millis(20);

// Child half of stderr drain tests (flood, lines or long, then exit)
// Line mode reads one stdin line, then exits with its own code
#[test]
fn stderr_child() {
    let mut stderr = io::stderr();
    match std::env::var(CHILD_MODE_ENV).as_deref() {
        Ok("flood") => {
            let mut line = vec![b'x'; FLOOD_LINE_BYTES - 1];
            line.push(b'\n');
            for _ in 0..FLOOD_BYTES / FLOOD_LINE_BYTES {
                stderr.write_all(&line).unwrap();
            }
        }
        Ok("lines") => {
            for index in 0..LAST_LINES {
                writeln!(stderr, "line {index}").unwrap();
            }
        }
        Ok("long") => {
            writeln!(stderr, "{}", "y".repeat(LONG_LINE_BYTES)).unwrap();
            writeln!(stderr, "after").unwrap();
        }
        Ok("path") => {
            let state = if std::env::var_os("PATH").is_some() {
                "set"
            } else {
                "unset"
            };
            writeln!(stderr, "PATH {state}").unwrap();
        }
        Ok("line") => {
            let mut line = String::new();
            io::stdin().read_line(&mut line).unwrap();
            std::process::exit(CHILD_EXIT_CODE);
        }
        _ => {}
    }
}

#[test]
fn exit_status_is_none_while_the_worker_runs_and_its_code_once_reaped() {
    // Keep output bound, a closed read end can fail child banner write
    let (mut process, _output) = WorkerProcess::start(&stderr_child_program("line")).unwrap();
    assert!(process.exit_status().unwrap().is_none());
    process.send(b"end\n").unwrap();
    let ended = process.reap_by(Instant::now() + OUTER_BOUND).unwrap();
    assert_eq!(ended, Ended::Exited);
    assert_eq!(
        process
            .exit_status()
            .unwrap()
            .and_then(|status| status.code()),
        Some(CHILD_EXIT_CODE)
    );
}

// Stop cut of a waiting worker (well inside the outer bound)
const STOP_CUT: Duration = Duration::from_millis(300);
// Time before the stop is set mid-wait
const STOP_AFTER: Duration = Duration::from_millis(200);

#[test]
fn a_stop_during_the_wait_cuts_it_and_a_late_exit_is_killed() {
    let (mut process, _output) = WorkerProcess::start(&stderr_child_program("line")).unwrap();
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let setter = std::sync::Arc::clone(&stop);
    let started = Instant::now();
    let flag = thread::spawn(move || {
        thread::sleep(STOP_AFTER);
        setter.store(true, Ordering::SeqCst);
    });
    let ended = process
        .reap_by_or_cut(started + OUTER_BOUND, &stop, STOP_CUT)
        .unwrap();
    let waited = started.elapsed();
    flag.join().unwrap();
    assert_eq!(ended, Ended::Killed);
    assert!(waited >= STOP_AFTER + STOP_CUT, "{waited:?}");
    assert!(waited < OUTER_BOUND / 2, "{waited:?}");
}

#[test]
fn a_worker_exiting_inside_the_cut_after_a_stop_is_not_killed() {
    let (mut process, _output) = WorkerProcess::start(&stderr_child_program("line")).unwrap();
    process.send(b"end\n").unwrap();
    let stop = AtomicBool::new(true);
    let ended = process
        .reap_by_or_cut(Instant::now() + OUTER_BOUND, &stop, OUTER_BOUND)
        .unwrap();
    assert_eq!(ended, Ended::Exited);
    assert_eq!(
        process
            .exit_status()
            .unwrap()
            .and_then(|status| status.code()),
        Some(CHILD_EXIT_CODE)
    );
}

fn stderr_child_program(mode: &str) -> WorkerProgram {
    let mut program = WorkerProgram::production().unwrap();
    program.executable = std::env::current_exe().unwrap();
    program.args = [STDERR_CHILD, "--exact", "--nocapture", "--test-threads=1"]
        .map(OsString::from)
        .to_vec();
    program.environment = vec![(CHILD_MODE_ENV.into(), mode.into())];
    program
}

// Run a stderr child to exit (false if stdout open at OUTER_BOUND)
fn run_stderr_child(
    program: &WorkerProgram,
    sink: impl FnMut(u32, &str) -> io::Result<()> + Send + 'static,
) -> bool {
    let (mut process, mut output) = WorkerProcess::start_with_stderr(program, sink).unwrap();
    let (done, finished) = mpsc::channel();
    thread::spawn(move || {
        let _ = output.read_to_end(&mut Vec::new());
        let _ = done.send(());
    });
    let exited = finished.recv_timeout(OUTER_BOUND).is_ok();
    process.terminate().unwrap();
    exited
}

// Lines forwarded by stderr child (sink takes delay per line)
fn forwarded_lines(program: &WorkerProgram, delay: Duration) -> Vec<String> {
    let (sender, lines) = mpsc::channel();
    assert!(run_stderr_child(program, move |_, line| {
        thread::sleep(delay);
        let _ = sender.send(line.to_owned());
        Ok(())
    }));
    lines.try_iter().collect()
}

#[test]
fn a_worker_flooding_stderr_never_blocks_on_a_failing_sink() {
    let (sender, offered) = mpsc::channel();
    let exited = run_stderr_child(&stderr_child_program("flood"), move |_, _| {
        let _ = sender.send(());
        Err(io::Error::other("the sink refuses"))
    });
    assert!(
        exited,
        "the worker did not exit within {} s of writing {FLOOD_BYTES} bytes to stderr",
        OUTER_BOUND.as_secs()
    );
    // Every line reached drain (kept reading after sink failed)
    assert_eq!(offered.try_iter().count(), FLOOD_BYTES / FLOOD_LINE_BYTES);
}

#[test]
fn a_worker_s_last_lines_are_forwarded_before_terminate_returns() {
    let expected: Vec<String> = (0..LAST_LINES)
        .map(|index| format!("line {index}"))
        .collect();
    assert_eq!(
        forwarded_lines(&stderr_child_program("lines"), SLOW_SINK),
        expected
    );
}

#[test]
fn a_long_stderr_line_is_cut_at_the_line_max() {
    assert_eq!(
        forwarded_lines(&stderr_child_program("long"), Duration::ZERO),
        ["y".repeat(WORKER_LINE_MAX_BYTES), "after".to_owned()]
    );
}

#[test]
fn worker_id_is_the_pid_the_stderr_sink_gets() {
    let (sender, pids) = mpsc::channel();
    let (mut process, mut output) =
        WorkerProcess::start_with_stderr(&stderr_child_program("lines"), move |pid, _| {
            let _ = sender.send(pid);
            Ok(())
        })
        .unwrap();
    let id = process.id();
    let _ = output.read_to_end(&mut Vec::new());
    process.terminate().unwrap();
    let pids: Vec<u32> = pids.try_iter().collect();
    assert!(!pids.is_empty(), "the worker wrote no stderr line");
    assert!(
        pids.iter().all(|&pid| pid == id),
        "id() {id}, sink pids {pids:?}"
    );
}

// Test executable as Cargo lays it out under a target dir
fn test_executable_in_deps() -> PathBuf {
    PathBuf::from("t").join("debug").join("deps").join("x.exe")
}

#[test]
fn a_set_scripted_worker_variable_wins_over_the_test_profile() {
    let variable = PathBuf::from("elsewhere").join("worker");
    for test_executable in [Some(test_executable_in_deps()), None] {
        assert_eq!(
            crate::scripted::scripted_worker_path(
                Some(variable.clone().into_os_string()),
                test_executable,
            ),
            Some(variable.clone())
        );
    }
}

#[test]
fn the_built_scripted_worker_sits_beside_the_test_profile() {
    let expected = if cfg!(windows) {
        "opi-scripted-worker.exe"
    } else {
        "opi-scripted-worker"
    };
    assert_eq!(
        crate::scripted::scripted_worker_path(None, Some(test_executable_in_deps())),
        Some(PathBuf::from("t").join("debug").join(expected))
    );
}

#[test]
fn the_built_ipc_forwarder_sits_beside_the_test_profile_unless_the_variable_is_set() {
    let expected = if cfg!(windows) {
        "opi-ipc-forwarder.exe"
    } else {
        "opi-ipc-forwarder"
    };
    assert_eq!(
        crate::scripted::test_binary_path(
            crate::scripted::IPC_FORWARDER,
            None,
            Some(test_executable_in_deps())
        ),
        Some(PathBuf::from("t").join("debug").join(expected))
    );
    let variable = PathBuf::from("elsewhere").join("forwarder");
    assert_eq!(
        crate::scripted::test_binary_path(
            crate::scripted::IPC_FORWARDER,
            Some(variable.clone().into_os_string()),
            Some(test_executable_in_deps())
        ),
        Some(variable)
    );
}

#[test]
fn no_variable_and_no_two_parents_give_no_scripted_worker() {
    assert_eq!(crate::scripted::scripted_worker_path(None, None), None);
    assert_eq!(
        crate::scripted::scripted_worker_path(None, Some(PathBuf::from("x.exe"))),
        None
    );
}

// Build key: size and mtime each change it, both unchanged keep it
// Two same-size builds in one mtime tick share a key
#[test]
fn build_key_changes_with_size_and_mtime_and_holds_for_the_same_both() {
    let exe = std::env::temp_dir().join(format!("opi-spawn-build-key-{}", std::process::id()));
    std::fs::write(&exe, b"build one").unwrap();
    let mut program = WorkerProgram::production().unwrap();
    program.executable = exe.clone();
    let first = program.build_key().unwrap();
    assert_eq!(
        program.build_key().unwrap(),
        first,
        "an unchanged exe changed its key"
    );
    let file = std::fs::OpenOptions::new().write(true).open(&exe).unwrap();
    let modified = file.metadata().unwrap().modified().unwrap();
    file.set_len(16).unwrap();
    file.set_modified(modified).unwrap();
    let longer = program.build_key().unwrap();
    assert_ne!(longer, first, "a new size kept the key");
    file.set_modified(modified + Duration::from_secs(10))
        .unwrap();
    let newer = program.build_key().unwrap();
    assert_ne!(newer, longer, "a new mtime kept the key");
    file.set_modified(modified + Duration::from_secs(10))
        .unwrap();
    assert_eq!(
        program.build_key().unwrap(),
        newer,
        "the same size and mtime changed the key"
    );
    drop(file);
    std::fs::remove_file(&exe).unwrap();
    assert!(program.build_key().is_err(), "a missing exe gave a key");
}

#[test]
fn a_voltage_read_passes_the_flag_the_selector_then_the_program_arguments() {
    let args = |program: &WorkerProgram| -> Vec<OsString> {
        voltage_command(program, "usb:1:2:A:0")
            .get_args()
            .map(ToOwned::to_owned)
            .collect()
    };
    let mut program = WorkerProgram::production().unwrap();
    assert_eq!(
        args(&program),
        [
            OsString::from("--target-voltage"),
            "--probe-selector".into(),
            "usb:1:2:A:0".into()
        ]
    );
    program.args = vec!["voltage-ok".into()];
    assert_eq!(
        args(&program),
        [
            OsString::from("--target-voltage"),
            "--probe-selector".into(),
            "usb:1:2:A:0".into(),
            "voltage-ok".into()
        ]
    );
    assert!(voltage_command(&program, "x").get_envs().next().is_none());
}

#[test]
fn target_families_are_set_or_removed() {
    let file = std::path::Path::new("C:/run/target-families-x.bin");
    let program = WorkerProgram::production().unwrap();
    let named = program.with_target_families(Some(file));
    assert_eq!(
        named.environment,
        [(
            OsString::from(TARGET_FAMILIES_ENV),
            file.as_os_str().to_owned()
        )]
    );
    assert!(named.removed_environment.is_empty());
    let removed = program.with_target_families(None);
    assert!(removed.environment.is_empty());
    assert_eq!(
        removed.removed_environment,
        [OsString::from(TARGET_FAMILIES_ENV)]
    );
}

// Test-support view read by tests of other crates
#[cfg(feature = "test-support")]
#[test]
fn environment_change_reports_set_removed_or_untouched() {
    let file = std::path::Path::new("C:/run/target-families-x.bin");
    let program = WorkerProgram::production().unwrap();
    assert_eq!(program.environment_change(TARGET_FAMILIES_ENV), None);
    assert_eq!(
        program
            .with_target_families(Some(file))
            .environment_change(TARGET_FAMILIES_ENV),
        Some(Some(file.as_os_str()))
    );
    assert_eq!(
        program
            .with_target_families(None)
            .environment_change(TARGET_FAMILIES_ENV),
        Some(None)
    );
}

const FAMILIES_MIDDLE: &str = "tests::a_families_middle_child";
const FAMILIES_REPORTER: &str = "tests::a_families_reporter_child";
// Value the test child holds, as an opi-hub started with the var would
const HUB_FAMILIES_VALUE: &str = "hub-environment-families.bin";

// Grandchild half: prints the families variable it was given
#[test]
fn a_families_reporter_child() {
    if std::env::var(CHILD_MODE_ENV).as_deref() == Ok("families-report") {
        let value = std::env::var_os(TARGET_FAMILIES_ENV).map_or_else(
            || "(absent)".to_owned(),
            |value| value.to_string_lossy().into_owned(),
        );
        println!("\nFAMILIES={value}");
    }
}

// Child half: holds the variable, starts one worker per program shape
#[test]
fn a_families_middle_child() {
    if std::env::var(CHILD_MODE_ENV).as_deref() != Ok("families-middle") {
        return;
    }
    let base = WorkerProgram::production().unwrap();
    let file = std::path::Path::new("named-families.bin");
    for (shape, program) in [
        ("untouched", base.clone()),
        ("removed", base.with_target_families(None)),
        ("named", base.with_target_families(Some(file))),
    ] {
        let mut program = program;
        program.executable = std::env::current_exe().unwrap();
        program.args = [
            FAMILIES_REPORTER,
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ]
        .map(OsString::from)
        .to_vec();
        program
            .environment
            .push((CHILD_MODE_ENV.into(), "families-report".into()));
        let (mut process, mut output) = WorkerProcess::start(&program).unwrap();
        let mut printed = String::new();
        output.read_to_string(&mut printed).unwrap();
        process.terminate().unwrap();
        let reported = printed
            .lines()
            .find_map(|line| line.strip_prefix("FAMILIES="))
            .unwrap_or("(no report)");
        println!("\nSHAPE {shape} {reported}");
    }
}

// Hub value never reaches a worker started with None
#[test]
fn a_worker_started_without_families_never_inherits_the_hub_value() {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            FAMILIES_MIDDLE,
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_MODE_ENV, "families-middle")
        .env(TARGET_FAMILIES_ENV, HUB_FAMILIES_VALUE);
    let done = run_with_deadline(command, OUTER_BOUND).unwrap();
    let printed = String::from_utf8_lossy(&done.stdout);
    let shapes: Vec<&str> = printed
        .lines()
        .filter_map(|line| line.strip_prefix("SHAPE "))
        .collect();
    assert_eq!(
        shapes,
        [
            format!("untouched {HUB_FAMILIES_VALUE}"),
            "removed (absent)".to_owned(),
            "named named-families.bin".to_owned(),
        ],
        "{printed}"
    );
}

// Every-start entry reaches discovery and voltage
#[test]
fn discovery_and_voltage_carry_the_every_start_entry_only() {
    let folder = std::path::Path::new("C:/logs/diagnostics");
    let program = WorkerProgram::production()
        .unwrap()
        .with_every_start_entry("OPI_TEST_EVERY_START", folder);
    let entry = [(
        std::ffi::OsStr::new("OPI_TEST_EVERY_START"),
        Some(folder.as_os_str()),
    )];
    assert_eq!(
        discover_command(&program, &[])
            .get_envs()
            .collect::<Vec<_>>(),
        entry
    );
    assert_eq!(
        voltage_command(&program, "usb:1:2:A:0")
            .get_envs()
            .collect::<Vec<_>>(),
        entry
    );
}

#[test]
fn a_removed_every_start_entry_reaches_no_start() {
    let name = std::ffi::OsStr::new("PATH");
    assert!(
        std::env::var_os(name).is_some(),
        "the test process has no PATH"
    );
    let program = WorkerProgram::production()
        .unwrap()
        .without_every_start_entry("PATH");
    let entry = [(name, None)];
    assert_eq!(
        discover_command(&program, &[])
            .get_envs()
            .collect::<Vec<_>>(),
        entry
    );
    assert_eq!(
        voltage_command(&program, "usb:1:2:A:0")
            .get_envs()
            .collect::<Vec<_>>(),
        entry
    );
    // Session start: the child reports whether it inherited PATH
    // Unix only, a Windows child without PATH may not start
    #[cfg(unix)]
    {
        let session = stderr_child_program("path").without_every_start_entry("PATH");
        let lines = forwarded_lines(&session, Duration::ZERO);
        assert!(lines.iter().any(|line| line == "PATH unset"), "{lines:?}");
    }
}

// Child that sleeps 60 s unless a signal ends it first
#[cfg(all(unix, feature = "test-support"))]
fn waiting_child() -> Child {
    Command::new("sleep")
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

// Signal that ended the child within OUTER_BOUND, child reaped
#[cfg(all(unix, feature = "test-support"))]
fn ending_signal(child: &mut Child) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    let status = wait_until(child, Instant::now() + OUTER_BOUND).unwrap();
    kill_and_reap(child).unwrap();
    status.and_then(|status| status.signal())
}

// Whether the child still runs, then the child reaped
#[cfg(all(unix, feature = "test-support"))]
fn ran_on(child: &mut Child) -> bool {
    let running = child.try_wait().unwrap().is_none();
    kill_and_reap(child).unwrap();
    running
}

#[cfg(all(unix, feature = "test-support"))]
#[test]
fn a_term_sent_by_name_ends_a_waiting_child_by_signal_15() {
    let mut child = waiting_child();
    let sent = signal_pid(child.id(), "TERM");
    let signal = ending_signal(&mut child);
    sent.unwrap();
    assert_eq!(signal, Some(15));
}

// SIGINT ignored here (a job started with &) would keep the child alive
#[cfg(all(target_os = "linux", feature = "test-support"))]
#[test]
fn an_int_sent_by_name_ends_a_waiting_child_by_signal_2() {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let ignored = status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .map(|mask| u64::from_str_radix(mask.trim(), 16).unwrap())
        .unwrap();
    assert_eq!(
        ignored & (1 << 1),
        0,
        "SIGINT is ignored in this test process"
    );
    let mut child = waiting_child();
    let sent = signal_pid(child.id(), "INT");
    let signal = ending_signal(&mut child);
    sent.unwrap();
    assert_eq!(signal, Some(2));
}

#[cfg(all(unix, feature = "test-support"))]
#[test]
fn an_unknown_signal_name_is_an_error_naming_it_and_the_child_runs_on() {
    let mut child = waiting_child();
    let sent = signal_pid(child.id(), "BOGUS");
    let running = ran_on(&mut child);
    let error = sent.unwrap_err();
    assert!(error.to_string().contains("BOGUS"), "{error}");
    assert!(running);
}

// kill reads -L and -V as options when the name is not after -s
#[cfg(all(unix, feature = "test-support"))]
#[test]
fn the_names_l_and_v_that_kill_reads_as_options_are_errors_and_the_child_runs_on() {
    let mut child = waiting_child();
    let list = signal_pid(child.id(), "L");
    let version = signal_pid(child.id(), "V");
    let running = ran_on(&mut child);
    assert!(list.is_err(), "{list:?}");
    assert!(version.is_err(), "{version:?}");
    assert!(running);
}

#[cfg(all(unix, feature = "test-support"))]
#[test]
fn pid_zero_and_pids_past_i32_max_are_refused_before_kill() {
    for pid in [0, i32::MAX as u32 + 1, u32::MAX] {
        let refused = hub_run::signal_args(pid, "TERM").unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{pid}");
    }
}

#[cfg(all(unix, feature = "test-support"))]
#[test]
fn a_signal_name_that_is_not_plain_capitals_is_refused_before_kill() {
    for name in ["", "-9", "9"] {
        let refused = hub_run::signal_args(1, name).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{name:?}");
    }
}
