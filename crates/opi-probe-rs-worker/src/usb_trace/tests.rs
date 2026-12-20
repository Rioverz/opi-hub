use std::ffi::OsStr;
use std::process::Output;
use std::time::Duration;

use super::USB_TRACE_ENV;
use crate::probe_warn::install_process;
use crate::usb_trace_from_env;

// Child runs the process install, calls emit, prints the warning tail
const CHILD: &str = "OPI_WORKER_USB_TRACE_CHILD";
// Child sets another logger before the install
const LOGGER_TAKEN: &str = "logger-taken";
const TAIL_PREFIX: &str = "USB-TRACE-CHILD tail=";
// Hang stop only
const CHILD_BOUND: Duration = Duration::from_secs(30);
const STLINK: &str = "probe_rs::probe::stlink";
const CALLBACK_THREAD: &str = "usb-callback";
// Gap so the last stamp is past the first
const STAMP_GAP: Duration = Duration::from_millis(2);

// Lines the child gives with the trace on, after the thread field
const TRACED: [&str; 4] = [
    "TRACE probe_rs::probe::stlink: transfer sent endpoint=129 bytes=[1, 2]",
    "TRACE probe_rs::probe::stlink::usb_interface: read done length=64",
    "WARN probe_rs::probe::stlink: stlink warning",
    "TRACE probe_rs::probe::stlink: callback done",
];
const LOGGED: [&str; 2] = [
    "DEBUG nusb: submit transfer",
    "DEBUG nusb::platform::windows: Dropping endpoint 81 with 1 pending transfers",
];

// Line of the one counted warning, set by emit
static WARN_LINE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

struct Taken;

impl log::Log for Taken {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        false
    }
    fn log(&self, _: &log::Record<'_>) {}
    fn flush(&self) {}
}

static TAKEN: Taken = Taken;

// Every kind of event the trace must take or leave
fn emit() {
    tracing::trace!(target: STLINK, endpoint = 0x81_u8, bytes = ?[1_u8, 2], "transfer sent");
    tracing::trace!(target: "probe_rs::probe::stlink::usb_interface", length = 64_usize, "read done");
    tracing::trace!(target: "probe_rs::probe::usb_util", "serial port");
    tracing::trace!(target: "probe_rs::probe::stlinkx", "prefix only");
    tracing::trace!(target: "nusb", "tracing under nusb");
    let _ = WARN_LINE.set(line!() + 1);
    tracing::warn!(target: STLINK, "stlink warning");
    log::debug!(target: "nusb", "submit transfer");
    log::debug!(target: "nusb::platform::windows", "Dropping endpoint 81 with 1 pending transfers");
    log::trace!(target: "nusb", "below debug");
    log::debug!(target: "nusbx", "prefix only");
    log::debug!(target: "probe_rs::probe::stlink", "log record under stlink");
    std::thread::sleep(STAMP_GAP);
    std::thread::Builder::new()
        .name(CALLBACK_THREAD.into())
        .spawn(|| tracing::trace!(target: STLINK, "callback done"))
        .unwrap()
        .join()
        .unwrap();
}

// Child half of every test here: the worker main install, then emit
fn child() -> bool {
    let Some(mode) = std::env::var_os(CHILD) else {
        return false;
    };
    if mode == LOGGER_TAKEN {
        log::set_logger(&TAKEN).unwrap();
    }
    let counts = install_process(usb_trace_from_env()).unwrap();
    emit();
    println!(
        "{TAIL_PREFIX}{}@{}",
        counts.take_tail().unwrap_or_default(),
        WARN_LINE.get().unwrap()
    );
    true
}

// Rerun this test as child, trace variable unset or set to value
fn run_child(test: &str, mode: &str, value: Option<&str>) -> Output {
    let mut environment = vec![(CHILD, OsStr::new(mode))];
    if let Some(value) = value {
        environment.push((USB_TRACE_ENV, OsStr::new(value)));
    }
    let child = opi_spawn::rerun_test(test, &environment).unwrap();
    let output = opi_spawn::wait_rerun(child, CHILD_BOUND).expect("the trace child did not finish");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

// Warning tail the child printed, as counted with the trace off
fn tail(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let (tail, line) = stdout
        .lines()
        .find_map(|line| line.split_once(TAIL_PREFIX).map(|(_, read)| read))
        .unwrap_or_else(|| panic!("no {TAIL_PREFIX}line: {stdout}"))
        .rsplit_once('@')
        .unwrap();
    assert_eq!(
        tail,
        format!(" probe_warns=1 warn_sites={}@{line}x1", module_path!()),
        "{stdout}"
    );
    tail.to_owned()
}

// (stamp, thread field, rest) of each usb line on the child stderr
fn usb_lines(output: &Output) -> Vec<(u128, String, String)> {
    String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter_map(|line| line.strip_prefix("usb "))
        .map(|line| {
            let (stamp, rest) = line.split_once(' ').unwrap();
            let (thread, rest) = rest.split_once(' ').unwrap();
            let stamp = stamp.strip_prefix("t_us=").unwrap().parse().unwrap();
            let thread = thread.strip_prefix("thread=").unwrap().to_owned();
            assert!(thread.starts_with("ThreadId("), "{line}");
            (stamp, thread, rest.to_owned())
        })
        .collect()
}

// Unset and every value but exactly 1 leave the trace off: no usb line,
// the warning counted as with the counter alone
#[test]
fn trace_off_writes_no_line_and_counts_as_before() {
    const TEST: &str = "usb_trace::tests::trace_off_writes_no_line_and_counts_as_before";
    if child() {
        return;
    }
    assert!(
        std::env::var_os(USB_TRACE_ENV).is_none(),
        "{USB_TRACE_ENV} is set; the unset case cannot run"
    );
    for value in [
        None,
        Some("0"),
        Some(""),
        Some("true"),
        Some(" 1"),
        Some("1 "),
    ] {
        let output = run_child(TEST, "on", value);
        assert_eq!(usb_lines(&output), Vec::new(), "{value:?}");
        tail(&output);
    }
}

// Exactly 1: one stamped line with thread per ST-LINK event and nusb
// debug record, other targets and nusb trace give none
#[test]
fn trace_on_writes_stlink_events_and_nusb_records_only() {
    const TEST: &str = "usb_trace::tests::trace_on_writes_stlink_events_and_nusb_records_only";
    if child() {
        return;
    }
    let output = run_child(TEST, "on", Some("1"));
    let lines = usb_lines(&output);
    let rest: Vec<_> = lines.iter().map(|(_, _, rest)| rest.as_str()).collect();
    let mut expected = TRACED[..3].to_vec();
    expected.extend(LOGGED);
    expected.push(TRACED[3]);
    assert_eq!(
        rest,
        expected,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // Stamps run forward from the install
    assert!(
        lines.windows(2).all(|pair| pair[0].0 <= pair[1].0),
        "{lines:?}"
    );
    assert!(lines[0].0 < lines[lines.len() - 1].0, "{lines:?}");
    // The callback thread is told from the emitting thread
    let (_, callback, _) = &lines[lines.len() - 1];
    assert!(
        callback.ends_with(&format!(":{CALLBACK_THREAD}")),
        "{callback}"
    );
    assert!(
        lines[..lines.len() - 1]
            .iter()
            .all(|(_, thread, _)| { thread != callback && !thread.ends_with(CALLBACK_THREAD) })
    );
    // The trace counts nothing more
    tail(&output);
}

// Another logger set first: tracing side on, nusb side off
// Install does not fail
#[test]
fn a_logger_already_set_leaves_the_tracing_side_on() {
    const TEST: &str = "usb_trace::tests::a_logger_already_set_leaves_the_tracing_side_on";
    if child() {
        return;
    }
    let output = run_child(TEST, LOGGER_TAKEN, Some("1"));
    let rest: Vec<_> = usb_lines(&output)
        .into_iter()
        .map(|(_, _, rest)| rest)
        .collect();
    assert_eq!(rest, TRACED, "{}", String::from_utf8_lossy(&output.stderr));
    tail(&output);
}
