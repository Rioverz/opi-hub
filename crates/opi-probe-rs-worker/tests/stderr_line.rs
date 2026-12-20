//! Worker stderr line after opi-hub reading its stderr is gone

use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, Write};

// Set only in child process the test starts
const CLOSED_CHILD: &str = "OPI_WORKER_TEST_STDERR_CLOSED";
const CLOSED_TEST: &str = "a_stderr_line_with_its_reader_gone_does_not_panic";
// Crash folder of the hooked child (set only in that child)
const HOOKED_DIR: &str = "OPI_WORKER_TEST_STDERR_CRASH_DIR";
const HOOKED_TEST: &str = "a_stderr_line_with_its_reader_gone_writes_no_crash_record";

// Child side: wait for the go line, then write one stderr line
fn write_line_when_told() {
    // Parent writes this line after closing reader
    let mut go = String::new();
    std::io::stdin().lock().read_line(&mut go).unwrap();
    opi_worker_runtime::stderr_line("a worker line nobody reads");
}

// Parent side: start child, close its stderr reader, tell it to write
fn run_with_stderr_closed(test: &str, entry: (&str, &OsStr)) {
    let mut child = opi_spawn::rerun_test(test, &[entry]).unwrap();
    drop(child.stderr.take());
    child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    let output = opi_spawn::wait_rerun(child, opi_spawn::RERUN_BOUND)
        .expect("the closed-stderr child did not finish");
    assert!(
        output.status.success(),
        "{:?}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout)
    );
}

// Child writes line after parent closed its stderr reader (exits 0)
#[test]
fn a_stderr_line_with_its_reader_gone_does_not_panic() {
    if std::env::var_os(CLOSED_CHILD).is_some() {
        write_line_when_told();
        return;
    }
    run_with_stderr_closed(CLOSED_TEST, (CLOSED_CHILD, OsStr::new("1")));
}

// Hooked child line after its stderr reader is gone writes no record
#[test]
fn a_stderr_line_with_its_reader_gone_writes_no_crash_record() {
    if let Some(dir) = std::env::var_os(HOOKED_DIR) {
        opi_crash::install("opi-probe-rs-worker", "test", Some(dir.into()));
        write_line_when_told();
        return;
    }
    let dir = opi_spawn::rerun_scratch("stderr-line").unwrap();
    run_with_stderr_closed(HOOKED_TEST, (HOOKED_DIR, dir.as_os_str()));
    let left: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    let _ = fs::remove_dir_all(&dir);
    assert!(left.is_empty(), "crash folder holds {left:?}");
}
