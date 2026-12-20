//! Test reruns as a child process and their stderr

use std::time::Duration;

// Bound of one test child run
pub(crate) const CHILD_BOUND: Duration = Duration::from_mins(1);

// Rerun test as child under marker and return its stderr
//   timing: child timing setting (parent setting not passed on)
pub(crate) fn child_stderr(test: &str, marker: &str, bound: Duration, timing: bool) -> String {
    let timing = if timing { "1" } else { "0" };
    let child = opi_spawn::rerun_test(
        test,
        &[
            (marker, "1".as_ref()),
            (opi_protocol::TIMING_ENV, timing.as_ref()),
        ],
    )
    .unwrap();
    let output = opi_spawn::wait_rerun(child, bound).expect("the test child did not finish");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "{}{stderr}",
        String::from_utf8_lossy(&output.stdout)
    );
    stderr
}
