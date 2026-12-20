// opi-hub log child shared by the test binaries that read the hub log

use std::path::Path;
use std::time::Duration;

use opi_hub::HubLog;

// opi-hub log directory (set only in a hub log child)
pub const HUB_LOG_CHILD: &str = "OPI_HUB_TEST_HUB_LOG_DIR";

/// opi-hub log of a rerun child running one test body
///
/// Child: opi-hub log in the given directory, body run, returns None
/// Parent: reruns the test with a fresh directory, returns its log
pub fn hub_log_of_child<F: std::future::Future<Output = ()>>(
    test: &str,
    bound: Duration,
    body: impl FnOnce() -> F,
) -> Option<String> {
    if let Some(log_dir) = std::env::var_os(HUB_LOG_CHILD) {
        opi_hub::install_hub_log(HubLog::open(Path::new(&log_dir)).unwrap());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(body());
        return None;
    }
    let log_dir = tempfile::tempdir().unwrap();
    let child =
        opi_spawn::rerun_test(test, &[(HUB_LOG_CHILD, log_dir.path().as_os_str())]).unwrap();
    let output = opi_spawn::wait_rerun(child, bound)
        .unwrap_or_else(|error| panic!("{test}: the child did not finish: {error}"));
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Some(std::fs::read_to_string(log_dir.path().join("hub.log")).unwrap())
}
