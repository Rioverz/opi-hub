//! --version on the built opi-hub prints four lines and starts nothing
use std::ffi::OsStr;
use std::path::PathBuf;

use opi_hub::HUB_VERSION;
use opi_protocol::{RPC_API_VERSION, WORKER_IPC_VERSION};
use opi_spawn::run_hub;
use opi_target_catalog::probe_rs_pin;

const HUB: &str = env!("CARGO_BIN_EXE_opi-hub");
// Relative path the hub refuses at start (usage error names it)
const RELATIVE_USER_TARGETS: &str = "relative-user-targets";

#[test]
fn version_prints_four_lines_and_starts_nothing() {
    let data_dir = tempfile::tempdir().unwrap();
    let data = data_dir.path().as_os_str();
    let flags = [
        OsStr::new("--data-dir"),
        data,
        OsStr::new("--user-target-dir"),
        OsStr::new(RELATIVE_USER_TARGETS),
    ];
    let mut with_version = vec![OsStr::new("--version")];
    with_version.extend(flags);

    let run = run_hub(PathBuf::from(HUB), &with_version).unwrap();
    let pin = probe_rs_pin();
    let expected = format!(
        "opi-hub {HUB_VERSION}\nhub-api {RPC_API_VERSION}\nworker-ipc {WORKER_IPC_VERSION}\n\
         probe-rs {} fork {} upstream {}\n",
        pin.version, pin.fork_revision, pin.upstream_revision
    );
    assert_eq!(
        (
            run.status_code,
            String::from_utf8_lossy(&run.stdout).into_owned()
        ),
        (Some(0), expected),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(run.success);
    assert_eq!(String::from_utf8_lossy(&run.stderr), "");
    let left: Vec<_> = std::fs::read_dir(data_dir.path()).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");

    // Control: same flags without --version start and refuse the path
    let control = run_hub(PathBuf::from(HUB), &flags).unwrap();
    let stderr = String::from_utf8_lossy(&control.stderr);
    assert_eq!(control.status_code, Some(1), "{stderr}");
    assert!(stderr.contains(RELATIVE_USER_TARGETS), "{stderr}");
}
