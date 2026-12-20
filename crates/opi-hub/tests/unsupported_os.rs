//! An unsupported OS stops opi-hub before it makes any folder
#![cfg(target_os = "linux")]

use std::ffi::OsStr;
use std::path::PathBuf;

use common::{ENDPOINT_ARGS, HUB, TestHome};
use opi_spawn::run_hub_with;

mod common;

// Exit 1 and the refusal line with no folder made
#[test]
fn an_unsupported_os_stops_the_hub_with_the_os_refusal_and_writes_no_file() {
    let test = TestHome::create();
    let environment = test.environment(&[("OPI_HUB_TEST_UNSUPPORTED_OS", OsStr::new("1"))]);
    let args = ENDPOINT_ARGS.map(OsStr::new);
    let run = run_hub_with(PathBuf::from(HUB), &args, &environment)
        .expect("opi-hub did not exit within its run bound");
    assert_eq!(run.status_code, Some(1));
    assert!(!run.success);
    assert_eq!(
        String::from_utf8_lossy(&run.stderr),
        "opi-hub: OPI cannot yet check on linux that its key files are private \
         (it checks the mode, not access lists), so opi-hub will not start here.\n"
    );
    for made in [
        test.state.join("opi-hub"),
        test.runtime.join("opi-hub"),
        test.targets.user_targets.clone(),
    ] {
        assert!(!made.exists(), "{} exists", made.display());
    }
    assert_eq!(std::fs::read_dir(&test.home).unwrap().count(), 0);
}
