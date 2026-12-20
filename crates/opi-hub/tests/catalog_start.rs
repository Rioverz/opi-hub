//! The built opi-hub starts with no catalog folder beside it
use std::ffi::OsStr;
use std::path::Path;

use common::{HUB, TestHome, data_args, dial_hub, recorded_endpoint};
use opi_protocol::RPC_API_VERSION;
use opi_test_dial::reply_to;
use serde_json::json;

mod common;

// Catalog folder name beside the hub binary, not read at start
const BESIDE: &str = "target-data";

// No folder beside binary, stale variable naming a missing folder
// Hub starts and lists only built-in families
#[tokio::test]
async fn a_hub_with_no_folder_beside_it_starts_and_lists_the_built_in_targets() {
    assert!(!Path::new(HUB).with_file_name(BESIDE).exists());
    let test = TestHome::create();
    let data = test.path("data");
    let user_targets = test.path("user-targets");
    std::fs::create_dir(&user_targets).unwrap();
    let missing = test.path("missing");
    let mut args = data_args(&data).to_vec();
    args.extend([OsStr::new("--user-target-dir"), user_targets.as_os_str()]);
    let _hub = test.started(&args, &[("OPI_HUB_TARGET_DATA", missing.as_os_str())]);

    let mut socket = dial_hub(&data, &recorded_endpoint(&data)).await;
    let negotiated = reply_to(
        &mut socket,
        1,
        "hub.negotiate",
        Some(json!({"client_api_version": RPC_API_VERSION})),
    )
    .await;
    assert_eq!(negotiated["result"]["accepted"], true, "{negotiated}");
    let listed = reply_to(&mut socket, 2, "target.list", None).await;
    let targets = listed["result"]["targets"].as_array().expect("target list");
    assert!(!targets.is_empty(), "{listed}");
    assert!(
        targets.iter().all(|entry| entry["provenance"] == "builtin"),
        "{listed}"
    );
    assert!(
        targets.iter().any(|entry| entry["target"] == "STM32F072RB"),
        "{listed}"
    );
}
