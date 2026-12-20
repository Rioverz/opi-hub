//! Old opi-hub stop keeps lock and discovery files replaced while it ran
use opi_hub::{InstanceGuard, read_discovery};
use opi_protocol::{DISCOVERY_FILE, DiscoveryRecord, RPC_API_VERSION};

/// Frozen lock file name (library constant is private)
const LOCK_FILE: &str = "hub.lock";

fn record(endpoint: &str) -> DiscoveryRecord {
    DiscoveryRecord {
        pid: std::process::id(),
        endpoint: endpoint.to_owned(),
        api_version: RPC_API_VERSION.to_owned(),
        started_at_ms: 0,
    }
}

#[test]
fn a_stopping_hub_leaves_files_replaced_while_it_ran() {
    let run_dir = std::env::temp_dir().join(format!("opi-guard-drop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&run_dir);
    let mut old = InstanceGuard::acquire(&run_dir).unwrap();
    old.publish(&record("ws://127.0.0.1:8391")).unwrap();

    // Replace both files from outside (as older hub without OS lock)
    let new_lock = format!("{} 999\n", std::process::id()).into_bytes();
    let new_endpoint = "ws://127.0.0.1:8392";
    std::fs::write(run_dir.join(LOCK_FILE), &new_lock).unwrap();
    std::fs::write(
        run_dir.join(DISCOVERY_FILE),
        serde_json::to_vec(&record(new_endpoint)).unwrap(),
    )
    .unwrap();

    // Stop old hub cleanly
    drop(old);

    let lock = std::fs::read(run_dir.join(LOCK_FILE)).ok();
    let discovery = read_discovery(&run_dir).ok().map(|found| found.endpoint);
    assert_eq!(
        (lock, discovery),
        (Some(new_lock), Some(new_endpoint.to_owned())),
        "(the replaced lock, the replaced discovery endpoint) after the old opi-hub stopped"
    );
    let _ = std::fs::remove_dir_all(&run_dir);
}
