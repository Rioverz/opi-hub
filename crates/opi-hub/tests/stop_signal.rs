//! A stop signal stops built opi-hub in order and the tools wait for it
//! The built opi-hub serves only pinned TLS with its owner token
use std::path::Path;
use std::time::Duration;

use common::{DIAL_WAIT, TestHome, data_args, dial_hub, hub_log, recorded_endpoint};
use opi_protocol::HubBounds;
use opi_test_dial::reply_to;
#[cfg(unix)]
use serde_json::Value;
use serde_json::json;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite;

mod common;

// Tool constant the hub stop bound must not outgrow
const TOOL_STOP_WAIT: &str = "HUB_STOP_WAIT_S = ";

#[test]
fn the_tool_stop_wait_covers_the_hub_stop_bound() {
    let tools = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/hub_ws.py");
    let source = std::fs::read_to_string(&tools).unwrap();
    let values: Vec<&str> = source
        .lines()
        .filter_map(|line| line.strip_prefix(TOOL_STOP_WAIT))
        .collect();
    assert_eq!(
        values.len(),
        1,
        "one {TOOL_STOP_WAIT}line in {}",
        tools.display()
    );
    let seconds: u64 = values[0].trim().parse().expect("whole seconds");
    assert!(
        Duration::from_secs(seconds) >= HubBounds::FROZEN.stop_bound(),
        "{seconds} s is below the opi-hub stop bound {:?}",
        HubBounds::FROZEN.stop_bound()
    );
}

// Built opi-hub started with its data folder in a scratch folder
// The returned home keeps the folder until the test ends
#[cfg(unix)]
fn started_hub(label: &str) -> (opi_spawn::RunningHub, std::path::PathBuf, TestHome) {
    use std::ffi::OsStr;
    use std::path::PathBuf;

    use common::{ENDPOINT_ARGS, HUB, HubTargets};
    use opi_spawn::start_hub;

    let test = TestHome::create();
    let data_dir = test.path(label);
    let targets = HubTargets::under(&data_dir);
    let environment = [
        ("OPI_HUB_DATA_DIR", data_dir.as_os_str()),
        targets.environment(),
    ];
    let args = ENDPOINT_ARGS.map(OsStr::new);
    let hub = start_hub(PathBuf::from(HUB), &args, &environment).unwrap();
    (hub, data_dir, test)
}

#[cfg(unix)]
#[test]
fn a_sigterm_stops_the_hub_in_order_and_logs_the_signal() {
    use common::stop_hub;

    let (hub, data_dir, _test) = started_hub("stop-signal");
    for name in ["endpoint.json", "hub.lock", "operator.token"] {
        assert!(data_dir.join(name).exists(), "{name} missing at READY");
    }
    stop_hub(hub);

    for name in ["endpoint.json", "hub.lock", "operator.token"] {
        assert!(!data_dir.join(name).exists(), "{name} left after the stop");
    }
    for name in ["hub.instance.lock", "hub.state.lock"] {
        assert!(
            data_dir.join(name).exists(),
            "{name} missing after the stop"
        );
    }
    let log = hub_log(&data_dir);
    let lines: Vec<&str> = log.lines().collect();
    let signal = lines
        .iter()
        .position(|line| line.ends_with(" opi-hub: stop signal: SIGTERM"))
        .expect("a stop signal line");
    assert!(
        lines[signal..].iter().any(|line| line.contains(" stop: ")),
        "no stop audit line after the signal line"
    );
    assert!(
        lines
            .last()
            .is_some_and(|line| line.ends_with(" opi-hub: stopped")),
        "last line is not the stopped line"
    );
}

#[cfg(unix)]
#[test]
fn a_sigterm_stop_writes_a_signal_hub_stop_line_in_the_state_folder() {
    let (hub, data_dir, _test) = started_hub("stop-signal-actions");
    common::stop_hub(hub);
    assert!(data_dir.join("hub.state.lock").exists());
    let actions = std::fs::read_to_string(data_dir.join("actions.jsonl")).unwrap();
    let stops: Vec<Value> = actions
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|line| line["event"] == "hub_stop")
        .collect();
    assert_eq!(stops.len(), 1, "{actions}");
    assert_eq!(stops[0]["authority"], "signal", "{actions}");
}

// Built opi-hub that got a SIGHUP, started by env with this SIGHUP rule
// Its pid comes from hub.status
#[cfg(target_os = "linux")]
async fn hung_up_hub(rule: &str) -> (opi_spawn::RunningHub, std::path::PathBuf, TestHome) {
    use std::ffi::OsStr;

    use common::{ENDPOINT_ARGS, HUB, HubTargets};

    let test = TestHome::create();
    let data_dir = test.path("hang-up");
    let targets = HubTargets::under(&data_dir);
    let environment = [
        ("OPI_HUB_DATA_DIR", data_dir.as_os_str()),
        targets.environment(),
    ];
    let mut args = vec![OsStr::new(rule), OsStr::new(HUB)];
    args.extend(ENDPOINT_ARGS.map(OsStr::new));
    let hub = opi_spawn::start_hub("env".into(), &args, &environment).unwrap();
    let mut socket = dial_hub(&data_dir, &recorded_endpoint(&data_dir)).await;
    let status = reply_to(&mut socket, 1, "hub.status", None).await;
    drop(socket);
    let pid = status["result"]["pid"].as_u64().unwrap();
    opi_spawn::signal_pid(u32::try_from(pid).unwrap(), "HUP").unwrap();
    (hub, data_dir, test)
}

// Stop signals the hub log names, in order
#[cfg(target_os = "linux")]
fn signals_logged(data_dir: &Path) -> Vec<String> {
    hub_log(data_dir)
        .lines()
        .filter_map(|line| Some(line.split_once(" opi-hub: stop signal: ")?.1.to_owned()))
        .collect()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_sighup_stops_the_hub_in_order_and_logs_the_signal() {
    let (mut hub, data_dir, _test) = hung_up_hub("--default-signal=HUP").await;
    let code = hub.wait_by(HubBounds::FROZEN.stop_bound() + DIAL_WAIT);
    assert_eq!(code.unwrap(), Some(0));
    for name in ["endpoint.json", "hub.lock", "operator.token"] {
        assert!(!data_dir.join(name).exists(), "{name} left after the stop");
    }
    assert_eq!(signals_logged(&data_dir), ["SIGHUP"]);
    let log = hub_log(&data_dir);
    assert!(log.trim_end().ends_with(" opi-hub: stopped"), "{log}");
    let actions = std::fs::read_to_string(data_dir.join("actions.jsonl")).unwrap();
    let stops = actions.matches(r#""event":"hub_stop""#).count();
    assert_eq!(stops, 1, "{actions}");
}

// Started as nohup does: SIGHUP changes nothing, SIGTERM still stops it
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_ignored_sighup_at_start_stays_ignored() {
    let (hub, data_dir, _test) = hung_up_hub("--ignore-signal=HUP").await;
    let endpoint = recorded_endpoint(&data_dir);
    let mut socket = dial_hub(&data_dir, &endpoint).await;
    let status = reply_to(&mut socket, 1, "hub.status", None).await;
    assert_eq!(status["result"]["endpoint"], endpoint.as_str(), "{status}");
    drop(socket);
    common::stop_hub(hub);
    assert_eq!(signals_logged(&data_dir), ["SIGTERM"]);
}

// Record, start log and hub.status give one wss URL, plain gets no reply
#[tokio::test]
async fn the_built_hub_prints_wss_and_refuses_a_plain_dial() {
    let test = TestHome::create();
    let data = test.path("data");
    let hub = test.started(&data_args(&data), &[]);
    let endpoint = recorded_endpoint(&data);
    let address = endpoint
        .strip_prefix("wss://")
        .unwrap_or_else(|| panic!("{endpoint}"));
    let log = hub_log(&data);
    assert!(
        log.lines()
            .any(|line| line.contains(" opi-hub: started ") && line.ends_with(&endpoint)),
        "{log}"
    );

    let plain = TcpStream::connect(address).await.unwrap();
    let dialled = tokio::time::timeout(
        DIAL_WAIT,
        tokio_tungstenite::client_async(format!("ws://{address}"), plain),
    )
    .await
    .expect("the plain dial never ended");
    match dialled {
        Ok(_) => panic!("a plain dial was upgraded"),
        Err(error) => assert!(!matches!(error, tungstenite::Error::Http(_)), "{error}"),
    }

    let mut socket = dial_hub(&data, &endpoint).await;
    let version = opi_protocol::RPC_API_VERSION;
    let negotiated = reply_to(
        &mut socket,
        1,
        "hub.negotiate",
        Some(json!({"client_api_version": version})),
    )
    .await;
    assert_eq!(negotiated["result"]["accepted"], true, "{negotiated}");
    let status = reply_to(&mut socket, 2, "hub.status", None).await;
    assert_eq!(status["result"]["endpoint"], endpoint.as_str(), "{status}");
    drop(hub);
}
