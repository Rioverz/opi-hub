// Action log lines of a real opi-hub (stop child, scripted worker)

use opi_crash::private::{FolderKind, PrivateFolder};

use super::*;

const ACTIONS: &str = "actions.jsonl";

// Lines of the action log, none before the file exists
fn action_lines(state: &Path) -> Vec<serde_json::Value> {
    let file = state.join(ACTIONS);
    if file.exists() {
        json_lines_of(&file)
    } else {
        Vec::new()
    }
}

// Wait until the log holds count lines (writer runs apart)
async fn lines_until(state: &Path, count: usize) -> Vec<serde_json::Value> {
    let by = Instant::now() + STOP_STAGE_BOUND;
    loop {
        let lines = action_lines(state);
        if lines.len() >= count {
            return lines;
        }
        assert!(Instant::now() < by, "under {count} lines: {lines:?}");
        tokio::time::sleep(END_POLL).await;
    }
}

fn events(lines: &[serde_json::Value]) -> Vec<(&str, &str)> {
    lines
        .iter()
        .map(|line| {
            (
                line["event"].as_str().unwrap(),
                line["outcome"].as_str().unwrap(),
            )
        })
        .collect()
}

fn erase_params(session: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({"session_id": session, "client_id": "cli", "region": "main",
        "erase_token": {"target": "STM32F072RB", "region": "main"}})
}

async fn done(socket: &mut Socket, method: &str, params: serde_json::Value) {
    let replied = rpc(socket, method, params).await;
    assert!(replied.result.is_some(), "{method}: {replied:?}");
}

// Stop child of a test in this file, its state folder
fn child(test: &str, label: &str, args: &[&str], token: Option<&str>) -> (StopHub, PathBuf) {
    let dir = command_log(label);
    let state = dir.join("state");
    let hub = StopHub::start_operated(&format!("action_log::{test}"), &dir, args, token, &state);
    (hub, state)
}

#[tokio::test(flavor = "multi_thread")]
async fn attach_join_control_flash_and_detach_have_their_lines() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "attach_join_control_flash_and_detach_have_their_lines";
    let (hub, state) = child(test, "actions-board", &["success"], None);
    let mut owner = hub.client().await;
    let session = attached_status(&mut owner, "stm32f072rb", true).await["session_id"].clone();
    let mut second = hub.client().await;
    let watched = watch(&mut second, serde_json::json!({})).await;
    let joined = watched
        .result
        .unwrap_or_else(|| panic!("{:?}", watched.error));
    assert_eq!(joined["status"]["session_id"], session);
    lines_until(&state, 2).await;
    let named = serde_json::json!({"session_id": session});
    done(&mut owner, "session.release_control", named.clone()).await;
    done(&mut owner, "session.acquire_control", named.clone()).await;
    done(&mut owner, "flash.program", one_byte_program(&session)).await;
    done(&mut owner, "flash.erase", erase_params(&session)).await;
    let detached = rpc(&mut owner, "session.detach", named).await;
    let detached = detached
        .result
        .unwrap_or_else(|| panic!("{:?}", detached.error));
    // Unknown when the reply gives target state unknown
    let detach = if detached["resulting_state"] == "unknown" {
        "unknown"
    } else {
        "done"
    };
    let lines = lines_until(&state, 7).await;
    assert_eq!(
        events(&lines),
        [
            ("attach", "done"),
            ("attach", "done"),
            ("control_release", "done"),
            ("control_acquire", "done"),
            ("flash_program", "done"),
            ("flash_erase", "done"),
            ("detach", detach),
        ]
    );
    for line in &lines {
        assert_eq!(line["session_id"], session, "{line}");
        assert_eq!(line["principal"], "owner", "{line}");
        assert_eq!(line["format"], 2, "{line}");
    }
    assert_eq!(lines[0]["path"], "api:session.attach");
    assert_eq!(lines[0]["probe"], "scripted-probe");
    assert_eq!(lines[4]["flash_record"], opi_protocol::FLASH_UNCERTAIN_FILE);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forced_take_and_an_unattended_refusal_have_lines() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "a_forced_take_and_an_unattended_refusal_have_lines";
    let (hub, state) = child(test, "actions-force", &["success"], None);
    let mut owner = hub.client().await;
    let session = flash_session(&mut owner).await;
    lines_until(&state, 1).await;
    let _taker = lease_taker(&hub, &session).await;
    let mut unattended = hub.client().await;
    let refused = rpc(
        &mut unattended,
        "session.force_control",
        serde_json::json!({"session_id": session, "approval": "unattended", "reason": "ci"}),
    )
    .await;
    assert!(refused.error.is_some(), "{refused:?}");
    let lines = lines_until(&state, 3).await;
    assert_eq!(
        events(&lines),
        [
            ("attach", "done"),
            ("control_force", "done"),
            ("control_force", "refused"),
        ]
    );
    assert_eq!(lines[2]["reason"], "unattended");
}

#[tokio::test(flavor = "multi_thread")]
async fn halt_step_and_reads_write_no_line() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let (hub, state) = child(
        "halt_step_and_reads_write_no_line",
        "actions-none",
        &["success"],
        None,
    );
    let mut owner = hub.client().await;
    let session = flash_session(&mut owner).await;
    let named = |extra: serde_json::Value| {
        let mut params = extra;
        params["session_id"] = session.clone();
        params
    };
    for (method, extra) in [
        ("debug.halt", serde_json::json!({"timeout_ms": 100})),
        ("debug.step", serde_json::json!({})),
        (
            "debug.read_memory",
            serde_json::json!({"address": 0x2000_0000_u32, "length": 4}),
        ),
        ("session.status", serde_json::json!({})),
    ] {
        let _ = rpc(&mut owner, method, named(extra)).await;
    }
    done(
        &mut owner,
        "session.release_control",
        named(serde_json::json!({})),
    )
    .await;
    let lines = lines_until(&state, 2).await;
    assert_eq!(
        events(&lines),
        [("attach", "done"), ("control_release", "done")]
    );
}

// Stop line of a stopped child opi-hub, once it exited
async fn stop_line(mut hub: StopHub, state: &Path, by: Instant) -> serde_json::Value {
    assert_eq!(hub.exited(by).await, Some(0));
    let lines = action_lines(state);
    let stops: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|line| line["event"] == "hub_stop")
        .collect();
    assert_eq!(stops.len(), 1, "{lines:?}");
    stops[0].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stop_line_names_its_authority_and_cuts() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "a_hub_stop_line_names_its_authority_and_cuts";
    let by = || Instant::now() + hub_stop_bound() + STOP_EXIT_SLACK;
    // Operator token with a started flash: the flash is cut
    for operator in [true, false] {
        let dir = command_log("actions-stop");
        let (log, gate, state) = (
            dir.join("commands.log"),
            dir.join("gate"),
            dir.join("state"),
        );
        std::fs::create_dir_all(&gate).unwrap();
        let args = gate_args("success", &gate, &log);
        let token = operator.then_some(TEST_OPERATOR_TOKEN);
        let name = format!("action_log::{test}");
        let hub = StopHub::start_operated(&name, &dir, &args, token, &state);
        let (_owner, session, pid) = gated_flash(&hub, &gate, None, &[]).await;
        gate_file(&gate, &pid, "pass");
        gate_passed(&gate, &pid).await;
        // Holder of the flash otherwise (control taken by force)
        let mut asker = if operator {
            hub.client().await
        } else {
            lease_taker(&hub, &session).await
        };
        let mut params = serde_json::json!({"force": true});
        if operator {
            params["operator_token"] = TEST_OPERATOR_TOKEN.into();
        }
        send(&mut asker, "hub.stop", params).await;
        let line = stop_line(hub, &state, by()).await;
        let authority = if operator { "operator" } else { "holder" };
        assert_eq!(line["authority"], authority, "{line}");
        assert_eq!(line["cut"], serde_json::json!([session]), "{line}");
        assert_eq!(line["path"], "api:hub.stop", "{line}");
        let _ = std::fs::remove_dir_all(dir);
    }
    // Unforced call with nothing started
    let (hub, state) = child(test, "actions-stop-none", &["success"], None);
    let mut asker = hub.client().await;
    send(&mut asker, "hub.stop", serde_json::Value::Null).await;
    let line = stop_line(hub, &state, by()).await;
    assert_eq!(line["authority"], "none", "{line}");
    assert_eq!(line["cut"], serde_json::json!([]), "{line}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signal_stop_line_says_signal() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let (mut hub, state) = child(
        "a_signal_stop_line_says_signal",
        "actions-signal",
        &["success"],
        None,
    );
    hub.interrupt();
    let line = stop_line(
        hub,
        &state,
        Instant::now() + hub_stop_bound() + STOP_EXIT_SLACK,
    )
    .await;
    assert_eq!(line["authority"], "signal", "{line}");
    assert!(line.get("path").is_none(), "{line}");
}

#[tokio::test]
async fn api_refusals_have_lines() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let dir = command_log("actions-api");
    let state = dir.join("state");
    let folder = PrivateFolder::check(&state, FolderKind::State).unwrap();
    let task = HubServer::for_test(
        EndpointConfig::exact("127.0.0.1:0".parse().unwrap()).unwrap(),
        OriginPolicy::default(),
        RpcState::with_supervisor(
            supervisor_config("success", 4),
            Arc::new(StaticTargetCatalog::default()),
        )
        .with_action_log(folder),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let url = format!("wss://{}", task.local_addr());
    // No token, a foreign Host
    for (dialed, host) in [None, Some("evil.invalid:1")].into_iter().enumerate() {
        let tls = tls_to_task(&task).await.unwrap();
        let mut request = url.as_str().into_client_request().unwrap();
        if let Some(host) = host {
            let host = http::HeaderValue::from_static(host);
            request.headers_mut().insert(http::header::HOST, host);
        }
        assert!(tokio_tungstenite::client_async(request, tls).await.is_err());
        lines_until(&state, dialed + 1).await;
    }
    let mut headers = http::HeaderMap::new();
    let origin = http::HeaderValue::from_static("https://browser.invalid");
    headers.insert(http::header::ORIGIN, origin);
    assert!(dial_task_with(&task, headers).await.is_err());
    let lines = lines_until(&state, 3).await;
    let reasons: Vec<&serde_json::Value> = lines.iter().map(|line| &line["reason"]).collect();
    assert_eq!(reasons, ["token", "host", "origin"]);
    for line in &lines {
        assert_eq!(line["path"], "api", "{line}");
        assert!(line.get("principal").is_none(), "{line}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn with_log_writes_failing_a_flash_still_runs_and_doctor_counts() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "with_log_writes_failing_a_flash_still_runs_and_doctor_counts";
    let dir = command_log("actions-failing");
    let state = dir.join("state");
    std::fs::create_dir_all(state.join(ACTIONS)).unwrap();
    let name = format!("action_log::{test}");
    let hub = StopHub::start_operated(&name, &dir, &["success"], None, &state);
    let mut owner = hub.client().await;
    let session = flash_session(&mut owner).await;
    done(&mut owner, "flash.program", one_byte_program(&session)).await;
    let by = Instant::now() + STOP_STAGE_BOUND;
    let counted = loop {
        let doctor = rpc(&mut owner, "hub.doctor", serde_json::Value::Null).await;
        let view = doctor.result.unwrap()["action_log"].clone();
        if view["unwritten"] == 2 {
            break view;
        }
        assert!(Instant::now() < by, "{view}");
        tokio::time::sleep(END_POLL).await;
    };
    assert!(counted["first_unwritten_at_ms"].is_u64(), "{counted}");
    assert!(
        counted["path"].as_str().unwrap().ends_with(ACTIONS),
        "{counted}"
    );
    hub.logged_with(&["action log: cannot write actions.jsonl"])
        .await;
    std::fs::remove_dir(state.join(ACTIONS)).unwrap();
    let named = serde_json::json!({"session_id": session});
    done(&mut owner, "session.release_control", named).await;
    let lines = lines_until(&state, 2).await;
    assert_eq!(
        events(&lines),
        [("gap", "done"), ("control_release", "done")]
    );
    assert_eq!(lines[0]["count"], 2);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_uncertain_flash_is_written_unknown() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let test = "an_uncertain_flash_is_written_unknown";
    let (hub, state) = child(test, "actions-uncertain", &["crash-on-flash"], None);
    let mut owner = hub.client().await;
    let session = flash_session(&mut owner).await;
    let lost = rpc(&mut owner, "flash.program", one_byte_program(&session)).await;
    assert!(lost.error.is_some(), "{lost:?}");
    let lines = lines_until(&state, 2).await;
    let flash = &lines[1];
    assert_eq!(flash["outcome"], "unknown", "{flash}");
    assert_eq!(
        flash["flash_record"],
        opi_protocol::FLASH_UNCERTAIN_FILE,
        "{flash}"
    );
}

// A full erase is marked in its line, a main erase is not
#[tokio::test(flavor = "multi_thread")]
async fn a_full_erase_line_says_so() {
    if let Some(dir) = stop_child_dir() {
        return stop_child(dir).await;
    }
    let (hub, state) = child(
        "a_full_erase_line_says_so",
        "actions-erase-all",
        &["success"],
        None,
    );
    let mut owner = hub.client().await;
    let status = attached_status(&mut owner, "stm32f072rb", true).await;
    let session = status["session_id"].clone();
    done(&mut owner, "flash.erase", erase_params(&session)).await;
    let mut full = erase_params(&session);
    full["erase_all"] = true.into();
    full["erase_token"]["erase_all"] = status["erase_all_regions"].clone();
    done(&mut owner, "flash.erase", full).await;
    let lines = lines_until(&state, 3).await;
    assert_eq!(
        events(&lines),
        [
            ("attach", "done"),
            ("flash_erase", "done"),
            ("flash_erase", "done")
        ]
    );
    assert_eq!(lines[1].get("erase_all"), None, "{}", lines[1]);
    assert_eq!(lines[2]["erase_all"], true, "{}", lines[2]);
}
