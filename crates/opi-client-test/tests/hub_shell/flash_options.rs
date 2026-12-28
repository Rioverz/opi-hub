//! `flash.program` options and `flash.erase` ranges, from the wire to the worker

use super::*;

const RANGE_START: u64 = 0x0801_0000;
const RANGE_END: u64 = 0x0801_0800;

// Attach to the scripted F072 over JTAG (plain erase token)
async fn f072_session(owner: &mut Socket) -> serde_json::Value {
    let target = serde_json::json!({"target": "STM32F072RB", "transport": "jtag"});
    let attached = attach(owner, target).await;
    attached.result.unwrap()["status"]["session_id"].clone()
}

fn extended(base: &serde_json::Value, extra: &serde_json::Value) -> serde_json::Value {
    let mut params = base.clone();
    params
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    params
}

// One-byte raw program with extra params
//   return: reply and the lines the worker logged for it
async fn program_with(
    owner: &mut Socket,
    log: &Path,
    session: &serde_json::Value,
    extra: &serde_json::Value,
) -> (RpcResponse, Vec<String>) {
    let start = logged(log).len();
    let params = extended(&one_byte_program(session), extra);
    let reply = rpc(owner, "flash.program", params).await;
    (reply, logged(log)[start..].to_vec())
}

// Main-flash erase with extra params
//   return: reply and the lines the worker logged for it
async fn erase_with(
    owner: &mut Socket,
    log: &Path,
    session: &serde_json::Value,
    extra: &serde_json::Value,
) -> (RpcResponse, Vec<String>) {
    let start = logged(log).len();
    let main = session_params(
        "flash.erase",
        session,
        &serde_json::json!({"region": "main"}),
    );
    let reply = rpc(owner, "flash.erase", extended(&main, extra)).await;
    (reply, logged(log)[start..].to_vec())
}

fn whole_token() -> serde_json::Value {
    serde_json::json!({"target": "STM32F072RB", "region": "main"})
}

fn range_token(start: u64, end: u64) -> serde_json::Value {
    extended(
        &whole_token(),
        &serde_json::json!({"range": {"start": start, "end": end}}),
    )
}

fn sent(lines: &[String], tag: &str) -> usize {
    lines.iter().filter(|line| *line == tag).count()
}

// reset picks what the worker does after the write, run when absent
#[tokio::test]
async fn a_program_resets_to_run_unless_it_asks_for_halt() {
    let log = command_log("program-reset");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    for (extra, line) in [
        (serde_json::json!({}), "reset run"),
        (serde_json::json!({"reset": "run"}), "reset run"),
        (serde_json::json!({"reset": "halt"}), "reset halt"),
        // A halt does not stick to the next program
        (serde_json::json!({}), "reset run"),
    ] {
        let (reply, lines) = program_with(&mut owner, &log, &session, &extra).await;
        assert!(reply.result.is_some(), "{extra}: {:?}", reply.error);
        assert_eq!(sent(&lines, "flash_program"), 1, "{extra}: {lines:?}");
        let resets: Vec<&String> = lines
            .iter()
            .filter(|line| line.starts_with("reset "))
            .collect();
        assert_eq!(resets, [line], "{extra}: {lines:?}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Status after a halted program says so, and a run one says running
#[tokio::test]
async fn a_program_that_asks_for_halt_leaves_the_session_halted_at_reset() {
    let log = command_log("program-halt-status");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    for (reset, run_state) in [("halt", "halted"), ("run", "running")] {
        let extra = serde_json::json!({"reset": reset});
        let (reply, _) = program_with(&mut owner, &log, &session, &extra).await;
        assert!(reply.result.is_some(), "{reset}: {:?}", reply.error);
        let named = serde_json::json!({"session_id": session});
        let status = rpc(&mut owner, "session.status", named)
            .await
            .result
            .unwrap();
        assert_eq!(status["run_state"], run_state, "{reset}: {status}");
        if reset == "halt" {
            assert_eq!(status["stop_reason"], "reset", "{status}");
        }
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Reset with and without a reset catch that stops the core: the state
// event and the status say which
#[tokio::test]
async fn a_reset_says_whether_the_core_runs_or_stands_at_its_reset() {
    for (scenario, state, reason) in [
        ("success", "running", serde_json::Value::Null),
        ("reset-catch", "halted", "reset".into()),
    ] {
        let log = command_log(&format!("reset-state-{scenario}"));
        let task = resolve_server(scenario, &log, ATTACH_TIMEOUT).await;
        let mut owner = negotiated(&task).await;
        let session = flash_session(&mut owner).await;
        let named = serde_json::json!({"session_id": session});
        let mut watcher = negotiated(&task).await;
        rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
        let halt = serde_json::json!({"timeout_ms": 100});
        // The state before is a user halt, so the reset is a change
        let ran = rpc(&mut owner, "debug.run", named.clone()).await;
        assert!(ran.result.is_some(), "{scenario}: {ran:?}");
        let params = session_params("debug.halt", &session, &halt);
        let halted = rpc(&mut owner, "debug.halt", params).await;
        assert!(halted.result.is_some(), "{scenario}: {halted:?}");
        loop {
            let (_, changed) = up_to_state_change(&mut watcher).await;
            if changed["status"]["stop_reason"] == "user_halt" {
                break;
            }
        }
        let reply = rpc(&mut owner, "debug.reset", named.clone()).await;
        assert!(reply.result.is_some(), "{scenario}: {reply:?}");
        let (_, changed) = up_to_state_change(&mut watcher).await;
        let asked = rpc(&mut owner, "session.status", named.clone()).await;
        for status in [&changed["status"], &asked.result.unwrap()] {
            assert_eq!(status["run_state"], state, "{scenario}");
            assert_eq!(status["stop_reason"], reason, "{scenario}");
        }
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
    }
}

// A reset that ends at the reset catch the core already stood at (the
// same stop) is told as a halt: one state event, after the result
#[tokio::test]
async fn a_reset_ending_at_the_same_reset_catch_is_told_once() {
    let log = command_log("reset-same-stop");
    let task = resolve_server("reset-catch", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let named = serde_json::json!({"session_id": session});
    let mut watcher = negotiated(&task).await;
    rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    // A user halt first, so the first reset is a change on any build
    let ran = rpc(&mut owner, "debug.run", named.clone()).await;
    assert!(ran.result.is_some(), "{ran:?}");
    let halt = serde_json::json!({"timeout_ms": 100});
    let halted = rpc(
        &mut owner,
        "debug.halt",
        session_params("debug.halt", &session, &halt),
    )
    .await;
    assert!(halted.result.is_some(), "{halted:?}");
    loop {
        let (_, changed) = up_to_state_change(&mut watcher).await;
        if changed["status"]["stop_reason"] == "user_halt" {
            break;
        }
    }
    // The first reset stops the core at its reset catch
    let first = rpc(&mut owner, "debug.reset", named.clone()).await;
    assert!(first.result.is_some(), "{first:?}");
    loop {
        let (_, changed) = up_to_state_change(&mut watcher).await;
        if changed["status"]["stop_reason"] == "reset" {
            break;
        }
    }
    // The second ends at that same stop
    let again = rpc(&mut owner, "debug.reset", named.clone()).await;
    assert!(again.result.is_some(), "{again:?}");
    let (before, changed) =
        tokio::time::timeout(CANCELLATION_BOUND, up_to_state_change(&mut watcher))
            .await
            .expect("a state event for the reset at the same stop");
    let result_seq = before
        .iter()
        .filter(|event| event.method == "session.operation")
        .map(|event| event.params.as_ref().unwrap())
        .find(|params| params["phase"] == "result")
        .map(|params| params["event_seq"].as_u64().unwrap())
        .expect("the reset's operation result before its state event");
    assert!(
        changed["event_seq"].as_u64().unwrap() > result_seq,
        "{changed}"
    );
    assert_eq!(changed["status"]["run_state"], "halted", "{changed}");
    assert_eq!(changed["status"]["stop_reason"], "reset", "{changed}");
    // Told once: nothing else announced
    let probe = rpc(&mut watcher, "session.subscribe", serde_json::Value::Null).await;
    assert_eq!(probe.result.unwrap()["event_seq"], changed["event_seq"]);
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Each option reaches the worker alone, and none does when not asked
#[tokio::test]
async fn each_program_option_reaches_the_worker_only_when_asked() {
    const OPTION_LINES: [&str; 3] = ["preverify", "disable_double_buffering", "skip_section "];
    let log = command_log("program-options");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let rows: [(serde_json::Value, &[&str]); 7] = [
        (serde_json::json!({}), &[]),
        (serde_json::json!({"preverify": true}), &["preverify"]),
        (
            serde_json::json!({"disable_double_buffering": true}),
            &["disable_double_buffering"],
        ),
        (
            serde_json::json!({"format": "elf", "skip_sections": [".extflash", ".noload"]}),
            &["skip_section .extflash", "skip_section .noload"],
        ),
        (
            serde_json::json!({"preverify": false, "disable_double_buffering": false,
                               "skip_sections": []}),
            &[],
        ),
        (
            serde_json::json!({"format": "elf", "preverify": true,
                               "disable_double_buffering": true, "skip_sections": [".a"]}),
            &["preverify", "disable_double_buffering", "skip_section .a"],
        ),
        // Nothing left over from the program before
        (serde_json::json!({}), &[]),
    ];
    for (extra, expected) in rows {
        let mut extra = extra;
        if extra["format"] == "elf" {
            extra["base_address"] = serde_json::Value::Null;
        }
        let (reply, lines) = program_with(&mut owner, &log, &session, &extra).await;
        assert!(reply.error.is_none(), "{extra}: {:?}", reply.error);
        assert_eq!(sent(&lines, "flash_program"), 1, "{extra}: {lines:?}");
        let options: Vec<&String> = lines
            .iter()
            .filter(|line| OPTION_LINES.iter().any(|option| line.starts_with(option)))
            .collect();
        assert_eq!(options, expected, "{extra}: {lines:?}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Option of a wrong type or word is refused before the worker
// The same option well formed programs (so the refusal is its value)
#[tokio::test]
async fn a_malformed_program_option_is_refused_before_the_worker() {
    let log = command_log("program-option-types");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    let good = serde_json::json!({"preverify": true, "disable_double_buffering": true,
                                  "reset": "halt"});
    let (reply, lines) = program_with(&mut owner, &log, &session, &good).await;
    assert!(reply.result.is_some(), "{:?}", reply.error);
    assert_eq!(sent(&lines, "flash_program"), 1, "{lines:?}");
    for (member, value) in [
        ("preverify", serde_json::json!("true")),
        ("preverify", serde_json::json!(1)),
        ("disable_double_buffering", serde_json::json!("true")),
        ("disable_double_buffering", serde_json::json!([true])),
        ("skip_sections", serde_json::json!(".extflash")),
        ("skip_sections", serde_json::json!([1])),
        ("reset", serde_json::json!("none")),
        ("reset", serde_json::json!("Halt")),
        ("reset", serde_json::json!(true)),
    ] {
        let mut extra = serde_json::json!({});
        extra[member] = value;
        let (reply, lines) = program_with(&mut owner, &log, &session, &extra).await;
        let error = reply
            .error
            .unwrap_or_else(|| panic!("{extra} was not refused"));
        assert_eq!(error.code, -32602, "{extra}: {error:?}");
        assert!(error.message.contains(member), "{extra}: {error:?}");
        assert!(lines.is_empty(), "{extra} reached the worker: {lines:?}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Preverify shows subscribers its compare pass before the erase
// Without it no compare stage is sent
#[tokio::test]
async fn a_preverify_program_sends_compare_progress_to_subscribers() {
    let log = command_log("compare-progress");
    let task = progress_server("success", &[], &log, CommandDeadlines::FROZEN).await;
    let mut owner = negotiated(&task).await;
    let session = flash_session(&mut owner).await;
    subscribed_from(&mut owner).await;
    for preverify in [true, false] {
        let extra = serde_json::json!({"preverify": preverify});
        let params = extended(&one_byte_program(&session), &extra);
        let (reply, frames) = subscribed_flash(&mut owner, params).await;
        assert!(reply.result.is_some(), "{:?}", reply.error);
        let mut stages: Vec<&str> = frames
            .iter()
            .filter(|frame| frame["method"] == "flash.progress")
            .map(|frame| frame["params"]["stage"].as_str().unwrap())
            .collect();
        stages.dedup();
        let expected: &[&str] = if preverify {
            &["compare", "erase", "program", "verify"]
        } else {
            &["erase", "program", "verify"]
        };
        assert_eq!(stages, expected, "{frames:?}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// A range erase sends the worker its range
// A whole erase sends none
#[tokio::test]
async fn a_range_erase_reaches_the_worker_with_its_range() {
    let log = command_log("erase-range");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = f072_session(&mut owner).await;
    let line = format!("erase_sectors {RANGE_START} {RANGE_END}");
    let ranged = serde_json::json!({"start": RANGE_START, "end": RANGE_END,
                                    "erase_token": range_token(RANGE_START, RANGE_END)});
    for (extra, expected) in [
        (ranged, vec![line]),
        (serde_json::json!({"erase_token": whole_token()}), vec![]),
    ] {
        let (reply, lines) = erase_with(&mut owner, &log, &session, &extra).await;
        let erased = reply
            .result
            .unwrap_or_else(|| panic!("{extra}: {:?}", reply.error));
        assert_eq!(erased["outcome"], "erased", "{extra}: {erased}");
        assert_eq!(sent(&lines, "flash_erase"), 1, "{extra}: {lines:?}");
        let erased_sectors: Vec<String> = lines
            .iter()
            .filter(|line| line.starts_with("erase_sectors"))
            .cloned()
            .collect();
        assert_eq!(erased_sectors, expected, "{extra}: {lines:?}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// A token erases only what it names: its own range, or the whole region
// Every other pairing is refused before the worker
#[tokio::test]
async fn an_erase_token_for_one_range_never_erases_another() {
    let log = command_log("erase-range-token");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = f072_session(&mut owner).await;
    let range = serde_json::json!({"start": RANGE_START, "end": RANGE_END});
    let with_token =
        |token: serde_json::Value| extended(&range, &serde_json::json!({"erase_token": token}));
    let own = range_token(RANGE_START, RANGE_END);
    let mut other_target = own.clone();
    other_target["target"] = "STM32F030C8".into();
    let mut other_region = own.clone();
    other_region["region"] = "option".into();
    for refused in [
        // No token
        range.clone(),
        // Token of the whole region
        with_token(whole_token()),
        // Other range: shifted, wider, narrower
        with_token(range_token(RANGE_START + 0x800, RANGE_END + 0x800)),
        with_token(range_token(RANGE_START, RANGE_END + 0x800)),
        with_token(range_token(RANGE_START - 0x800, RANGE_END)),
        with_token(range_token(RANGE_START, RANGE_END - 1)),
        with_token(other_target),
        with_token(other_region),
        // Range token on an erase of the whole region
        serde_json::json!({"erase_token": own}),
    ] {
        let (reply, lines) = erase_with(&mut owner, &log, &session, &refused).await;
        let error = reply
            .error
            .unwrap_or_else(|| panic!("{refused} was not refused"));
        assert_gate_refused(&error, "erase_token_mismatch");
        assert!(lines.is_empty(), "{refused} reached the worker: {lines:?}");
    }
    let (reply, lines) = erase_with(&mut owner, &log, &session, &with_token(own)).await;
    assert!(reply.result.is_some(), "{:?}", reply.error);
    assert_eq!(sent(&lines, "flash_erase"), 1, "{lines:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// A bad range shape is invalid params before the token step
// (sent with no token: a later check would answer the token refusal)
#[tokio::test]
async fn a_bad_erase_range_is_invalid_params_before_the_token_step() {
    let log = command_log("erase-range-shape");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = f072_session(&mut owner).await;
    let whole = serde_json::json!({"start": RANGE_START, "end": RANGE_END});
    // Well formed with no token: only the token is missing
    let (reply, lines) = erase_with(&mut owner, &log, &session, &whole).await;
    assert_gate_refused(&reply.error.unwrap(), "erase_token_mismatch");
    assert!(lines.is_empty(), "{lines:?}");
    let mut bad = vec![
        serde_json::json!({"start": RANGE_START}),
        serde_json::json!({"end": RANGE_END}),
        serde_json::json!({"start": RANGE_START, "end": RANGE_START}),
        serde_json::json!({"start": RANGE_END, "end": RANGE_START}),
        serde_json::json!({"start": "0x08010000", "end": RANGE_END}),
        serde_json::json!({"start": -1, "end": RANGE_END}),
        serde_json::json!({"start": RANGE_START, "end": 134_283_264.5}),
    ];
    for region in ["option", "otp", "external"] {
        bad.push(extended(&whole, &serde_json::json!({"region": region})));
    }
    for extra in bad {
        let (reply, lines) = erase_with(&mut owner, &log, &session, &extra).await;
        let error = reply
            .error
            .unwrap_or_else(|| panic!("{extra} was not refused"));
        assert_eq!(error.code, -32602, "{extra}: {error:?}");
        assert!(lines.is_empty(), "{extra} reached the worker: {lines:?}");
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Only flash.program takes restore_unwritten
// A range or whole erase with a good token is refused for it, true or false
#[tokio::test]
async fn an_erase_with_restore_unwritten_is_refused_as_an_unknown_parameter() {
    let log = command_log("erase-restore");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = f072_session(&mut owner).await;
    let ranged = serde_json::json!({"start": RANGE_START, "end": RANGE_END,
                                    "erase_token": range_token(RANGE_START, RANGE_END)});
    for erase in [ranged, serde_json::json!({"erase_token": whole_token()})] {
        for restore in [true, false] {
            let extra = extended(&erase, &serde_json::json!({"restore_unwritten": restore}));
            let (reply, lines) = erase_with(&mut owner, &log, &session, &extra).await;
            let error = reply
                .error
                .unwrap_or_else(|| panic!("{extra} was not refused"));
            assert_eq!(error.code, -32602, "{extra}: {error:?}");
            assert_eq!(error.message, "unknown parameter restore_unwritten");
            assert!(lines.is_empty(), "{extra} reached the worker: {lines:?}");
        }
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// One-time programmable region of the scripted target
const OTP_START: u64 = 0x1FFF_7800;
const OTP_END: u64 = 0x1FFF_7A10;
const MAIN_START: u64 = 0x0800_0000;

async fn status_of(owner: &mut Socket, session: &serde_json::Value) -> serde_json::Value {
    let named = serde_json::json!({"session_id": session});
    let status = rpc(owner, "session.status", named).await;
    status.result.unwrap()
}

// Token of a full erase: the region list as the status gave it
fn full_token(regions: &serde_json::Value) -> serde_json::Value {
    extended(&whole_token(), &serde_json::json!({"erase_all": regions}))
}

fn erase_all_with(token: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({"erase_all": true, "erase_token": token})
}

fn chip_erase_with(token: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({"chip_erase": true, "erase_token": token})
}

// Tokens that do not name the full erase of this session
fn wrong_tokens(regions: &serde_json::Value) -> Vec<serde_json::Value> {
    let changed = |change: &dyn Fn(&mut Vec<serde_json::Value>)| {
        let mut list = regions.as_array().unwrap().clone();
        change(&mut list);
        full_token(&list.into())
    };
    let mut other_target = full_token(regions);
    other_target["target"] = "STM32F030C8".into();
    let mut other_region = full_token(regions);
    other_region["region"] = "otp".into();
    let ranged = extended(
        &full_token(regions),
        &serde_json::json!({"range": {"start": RANGE_START, "end": RANGE_END}}),
    );
    vec![
        // Main flash, and a range of it
        whole_token(),
        range_token(RANGE_START, RANGE_END),
        ranged,
        other_target,
        other_region,
        // Another list: a region gone, added, moved, renamed or relabelled
        changed(&|list| list.clear()),
        changed(&|list| {
            list.pop();
        }),
        changed(&|list| list.push(serde_json::json!({"start": 1, "end": 2, "erasable": true}))),
        changed(&|list| list[0]["end"] = 0x0800_0800.into()),
        changed(&|list| list[0]["start"] = 0x0800_0800.into()),
        changed(&|list| list[1]["name"] = "UICR".into()),
        changed(&|list| {
            list[1].as_object_mut().unwrap().remove("name");
        }),
        changed(&|list| list[1]["erasable"] = true.into()),
    ]
}

// Status lists the regions and the chip erase time before any erase
#[tokio::test]
async fn the_status_lists_the_full_erase_regions_before_any_erase() {
    let log = command_log("erase-all-regions");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = f072_session(&mut owner).await;
    let status = status_of(&mut owner, &session).await;
    let regions = status["erase_all_regions"].as_array().unwrap();
    assert_eq!(regions.len(), 2, "{status}");
    assert_eq!(regions[0]["start"], MAIN_START, "{status}");
    assert_eq!(regions[0]["erasable"], true, "{status}");
    assert_eq!(
        regions[1],
        serde_json::json!({"start": OTP_START, "end": OTP_END, "name": "OTP", "erasable": false})
    );
    assert_eq!(status["chip_erase_step_ms"], 300_000, "{status}");
    assert_eq!(status["flash_step_ms"], 4000, "{status}");
    let lines = logged(&log);
    assert_eq!(sent(&lines, "flash_erase"), 0, "{lines:?}");
    assert_eq!(sent(&lines, "flash_program"), 0, "{lines:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Only the token with the status's list passes a full erase
// The worker is asked for it once, and its region line comes back
#[tokio::test]
async fn a_full_erase_needs_the_token_with_the_listed_regions() {
    let log = command_log("erase-all-token");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = f072_session(&mut owner).await;
    let regions = status_of(&mut owner, &session).await["erase_all_regions"].clone();
    let mut refused: Vec<serde_json::Value> =
        wrong_tokens(&regions).iter().map(erase_all_with).collect();
    refused.push(serde_json::json!({"erase_all": true}));
    // Full token on an erase of main flash or of a range
    refused.push(serde_json::json!({"erase_token": full_token(&regions)}));
    refused.push(serde_json::json!({"erase_all": false, "erase_token": full_token(&regions)}));
    refused.push(
        serde_json::json!({"start": RANGE_START, "end": RANGE_END, "erase_token": full_token(&regions)}),
    );
    for extra in refused {
        let (reply, lines) = erase_with(&mut owner, &log, &session, &extra).await;
        let error = reply
            .error
            .unwrap_or_else(|| panic!("{extra} was not refused"));
        assert_gate_refused(&error, "erase_token_mismatch");
        assert!(lines.is_empty(), "{extra} reached the worker: {lines:?}");
    }
    let good = erase_all_with(&full_token(&regions));
    let (reply, lines) = erase_with(&mut owner, &log, &session, &good).await;
    let erased = reply.result.unwrap_or_else(|| panic!("{:?}", reply.error));
    assert_eq!(sent(&lines, "flash_erase"), 1, "{lines:?}");
    assert_eq!(sent(&lines, "erase_all"), 1, "{lines:?}");
    let warnings = erased["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|line| line
            .as_str()
            .unwrap()
            .starts_with("regions handed to the erase")),
        "{erased}"
    );
    // The next plain erase is of main flash again
    let plain = serde_json::json!({"erase_token": whole_token()});
    let (reply, lines) = erase_with(&mut owner, &log, &session, &plain).await;
    assert!(reply.result.is_some(), "{:?}", reply.error);
    assert_eq!(sent(&lines, "flash_erase"), 1, "{lines:?}");
    assert_eq!(sent(&lines, "erase_all"), 0, "{lines:?}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// chip_erase needs the same token as a full erase
// A program without it takes no token and erases no chip
#[tokio::test]
async fn a_chip_erase_program_needs_the_full_erase_token() {
    let log = command_log("chip-erase-token");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = f072_session(&mut owner).await;
    let regions = status_of(&mut owner, &session).await["erase_all_regions"].clone();
    let mut refused: Vec<serde_json::Value> =
        wrong_tokens(&regions).iter().map(chip_erase_with).collect();
    refused.push(serde_json::json!({"chip_erase": true}));
    for extra in refused {
        let (reply, lines) = program_with(&mut owner, &log, &session, &extra).await;
        let error = reply
            .error
            .unwrap_or_else(|| panic!("{extra} was not refused"));
        assert_gate_refused(&error, "erase_token_mismatch");
        assert!(lines.is_empty(), "{extra} reached the worker: {lines:?}");
    }
    // No other program takes a token
    for extra in [
        serde_json::json!({"erase_token": full_token(&regions)}),
        serde_json::json!({"chip_erase": false, "erase_token": full_token(&regions)}),
        serde_json::json!({"erase_token": whole_token()}),
    ] {
        let (reply, lines) = program_with(&mut owner, &log, &session, &extra).await;
        assert!(reply.error.is_some(), "{extra} was not refused");
        assert!(lines.is_empty(), "{extra} reached the worker: {lines:?}");
    }
    let good = chip_erase_with(&full_token(&regions));
    for (extra, chip_erases) in [
        (serde_json::json!({}), 0),
        (good, 1),
        (serde_json::json!({"chip_erase": false}), 0),
    ] {
        let (reply, lines) = program_with(&mut owner, &log, &session, &extra).await;
        assert!(reply.result.is_some(), "{extra}: {:?}", reply.error);
        assert_eq!(sent(&lines, "flash_program"), 1, "{extra}: {lines:?}");
        assert_eq!(
            sent(&lines, "chip_erase"),
            chip_erases,
            "{extra}: {lines:?}"
        );
    }
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Options that cannot go together are invalid params before the token step
// (sent with no token: a later check would answer the token refusal)
#[tokio::test]
async fn a_full_or_chip_erase_with_a_conflicting_option_is_invalid_params() {
    let log = command_log("chip-erase-shape");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = f072_session(&mut owner).await;
    let range = serde_json::json!({"start": RANGE_START, "end": RANGE_END});
    let full = serde_json::json!({"erase_all": true});
    for extra in [
        extended(&full, &range),
        extended(&full, &serde_json::json!({"start": RANGE_START})),
        extended(&full, &serde_json::json!({"region": "option"})),
        extended(&full, &serde_json::json!({"region": "otp"})),
        extended(&full, &serde_json::json!({"region": "external"})),
        serde_json::json!({"erase_all": "true"}),
        serde_json::json!({"erase_all": 1}),
    ] {
        let (reply, lines) = erase_with(&mut owner, &log, &session, &extra).await;
        let error = reply
            .error
            .unwrap_or_else(|| panic!("{extra} was not refused"));
        assert_eq!(error.code, -32602, "{extra}: {error:?}");
        assert!(lines.is_empty(), "{extra} reached the worker: {lines:?}");
    }
    for extra in [
        serde_json::json!({"chip_erase": true, "restore_unwritten": true}),
        serde_json::json!({"chip_erase": true, "preverify": true}),
        serde_json::json!({"chip_erase": "true"}),
        serde_json::json!({"chip_erase": 1}),
    ] {
        let (reply, lines) = program_with(&mut owner, &log, &session, &extra).await;
        let error = reply
            .error
            .unwrap_or_else(|| panic!("{extra} was not refused"));
        assert_eq!(error.code, -32602, "{extra}: {error:?}");
        assert!(lines.is_empty(), "{extra} reached the worker: {lines:?}");
    }
    // The same options set to false conflict with nothing: only the token is missing
    let off =
        serde_json::json!({"chip_erase": true, "restore_unwritten": false, "preverify": false});
    let (reply, _) = program_with(&mut owner, &log, &session, &off).await;
    assert_gate_refused(&reply.error.unwrap(), "erase_token_mismatch");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// A silent full erase and chip erase outlast the flash step's idle
// A plain erase and program as silent are lost at it
#[tokio::test]
async fn only_a_full_or_chip_erase_waits_the_chip_erase_step() {
    // Flash idle 2.5 s (step plus 2 s), chip erase idle 302 s
    const ARGS: [&str; 4] = ["--flash-step-ms", "500", "--flash-silent-ms", "4000"];
    for case in ["erase_all", "chip_erase", "erase", "program"] {
        let log = command_log(&format!("chip-erase-idle-{case}"));
        let state_dir = scratch(&format!("chip-erase-idle-{case}"));
        let task = image_server("success", &ARGS, &log, &state_dir).await;
        let mut owner = negotiated(&task).await;
        let session = f072_session(&mut owner).await;
        let status = status_of(&mut owner, &session).await;
        assert_eq!(status["flash_step_ms"], 500, "{status}");
        let token = full_token(&status["erase_all_regions"]);
        let (reply, _) = match case {
            "erase_all" => erase_with(&mut owner, &log, &session, &erase_all_with(&token)).await,
            "chip_erase" => {
                program_with(&mut owner, &log, &session, &chip_erase_with(&token)).await
            }
            "erase" => {
                let plain = serde_json::json!({"erase_token": whole_token()});
                erase_with(&mut owner, &log, &session, &plain).await
            }
            _ => program_with(&mut owner, &log, &session, &serde_json::json!({})).await,
        };
        if case == "erase_all" || case == "chip_erase" {
            assert!(reply.result.is_some(), "{case}: {:?}", reply.error);
        } else {
            assert_eq!(
                refusal_code(&reply),
                "deadline_exceeded",
                "{case}: {reply:?}"
            );
        }
        task.shutdown().await;
        let _ = std::fs::remove_file(log);
        let _ = std::fs::remove_dir_all(state_dir);
    }
}
