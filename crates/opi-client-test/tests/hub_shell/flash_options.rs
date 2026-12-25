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

// A range erase sends the worker its range, and restore only when asked
// A whole erase sends none
#[tokio::test]
async fn a_range_erase_reaches_the_worker_with_its_range_and_restore() {
    let log = command_log("erase-range");
    let task = resolve_server("success", &log, ATTACH_TIMEOUT).await;
    let mut owner = negotiated(&task).await;
    let session = f072_session(&mut owner).await;
    let line = format!("erase_sectors {RANGE_START} {RANGE_END}");
    let ranged = serde_json::json!({"start": RANGE_START, "end": RANGE_END,
                                    "erase_token": range_token(RANGE_START, RANGE_END)});
    for (extra, expected) in [
        (ranged.clone(), vec![line.clone()]),
        (
            extended(&ranged, &serde_json::json!({"restore_unwritten": false})),
            vec![line.clone()],
        ),
        (
            extended(&ranged, &serde_json::json!({"restore_unwritten": true})),
            vec![format!("{line} restore")],
        ),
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
        serde_json::json!({"restore_unwritten": true}),
        serde_json::json!({"start": RANGE_START, "restore_unwritten": true}),
        serde_json::json!({"start": "0x08010000", "end": RANGE_END}),
        serde_json::json!({"start": -1, "end": RANGE_END}),
        serde_json::json!({"start": RANGE_START, "end": 134_283_264.5}),
        extended(&whole, &serde_json::json!({"restore_unwritten": "true"})),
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
