//! Scripted detection of an unnamed attach or a detect (--detection-file)
//!
//! Read each time, so a test may rewrite it between two worker attaches
//! One line: `detected <name> [swd|jtag]`, `not_detected <text>`,
//! `open_fails` or `delay <ms>`, else `STM32F072RB` when absent or empty

use std::path::Path;
use std::thread;
use std::time::Duration;

use opi_protocol::{TargetStateKnowledge, TargetTransport, WorkerErrorCode, WorkerReply};

use crate::replies::scripted_error;

// Target an unscripted detection reports
const DEFAULT_TARGET: &str = "STM32F072RB";

// Target and transport probe-rs would detect, or the reply instead
// Transport from the line, else the asked one, else SWD
pub(crate) fn scripted_detection(
    path: Option<&Path>,
    asked: Option<TargetTransport>,
) -> Result<(String, TargetTransport), Box<WorkerReply>> {
    let line = path
        .and_then(|path| std::fs::read_to_string(path).ok())
        .unwrap_or_default();
    let line = line.trim();
    let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
    let default = (
        DEFAULT_TARGET.to_owned(),
        asked.unwrap_or(TargetTransport::Swd),
    );
    match word {
        "detected" => detected(rest.trim(), asked).ok_or_else(|| Box::new(not_detected(line))),
        "not_detected" => Err(Box::new(not_detected(rest.trim()))),
        "open_fails" => Err(Box::new(scripted_error(WorkerErrorCode::ProbeOpenFailed))),
        // A bad number sleeps nothing and names the line (no silent 0 ms)
        "delay" => match rest.trim().parse() {
            Ok(millis) => {
                thread::sleep(Duration::from_millis(millis));
                Ok(default)
            }
            Err(_) => Err(Box::new(not_detected(&format!(
                "bad scripted detection delay: {line}"
            )))),
        },
        "" => Ok(default),
        _ => Err(Box::new(not_detected(&format!(
            "unknown scripted detection: {line}"
        )))),
    }
}

// Name and optional transport of a detected line (None: malformed)
fn detected(rest: &str, asked: Option<TargetTransport>) -> Option<(String, TargetTransport)> {
    let mut words = rest.split_whitespace();
    let name = words.next()?.to_owned();
    let transport = match words.next() {
        None => asked.unwrap_or(TargetTransport::Swd),
        Some("swd") => TargetTransport::Swd,
        Some("jtag") => TargetTransport::Jtag,
        Some(_) => return None,
    };
    words.next().is_none().then_some((name, transport))
}

// Typed refusal of probe-rs auto selection (none or several)
fn not_detected(text: &str) -> WorkerReply {
    WorkerReply::Error {
        code: WorkerErrorCode::TargetNotDetected,
        message: text.to_owned(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}
