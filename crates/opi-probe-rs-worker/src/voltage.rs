//! One-shot target voltage read of one unheld probe (--target-voltage)
use probe_rs::probe::list::Lister;

use crate::discovery::select_one;
use crate::failure::chain_message;
use crate::probe_time::probed;

// Stderr line when not exactly one probe matches the selector
const NO_SINGLE_PROBE: &str = "no single probe matches the selector";

// Stderr line when started without a selector, before any listing
const NO_SELECTOR: &str = "no probe selector given";

/// Open the selected probe, read its target voltage, print it as JSON
///
/// Failure prints one stderr line (cause chain) and exits 1
pub(crate) fn target_voltage(selector: Option<&str>) -> ! {
    // A missing selector never falls back to the only listed probe
    let Some(selector) = selector else {
        fail(NO_SELECTOR)
    };
    let listed = probed(|| Lister::new().list_all());
    let Ok(probe) = select_one(listed, Some(selector)) else {
        fail(NO_SINGLE_PROBE)
    };
    let mut opened = match probed(|| probe.open()) {
        Ok(opened) => opened,
        Err(failure) => fail(&failure_line(&failure)),
    };
    let read = probed(|| opened.get_target_voltage());
    // Close the probe before the print
    drop(opened);
    match read {
        Ok(volts) => {
            println!("{}", voltage_line(volts));
            std::process::exit(0)
        }
        Err(failure) => fail(&failure_line(&failure)),
    }
}

/// Volts as the one stdout line (JSON number, or null when unread)
pub(crate) fn voltage_line(volts: Option<f32>) -> String {
    serde_json::to_string(&volts).unwrap_or_else(|_| "null".to_owned())
}

/// Failure as the one stderr line (cause chain, no reply type)
pub(crate) fn failure_line(failure: &(dyn std::error::Error + 'static)) -> String {
    chain_message(failure).replace(['\n', '\r'], " ")
}

// Print the one stderr line and exit 1
fn fail(line: &str) -> ! {
    eprintln!("{line}");
    std::process::exit(1)
}
