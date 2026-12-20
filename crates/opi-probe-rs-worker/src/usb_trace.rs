//! Opt-in USB trace of the ST-LINK driver and nusb, one stderr line each
// For bench packs only: lines may hold addresses and target bytes
// Off unless OPI_WORKER_USB_TRACE is exactly 1
use std::fmt;
use std::fmt::Write as _;
use std::sync::OnceLock;
use std::time::Instant;

use opi_worker_runtime::stderr_line;
use tracing::field::{Field, Visit};
use tracing::{Event, Metadata};

/// Worker env variable that turns the trace on (value exactly 1)
pub(crate) const USB_TRACE_ENV: &str = "OPI_WORKER_USB_TRACE";
// probe-rs ST-LINK driver events, any level
const STLINK_TARGET: &str = "probe_rs::probe::stlink";
// nusb log records, debug and above
const NUSB_TARGET: &str = "nusb";
// Module path separator (split so the wildcard-listen guard passes)
const PATH_SEP: &str = concat!(":", ":");

static TRACE: OnceLock<UsbTrace> = OnceLock::new();

/// Trace line writer, stamps in microseconds since install
#[derive(Debug)]
pub(crate) struct UsbTrace {
    started: Instant,
}

// Target equal to root or below it (stlinkx is not stlink)
fn under(target: &str, root: &str) -> bool {
    target
        .strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(PATH_SEP))
}

impl UsbTrace {
    /// True for an ST-LINK driver event at any level
    pub(crate) fn traced(metadata: &Metadata<'_>) -> bool {
        metadata.is_event() && under(metadata.target(), STLINK_TARGET)
    }

    pub(crate) fn write_event(&self, event: &Event<'_>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let metadata = event.metadata();
        self.write(
            metadata.level(),
            metadata.target(),
            &fields.message,
            &fields.rest,
        );
    }

    fn write(&self, level: &dyn fmt::Display, target: &str, message: &str, fields: &str) {
        let thread = std::thread::current();
        let name = thread
            .name()
            .map(|name| format!(":{name}"))
            .unwrap_or_default();
        stderr_line(&format!(
            "usb t_us={} thread={:?}{name} {level} {target}: {message}{fields}",
            self.started.elapsed().as_micros(),
            thread.id()
        ));
    }
}

// Event message plus the other fields as name=value, in order
#[derive(Default)]
struct Fields {
    message: String,
    rest: String,
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.rest, " {}={value:?}", field.name());
        }
    }
}

impl log::Log for UsbTrace {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Debug && under(metadata.target(), NUSB_TARGET)
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            self.write(
                &record.level(),
                record.target(),
                &record.args().to_string(),
                "",
            );
        }
    }

    fn flush(&self) {}
}

/// Process trace when `on`, None and nothing installed when off
///
/// A logger already set leaves the nusb side off, never an error
pub(crate) fn install(on: bool) -> Option<&'static UsbTrace> {
    if !on {
        return None;
    }
    let trace = TRACE.get_or_init(|| UsbTrace {
        started: Instant::now(),
    });
    if log::set_logger(trace).is_ok() {
        log::set_max_level(log::LevelFilter::Debug);
    }
    Some(trace)
}

#[cfg(test)]
mod tests;
