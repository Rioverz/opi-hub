//! probe-rs warnings per command, counted by call site
// Only site and count kept, never event fields or message
// Fields may hold addresses or target memory
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use tracing::level_filters::LevelFilter;
use tracing::subscriber::{Interest, SetGlobalDefaultError};
use tracing::{Event, Level, Metadata, Subscriber, span};

use crate::usb_trace::{self, UsbTrace};

// Event target prefix of probe-rs
const PROBE_RS_TARGET: &str = "probe_rs";
// Sites named on TIMING line, rest count only in total
const MAX_SITES: usize = 4;

// Module path and line of one warn call site
type Site = (Option<&'static str>, Option<u32>);

/// Warning counts since the last take
///
/// main installs one as process default and hands it to adapter
/// With a USB trace it also writes ST-LINK driver events
#[derive(Debug, Default)]
pub(crate) struct WarnCounts {
    counts: Mutex<BTreeMap<Site, u64>>,
    trace: Option<&'static UsbTrace>,
}

impl WarnCounts {
    pub(crate) fn new(trace: Option<&'static UsbTrace>) -> Self {
        Self {
            counts: Mutex::default(),
            trace,
        }
    }

    // Counted or, with the trace on, traced
    fn wanted(&self, metadata: &Metadata<'_>) -> bool {
        counted(metadata) || (self.trace.is_some() && UsbTrace::traced(metadata))
    }

    // TIMING line tail of warnings since last take, None when none
    // Sites ordered by count then site text, at most MAX_SITES
    pub(crate) fn take_tail(&self) -> Option<String> {
        let counts =
            std::mem::take(&mut *self.counts.lock().unwrap_or_else(PoisonError::into_inner));
        if counts.is_empty() {
            return None;
        }
        let total: u64 = counts.values().sum();
        let mut sites: Vec<(String, u64)> = counts
            .into_iter()
            .map(|((module, line), count)| {
                let line = line.map_or_else(|| "?".to_owned(), |line| line.to_string());
                (format!("{}@{line}", module.unwrap_or("?")), count)
            })
            .collect();
        sites.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let named: Vec<String> = sites
            .iter()
            .take(MAX_SITES)
            .map(|(site, count)| format!("{site}x{count}"))
            .collect();
        Some(format!(
            " probe_warns={total} warn_sites={}",
            named.join(",")
        ))
    }
}

// probe-rs event at WARN or above
fn counted(metadata: &Metadata<'_>) -> bool {
    metadata.is_event()
        && *metadata.level() <= Level::WARN
        && metadata.target().starts_with(PROBE_RS_TARGET)
}

impl Subscriber for WarnCounts {
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if self.wanted(metadata) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        if self.trace.is_some() {
            Some(LevelFilter::TRACE)
        } else {
            Some(LevelFilter::WARN)
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.wanted(metadata)
    }

    // Spans are never enabled, so this id is never used
    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        if let Some(trace) = self.trace
            && UsbTrace::traced(metadata)
        {
            trace.write_event(event);
        }
        if !counted(metadata) {
            return;
        }
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts
            .entry((metadata.module_path(), metadata.line()))
            .or_default();
        *count = count.saturating_add(1);
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

// Make counter the process default, once at start
// USB trace installed first when trace is on
pub(crate) fn install_process(trace: bool) -> Result<Arc<WarnCounts>, SetGlobalDefaultError> {
    let counts = Arc::new(WarnCounts::new(usb_trace::install(trace)));
    tracing::subscriber::set_global_default(Arc::clone(&counts))?;
    Ok(counts)
}

#[cfg(test)]
mod tests;
