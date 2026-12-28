//! Flash progress reports from probe-rs events (rate limited per stage)
use std::ops::Range;
use std::time::{Duration, Instant};

use opi_protocol::FlashStage;
use probe_rs::flashing::{DownloadOptions, FlashProgress, ProgressEvent, ProgressOperation};

use crate::flash::{ProgramFlags, program_options};

/// Least time between two reports of one stage
///
/// First and last report of a stage always sent
pub(crate) const REPORT_INTERVAL: Duration = Duration::from_millis(100);

/// Fields of one `flash_progress` line
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) stage: FlashStage,
    pub(crate) bytes_done: u64,
    pub(crate) total_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct Stage {
    // None until probe-rs names total (chip erase never does)
    total: Option<u64>,
    done: u64,
    sent: Option<Instant>,
    // Report held back by interval (sent at stage finish)
    held: bool,
}

/// Stage reports of one flash command
#[derive(Debug, Default)]
pub(crate) struct Reporter {
    stages: [Stage; 5],
}

impl Reporter {
    /// Report for event at now, if any
    ///
    /// Total sets stage size, progress adds to bytes done
    /// Finish sends report held back by interval, other events ignored
    pub(crate) fn event(&mut self, event: &ProgressEvent, now: Instant) -> Option<Report> {
        match *event {
            ProgressEvent::AddProgressBar { operation, total } => {
                if let Some(stage) = stage_of(operation) {
                    self.stage(stage).total = total;
                }
                None
            }
            ProgressEvent::Progress {
                operation, size, ..
            } => {
                let stage = stage_of(operation)?;
                self.stage(stage).done += size;
                self.offer(stage, now)
            }
            ProgressEvent::Finished(operation) => {
                let stage = stage_of(operation)?;
                self.stage(stage).held.then(|| self.send(stage, now))
            }
            ProgressEvent::FlashLayoutReady { .. }
            | ProgressEvent::Started(_)
            | ProgressEvent::Failed(_)
            | ProgressEvent::DiagnosticMessage { .. } => None,
        }
    }

    // First report of stage with own total (range erase, 0 of total)
    fn first(&mut self, stage: FlashStage, total: u64, now: Instant) -> Report {
        self.stage(stage).total = Some(total);
        self.send(stage, now)
    }

    // Last report of stage (ignores interval)
    fn last(&mut self, stage: FlashStage, now: Instant) -> Report {
        self.send(stage, now)
    }

    fn offer(&mut self, stage: FlashStage, now: Instant) -> Option<Report> {
        let due = self
            .stage(stage)
            .sent
            .is_none_or(|sent| now.duration_since(sent) >= REPORT_INTERVAL);
        if due {
            return Some(self.send(stage, now));
        }
        self.stage(stage).held = true;
        None
    }

    fn send(&mut self, stage: FlashStage, now: Instant) -> Report {
        let entry = self.stage(stage);
        entry.sent = Some(now);
        entry.held = false;
        // Stage without total reports 0 of 0 (last report too)
        let (bytes_done, total_bytes) = entry.total.map_or((0, 0), |total| (entry.done, total));
        Report {
            stage,
            bytes_done,
            total_bytes,
        }
    }

    fn stage(&mut self, stage: FlashStage) -> &mut Stage {
        &mut self.stages[match stage {
            FlashStage::Fill => 0,
            FlashStage::Erase => 1,
            FlashStage::Program => 2,
            FlashStage::Verify => 3,
            FlashStage::Compare => 4,
        }]
    }
}

fn stage_of(operation: ProgressOperation) -> Option<FlashStage> {
    match operation {
        ProgressOperation::Compare => Some(FlashStage::Compare),
        ProgressOperation::Fill => Some(FlashStage::Fill),
        ProgressOperation::Erase => Some(FlashStage::Erase),
        ProgressOperation::Program => Some(FlashStage::Program),
        ProgressOperation::Verify => Some(FlashStage::Verify),
        ProgressOperation::Ram => None,
    }
}

/// Program options with progress sent to report
pub(crate) fn reporting_options<'a>(
    flags: ProgramFlags,
    report: impl FnMut(Report) + 'a,
) -> DownloadOptions<'a> {
    let mut options = program_options(flags);
    options.progress = callback(report);
    options
}

/// Verify progress sent to report
pub(crate) fn verify_reporting<'a>(report: impl FnMut(Report) + 'a) -> FlashProgress<'a> {
    callback(report)
}

/// Erase each range in turn under one progress run
///
/// First report (0 of the summed ranges) before, sector progress during
/// Last report after the last range, a failure stops with its index
pub(crate) fn erase_reporting<E>(
    ranges: &[Range<u64>],
    mut report: impl FnMut(Report),
    mut erase: impl FnMut(&mut FlashProgress<'_>, &Range<u64>) -> Result<(), E>,
) -> Result<(), (usize, E)> {
    let mut reporter = Reporter::default();
    let total = ranges.iter().map(|range| range.end - range.start).sum();
    report(reporter.first(FlashStage::Erase, total, Instant::now()));
    for (index, range) in ranges.iter().enumerate() {
        let mut progress = FlashProgress::new(|event| {
            // Total stays the summed ranges
            if matches!(event, ProgressEvent::AddProgressBar { .. }) {
                return;
            }
            if let Some(sent) = reporter.event(&event, Instant::now()) {
                report(sent);
            }
        });
        erase(&mut progress, range).map_err(|failure| (index, failure))?;
    }
    report(reporter.last(FlashStage::Erase, Instant::now()));
    Ok(())
}

/// Full erase under one progress run of total bytes
///
/// First report (0 of total) before, sector progress if any during
/// Last report (all of total) after, a failure with the algorithms done
pub(crate) fn erase_all_reporting<E>(
    total: u64,
    mut report: impl FnMut(Report),
    erase: impl FnOnce(&mut FlashProgress<'_>) -> Result<(), E>,
) -> Result<(), (usize, E)> {
    let mut reporter = Reporter::default();
    let mut ended = 0;
    report(reporter.first(FlashStage::Erase, total, Instant::now()));
    let erased = {
        let mut progress = FlashProgress::new(|event| {
            match event {
                // Total stays the summed regions
                ProgressEvent::AddProgressBar { .. } => return,
                ProgressEvent::Finished(ProgressOperation::Erase) => ended += 1,
                _ => {}
            }
            if let Some(sent) = reporter.event(&event, Instant::now()) {
                report(sent);
            }
        });
        erase(&mut progress)
    };
    erased.map_err(|failure| (ended, failure))?;
    // A chip erase routine tells no bytes
    reporter.stage(FlashStage::Erase).done = total;
    report(reporter.last(FlashStage::Erase, Instant::now()));
    Ok(())
}

// probe-rs callback of one command (fresh Reporter, events timed live)
fn callback<'a>(mut report: impl FnMut(Report) + 'a) -> FlashProgress<'a> {
    let mut reporter = Reporter::default();
    FlashProgress::new(move |event| {
        if let Some(sent) = reporter.event(&event, Instant::now()) {
            report(sent);
        }
    })
}

#[cfg(test)]
mod tests;
