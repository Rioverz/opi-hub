use std::cell::RefCell;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, PoisonError};

use opi_protocol::{ReplyEnvelope, WORKER_IPC_VERSION, WorkerReply};
use opi_worker_runtime::Running;

use super::*;

fn bar(operation: ProgressOperation, total: Option<u64>) -> ProgressEvent {
    ProgressEvent::AddProgressBar { operation, total }
}

fn progress(operation: ProgressOperation, size: u64) -> ProgressEvent {
    ProgressEvent::Progress {
        operation,
        size,
        time: Duration::ZERO,
    }
}

fn report(stage: FlashStage, bytes_done: u64, total_bytes: u64) -> Report {
    Report {
        stage,
        bytes_done,
        total_bytes,
    }
}

// Each stage sums probe-rs page sizes against its bar total
#[test]
fn each_stage_reports_its_running_total() {
    let start = Instant::now();
    let later = start + REPORT_INTERVAL;
    let mut reporter = Reporter::default();
    assert_eq!(
        reporter.event(&bar(ProgressOperation::Erase, Some(2048)), start),
        None
    );
    assert_eq!(
        reporter.event(&bar(ProgressOperation::Program, Some(4096)), start),
        None
    );
    let erase = progress(ProgressOperation::Erase, 1024);
    let program = progress(ProgressOperation::Program, 1024);
    assert_eq!(
        reporter.event(&erase, start),
        Some(report(FlashStage::Erase, 1024, 2048))
    );
    assert_eq!(
        reporter.event(&erase, later),
        Some(report(FlashStage::Erase, 2048, 2048))
    );
    assert_eq!(
        reporter.event(&program, later),
        Some(report(FlashStage::Program, 1024, 4096))
    );
}

// Read-back verify sums its chunk sizes against its bar total
#[test]
fn the_verify_stage_reports_its_running_total() {
    let start = Instant::now();
    let later = start + REPORT_INTERVAL;
    let mut reporter = Reporter::default();
    assert_eq!(
        reporter.event(&bar(ProgressOperation::Verify, Some(2048)), start),
        None
    );
    let verify = progress(ProgressOperation::Verify, 1024);
    assert_eq!(
        reporter.event(&verify, start),
        Some(report(FlashStage::Verify, 1024, 2048))
    );
    assert_eq!(
        reporter.event(&verify, later),
        Some(report(FlashStage::Verify, 2048, 2048))
    );
}

// Verify command's progress reaches its reports
#[test]
fn a_verify_carries_its_progress() {
    let mut sent = Vec::new();
    let mut flash = verify_reporting(|report| sent.push(report));
    flash.emit(bar(ProgressOperation::Verify, Some(8)));
    flash.emit(progress(ProgressOperation::Verify, 8));
    drop(flash);
    assert_eq!(sent, [report(FlashStage::Verify, 8, 8)]);
}

// Read-back of kept unwritten bytes reported as fill
#[test]
fn the_read_back_of_kept_bytes_is_reported_as_fill() {
    let now = Instant::now();
    let mut reporter = Reporter::default();
    reporter.event(&bar(ProgressOperation::Fill, Some(2048)), now);
    assert_eq!(
        reporter.event(&progress(ProgressOperation::Fill, 1024), now),
        Some(report(FlashStage::Fill, 1024, 2048))
    );
}

// Chip erase names no total (reports 0 of 0 however far)
#[test]
fn a_stage_without_a_total_reports_zero_of_zero() {
    let now = Instant::now();
    let mut reporter = Reporter::default();
    reporter.event(&bar(ProgressOperation::Erase, None), now);
    assert_eq!(
        reporter.event(&progress(ProgressOperation::Erase, 1024), now),
        Some(report(FlashStage::Erase, 0, 0))
    );
}

// Burst inside one interval sends first and last report only
#[test]
fn a_burst_inside_the_interval_gives_the_first_and_last_report_only() {
    let start = Instant::now();
    let mut reporter = Reporter::default();
    reporter.event(&bar(ProgressOperation::Program, Some(4096)), start);
    let page = progress(ProgressOperation::Program, 1024);
    let sent: Vec<_> = (0..4u32)
        .map(|step| reporter.event(&page, start + REPORT_INTERVAL / 4 * step))
        .collect();
    assert_eq!(
        sent,
        [
            Some(report(FlashStage::Program, 1024, 4096)),
            None,
            None,
            None
        ]
    );
    let finished = ProgressEvent::Finished(ProgressOperation::Program);
    assert_eq!(
        reporter.event(&finished, start + REPORT_INTERVAL),
        Some(report(FlashStage::Program, 4096, 4096))
    );
    // Nothing held back (finish sends nothing more)
    assert_eq!(reporter.event(&finished, start + REPORT_INTERVAL), None);
}

// Layout, start, failure and diagnostic events not reported
#[test]
fn the_other_events_are_not_reported() {
    let now = Instant::now();
    let mut reporter = Reporter::default();
    for event in [
        ProgressEvent::FlashLayoutReady {
            flash_layout: Vec::new(),
        },
        ProgressEvent::Started(ProgressOperation::Program),
        ProgressEvent::Failed(ProgressOperation::Program),
        ProgressEvent::DiagnosticMessage {
            message: "algo".into(),
        },
    ] {
        assert_eq!(reporter.event(&event, now), None, "{event:?}");
    }
    // RAM download is no flash stage, even with a bar total
    for operation in [ProgressOperation::Ram] {
        let mut reporter = Reporter::default();
        for event in [bar(operation, Some(1024)), progress(operation, 512)] {
            assert_eq!(reporter.event(&event, now), None, "{event:?}");
        }
    }
}

// Program options carry progress callback to reports
// (fails when options keep empty probe-rs progress)
#[test]
fn a_programs_options_carry_its_progress() {
    let sent = RefCell::new(Vec::new());
    for verify in [false, true] {
        sent.borrow_mut().clear();
        let mut options = reporting_options(
            crate::flash::ProgramFlags {
                verify,
                ..Default::default()
            },
            |report| {
                sent.borrow_mut().push(report);
            },
        );
        assert!(!options.keep_unwritten_bytes, "verify {verify}");
        assert_eq!(options.verify, verify);
        options
            .progress
            .emit(bar(ProgressOperation::Program, Some(8)));
        options
            .progress
            .emit(progress(ProgressOperation::Program, 8));
        drop(options);
        assert_eq!(
            *sent.borrow(),
            [Report {
                stage: FlashStage::Program,
                bytes_done: 8,
                total_bytes: 8,
            }]
        );
    }
}

// Two erase ranges of different size (summed total 3072)
const RANGE_A: Range<u64> = 0x0800_0000..0x0800_0800;
const RANGE_B: Range<u64> = 0x0800_0800..0x0800_0C00;
const RANGES_TOTAL: u64 = 3072;

// Reports of a clean erase of both ranges, one summed run
fn summed_run() -> [Report; 4] {
    [
        report(FlashStage::Erase, 0, RANGES_TOTAL),
        report(FlashStage::Erase, 2048, RANGES_TOTAL),
        report(FlashStage::Erase, RANGES_TOTAL, RANGES_TOTAL),
        report(FlashStage::Erase, RANGES_TOTAL, RANGES_TOTAL),
    ]
}

// Fake probe-rs erase of one range emits its sectors, then finished
// Finished sends a report held by the interval, so fast or slow alike
fn erase_sectors(flash: &mut FlashProgress<'_>, range: &Range<u64>) {
    flash.emit(progress(ProgressOperation::Erase, range.end - range.start));
    flash.emit(ProgressEvent::Finished(ProgressOperation::Erase));
}

// Both ranges report one run against the sum, last report after B
#[test]
fn an_erase_reports_its_ranges_as_one_summed_run() {
    let mut sent = Vec::new();
    let mut erased = Vec::new();
    let result: Result<(), (usize, ())> = erase_reporting(
        &[RANGE_A, RANGE_B],
        |report| sent.push(report),
        |flash, range| {
            erased.push(range.clone());
            erase_sectors(flash, range);
            Ok(())
        },
    );
    assert_eq!(result, Ok(()));
    assert_eq!(erased, [RANGE_A, RANGE_B]);
    assert_eq!(sent, summed_run());
}

// Progress bar in second range keeps the summed total
#[test]
fn an_erase_reports_its_ranges_against_the_sum_despite_a_later_bar() {
    let mut sent = Vec::new();
    let result: Result<(), (usize, ())> = erase_reporting(
        &[RANGE_A, RANGE_B],
        |report| sent.push(report),
        |flash, range| {
            if *range == RANGE_B {
                flash.emit(bar(ProgressOperation::Erase, Some(16)));
            }
            erase_sectors(flash, range);
            Ok(())
        },
    );
    assert_eq!(result, Ok(()));
    assert_eq!(sent, summed_run());
}

// Failure stops at its range with the index, no last report
#[test]
fn an_erase_reports_its_range_index_on_failure_and_no_last_report() {
    let mut sent = Vec::new();
    let mut erased = Vec::new();
    let failed = erase_reporting(
        &[RANGE_A, RANGE_B],
        |report| sent.push(report),
        |flash, range| {
            erased.push(range.clone());
            if *range == RANGE_B {
                return Err("bank 2 failed");
            }
            erase_sectors(flash, range);
            Ok(())
        },
    );
    assert_eq!(failed, Err((1, "bank 2 failed")));
    assert_eq!(erased, [RANGE_A, RANGE_B]);
    assert_eq!(sent, summed_run()[..2]);

    let mut sent = Vec::new();
    let mut erased = Vec::new();
    let failed = erase_reporting(
        &[RANGE_A, RANGE_B],
        |report| sent.push(report),
        |_, range| {
            erased.push(range.clone());
            Err("bank 1 failed")
        },
    );
    assert_eq!(failed, Err((0, "bank 1 failed")));
    assert_eq!(erased, [RANGE_A]);
    assert_eq!(sent, summed_run()[..1]);
}

// Full erase reports one run of its total, a probe-rs bar left out,
// and on a failure the number of algorithms that finished
#[test]
fn a_full_erase_reports_its_total_despite_a_bar_and_counts_the_algorithms_done() {
    let mut sent = Vec::new();
    let result: Result<(), (usize, ())> = erase_all_reporting(
        RANGES_TOTAL,
        |report| sent.push(report),
        |flash| {
            flash.emit(bar(ProgressOperation::Erase, Some(16)));
            erase_sectors(flash, &RANGE_A);
            erase_sectors(flash, &RANGE_B);
            Ok(())
        },
    );
    assert_eq!(result, Ok(()));
    assert_eq!(sent, summed_run());

    let failed = erase_all_reporting(
        RANGES_TOTAL,
        |_| {},
        |flash| {
            erase_sectors(flash, &RANGE_A);
            erase_sectors(flash, &RANGE_B);
            Err("third algorithm failed")
        },
    );
    assert_eq!(failed, Err((2, "third algorithm failed")));
}

// Writer read back after runtime takes a clone
#[derive(Clone, Default)]
struct Written(Arc<Mutex<Vec<u8>>>);

impl Write for Written {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Flash callback writes report as one flash_progress line of command
// (fails when send drops report or moves its fields)
#[test]
fn the_workers_send_writes_a_report_as_one_flash_progress_line() {
    let written = Written::default();
    Running::cancelled_flash(7, written.clone(), |running| {
        crate::adapter::send(running, report(FlashStage::Program, 3, 8));
    });
    let bytes = written
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let lines: Vec<ReplyEnvelope> = String::from_utf8(bytes)
        .expect("the runtime writes JSON lines, which are UTF-8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("each line is one reply envelope"))
        .collect();
    assert_eq!(
        lines,
        [ReplyEnvelope {
            version: WORKER_IPC_VERSION,
            generation: 0,
            request_id: 7,
            body: WorkerReply::FlashProgress {
                stage: FlashStage::Program,
                bytes_done: 3,
                total_bytes: 8,
            },
        }]
    );
}
