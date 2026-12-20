//! Session read fold (merge issued and result, fold repeated values)

use std::collections::HashMap;
use std::time::Instant;

use opi_protocol::{
    AccessWidth, Lenient, OperationSummary, SessionFileLine, SessionId, SessionProbe,
    TargetIdentity,
};
use serde::Serialize;

use super::session_logs::{FileLine, Limits};

/// Merged read line method (never sent on wire)
pub(super) const READ_METHOD: &str = SessionFileLine::Read.name();
/// Fold summary line method (never sent on wire)
pub(super) const READ_REPEATED_METHOD: &str = SessionFileLine::ReadRepeated.name();

/// Line kind for fold (set by sink beside rendered line)
#[derive(Debug)]
pub(crate) enum LineKind {
    ReadIssued {
        operation_id: u64,
        address: u64,
        length: u64,
        access_width: Option<AccessWidth>,
        origin: serde_json::Value,
    },
    /// Read success (no data past `OPERATION_VALUE_BYTES`)
    ReadResult {
        operation_id: u64,
        data: Option<Vec<u8>>,
        duration_ms: Option<u64>,
    },
    /// Write, flash, reset, run, step or recovery (next reads logged in full)
    Resets,
    /// Session target and probe (as feed shows)
    State {
        target: Option<Box<TargetIdentity>>,
        probe: Option<Box<SessionProbe>>,
    },
    Other,
}

// Session Read State (held read, last values, open folds)
#[derive(Debug, Default)]
pub(super) struct SessionReads {
    held: Option<Held>,
    flushed: Option<Split>,
    // Last value per read key (at most read_keys pairs)
    last: HashMap<ReadKey, Vec<u8>>,
    // Open folds in first-read order, so deadline order
    folds: Vec<Fold>,
}

// Fold key (address, length, access width or none)
type ReadKey = (u64, u64, Option<AccessWidth>);

// Incoming line (facts and rendered line if not folded)
#[derive(Debug, Clone, Copy)]
pub(super) struct Incoming<'a> {
    pub(super) session: SessionId,
    pub(super) event_seq: u64,
    pub(super) time_ms: u64,
    pub(super) line: &'a str,
    pub(super) kind: &'a LineKind,
    pub(super) values: bool,
}

// Line to write (with starting event)
#[derive(Debug)]
pub(super) struct Written {
    pub(super) event_seq: u64,
    pub(super) time_ms: u64,
    pub(super) line: serde_json::Result<String>,
}

// Read awaiting result (issued facts and rendered line)
#[derive(Debug)]
struct Held {
    operation_id: u64,
    address: u64,
    length: u64,
    access_width: Option<AccessWidth>,
    origin: serde_json::Value,
    event_seq: u64,
    time_ms: u64,
    line: String,
}

// Held read written in full before result
#[derive(Debug)]
struct Split {
    operation_id: u64,
    key: ReadKey,
}

// Unchanged reads of one pair since from_event_seq
#[derive(Debug)]
struct Fold {
    session: SessionId,
    address: u64,
    length: u64,
    access_width: Option<AccessWidth>,
    value: Vec<u8>,
    count: u64,
    from_event_seq: u64,
    to_event_seq: u64,
    time_ms: u64,
    last_time_ms: u64,
    deadline: Instant,
    values: bool,
}

#[derive(Serialize)]
struct ReadParams<'a> {
    session_id: SessionId,
    operation_id: u64,
    event_seq: u64,
    result_event_seq: u64,
    time_ms: u64,
    duration_ms: Option<u64>,
    origin: &'a serde_json::Value,
    summary: OperationSummary,
}

#[derive(Serialize)]
struct RepeatedParams {
    session_id: SessionId,
    summary: OperationSummary,
    count: u64,
    from_event_seq: u64,
    to_event_seq: u64,
    time_ms: u64,
    last_time_ms: u64,
}

/// Lines to write for incoming line, in order
///
/// None while held or folded, else ended summaries, held read, own line
pub(super) fn on_line(
    reads: &mut SessionReads,
    line: Incoming<'_>,
    limits: &Limits,
    now: Instant,
) -> Vec<Written> {
    let mut out = Vec::new();
    match line.kind {
        LineKind::ReadIssued {
            operation_id,
            address,
            length,
            access_width,
            origin,
        } => {
            // Write unanswered held read in full (one operation per session)
            if reads.held.is_some() {
                interrupt(reads, &mut out);
            }
            reads.flushed = None;
            reads.held = Some(Held {
                operation_id: *operation_id,
                address: *address,
                length: *length,
                access_width: *access_width,
                origin: origin.clone(),
                event_seq: line.event_seq,
                time_ms: line.time_ms,
                line: line.line.to_owned(),
            });
            return out;
        }
        LineKind::ReadResult {
            operation_id,
            data,
            duration_ms,
        } => {
            if let Some(held) = reads
                .held
                .take_if(|held| held.operation_id == *operation_id)
            {
                let result = ReadOutcome {
                    data: data.as_deref(),
                    duration_ms: *duration_ms,
                };
                result_of_held(reads, &held, &result, &line, limits, now, &mut out);
                return out;
            }
            if let Some(split) = reads
                .flushed
                .take_if(|split| split.operation_id == *operation_id)
            {
                remember(reads, split.key, data.as_deref(), limits);
                out.push(passed(&line));
                return out;
            }
        }
        LineKind::Resets | LineKind::State { .. } | LineKind::Other => {}
    }
    interrupt(reads, &mut out);
    if matches!(line.kind, LineKind::Resets) {
        reads.last.clear();
    }
    out.push(passed(&line));
    out
}

/// Summaries of folds ended by now
pub(super) fn end_due(reads: &mut SessionReads, now: Instant) -> Vec<Written> {
    let due = reads
        .folds
        .iter()
        .take_while(|fold| fold.deadline <= now)
        .count();
    reads
        .folds
        .drain(..due)
        .map(|fold| summary(&fold))
        .collect()
}

/// All fold summaries, then held read whole (session close, opi-hub stop)
pub(super) fn finish(reads: &mut SessionReads) -> Vec<Written> {
    let mut out = Vec::new();
    interrupt(reads, &mut out);
    reads.flushed = None;
    out
}

/// Earliest open fold deadline
pub(super) fn due(reads: &SessionReads) -> Option<Instant> {
    reads.folds.first().map(|fold| fold.deadline)
}

struct ReadOutcome<'a> {
    data: Option<&'a [u8]>,
    duration_ms: Option<u64>,
}

// Held read result (count in fold, new fold or merged line)
fn result_of_held(
    reads: &mut SessionReads,
    held: &Held,
    result: &ReadOutcome<'_>,
    line: &Incoming<'_>,
    limits: &Limits,
    now: Instant,
    out: &mut Vec<Written>,
) {
    let key = held.key();
    let open = reads.folds.iter_mut().find(|fold| fold.key() == key);
    if let Some(fold) = open {
        // Result without data ends fold too (value unknown)
        if result.data == Some(fold.value.as_slice()) {
            fold.count = fold.count.saturating_add(1);
            fold.to_event_seq = line.event_seq;
            fold.last_time_ms = line.time_ms;
            return;
        }
        out.push(summary(fold));
        reads.folds.retain(|fold| fold.key() != key);
    } else if let Some(value) = result.data
        && reads.last.get(&key).is_some_and(|last| last == value)
    {
        reads.folds.push(Fold {
            session: line.session,
            address: held.address,
            length: held.length,
            access_width: held.access_width,
            value: value.to_vec(),
            count: 1,
            from_event_seq: held.event_seq,
            to_event_seq: line.event_seq,
            time_ms: held.time_ms,
            last_time_ms: line.time_ms,
            deadline: now.checked_add(limits.fold_window).unwrap_or(now),
            values: line.values,
        });
        return;
    }
    out.push(merged(held, result, line));
    remember(reads, key, result.data, limits);
}

// All open fold summaries, then held read in full
fn interrupt(reads: &mut SessionReads, out: &mut Vec<Written>) {
    out.extend(reads.folds.drain(..).map(|fold| summary(&fold)));
    if let Some(held) = reads.held.take() {
        reads.flushed = Some(Split {
            operation_id: held.operation_id,
            key: held.key(),
        });
        out.push(Written {
            event_seq: held.event_seq,
            time_ms: held.time_ms,
            line: Ok(held.line),
        });
    }
}

// Remember last value (new pair only under bound, no data keeps none)
fn remember(reads: &mut SessionReads, key: ReadKey, data: Option<&[u8]>, limits: &Limits) {
    match data {
        Some(value) if reads.last.contains_key(&key) || reads.last.len() < limits.read_keys => {
            reads.last.insert(key, value.to_vec());
        }
        Some(_) | None => {
            reads.last.remove(&key);
        }
    }
}

fn passed(line: &Incoming<'_>) -> Written {
    Written {
        event_seq: line.event_seq,
        time_ms: line.time_ms,
        line: Ok(line.line.to_owned()),
    }
}

fn merged(held: &Held, result: &ReadOutcome<'_>, line: &Incoming<'_>) -> Written {
    let rendered = serde_json::to_string(&FileLine::new(
        READ_METHOD,
        ReadParams {
            session_id: line.session,
            operation_id: held.operation_id,
            event_seq: held.event_seq,
            result_event_seq: line.event_seq,
            time_ms: held.time_ms,
            duration_ms: result.duration_ms,
            origin: &held.origin,
            summary: read_summary(held.key(), result.data.filter(|_| line.values)),
        },
    ));
    Written {
        event_seq: held.event_seq,
        time_ms: held.time_ms,
        line: rendered,
    }
}

fn summary(fold: &Fold) -> Written {
    let rendered = serde_json::to_string(&FileLine::new(
        READ_REPEATED_METHOD,
        RepeatedParams {
            session_id: fold.session,
            summary: read_summary(
                fold.key(),
                Some(fold.value.as_slice()).filter(|_| fold.values),
            ),
            count: fold.count,
            from_event_seq: fold.from_event_seq,
            to_event_seq: fold.to_event_seq,
            time_ms: fold.time_ms,
            last_time_ms: fold.last_time_ms,
        },
    ));
    Written {
        event_seq: fold.from_event_seq,
        time_ms: fold.time_ms,
        line: rendered,
    }
}

impl Held {
    fn key(&self) -> ReadKey {
        (self.address, self.length, self.access_width)
    }
}

impl Fold {
    fn key(&self) -> ReadKey {
        (self.address, self.length, self.access_width)
    }
}

fn read_summary((address, length, access_width): ReadKey, data: Option<&[u8]>) -> OperationSummary {
    OperationSummary {
        address: Some(address),
        length: Some(length),
        access_width: access_width.map(Lenient::Known),
        data: data.map(<[u8]>::to_vec),
        ..OperationSummary::default()
    }
}
