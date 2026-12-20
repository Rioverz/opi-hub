//! RTT channel ring and reader wake

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use opi_protocol::{RttFrom, RttFromWord};
use tokio::sync::watch;

use super::RTT_RING_BYTES;

/// Kept bytes of one channel as runs (one epoch and no gap inside a run)
///
/// Offsets run from 0 and never reset
#[derive(Debug, Default)]
pub(crate) struct RttRing {
    runs: VecDeque<RttRun>,
    kept: usize,
    end: u64,
    epoch: u64,
}

#[derive(Debug)]
struct RttRun {
    start: u64,
    epoch: u64,
    bytes: VecDeque<u8>,
}

impl RttRun {
    fn end(&self) -> u64 {
        self.start + self.bytes.len() as u64
    }
}

/// Bytes of one run from a start offset
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RttWindow {
    pub(crate) bytes: Vec<u8>,
    /// Offset of first byte
    pub(crate) start: u64,
    /// Bytes from asked offset to start never seen
    pub(crate) lost: u64,
    pub(crate) epoch: u64,
    /// Window ends at its run end and a gap or later run follows
    pub(crate) run_ends: bool,
}

impl RttRing {
    /// Add gap then bytes (oldest dropped past cap)
    ///
    ///   return: bytes dropped to keep cap
    pub(crate) fn push(&mut self, epoch: u64, lost: u64, bytes: &[u8]) -> u64 {
        self.end += lost;
        self.epoch = epoch;
        if bytes.is_empty() {
            return 0;
        }
        let end = self.end;
        match self.runs.back_mut() {
            Some(run) if run.epoch == epoch && run.end() == end => run.bytes.extend(bytes),
            _ => self.runs.push_back(RttRun {
                start: end,
                epoch,
                bytes: bytes.iter().copied().collect(),
            }),
        }
        self.end += bytes.len() as u64;
        self.kept += bytes.len();
        let mut dropped = 0;
        while self.kept > RTT_RING_BYTES {
            let Some(front) = self.runs.front_mut() else {
                break;
            };
            let count = (self.kept - RTT_RING_BYTES).min(front.bytes.len());
            front.bytes.drain(..count);
            front.start += count as u64;
            self.kept -= count;
            dropped += count as u64;
            if front.bytes.is_empty() {
                self.runs.pop_front();
            }
        }
        dropped
    }

    /// Oldest kept offset (end when empty)
    pub(crate) fn start(&self) -> u64 {
        self.runs.front().map_or(self.end, |run| run.start)
    }

    /// Offset after newest byte
    pub(crate) fn end(&self) -> u64 {
        self.end
    }

    /// Offset a read word names
    pub(crate) fn offset(&self, from: RttFrom) -> u64 {
        match from {
            RttFrom::Offset(offset) => offset,
            RttFrom::Word(RttFromWord::Oldest) => self.start(),
            RttFrom::Word(RttFromWord::Latest) => self.end,
        }
    }

    /// At most max bytes from one run at or after from (never spans a run)
    pub(crate) fn window(&self, from: u64, max: usize) -> RttWindow {
        let Some(run) = self.runs.iter().find(|run| run.end() > from) else {
            let start = from.max(self.end);
            return RttWindow {
                bytes: Vec::new(),
                start,
                lost: start - from,
                epoch: self.epoch,
                run_ends: false,
            };
        };
        let start = from.max(run.start);
        let skip = usize::try_from(start - run.start).unwrap_or(usize::MAX);
        let bytes: Vec<u8> = run.bytes.iter().skip(skip).take(max).copied().collect();
        let end = start + bytes.len() as u64;
        RttWindow {
            run_ends: end == run.end() && end < self.end,
            bytes,
            start,
            lost: start - from,
            epoch: run.epoch,
        }
    }
}

/// Bytes of an unfinished UTF-8 sequence at the end (0 to 3)
pub(crate) fn incomplete_tail(bytes: &[u8]) -> usize {
    for (index, &byte) in bytes.iter().rev().take(3).enumerate() {
        let back = index + 1;
        // Continuation byte (look further back)
        if byte & 0b1100_0000 == 0b1000_0000 {
            continue;
        }
        let needed = match byte.leading_ones() {
            2 => 2,
            3 => 3,
            4 => 4,
            _ => 0,
        };
        return if needed > back { back } else { 0 };
    }
    0
}

/// One channel ring and its wake (wakes every waiting read)
#[derive(Debug)]
pub(crate) struct RttFeed {
    ring: Mutex<RttRing>,
    ended: AtomicBool,
    wake: watch::Sender<u64>,
}

impl RttFeed {
    pub(super) fn new() -> Self {
        Self {
            ring: Mutex::new(RttRing::default()),
            ended: AtomicBool::new(false),
            wake: watch::Sender::new(0),
        }
    }

    /// Run closure on ring (its lock only, held for the closure)
    pub(crate) fn with_ring<R>(&self, f: impl FnOnce(&RttRing) -> R) -> R {
        f(&self.ring.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Add drained bytes and wake readers
    ///
    ///   return: bytes ring dropped
    pub(crate) fn push(&self, epoch: u64, lost: u64, bytes: &[u8]) -> u64 {
        let (dropped, end) = {
            let mut ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
            (ring.push(epoch, lost, bytes), ring.end())
        };
        self.wake.send_replace(end);
        dropped
    }

    /// Wake for later pushes and the end
    pub(crate) fn woken(&self) -> watch::Receiver<u64> {
        self.wake.subscribe()
    }

    /// Session ended or detached (wakes readers)
    pub(crate) fn has_ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    pub(super) fn end(&self) {
        self.ended.store(true, Ordering::Release);
        self.wake.send_modify(|_| ());
    }
}
