//! Stepped RTT scan pass (RAM regions or a client range)
//
// One driver at a time: a subscribe run, else the tick poll

use std::collections::BTreeMap;
use std::time::Instant;

use opi_protocol::{
    RTT_ID_TAIL, RTT_SCAN_STEP_BYTES, RamRegion, RttRange, RttScan, TargetStateKnowledge,
    WorkerErrorCode,
};

use super::{RttAttachResult, RttChannels, RttNextAttach};
use crate::WorkerError;

/// Where the next step of a pass starts
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum RttCursor {
    /// First byte of the first region
    #[default]
    Start,
    /// Region index and address
    At(usize, u64),
    Done,
}

/// Block a step found
#[derive(Debug, Clone, PartialEq, Eq)]
struct RttFound {
    address: u64,
    channels: RttChannels,
}

/// One stepped scan pass (cleared by a reset, flash or rebuild)
#[derive(Debug, Default)]
pub(super) struct RttPass {
    /// Rises on every clear (a step answered for an older pass is ignored)
    pub(super) id: u64,
    generation: u64,
    next: RttCursor,
    /// Found blocks by address (lowest first)
    found: BTreeMap<u64, RttFound>,
    /// Block whose step answer left the worker its handle
    held: Option<u64>,
    /// First corrupt step answer (answered when no block is found)
    corrupt: Option<WorkerError>,
    /// Step bytes answered (ID tails not counted)
    searched: u64,
    /// Last step sent and the cursor before it
    last_sent: Option<(RttRange, RttCursor)>,
}

impl RttPass {
    /// Start over from the first byte (nothing found)
    pub(super) fn clear(&mut self) {
        *self = Self {
            id: self.id.wrapping_add(1),
            generation: self.generation,
            ..Self::default()
        };
    }

    /// Start over when the pass belongs to another worker generation
    pub(super) fn sync(&mut self, generation: u64) {
        if self.generation != generation {
            self.clear();
            self.generation = generation;
        }
    }

    // Cursor with its start resolved (None once past the end)
    fn at(&self, list: &[RamRegion]) -> Option<(usize, u64)> {
        match self.next {
            RttCursor::Start => list.first().map(|region| (0, region.start)),
            RttCursor::At(index, at) => Some((index, at)),
            RttCursor::Done => None,
        }
    }

    /// Next step, or the pass answer once done or past the budget edge
    pub(super) fn next(
        &self,
        list: &[RamRegion],
        now: Instant,
        edge: Option<Instant>,
    ) -> RttNextAttach {
        let step = self
            .at(list)
            .filter(|_| edge.is_none_or(|edge| now < edge))
            .and_then(|at| step_at(list, at));
        match step {
            Some(step) => RttNextAttach::Send(RttScan::Range(step)),
            None => self.answer(list),
        }
    }

    /// Address of the one block the pass found (None for none or more)
    pub(super) fn found_block(&self) -> Option<u64> {
        let mut found = self.found.values();
        match (found.next(), found.next()) {
            (Some(block), None) => Some(block.address),
            _ => None,
        }
    }

    // Answer from the blocks found (one not held is attached exactly)
    fn answer(&self, list: &[RamRegion]) -> RttNextAttach {
        let mut found = self.found.iter();
        match (found.next(), found.next()) {
            (None, _) => RttNextAttach::Answer(Err(self
                .corrupt
                .clone()
                .map_or_else(|| not_found(self.searched, list), with_stale_hint))),
            (Some((address, block)), None) if self.held == Some(*address) => {
                RttNextAttach::Answer(Ok(block.channels.clone()))
            }
            (Some((_, block)), None) => RttNextAttach::Send(RttScan::Exact {
                address: block.address,
            }),
            (Some(_), Some(_)) => RttNextAttach::Answer(Err(ambiguous(&self.found))),
        }
    }

    /// Bytes left when the budget edge ends a pass with a block found
    ///
    /// The pass is done after (the rest counts as RAM with no block)
    pub(super) fn cut(&mut self, list: &[RamRegion], now: Instant, edge: Instant) -> Option<u64> {
        if now < edge || self.found.is_empty() {
            return None;
        }
        let (index, at) = self.at(list)?;
        let region = list.get(index)?;
        let left = list[index + 1..]
            .iter()
            .fold(region.end.saturating_sub(at), |left, region| {
                left.saturating_add(region.bytes())
            });
        self.next = RttCursor::Done;
        Some(left)
    }

    /// Step about to be sent (cursor moves past it)
    pub(super) fn sent(&mut self, list: &[RamRegion], step: RttRange) {
        let Some(at) = self.at(list) else {
            return;
        };
        if step_at(list, at) != Some(step) {
            return;
        }
        self.last_sent = Some((step, self.next));
        self.next =
            advance(list, at).map_or(RttCursor::Done, |(index, next)| RttCursor::At(index, next));
    }

    /// Put the cursor back before a step that was never sent
    pub(super) fn unsent(&mut self, step: RttRange) {
        if let Some((sent, before)) = self.last_sent.take()
            && sent == step
        {
            self.next = before;
        }
    }

    /// Apply a step answer (another pass id changes nothing)
    ///
    /// A found block or a corrupt step goes on to the pass end
    /// A second block found ends it as ambiguous
    ///   return: error that ends the pass
    pub(super) fn answered(
        &mut self,
        step: RttRange,
        pass: u64,
        result: RttAttachResult,
        list: &[RamRegion],
    ) -> Result<(), WorkerError> {
        if pass != self.id {
            return Ok(());
        }
        // The step dropped any handle an earlier step left
        self.held = None;
        let listed = list
            .iter()
            .any(|region| region.start <= step.start() && step.start() < region.end);
        if !listed {
            return Ok(());
        }
        self.searched = self
            .searched
            .saturating_add((step.end() - step.start()).min(RTT_SCAN_STEP_BYTES));
        match result {
            Ok((channels, Some(address))) => {
                self.found
                    .entry(address)
                    .or_insert(RttFound { address, channels });
                self.held = Some(address);
                if self.found.len() > 1 {
                    return Err(ambiguous(&self.found));
                }
                Ok(())
            }
            Ok((_, None)) => Err(WorkerError::Malformed(
                "rtt_attached names no control_block".into(),
            )),
            Err(WorkerError::Typed {
                code: WorkerErrorCode::RttNotFound,
                ..
            }) => Ok(()),
            Err(
                error @ WorkerError::Typed {
                    code: WorkerErrorCode::RttCorrupted,
                    ..
                },
            ) => {
                self.corrupt.get_or_insert(error);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

/// Regions a pass steps through (a client range alone, else the RAM)
pub(super) fn scan_list(block: Option<RttScan>, regions: &[RamRegion]) -> Vec<RamRegion> {
    match block {
        Some(RttScan::Range(range)) => vec![RamRegion {
            start: range.start(),
            end: range.end(),
        }],
        Some(RttScan::Ram | RttScan::Exact { .. }) | None => regions.to_vec(),
    }
}

// Step at a cursor: step size plus ID tail while the region goes on
// Never past the region end
fn step_at(list: &[RamRegion], (index, start): (usize, u64)) -> Option<RttRange> {
    let region = list.get(index)?;
    let end = start.saturating_add(RTT_SCAN_STEP_BYTES).min(region.end);
    let end = if end < region.end {
        end.saturating_add(RTT_ID_TAIL).min(region.end)
    } else {
        end
    };
    RttRange::new(start, end).ok()
}

// Cursor after the step at a cursor (next region, else None)
fn advance(list: &[RamRegion], (index, start): (usize, u64)) -> Option<(usize, u64)> {
    let region = list.get(index)?;
    match start.checked_add(RTT_SCAN_STEP_BYTES) {
        Some(next) if next < region.end => Some((index, next)),
        // Region end (an overflow ends it too)
        Some(_) | None => list.get(index + 1).map(|next| (index + 1, next.start)),
    }
}

fn not_found(searched: u64, list: &[RamRegion]) -> WorkerError {
    let total = list
        .iter()
        .fold(0_u64, |total, region| total.saturating_add(region.bytes()));
    WorkerError::Typed {
        code: WorkerErrorCode::RttNotFound,
        message: format!(
            "no RTT control block in {searched} of {total} bytes searched in steps; \
             pass control_block or opi rtt --elf"
        ),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}

/// Scan hint where an old block may be what the scan met
const STALE_BLOCK_HINT: &str = "this may be an old RTT block left in RAM by earlier firmware; \
                                pass control_block or opi rtt --elf";

// Corrupt step answer with the hint after its message (code kept)
fn with_stale_hint(error: WorkerError) -> WorkerError {
    match error {
        WorkerError::Typed {
            code,
            message,
            target_state_uncertain,
            flash_unchanged,
            verify_effect,
        } => WorkerError::Typed {
            code,
            message: format!("{message}; {STALE_BLOCK_HINT}"),
            target_state_uncertain,
            flash_unchanged,
            verify_effect,
        },
        other => other,
    }
}

fn ambiguous(found: &BTreeMap<u64, RttFound>) -> WorkerError {
    let addresses: Vec<String> = found
        .keys()
        .map(|address| format!("{address:#010x}"))
        .collect();
    WorkerError::Typed {
        code: WorkerErrorCode::RttAmbiguous,
        message: format!(
            "RTT control blocks at {}; {STALE_BLOCK_HINT}",
            addresses.join(", ")
        ),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}
