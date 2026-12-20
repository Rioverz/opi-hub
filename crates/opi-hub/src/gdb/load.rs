//! GDB load blocks (one image of runs at `vFlashDone`, flash ranges)

use std::collections::BTreeMap;
use std::ops::Range;

/// Load blocks as disjoint byte runs by start address
///
/// Overlapping block refused and touching blocks joined
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct FlashImage {
    runs: BTreeMap<u64, Vec<u8>>,
}

/// Load block overlapping a block already kept
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Overlap;

impl FlashImage {
    pub(super) fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// Add `data` at `start` (joined with touching runs)
    ///
    /// Caller checked end does not overflow
    /// Empty block ignored and overlap refused (image unchanged)
    pub(super) fn insert(&mut self, start: u64, data: &[u8]) -> Result<(), Overlap> {
        if data.is_empty() {
            return Ok(());
        }
        let end = start + data.len() as u64;
        if self
            .runs
            .range(..end)
            .any(|(run_start, run)| *run_start + run.len() as u64 > start)
        {
            return Err(Overlap);
        }
        let touching: Vec<u64> = self
            .runs
            .range(..=end)
            .filter(|(run_start, run)| **run_start + run.len() as u64 >= start)
            .map(|(run_start, _)| *run_start)
            .collect();
        let merged_start = touching.first().map_or(start, |first| start.min(*first));
        let mut merged = Vec::new();
        for run_start in touching {
            if let Some(run) = self.runs.remove(&run_start) {
                place(&mut merged, run_start - merged_start, &run);
            }
        }
        place(&mut merged, start - merged_start, data);
        self.runs.insert(merged_start, merged);
        Ok(())
    }

    /// Runs by start address (bytes of each, gaps stay gaps)
    pub(super) fn into_runs(self) -> Vec<(u64, Vec<u8>)> {
        self.runs.into_iter().collect()
    }
}

// Write data into buffer at offset (grow as needed)
fn place(buffer: &mut Vec<u8>, offset: u64, data: &[u8]) {
    let Ok(offset) = usize::try_from(offset) else {
        return;
    };
    let end = offset + data.len();
    if buffer.len() < end {
        buffer.resize(end, 0);
    }
    buffer[offset..end].copy_from_slice(data);
}

/// Flash regions of GDB memory-map document (touching ones joined)
///
/// Joined so a block crossing sector groups is still inside
/// Region with unparsable start or length left out
pub(super) fn flash_ranges(memory_map_xml: &str) -> Vec<Range<u64>> {
    let ranges: Vec<Range<u64>> = memory_map_xml
        .split("<memory ")
        .skip(1)
        .filter_map(|element| {
            let tag = element.split('>').next()?;
            if attribute(tag, "type")? != "flash" {
                return None;
            }
            let start = number(attribute(tag, "start")?)?;
            let length = number(attribute(tag, "length")?)?;
            Some(start..start.checked_add(length)?)
        })
        .collect();
    joined(ranges)
}

/// Bytes `start..start + length` lie inside one of `ranges`
pub(super) fn within(ranges: &[Range<u64>], start: u64, length: u64) -> bool {
    start.checked_add(length).is_some_and(|end| {
        ranges
            .iter()
            .any(|range| range.start <= start && end <= range.end)
    })
}

/// Every run lies inside one of `ranges` once touching ones are joined
///
/// No ranges is false (a load with no erase erases in its program)
pub(super) fn inside(runs: &[(u64, Vec<u8>)], ranges: &[Range<u64>]) -> bool {
    let joined = joined(ranges.to_vec());
    !joined.is_empty()
        && runs
            .iter()
            .all(|(start, bytes)| within(&joined, *start, bytes.len() as u64))
}

// Ranges by address with touching or overlapping ones joined
fn joined(mut ranges: Vec<Range<u64>>) -> Vec<Range<u64>> {
    ranges.sort_by_key(|range| range.start);
    let mut joined: Vec<Range<u64>> = Vec::new();
    for range in ranges {
        match joined.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => joined.push(range),
        }
    }
    joined
}

// Attribute value in start tag text (double or single quoted)
fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    tag.split_whitespace().find_map(|pair| {
        let value = pair.strip_prefix(name)?.strip_prefix('=')?;
        let value = value.trim_end_matches('/');
        let quote = value
            .chars()
            .next()
            .filter(|quote| *quote == '"' || *quote == '\'')?;
        value.strip_prefix(quote)?.strip_suffix(quote)
    })
}

// Memory-map number (0x hex or decimal)
fn number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}
