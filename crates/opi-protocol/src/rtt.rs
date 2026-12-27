//! RTT call params and results (`rtt.*` methods)

use std::fmt;
use std::num::NonZeroU32;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{
    Lenient, RttDownChannel, RttRange, RttRangeError, RttScan, RttUpChannel, RttWriteData,
    SessionId,
};

/// Bytes one `rtt.read` returns at most
pub const MAX_RTT_READ_BYTES: usize = 65_536;
/// Longest `rtt.read` wait in ms
pub const MAX_RTT_WAIT_MS: u32 = 10_000;

/// `rtt.subscribe` params (channel 0 when absent, no block: RAM steps)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RttSubscribeParams {
    pub session_id: SessionId,
    #[serde(default)]
    pub channel: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_block: Option<RttControlBlock>,
}

/// Where control block is (one address or a range)
///
/// An object mixing both shapes is refused
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RttControlBlockWire", into = "RttControlBlockWire")]
pub enum RttControlBlock {
    Exact { address: u64 },
    Range(RttRange),
}

impl RttControlBlock {
    /// Scan a client block names (none is the RAM scan)
    ///
    /// opi-hub tries a held ELF block before that RAM scan
    /// It runs the RAM scan and a range as range steps of its own
    pub fn scan(block: Option<Self>) -> RttScan {
        match block {
            None => RttScan::Ram,
            Some(Self::Exact { address }) => RttScan::Exact { address },
            Some(Self::Range(range)) => RttScan::Range(range),
        }
    }
}

// Control block as on wire (range checked into RttRange)
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum RttControlBlockWire {
    Exact(RttExactWire),
    Range(RttRangeWire),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RttExactWire {
    address: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RttRangeWire {
    start: u64,
    end: u64,
}

impl TryFrom<RttControlBlockWire> for RttControlBlock {
    type Error = RttRangeError;

    fn try_from(wire: RttControlBlockWire) -> Result<Self, Self::Error> {
        match wire {
            RttControlBlockWire::Exact(RttExactWire { address }) => Ok(Self::Exact { address }),
            RttControlBlockWire::Range(RttRangeWire { start, end }) => {
                RttRange::new(start, end).map(Self::Range)
            }
        }
    }
}

impl From<RttControlBlock> for RttControlBlockWire {
    fn from(block: RttControlBlock) -> Self {
        match block {
            RttControlBlock::Exact { address } => Self::Exact(RttExactWire { address }),
            RttControlBlock::Range(range) => Self::Range(RttRangeWire {
                start: range.start(),
                end: range.end(),
            }),
        }
    }
}

/// `rtt.subscribe` result (channels from session attach)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttSubscribed {
    pub channel: u32,
    pub channels: Vec<RttUpChannel>,
    /// None from an opi-hub that does not report them
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_channels: Option<Vec<RttDownChannel>>,
    pub epoch: u64,
}

/// `rtt.unsubscribe` params (channel 0 when absent)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RttUnsubscribeParams {
    pub session_id: SessionId,
    #[serde(default)]
    pub channel: u32,
}

/// `rtt.unsubscribe` result
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttUnsubscribed {
    pub channel: u32,
}

/// `rtt.read` params
///
/// opi-hub checks `idle_ms` against `wait_ms` and `from` against ring
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RttReadParams {
    pub session_id: SessionId,
    pub channel: u32,
    pub from: RttFrom,
    pub max_bytes: RttReadLimit,
    #[serde(default)]
    pub wait_ms: RttWaitMs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_ms: Option<NonZeroU32>,
    /// Bytes as they came, in `data`, with no UTF-8 tail held back
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub raw: bool,
}

/// Where a read starts (byte offset or ring end)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RttFrom {
    Offset(u64),
    Word(RttFromWord),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RttFromWord {
    Oldest,
    Latest,
}

/// `rtt.read` length (1 to `MAX_RTT_READ_BYTES`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "usize", into = "usize")]
pub struct RttReadLimit(usize);

impl RttReadLimit {
    pub fn new(bytes: usize) -> Result<Self, RttReadLimitError> {
        if (1..=MAX_RTT_READ_BYTES).contains(&bytes) {
            Ok(Self(bytes))
        } else {
            Err(RttReadLimitError(bytes))
        }
    }

    pub fn get(self) -> usize {
        self.0
    }
}

impl TryFrom<usize> for RttReadLimit {
    type Error = RttReadLimitError;

    fn try_from(bytes: usize) -> Result<Self, Self::Error> {
        Self::new(bytes)
    }
}

impl From<RttReadLimit> for usize {
    fn from(limit: RttReadLimit) -> Self {
        limit.0
    }
}

/// `rtt.read` length of 0 or over `MAX_RTT_READ_BYTES`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttReadLimitError(pub(crate) usize);

impl fmt::Display for RttReadLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rtt read max_bytes {} is not between 1 and {MAX_RTT_READ_BYTES}",
            self.0
        )
    }
}

impl std::error::Error for RttReadLimitError {}

/// `rtt.read` wait (0 to `MAX_RTT_WAIT_MS`, 0 answers at once)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct RttWaitMs(u32);

impl RttWaitMs {
    pub fn new(ms: u32) -> Result<Self, RttWaitMsError> {
        if ms <= MAX_RTT_WAIT_MS {
            Ok(Self(ms))
        } else {
            Err(RttWaitMsError(ms))
        }
    }

    pub fn ms(self) -> u32 {
        self.0
    }

    pub fn get(self) -> Duration {
        Duration::from_millis(self.0.into())
    }
}

impl TryFrom<u32> for RttWaitMs {
    type Error = RttWaitMsError;

    fn try_from(ms: u32) -> Result<Self, Self::Error> {
        Self::new(ms)
    }
}

impl From<RttWaitMs> for u32 {
    fn from(wait: RttWaitMs) -> Self {
        wait.0
    }
}

/// `rtt.read` wait over `MAX_RTT_WAIT_MS`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttWaitMsError(pub(crate) u32);

impl fmt::Display for RttWaitMsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rtt read wait_ms {} is over {MAX_RTT_WAIT_MS}", self.0)
    }
}

impl std::error::Error for RttWaitMsError {}

/// `rtt.read` result
///
/// `lost` counts unseen bytes between `from` and window start
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttText {
    pub text: String,
    pub next: u64,
    pub lost: u64,
    pub epoch: u64,
    pub stopped: Lenient<RttStopped>,
    pub attached: bool,
    /// `event_seq` of the halt whose text was all read (absent until then)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_halt_seq: Option<u64>,
    /// Bytes of this read as they came, only when `raw` was asked
    /// (start after the lost bytes, end at `next`)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::session::optional_base64"
    )]
    pub data: Option<Vec<u8>>,
}

/// `rtt.write` params (channel 0 when absent)
///
/// opi-hub refuses empty `data` (a 0-byte write does nothing)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RttWriteParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default)]
    pub channel: u32,
    pub data: RttWriteData,
}

/// `rtt.write` result (`bytes_written` may be short, 0 included)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttWritten {
    pub channel: u32,
    pub bytes_written: u32,
}

/// Why a read returned
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RttStopped {
    /// `max_bytes` reached
    Bytes,
    /// Window reached an epoch start or a gap
    Epoch,
    /// No new byte for `idle_ms` after at least one
    Idle,
    /// `wait_ms` passed
    Timeout,
}
