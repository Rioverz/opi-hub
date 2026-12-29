//! Flash params, results, erase token and `flash.progress` params

use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::{
    EraseRegion, FlashOutcome, FlashRange, FlashRegion, ImageFormat, Lenient, ResetAfterProgram,
    SessionId, TargetIdentity, UploadId, UserFileCheck,
};

/// `flash.program` params (image base64 on the wire)
///
/// Exactly one of `image` and `upload` (opi-hub refuses both or none)
/// Base address and verify omitted when None (opi-hub defaults apply)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlashProgramParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub format: ImageFormat,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::session::optional_base64"
    )]
    pub image: Option<Vec<u8>>,
    /// Upload of this connection that holds the image
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<UploadId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<bool>,
    /// Keep the bytes of each erased sector the image does not write
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_unwritten: Option<bool>,
    /// Skip the sectors that hold the image already
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preverify: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_double_buffering: Option<bool>,
    /// ELF sections to leave out (ELF only); one that shares a load
    /// segment with a section not named is still written
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip_sections: Vec<String>,
    /// Run or halt at the reset vector after the write (run when None)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset: Option<ResetAfterProgram>,
    /// Erase the whole chip first, not only the sectors of the image
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chip_erase: Option<bool>,
    /// Full erase token, for `chip_erase` only
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erase_token: Option<EraseToken>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_failed_checks: Option<UserFileAcceptance>,
}

/// `flash.verify` params (image base64 on the wire)
///
/// Exactly one of `image` and `upload` (opi-hub refuses both or none)
/// Compares flash with the image and writes nothing
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlashVerifyParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub format: ImageFormat,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::session::optional_base64"
    )]
    pub image: Option<Vec<u8>>,
    /// Upload of this connection that holds the image
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<UploadId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_address: Option<u64>,
    /// ELF sections to skip (an ELF image only); one that shares a load
    /// segment with a section not named is still compared
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip_sections: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_failed_checks: Option<UserFileAcceptance>,
}

/// `flash.erase` params
///
/// `start` and `end` come together and narrow the erase to the sectors
/// they touch
/// `erase_all` erases every flash region and takes neither
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlashEraseParams {
    pub session_id: SessionId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub region: FlashRegion,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<u64>,
    /// First address after the range
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erase_all: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erase_token: Option<EraseToken>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_failed_checks: Option<UserFileAcceptance>,
}

/// Erase token of `flash.erase`, and of `flash.program` with `chip_erase` (closed)
///
/// Session target as status reports it, and region or range the request erases
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EraseToken {
    pub target: String,
    pub region: FlashRegion,
    /// Session identity unverified, as status reports it
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub identity_unverified: bool,
    /// Range of a range erase (none for the whole region)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<FlashRange>,
    /// Regions of a full erase as status lists them (none for any other)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erase_all: Option<Vec<EraseRegion>>,
    /// Status `erase_sequence` of a full or chip erase, as the user saw it
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub erase_sequence: bool,
}

impl EraseToken {
    /// Token for this session target and region, as status reports them
    ///
    /// Unverified only for the `IdentityUnverified` warning (Unknown is not)
    pub fn for_target(target: &TargetIdentity, region: FlashRegion) -> Self {
        Self {
            target: target.probe_rs_target.clone(),
            region,
            identity_unverified: target.identity_unverified(),
            range: None,
            erase_all: None,
            erase_sequence: false,
        }
    }

    /// Token for a range erase of main flash of this session target
    pub fn for_range(target: &TargetIdentity, range: FlashRange) -> Self {
        Self {
            range: Some(range),
            ..Self::for_target(target, FlashRegion::Main)
        }
    }

    /// Token for a full erase of this session target, or a chip erase
    ///
    ///   regions: `erase_all_regions` of the status, as the user saw them
    ///   `erase_sequence`: the status's `erase_sequence`
    pub fn for_full_erase(
        target: &TargetIdentity,
        regions: Vec<EraseRegion>,
        erase_sequence: bool,
    ) -> Self {
        Self {
            erase_all: Some(regions),
            erase_sequence,
            ..Self::for_target(target, FlashRegion::Main)
        }
    }
}

/// Acceptance of failing session target checks for one request (closed)
///
/// Passes when target is session target and checks list each failure
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserFileAcceptance {
    pub target: String,
    pub checks: Vec<UserFileCheck>,
}

/// `flash.program` and `flash.erase` result
///
/// Affected address and region written as null when none
/// Bytes written omitted when None (contract optional, not nullable)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashResult {
    pub operation_id: u64,
    pub outcome: Lenient<FlashOutcome>,
    #[serde(default)]
    pub affected_address: Option<u64>,
    #[serde(default)]
    pub affected_region: Option<Lenient<FlashRegion>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_written: Option<u64>,
    /// Warning lines of a program outside boot flash,
    /// of a base address the image does not use,
    /// of the sections a program skipped, of the sectors a range erase cleared,
    /// of the regions of a full erase, of a chip erase done by sector,
    /// of a failed reset halt after a program (last line)
    /// or of an erase that could not keep the core
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Warning of an erase that ran as plain probe-rs
///
/// The target refused to keep the core, so it was reset
pub const FALLBACK_ERASE_WARNING: &str = "erase could not keep the core on this target: it ran as plain \
    probe-rs, so the core was reset and is left halted in the flash routine";

/// Warning of a verify that ran the flash algorithm
///
/// probe-rs reset and halted the core, then wrote the algorithm
/// over target RAM
pub const VERIFY_RAN_WARNING: &str = "verify loaded the flash algorithm: the core was reset and \
    halted and target RAM was overwritten, so run debug.reset before debug.run";

/// Warning of a verify that ran the target's host flash sequence
pub const VERIFY_SEQUENCE_WARNING: &str =
    "verify ran the target's flash sequence: the core may be halted or reset";

/// Prefix of the full erase line, the regions follow
pub const ERASE_ALL_WARNING: &str = "regions handed to the erase";

/// Prefix of the full erase line on regions erased sector by sector
pub const ERASE_ALL_BY_SECTOR_WARNING: &str = "erased by sector, their algorithm has no chip erase";

/// Prefix of the full erase line on one-time programmable regions
pub const ERASE_ALL_OTP_WARNING: &str = "one-time programmable, an erase does not clear them";

/// Prefix of the full erase line on regions with no flash algorithm
pub const ERASE_ALL_SKIPPED_WARNING: &str = "not handed to the erase, no flash algorithm";

/// Warning of a full erase run by the erase sequence of the target
pub const ERASE_ALL_SEQUENCE_WARNING: &str = "the target's own erase sequence ran in place of the flash \
    algorithms: it may clear flash not listed, or leave a listed region as it was";

/// Warning of a program whose chip erase ran sector by sector
pub const CHIP_ERASE_BY_SECTOR_WARNING: &str = "this target has no chip erase for this image: only the \
    sectors the image touches were erased";

/// Prefix of the warning of a program whose reset halt failed
///
/// The debug engine's error follows it
pub const RESET_HALT_FAILED_WARNING: &str = "the flash is written, but the reset halt after it failed, so the \
    core may be running (monitor reset halt stops it): ";

/// Warning of a base address an elf or hex image does not use
///
///   lowest: lowest flash address of the image
pub fn unused_base_warning(
    format: ImageFormat,
    base_address: Option<u64>,
    lowest: u64,
) -> Option<String> {
    let base_address = base_address?;
    match format {
        ImageFormat::Raw => None,
        ImageFormat::Elf | ImageFormat::Hex => Some(format!(
            "base_address {base_address:#010x} was not used: an elf or hex image has \
             its own addresses (lowest {lowest:#010x})"
        )),
    }
}

/// Warning lines for image bytes in NVM regions outside boot flash
///
/// One line per region holding image bytes, in address order
/// An unnamed region is named by its range
pub fn outside_boot_warnings(
    chunks: &[Range<u64>],
    regions: &[(Range<u64>, Option<&str>)],
) -> Vec<String> {
    let mut sorted: Vec<_> = regions.iter().collect();
    sorted.sort_by_key(|(range, _)| range.start);
    sorted
        .into_iter()
        .filter_map(|(region, name)| {
            let clipped = chunks.iter().filter_map(|chunk| {
                let start = chunk.start.max(region.start);
                let end = chunk.end.min(region.end);
                (start < end).then_some(start..end)
            });
            let first = clipped.clone().map(|range| range.start).min()?;
            let last = clipped.map(|range| range.end - 1).max()?;
            let name = name.map_or_else(
                || format!("region {:#010x}..{:#010x}", region.start, region.end),
                str::to_owned,
            );
            Some(format!(
                "image bytes {first:#010x}-{last:#010x} go to {name}, outside boot flash; \
                 OPI cannot tell from probe-rs data whether this region is \
                 one-time-programmable or protection"
            ))
        })
        .collect()
}

/// Stage a client sees in `flash.progress`
///
/// The four of the contract, never the worker-only fill
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashProgressStage {
    /// Flash compared with the image before the erase (preverify)
    Compare,
    Erase,
    Program,
    Verify,
    /// Unknown value (newer hub may send it, this hub never writes it)
    #[serde(untagged)]
    Unknown(String),
}

impl FlashProgressStage {
    /// Contract word of the stage (an unknown one as sent)
    pub fn as_str(&self) -> &str {
        match self {
            Self::Compare => "compare",
            Self::Erase => "erase",
            Self::Program => "program",
            Self::Verify => "verify",
            Self::Unknown(stage) => stage,
        }
    }
}

/// `flash.progress` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashProgressParams {
    pub event_seq: u64,
    /// opi-hub wall clock when event stored (Unix ms, display only)
    ///
    /// Older hub writes none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_ms: Option<u64>,
    pub session_id: SessionId,
    pub operation_id: u64,
    pub stage: FlashProgressStage,
    pub bytes_done: u64,
    pub total_bytes: u64,
}
