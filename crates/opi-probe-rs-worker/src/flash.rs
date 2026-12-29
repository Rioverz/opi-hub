//! Main flash, program replies, erase refusal, chunked reads and writes
use std::ops::Range;
use std::path::Path;
use std::time::Duration;

use object::LittleEndian;
use object::elf::{
    ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, ELFMAG, EM_AARCH64, EM_ARM, EM_RISCV,
    EM_XTENSA, FileHeader32, SHT_ARM_ATTRIBUTES, Tag_File,
};
use object::read::elf::{AttributesSection, FileHeader, SectionHeader};
use object::{Object, ObjectSection};
use opi_protocol::TargetStateKnowledge::{Known, Uncertain};
use opi_protocol::{
    AccessWidth, CHIP_ERASE_BY_SECTOR_WARNING, ERASE_ALL_BY_SECTOR_WARNING, ERASE_ALL_OTP_WARNING,
    ERASE_ALL_SEQUENCE_WARNING, ERASE_ALL_SKIPPED_WARNING, ERASE_ALL_WARNING, EraseRegion,
    FALLBACK_ERASE_WARNING, FLASH_BLANK_CHECK_STEP, FLASH_FIXED_STEP, FlashOutcome, FlashRegion,
    ImageFormat, ImageRun, VERIFY_RAN_WARNING, VERIFY_SEQUENCE_WARNING, VerifyEffect,
    WorkerCommand, WorkerErrorCode, WorkerReply, outside_boot_warnings,
};
use opi_target_catalog::algorithm_covers_region;
use opi_worker_runtime::stderr_line;
use probe_rs::config::{
    DebugSequence, FlashProperties, MemoryRegion, NvmRegion, RawFlashAlgorithm, Registry, Target,
};
use probe_rs::flashing::{
    BinLoader, BinOptions, DownloadOptions, ElfLoader, ElfOptions, EraseOptions, FileDownloadError,
    FlashError, FlashLoader, FlashProgress, HexLoader, TargetEffects, build_loader,
};
use probe_rs::meta::ImageChipError;
use probe_rs::{CoreType, MemoryInterface, Session};

use crate::failure::{
    CoreCall, chain_message, classify, error, error_or_loss, error_or_loss_after,
    error_or_loss_then, error_text, non_arm_refusal, stlink_access_fault,
};
use crate::probe_time::probed;
use crate::progress::{Report, erase_all_reporting, erase_reporting};

pub(crate) use opi_protocol::WRITE_CHUNK_BYTES;

// Reason image may not be programmed as main flash
#[derive(Debug, PartialEq)]
pub(crate) enum OutsideMain {
    // First chunk not in main and where its first outside byte falls
    // Place is NVM, RAM or generic region with name, or unmapped
    Outside { range: Range<u64>, place: String },
    // First chunk in non-alias NVM outside boot flash no algorithm covers
    // Place is that NVM region with its name
    NoAlgorithm { range: Range<u64>, place: String },
}

// Every non-alias boot NVM region (main flash) by address
fn boot_regions(map: &[MemoryRegion]) -> Vec<&NvmRegion> {
    let mut regions: Vec<_> = map
        .iter()
        .filter_map(MemoryRegion::as_nvm_region)
        .filter(|region| !region.is_alias && region.is_boot_memory())
        .collect();
    regions.sort_by_key(|region| region.range.start);
    regions
}

/// Ranges of every non-alias boot NVM region (main flash), by address
pub(crate) fn main_ranges(map: &[MemoryRegion]) -> Vec<&Range<u64>> {
    boot_regions(map)
        .into_iter()
        .map(|region| &region.range)
        .collect()
}

/// Non-alias NVM regions that are not boot memory, by address
pub(crate) fn outside_boot(map: &[MemoryRegion]) -> Vec<&NvmRegion> {
    let mut regions: Vec<_> = map
        .iter()
        .filter_map(MemoryRegion::as_nvm_region)
        .filter(|region| !region.is_alias && !region.is_boot_memory())
        .collect();
    regions.sort_by_key(|region| region.range.start);
    regions
}

/// Warning lines of the image chunks outside boot flash in this map
pub(crate) fn chunk_warnings(chunks: &[Range<u64>], map: &[MemoryRegion]) -> Vec<String> {
    let regions: Vec<_> = outside_boot(map)
        .into_iter()
        .map(|region| (region.range.clone(), region.name.as_deref()))
        .collect();
    outside_boot_warnings(chunks, &regions)
}

/// Why a map has no main flash (erase main only)
pub(crate) const NO_MAIN_FLASH: &str =
    "probe-rs marks no non-alias flash region of this chip as boot memory";

/// Main flash ranges of an erase by address, refused when none
pub(crate) fn erase_ranges(map: &[MemoryRegion]) -> Result<Vec<Range<u64>>, Box<WorkerReply>> {
    let ranges: Vec<Range<u64>> = main_ranges(map).into_iter().cloned().collect();
    if ranges.is_empty() {
        return Err(Box::new(error_text(
            WorkerErrorCode::AmbiguousMainFlash,
            NO_MAIN_FLASH,
            Known,
        )));
    }
    Ok(ranges)
}

/// Range of a GDB range erase, refused unless wholly inside main flash
///
/// Boot ranges that touch count as one (one erase across two banks)
pub(crate) fn erase_range_of(
    map: &[MemoryRegion],
    address: u64,
    length: u64,
) -> Result<Range<u64>, Box<WorkerReply>> {
    let outside = || {
        Box::new(error_text(
            WorkerErrorCode::UnsupportedFlashRegion,
            format!(
                "erase range {:#010x}..{:#010x} is not inside boot flash",
                address,
                address.saturating_add(length)
            ),
            Known,
        ))
    };
    let Some(end) = address.checked_add(length).filter(|_| length > 0) else {
        return Err(outside());
    };
    match outside_main(std::iter::once(address..end), map, &[]) {
        None => Ok(address..end),
        Some(OutsideMain::Outside { .. } | OutsideMain::NoAlgorithm { .. }) => Err(outside()),
    }
}

// Algorithm probe-rs uses for a region (its first core, none preferred)
fn algorithm_for<'a>(
    target: &'a Target,
    region: &NvmRegion,
) -> Result<&'a RawFlashAlgorithm, FlashError> {
    let core = region
        .cores
        .first()
        .ok_or_else(|| FlashError::NoNvmCoreAccess(region.clone()))?;
    FlashLoader::get_flash_algorithm_for_region(region, target, core, &[])
}

/// Whether probe-rs uses an algorithm for any non-alias flash region
pub(crate) fn has_flash_algorithm(target: &Target) -> bool {
    full_erase_regions(target).any(|region| algorithm_for(target, region).is_ok())
}

/// Refusal where probe-rs uses no algorithm for a region of `ranges`
///
///   code: failure code of the operation refused
///   `user_file`: the target comes from a user target file
pub(crate) fn no_algorithm_refusal(
    target: &Target,
    ranges: &[Range<u64>],
    code: WorkerErrorCode,
    user_file: bool,
) -> Option<WorkerReply> {
    target
        .memory_map
        .iter()
        .filter_map(MemoryRegion::as_nvm_region)
        .filter(|region| meets(ranges, region))
        .find_map(|region| {
            let refused = algorithm_for(target, region).err()?;
            Some(algorithm_refusal(region, &refused, code, "", user_file))
        })
}

/// Refusal of an erase meeting a region whose algorithm runs on the host
///
/// The program flashes such a region from the host, so it is not refused
pub(crate) fn host_algorithm_refusal(
    target: &Target,
    ranges: &[Range<u64>],
) -> Option<WorkerReply> {
    target
        .memory_map
        .iter()
        .filter_map(MemoryRegion::as_nvm_region)
        .filter(|region| meets(ranges, region))
        .find(|region| runs_on_host(target, region))
        .map(host_erase_refusal)
}

// Whether the algorithm probe-rs uses for the region has no code to load
// probe-rs would start the core at address 0 for its erase routine
fn runs_on_host(target: &Target, region: &NvmRegion) -> bool {
    algorithm_for(target, region).is_ok_and(|algorithm| algorithm.instructions.is_empty())
}

fn host_erase_refusal(region: &NvmRegion) -> WorkerReply {
    let place = region_text(&region.range, region.name.as_deref());
    error_text(
        WorkerErrorCode::UnsupportedOperation,
        format!(
            "Erase is not supported for {place}: its flash algorithm runs on the host and has no erase routine to load. Nothing was erased."
        ),
        Known,
    )
}

/// Refusal in our words (probe-rs speaks of a write, dumps the region)
///
///   effect: what several algorithms mean for a full erase, or empty
fn algorithm_refusal(
    region: &NvmRegion,
    refused: &FlashError,
    code: WorkerErrorCode,
    effect: &str,
    user_file: bool,
) -> WorkerReply {
    let place = region_text(&region.range, region.name.as_deref());
    let advice = if user_file {
        " Mark one of them `default: true` in your target file."
    } else {
        ""
    };
    let text = match refused {
        FlashError::NoFlashLoaderAlgorithmAttached { .. } => {
            format!("probe-rs has no flash algorithm for {place}.")
        }
        FlashError::MultipleFlashLoaderAlgorithmsNoDefault { .. } => format!(
            "probe-rs has several flash algorithms for {place} and none is the default, so it uses none.{effect}{advice}"
        ),
        FlashError::MultipleDefaultFlashLoaderAlgorithms { .. } => format!(
            "probe-rs has several flash algorithms for {place} marked default, so it uses none.{effect}"
        ),
        other => format!("{other}{effect}"),
    };
    error_text(code, text, Known)
}

// Whether any range meets the region
fn meets(ranges: &[Range<u64>], region: &NvmRegion) -> bool {
    ranges
        .iter()
        .any(|range| range.start < region.range.end && region.range.start < range.end)
}

/// Whole sectors of main flash that `range` meets
///
/// By the algorithm probe-rs uses for the region
/// An end with no such algorithm stays as asked
pub(crate) fn sectors_of(target: &Target, range: &Range<u64>) -> Range<u64> {
    let sector_at = |address: u64| {
        let region = boot_regions(&target.memory_map)
            .into_iter()
            .find(|region| region.range.contains(&address))?;
        algorithm_for(target, region)
            .ok()?
            .flash_properties
            .sector_info(address)
    };
    let start = sector_at(range.start).map_or(range.start, |sector| sector.base_address);
    let end = range
        .end
        .checked_sub(1)
        .and_then(sector_at)
        .map_or(range.end, |sector| sector.base_address + sector.size);
    start..end
}

/// Longest step in ms of the algorithms over non-alias NVM (or none)
///
/// Sector erase, page program, and the fixed probe-rs step of a verify
/// or read when the algorithm has its own, and of its own blank check
/// The chip erase step where probe-rs starts every program with one
pub(crate) fn longest_flash_step(target: &Target) -> Option<u32> {
    if erases_sectors(target) {
        longest_sector_step(target)
    } else {
        chip_erase_step(target)
    }
}

// Longest step in ms of a flash that erases by sector
fn longest_sector_step(target: &Target) -> Option<u32> {
    let mut regions = boot_regions(&target.memory_map);
    regions.extend(outside_boot(&target.memory_map));
    let fixed = u32::try_from(FLASH_FIXED_STEP.as_millis()).unwrap_or(u32::MAX);
    let blank = u32::try_from(FLASH_BLANK_CHECK_STEP.as_millis()).unwrap_or(u32::MAX);
    target
        .flash_algorithms
        .iter()
        .filter(|algorithm| {
            regions
                .iter()
                .any(|region| algorithm_covers_region(algorithm, region))
        })
        .map(|algorithm| {
            let properties = &algorithm.flash_properties;
            let own = algorithm.pc_verify.is_some() || algorithm.pc_read.is_some();
            let blank_check = algorithm.pc_blank_check.is_some();
            properties
                .erase_sector_timeout
                .max(properties.program_page_timeout)
                .max(if own { fixed } else { 0 })
                .max(if blank_check { blank } else { 0 })
        })
        .max()
}

// Least time probe-rs gives one chip erase routine
const CHIP_ERASE_FLOOR: Duration = Duration::from_mins(5);

/// Longest silent time in ms of a chip or full erase (none with no algorithm)
///
/// probe-rs allows one routine the sector erase timeout for each sector of
/// its algorithm, at least 300 s (its `ActiveFlasher::erase_all`, flashing
/// flasher.rs:1443-1446), and tells nothing until it ends
/// A full erase runs one routine per algorithm, so they add up
/// A refused region adds its slowest algorithm: a program with a chip
/// erase and no bytes there still erases it by the target sequence
/// An erase sequence of the target runs once and names no bound, so it gets
/// the sum too (more than one routine needs)
pub(crate) fn chip_erase_step(target: &Target) -> Option<u32> {
    let full = FullErase::of(target);
    let refused = full.refused.iter().filter_map(|(region, _)| {
        target
            .flash_algorithms
            .iter()
            .filter(|algorithm| algorithm_covers_region(algorithm, region))
            .map(|algorithm| chip_erase_bound(&algorithm.flash_properties))
            .max()
    });
    let erase = full
        .algorithms
        .iter()
        .map(|step| chip_erase_bound(&step.algorithm.flash_properties))
        .chain(refused)
        .reduce(Duration::saturating_add)?;
    let erase = u32::try_from(erase.as_millis()).unwrap_or(u32::MAX);
    Some(erase.max(longest_sector_step(target).unwrap_or(0)))
}

// probe-rs timeout of one chip erase routine
// Sectors counted from the list (its iterator panics on a malformed one)
pub(crate) fn chip_erase_bound(properties: &FlashProperties) -> Duration {
    let length = properties.address_range.end - properties.address_range.start;
    let starts = properties.sectors.iter().map(|sector| sector.address);
    let ends = starts.skip(1).chain([length]);
    let sectors: u64 = properties
        .sectors
        .iter()
        .zip(ends)
        .map(|(sector, end)| {
            end.saturating_sub(sector.address)
                .div_ceil(sector.size.max(1))
        })
        .sum();
    let timeout = u64::from(properties.erase_sector_timeout).saturating_mul(sectors);
    Duration::from_millis(timeout).max(CHIP_ERASE_FLOOR)
}

/// One algorithm of a full erase and the regions it serves
pub(crate) struct EraseAlgorithm<'a> {
    pub(crate) algorithm: &'a RawFlashAlgorithm,
    core: Option<&'a String>,
    pub(crate) regions: Vec<EraseRegion>,
}

/// What a probe-rs full erase does on a target
pub(crate) struct FullErase<'a> {
    /// In the order probe-rs runs them
    pub(crate) algorithms: Vec<EraseAlgorithm<'a>>,
    /// Regions with no algorithm, not handed to the erase
    pub(crate) skipped: Vec<EraseRegion>,
    // Regions probe-rs refuses the whole erase for
    refused: Vec<(&'a NvmRegion, FlashError)>,
    // First region whose algorithm runs on the host, with no erase sequence
    host: Option<&'a NvmRegion>,
}

impl<'a> FullErase<'a> {
    /// Same grouping as probe-rs `erase_all` (algorithm and first core)
    pub(crate) fn of(target: &'a Target) -> Self {
        let mut algorithms: Vec<EraseAlgorithm<'a>> = Vec::new();
        let mut skipped = Vec::new();
        let mut refused = Vec::new();
        let mut host = None;
        let sequence = has_erase_sequence(target);
        for region in full_erase_regions(target) {
            let algorithm = match algorithm_for(target, region) {
                Ok(algorithm) => Some(algorithm),
                Err(FlashError::NoFlashLoaderAlgorithmAttached { .. }) => None,
                Err(failure) => {
                    refused.push((region, failure));
                    None
                }
            };
            let on_host = !sequence && algorithm.is_some_and(|found| found.instructions.is_empty());
            if on_host {
                host = host.or(Some(region));
            }
            let listed = EraseRegion {
                start: region.range.start,
                end: region.range.end,
                name: region.name.clone(),
                erasable: algorithm.is_some() && !is_otp(region) && !on_host,
            };
            let Some(algorithm) = algorithm else {
                skipped.push(listed);
                continue;
            };
            let core = region.cores.first();
            match algorithms
                .iter_mut()
                .find(|entry| entry.algorithm.name == algorithm.name && entry.core == core)
            {
                Some(entry) => entry.regions.push(listed),
                None => algorithms.push(EraseAlgorithm {
                    algorithm,
                    core,
                    regions: vec![listed],
                }),
            }
        }
        Self {
            algorithms,
            skipped,
            refused,
            host,
        }
    }

    /// Refusal of the whole erase, as probe-rs refuses it before it erases
    ///
    ///   `user_file`: the target comes from a user target file
    pub(crate) fn refusal(&self, user_file: bool) -> Option<WorkerReply> {
        let Some((region, refused)) = self.refused.first() else {
            return self.host.map(host_erase_refusal);
        };
        let code = WorkerErrorCode::FlashEraseFailed;
        let effect = " The erase-all erases nothing.";
        Some(algorithm_refusal(region, refused, code, effect, user_file))
    }

    // Regions with an algorithm, in the order they are erased
    fn handed(&self) -> impl Iterator<Item = &EraseRegion> {
        self.algorithms.iter().flat_map(|entry| &entry.regions)
    }

    // Regions erased by sector, as probe-rs reports it
    //   none when the chip's own erase code was started
    fn by_sector<'e>(
        &'e self,
        effects: &'e TargetEffects,
    ) -> impl Iterator<Item = &'e EraseRegion> {
        self.algorithms
            .iter()
            .filter(|entry| {
                !effects.erase_sequence_ran
                    && !effects
                        .chip_erased_algorithms
                        .contains(&entry.algorithm.name)
            })
            .flat_map(|entry| &entry.regions)
    }

    // Result lines of an erase that ended, from what probe-rs reported
    fn lines(&self, effects: &TargetEffects) -> Vec<String> {
        let mut lines = vec![format!(
            "{ERASE_ALL_WARNING}: {}",
            region_list(self.handed())
        )];
        let otp = self.handed().filter(|region| !region.erasable);
        for (prefix, regions) in [
            (
                ERASE_ALL_BY_SECTOR_WARNING,
                region_list(self.by_sector(effects)),
            ),
            (ERASE_ALL_OTP_WARNING, region_list(otp)),
            (ERASE_ALL_SKIPPED_WARNING, region_list(self.skipped.iter())),
        ] {
            if !regions.is_empty() {
                lines.push(format!("{prefix}: {regions}"));
            }
        }
        if effects.erase_sequence_ran {
            lines.push(ERASE_ALL_SEQUENCE_WARNING.to_owned());
        }
        lines
    }

    // Regions done and those of the algorithm that failed
    //   ended: algorithms that finished
    //   effects: what probe-rs reports the erase did before it failed
    //   change_possible: a try may have started an erase step
    fn failed(&self, ended: usize, effects: &TargetEffects, change_possible: bool) -> String {
        if effects.erase_sequence_ran {
            return "the target's own erase sequence failed, any flash may be erased".to_owned();
        }
        if !change_possible {
            return "full erase failed before its first erase; nothing was erased".to_owned();
        }
        let done = self.algorithms.iter().take(ended);
        let done = region_list(done.flat_map(|entry| &entry.regions));
        let done = if done.is_empty() { "nothing" } else { &done };
        // Every algorithm finished, only the core restore failed
        let Some(failed) = self.algorithms.get(ended) else {
            return format!("full erase: done {done}");
        };
        let failed = region_list(failed.regions.iter());
        format!("full erase: done {done}; failed in {failed}")
    }
}

// One-time programmable by its name (probe-rs data has no other mark)
fn is_otp(region: &NvmRegion) -> bool {
    region
        .name
        .as_ref()
        .is_some_and(|name| name.to_ascii_uppercase().contains("OTP"))
}

// Regions as start..end with their names, comma separated
fn region_list<'r>(regions: impl Iterator<Item = &'r EraseRegion>) -> String {
    let texts: Vec<String> = regions
        .map(|region| region_text(&(region.start..region.end), region.name.as_deref()))
        .collect();
    texts.join(", ")
}

// Region as start..end with its name
fn region_text(range: &Range<u64>, name: Option<&str>) -> String {
    let range = format!("{:#010x}..{:#010x}", range.start, range.end);
    match name {
        Some(name) => format!("{range} ({name})"),
        None => range,
    }
}

/// Non-alias flash regions, those a full erase of probe-rs looks at
fn full_erase_regions(target: &Target) -> impl Iterator<Item = &NvmRegion> {
    target
        .memory_map
        .iter()
        .filter_map(MemoryRegion::as_nvm_region)
        .filter(|region| !region.is_alias)
}

/// Regions of a full erase by address, those it cannot erase included
pub(crate) fn erase_all_regions(target: &Target) -> Vec<EraseRegion> {
    let erase = FullErase::of(target);
    let mut regions: Vec<_> = erase.handed().chain(&erase.skipped).cloned().collect();
    regions.sort_by_key(|region| region.start);
    regions
}

// Whether the target has a debug erase sequence
// Reads only the description, as probe-rs has_sequence_erase_all does
fn has_erase_sequence(target: &Target) -> bool {
    match &target.debug_sequence {
        DebugSequence::Arm(sequence) => sequence.debug_erase_sequence().is_some(),
        DebugSequence::Riscv(_) | DebugSequence::Xtensa(_) => false,
    }
}

/// Whether a full erase runs the target's debug erase sequence
///
/// As probe-rs `erase_all` decides it: the debug erase sequence alone
/// A host flash sequence's chip erase is not counted
pub(crate) fn erase_sequence(session: &Session) -> bool {
    session.has_sequence_erase_all()
}

/// Result lines of a chip erase program, from what probe-rs reported
pub(crate) fn chip_erase_lines(
    chip_erase: bool,
    effects: &TargetEffects,
    target: &Target,
) -> Vec<String> {
    if !chip_erase {
        return Vec::new();
    }
    if effects.erase_sequence_ran {
        return vec![ERASE_ALL_SEQUENCE_WARNING.to_owned()];
    }
    if effects.chip_erased_algorithms.is_empty() {
        return vec![CHIP_ERASE_BY_SECTOR_WARNING.to_owned()];
    }
    // Aliases are left out, as a full erase leaves them out
    let erase = FullErase::of(target);
    let (covered, other): (Vec<_>, Vec<_>) = erase.algorithms.iter().partition(|entry| {
        effects
            .chip_erased_algorithms
            .contains(&entry.algorithm.name)
    });
    let covered = region_list(covered.iter().flat_map(|entry| &entry.regions));
    // OTP and the like are left out, no erase reaches them
    let other = other.iter().flat_map(|entry| &entry.regions);
    let other = region_list(other.filter(|region| region.erasable));
    if other.is_empty() || covered.is_empty() {
        return Vec::new();
    }
    vec![format!(
        "chip erase ran with the flash algorithm of {covered}; the flash algorithms of {other} erased only the sectors the image writes"
    )]
}

// First chunk outside main flash and algorithm-covered NVM, or None
// A chunk may run across contiguous such regions only
pub(crate) fn outside_main(
    chunks: impl IntoIterator<Item = Range<u64>>,
    map: &[MemoryRegion],
    algorithms: &[RawFlashAlgorithm],
) -> Option<OutsideMain> {
    let main = main_ranges(map);
    let others = outside_boot(map);
    for chunk in chunks {
        let mut address = chunk.start;
        while address < chunk.end {
            if let Some(region) = main.iter().find(|region| region.contains(&address)) {
                address = region.end;
                continue;
            }
            let Some(other) = others.iter().find(|region| region.range.contains(&address)) else {
                return Some(OutsideMain::Outside {
                    place: describe(map, address),
                    range: chunk,
                });
            };
            if !algorithms
                .iter()
                .any(|algorithm| algorithm_covers_region(algorithm, other))
            {
                return Some(OutsideMain::NoAlgorithm {
                    place: describe(map, address),
                    range: chunk,
                });
            }
            address = other.range.end;
        }
    }
    None
}

// Where address falls in map (first region holding it)
fn describe(map: &[MemoryRegion], address: u64) -> String {
    let Some(region) = map.iter().find(|region| region.contains(address)) else {
        return "unmapped".into();
    };
    let (kind, name) = match region {
        MemoryRegion::Nvm(region) => ("NVM", &region.name),
        MemoryRegion::Ram(region) => ("RAM", &region.name),
        MemoryRegion::Generic(region) => ("generic", &region.name),
    };
    format!("{kind} region {}", name.as_deref().unwrap_or("unnamed"))
}

/// Main ranges a finished whole-main erase left blank (none for any other reply)
pub(crate) fn erase_mark(reply: &WorkerReply, map: &[MemoryRegion]) -> Option<Vec<Range<u64>>> {
    match reply {
        WorkerReply::FlashResult {
            outcome: FlashOutcome::Erased,
            ..
        } => erase_ranges(map).ok(),
        _ => None,
    }
}

/// Skip the erase only with verify on and every chunk in the erased ranges
pub(crate) fn skips_erase(
    sent: bool,
    verify: bool,
    chunks: &[Range<u64>],
    erased: Option<&[Range<u64>]>,
) -> bool {
    sent || (verify && erased.is_some_and(|erased| inside(chunks, erased)))
}

// Every chunk lies in one range once touching ranges are joined (none is false)
fn inside(chunks: &[Range<u64>], ranges: &[Range<u64>]) -> bool {
    let mut sorted = ranges.to_vec();
    sorted.sort_by_key(|range| range.start);
    let mut joined: Vec<Range<u64>> = Vec::new();
    for range in sorted {
        match joined.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => joined.push(range),
        }
    }
    !joined.is_empty()
        && chunks.iter().all(|chunk| {
            joined
                .iter()
                .any(|range| range.start <= chunk.start && chunk.end <= range.end)
        })
}

/// probe-rs download options a program command sets
#[derive(Debug, Clone, Copy, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one per probe-rs option, all independent"
)]
pub(crate) struct ProgramFlags {
    pub(crate) verify: bool,
    pub(crate) skip_erase: bool,
    pub(crate) restore_unwritten: bool,
    pub(crate) preverify: bool,
    pub(crate) disable_double_buffering: bool,
    pub(crate) chip_erase: bool,
}

// Program options, verify when asked
// Touched sectors are erased whole, other bytes kept on restore
pub(crate) fn program_options(flags: ProgramFlags) -> DownloadOptions<'static> {
    let ProgramFlags {
        verify,
        skip_erase,
        restore_unwritten,
        preverify,
        disable_double_buffering,
        chip_erase,
    } = flags;
    let mut options = DownloadOptions::default();
    options.verify = verify;
    options.preverify = preverify;
    options.disable_double_buffering = disable_double_buffering;
    options.do_chip_erase = chip_erase;
    // A GDB load that erased its sectors first erases and keeps nothing
    options.skip_erase = skip_erase;
    options.keep_unwritten_bytes = restore_unwritten && !skip_erase;
    options
}

/// Refusal of `restore_unwritten` on a whole-chip-erase flash
pub(crate) const RESTORE_NEEDS_SECTOR_ERASE: &str = "restore_unwritten is not supported on this target: its flash erases only the whole chip, so the bytes to keep would be erased before they are read; nothing was erased";

// Whether the target's flash erases one sector at a time
// Temporary, until probe-rs refuses restore on a whole-chip erase
pub(crate) fn erases_sectors(target: &Target) -> bool {
    target
        .debug_sequence
        .debug_flash_sequence()
        .is_none_or(|sequence| sequence.supports_sector_erase())
}

/// Text after probe-rs's when it started no step that may change flash
pub(crate) const NOTHING_WRITTEN: &str = "; nothing was written to flash";

// Reply to loader commit, verify mismatch is a result (target answered)
// bytes_written counts image data, not correct bytes
// effects: what probe-rs reports the commit did
pub(crate) fn program_reply(
    result: Result<(), FlashError>,
    effects: &TargetEffects,
    verify: bool,
    bytes_written: u64,
    rtt_control_block: Option<u64>,
) -> WorkerReply {
    let outcome = match result {
        Ok(()) if verify => FlashOutcome::Verified,
        Ok(()) => FlashOutcome::Programmed,
        // Two-algorithm image overstates bytes here (no supported target)
        Err(FlashError::Verify) => FlashOutcome::VerifyFailed,
        Err(failure) if !effects.flash_change_possible() => return nothing_written(&failure),
        Err(failure) => return error_or_loss(WorkerErrorCode::FlashFailed, &failure, Uncertain),
    };
    // RTT block only on a finished program (never on verify mismatch)
    let rtt_control_block = rtt_control_block.filter(|_| outcome != FlashOutcome::VerifyFailed);
    WorkerReply::FlashResult {
        bytes_written,
        outcome,
        // Only reset after program sets it
        restarted: false,
        rtt_control_block,
        lowest_address: None,
        warnings: Vec::new(),
        verify_effect: None,
        // Set by the reset after a finished program
        reset_halted: false,
    }
}

/// What a verify did, from what probe-rs says it ran
///
/// One verify uses one kind of flasher, so at most one fact is set
/// If both were, the algorithm wins (it also overwrote RAM)
/// None when it may have reset a core without saying so, as when a
/// reset and halt for the algorithm failed (the hub reads it as ran)
pub(crate) fn verify_effect(effects: &TargetEffects) -> Option<VerifyEffect> {
    if effects.cores.iter().any(|core| core.algorithm_loaded) {
        Some(VerifyEffect::Algorithm)
    } else if effects.host_sequence_ran {
        Some(VerifyEffect::HostSequence)
    } else if effects
        .cores
        .iter()
        .any(|core| core.unrecorded_reset_possible)
    {
        None
    } else {
        Some(VerifyEffect::None)
    }
}

// Warning of a verify effect
// probe-rs resets and halts the core before it loads the algorithm
fn verify_line(effect: Option<VerifyEffect>) -> Option<&'static str> {
    match effect? {
        VerifyEffect::None => None,
        VerifyEffect::Algorithm => Some(VERIFY_RAN_WARNING),
        VerifyEffect::HostSequence => Some(VERIFY_SEQUENCE_WARNING),
    }
}

/// Reply to a loader verify, a mismatch is a result (target answered)
///
/// Nothing is written, so no bytes and no RTT block
/// A failure is known only if the verify left the target as it was
pub(crate) fn verify_reply(result: Result<(), FlashError>, effects: &TargetEffects) -> WorkerReply {
    let effect = verify_effect(effects);
    let line = verify_line(effect);
    let outcome = match result {
        Ok(()) => FlashOutcome::Verified,
        Err(FlashError::Verify) => FlashOutcome::VerifyFailed,
        Err(failure) => {
            let code = WorkerErrorCode::FlashFailed;
            let reply = match (line, effect) {
                (Some(line), _) => {
                    error_or_loss_then(code, &failure, &format!("; {line}"), Uncertain)
                }
                (None, Some(VerifyEffect::None)) => error_or_loss(code, &failure, Known),
                // The engine error names the failed reset and halt
                (None, _) => error_or_loss(code, &failure, Uncertain),
            };
            return match effect {
                Some(effect) => with_verify_effect(reply, effect),
                None => reply,
            };
        }
    };
    WorkerReply::FlashResult {
        bytes_written: 0,
        outcome,
        restarted: false,
        rtt_control_block: None,
        lowest_address: None,
        warnings: line.map(str::to_owned).into_iter().collect(),
        verify_effect: effect,
        reset_halted: false,
    }
}

/// Whether a program or erase was refused, or cancelled before its safe point
///
/// It left the core as it was
pub(crate) fn flash_refused(reply: &WorkerReply) -> bool {
    matches!(
        reply,
        WorkerReply::Cancelled { .. }
            | WorkerReply::Error {
                target_state_uncertain: Known,
                ..
            }
    )
}

/// Set what a verify did on its result or error reply
pub(crate) fn with_verify_effect(mut reply: WorkerReply, effect: VerifyEffect) -> WorkerReply {
    if let WorkerReply::FlashResult { verify_effect, .. }
    | WorkerReply::Error { verify_effect, .. } = &mut reply
    {
        *verify_effect = Some(effect);
    }
    reply
}

// Program error with flash unchanged, the core may still have run code
fn nothing_written(failure: &FlashError) -> WorkerReply {
    let mut reply = error_or_loss_then(
        WorkerErrorCode::FlashFailed,
        failure,
        NOTHING_WRITTEN,
        Uncertain,
    );
    if let WorkerReply::Error {
        flash_unchanged, ..
    } = &mut reply
    {
        *flash_unchanged = true;
    }
    reply
}

// Reply to finished erase (nothing written, no reset)
pub(crate) fn erase_reply() -> WorkerReply {
    WorkerReply::erased(Vec::new())
}

// Erase options keeping the core or not, all else default
pub(crate) fn erase_options(keep_core: bool) -> EraseOptions {
    let mut options = EraseOptions::default();
    options.keep_core = keep_core;
    options
}

// Log line of an erase that goes on as plain probe-rs
fn keep_core_refused(reason: &impl std::fmt::Display) {
    stderr_line(&format!(
        "opi-probe-rs-worker: erase cannot keep the core, erasing as plain probe-rs: {reason}"
    ));
}

/// Erase each range keeping the core, then the reply for the whole erase
///
/// A refusal turns keeping off for that range and every later one
/// Any other failure is returned, never retried
/// The erase gives its result and what probe-rs reports it did
pub(crate) fn erase_kept(
    ranges: &[Range<u64>],
    report: impl FnMut(Report),
    mut erase: impl FnMut(
        &mut FlashProgress<'_>,
        &Range<u64>,
        EraseOptions,
    ) -> (Result<(), FlashError>, TargetEffects),
) -> WorkerReply {
    let mut fell_back = false;
    // Of the last call, a refusal comes before any erase step
    let mut change_possible = false;
    let erased = erase_reporting(ranges, report, |progress, range| {
        let mut erase = |keep_core| {
            let (result, effects) = erase(progress, range, erase_options(keep_core));
            change_possible = effects.flash_change_possible();
            result
        };
        if fell_back {
            return erase(false);
        }
        match erase(true) {
            Err(FlashError::KeepCoreRefused { reason }) => {
                keep_core_refused(&reason);
                fell_back = true;
                erase(false)
            }
            other => other,
        }
    });
    erased_reply(ranges, erased, fell_back, change_possible)
}

/// Full erase keeping the core, then the reply that names its regions
///
/// As `erase_kept`, in one probe-rs call
/// The erase gives its result and what probe-rs reports it did
pub(crate) fn erase_all_kept(
    target: &FullErase<'_>,
    report: impl FnMut(Report),
    mut erase: impl FnMut(
        &mut FlashProgress<'_>,
        EraseOptions,
    ) -> (Result<(), FlashError>, TargetEffects),
) -> WorkerReply {
    let total = target.handed().map(|region| region.end - region.start);
    let mut fell_back = false;
    let mut effects = TargetEffects::default();
    // join_erase keeps no per-core facts, so the change fact is kept here
    let mut change_possible = false;
    let erased = erase_all_reporting(total.sum(), report, |progress| {
        let (result, kept) = erase(progress, erase_options(true));
        change_possible |= kept.flash_change_possible();
        join_erase(&mut effects, kept);
        match result {
            Err(FlashError::KeepCoreRefused { reason }) => {
                keep_core_refused(&reason);
                fell_back = true;
                let (result, plain) = erase(progress, erase_options(false));
                change_possible |= plain.flash_change_possible();
                join_erase(&mut effects, plain);
                result
            }
            other => other,
        }
    });
    match erased {
        Ok(()) => {
            let mut lines = target.lines(&effects);
            if fell_back {
                lines.push(FALLBACK_ERASE_WARNING.to_owned());
            }
            WorkerReply::erased(lines)
        }
        Err((ended, failure)) => error_or_loss_after(
            WorkerErrorCode::FlashEraseFailed,
            &with_restore_note(target.failed(ended, &effects, change_possible), &failure),
            &failure,
            Uncertain,
        ),
    }
}

// Erase facts of a keep-core try and the plain one after it, together
fn join_erase(effects: &mut TargetEffects, later: TargetEffects) {
    effects.erase_sequence_ran |= later.erase_sequence_ran;
    effects
        .chip_erased_algorithms
        .extend(later.chip_erased_algorithms);
}

// Reply to erase of ranges, fallback carries its warning
// Failure, link checked, names erased ranges and the failed one
//   change_possible: an erase step may have started in the failed one
pub(crate) fn erased_reply(
    ranges: &[Range<u64>],
    erased: Result<(), (usize, FlashError)>,
    fell_back: bool,
    change_possible: bool,
) -> WorkerReply {
    match erased {
        Ok(()) if fell_back => WorkerReply::erased(vec![FALLBACK_ERASE_WARNING.to_owned()]),
        Ok(()) => erase_reply(),
        Err((index, failure)) => error_or_loss_after(
            WorkerErrorCode::FlashEraseFailed,
            &with_restore_note(
                erase_banks(ranges, index, &failure, change_possible),
                &failure,
            ),
            &failure,
            Uncertain,
        ),
    }
}

// Erase text, then for a failed restore the reset the user must do
// The erase error of a failed restore is not in the source chain
fn with_restore_note(erased: String, failure: &FlashError) -> String {
    match failure {
        FlashError::KeepCoreRestoreFailed { run_error, .. } => {
            let mut ahead = format!("{erased}; the core was not restored, reset the target");
            if let Some(run_error) = run_error {
                ahead.push_str("; the erase failed too: ");
                ahead.push_str(&chain_message(run_error.as_ref()));
            }
            ahead
        }
        _ => erased,
    }
}

// Ranges erased, then the one whose erase failed
// None failed when only the core restore did
fn erase_banks(
    ranges: &[Range<u64>],
    index: usize,
    failure: &FlashError,
    change_possible: bool,
) -> String {
    let restore_only = matches!(
        failure,
        FlashError::KeepCoreRestoreFailed {
            run_error: None,
            ..
        }
    );
    let hex = |range: &Range<u64>| format!("{:#010x}..{:#010x}", range.start, range.end);
    let erased: Vec<String> = ranges
        .iter()
        .take(index + usize::from(restore_only))
        .map(hex)
        .collect();
    let mut parts = Vec::new();
    if !erased.is_empty() {
        parts.push(format!("erased {}", erased.join(", ")));
    }
    if restore_only {
        // The erase stops at its first error, so the later ones were not tried
        let untried: Vec<String> = ranges.iter().skip(index + 1).map(hex).collect();
        if !untried.is_empty() {
            parts.push(format!("not erased {}", untried.join(", ")));
        }
    } else {
        let failed = ranges.get(index).map(hex).unwrap_or_default();
        parts.push(if change_possible {
            format!("erase failed in {failed}, which may be partly erased")
        } else if parts.is_empty() {
            format!("erase failed in {failed} before any erase step started")
        } else {
            format!("erase failed in {failed} before any erase step started in it")
        });
    }
    parts.join("; ")
}

/// Image file opi-hub staged for one program
pub(crate) struct ProgramImage<'a> {
    pub(crate) path: &'a Path,
    pub(crate) format: ImageFormat,
    pub(crate) base_address: Option<u64>,
    /// GDB load runs in file order (empty for a client image)
    pub(crate) runs: &'a [ImageRun],
    /// ELF sections not written
    pub(crate) skip_sections: &'a [String],
}

/// Image in a probe-rs loader (nothing written)
pub(crate) struct LoadedImage {
    pub(crate) loader: FlashLoader,
    /// RTT symbol address of an ELF (none for other formats)
    pub(crate) rtt_block: Option<u64>,
    /// One entry per section name asked to skip
    pub(crate) skipped: Vec<SkippedSection>,
}

/// Loader holding the image bytes (nothing written), and its RTT block
///
/// Client image parsed by its format, GDB load runs added as they are
///   `unsupported_operation`: sections to skip in an image that has none
///   `image_staging_failed`: file not read
///   `invalid_image_encoding`: runs not matching the file or format
pub(crate) fn image_loader(
    session: &mut Session,
    registry: &Registry,
    image: &ProgramImage<'_>,
) -> Result<LoadedImage, Box<WorkerReply>> {
    image_loader_for(session, registry, image, false)
}

/// Loader of `image_loader`, for a verify when `verify` (texts differ)
pub(crate) fn image_loader_for(
    session: &mut Session,
    registry: &Registry,
    image: &ProgramImage<'_>,
    verify: bool,
) -> Result<LoadedImage, Box<WorkerReply>> {
    if !image.skip_sections.is_empty() && image.format != ImageFormat::Elf {
        let text = if verify {
            SKIP_SECTIONS_NEEDS_ELF_VERIFY
        } else {
            SKIP_SECTIONS_NEEDS_ELF
        };
        return Err(Box::new(error_text(
            WorkerErrorCode::UnsupportedOperation,
            text,
            Known,
        )));
    }
    if !image.runs.is_empty() {
        return runs_loader(session, image).map(|loader| LoadedImage {
            loader,
            rtt_block: None,
            skipped: Vec::new(),
        });
    }
    let mut rtt_block = None;
    let mut skipped = Vec::new();
    let path = image.path;
    let loaded = match image.format {
        ImageFormat::Raw => {
            if let Some(base) = image.base_address {
                let length = std::fs::metadata(path)
                    .map_err(|failure| error(WorkerErrorCode::ImageStagingFailed, &failure, Known))?
                    .len();
                image_span(base, length)?;
            }
            probed(|| {
                build_loader(
                    session,
                    registry,
                    path,
                    BinLoader(BinOptions {
                        base_address: image.base_address,
                        skip: 0,
                    }),
                    None,
                )
            })
        }
        ImageFormat::Elf => {
            let bytes = elf_gate(path, session.target())?;
            rtt_block = elf_rtt_block(&bytes);
            let present = elf_section_names(&bytes);
            let options = ElfOptions {
                skip_sections: image.skip_sections.to_vec(),
            };
            let loaded = probed(|| build_loader(session, registry, path, ElfLoader(options), None));
            // probe-rs says which skipped sections it still loaded
            if let Ok(loader) = &loaded {
                skipped = skip_outcomes(
                    image.skip_sections,
                    &present,
                    loader.written_skipped_sections(),
                );
            }
            loaded
        }
        ImageFormat::Hex => probed(|| build_loader(session, registry, path, HexLoader, None)),
    };
    loaded
        .map(|loader| LoadedImage {
            loader,
            rtt_block,
            skipped,
        })
        .map_err(|failure| Box::new(load_refusal(&failure)))
}

/// Refusal of `skip_sections` on an image with no sections
pub(crate) const SKIP_SECTIONS_NEEDS_ELF: &str =
    "skip_sections needs an ELF image, hex and raw images have no sections; nothing was erased";

/// Refusal of `skip_sections` on a verify of an image with no sections
pub(crate) const SKIP_SECTIONS_NEEDS_ELF_VERIFY: &str =
    "skip_sections needs an ELF image, hex and raw images have no sections";

/// What became of one section name asked to skip
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SkipOutcome {
    /// No section of that name in the ELF
    Missing,
    /// probe-rs loads it, a section not skipped shares its segment
    Written,
    /// In the ELF and left out of the loaded data
    Skipped,
}

/// One section name asked to skip and what became of it
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SkippedSection {
    pub(crate) name: String,
    pub(crate) outcome: SkipOutcome,
}

/// What a skip line says beside the outcome
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SkipContext {
    /// A program: its restore option and whether any chip erase ran
    Program {
        restore_unwritten: bool,
        chip_erased: bool,
    },
    /// A verify, which erases nothing
    Verify,
}

// Section names of an ELF (none if it does not parse)
fn elf_section_names(elf: &[u8]) -> Vec<String> {
    object::File::parse(elf)
        .map(|file| {
            file.sections()
                .filter_map(|section| section.name().ok().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Outcome per name asked to skip
///   present: section names of the ELF
///   written: the skipped sections probe-rs reports it still loaded
pub(crate) fn skip_outcomes(
    names: &[String],
    present: &[String],
    written: &[String],
) -> Vec<SkippedSection> {
    names
        .iter()
        .map(|name| SkippedSection {
            name: name.clone(),
            outcome: if !present.contains(name) {
                SkipOutcome::Missing
            } else if written.contains(name) {
                SkipOutcome::Written
            } else {
                SkipOutcome::Skipped
            },
        })
        .collect()
}

/// Warning line of one section name asked to skip
pub(crate) fn skip_line(section: &SkippedSection, context: SkipContext) -> String {
    let name = &section.name;
    match (section.outcome, context) {
        (SkipOutcome::Missing, _) => {
            format!("section {name} is not in the image, nothing skipped for it")
        }
        (SkipOutcome::Written, _) => format!(
            "section {name} not skipped: it shares a load segment with a section that is not skipped"
        ),
        (SkipOutcome::Skipped, SkipContext::Verify) => {
            format!("section {name} skipped, not compared")
        }
        (
            SkipOutcome::Skipped,
            SkipContext::Program {
                restore_unwritten,
                chip_erased,
            },
        ) => {
            let lost = if chip_erased {
                "; its old bytes are lost if the chip erase or a sector erase covered them"
            } else if restore_unwritten {
                ""
            } else {
                "; if a sector it shares is erased, its old bytes there are lost unless restore_unwritten is true"
            };
            format!("section {name} skipped, not written{lost}")
        }
    }
}

// RTT control block address the ELF defines (none if no symbol)
pub(crate) fn elf_rtt_block(bytes: &[u8]) -> Option<u64> {
    probe_rs::rtt::find_rtt_control_block_in_raw_file(bytes)
        .ok()
        .flatten()
}

// GDB load runs from the file (raw, back to back, no base address)
fn runs_loader(
    session: &Session,
    image: &ProgramImage<'_>,
) -> Result<FlashLoader, Box<WorkerReply>> {
    if image.format != ImageFormat::Raw || image.base_address.is_some() {
        return Err(Box::new(error_text(
            WorkerErrorCode::InvalidImageEncoding,
            "image runs need format raw and no base_address",
            Known,
        )));
    }
    let bytes = std::fs::read(image.path)
        .map_err(|failure| error(WorkerErrorCode::ImageStagingFailed, &failure, Known))?;
    let total = image
        .runs
        .iter()
        .try_fold(0u64, |total, run| total.checked_add(run.length));
    if total != u64::try_from(bytes.len()).ok() {
        return Err(Box::new(error_text(
            WorkerErrorCode::InvalidImageEncoding,
            format!("image runs do not add up to the {} file bytes", bytes.len()),
            Known,
        )));
    }
    let mut loader = session.target().flash_loader();
    let mut rest = bytes.as_slice();
    for run in image.runs {
        // Lengths add up to the file length (checked above)
        let length = usize::try_from(run.length).unwrap_or(rest.len());
        let (data, after) = rest.split_at(length.min(rest.len()));
        image_span(run.address, run.length)?;
        loader
            .add_data(run.address, data)
            .map_err(|failure| load_refusal(&FileDownloadError::Flash(failure)))?;
        rest = after;
    }
    Ok(loader)
}

// Refused when image bytes pass the end of the address space
fn image_span(start: u64, length: u64) -> Result<(), Box<WorkerReply>> {
    if start.checked_add(length).is_some() {
        return Ok(());
    }
    Err(Box::new(error_text(
        WorkerErrorCode::UnsupportedFlashRegion,
        format!(
            "image bytes {:#010x}..{:#010x} pass the end of the address space",
            start,
            start.saturating_add(length)
        ),
        Known,
    )))
}

// Image parse failure into loader (nothing written)
pub(crate) fn load_refusal(failure: &FileDownloadError) -> WorkerReply {
    match failure {
        FileDownloadError::Flash(FlashError::NoSuitableNvm { range, .. }) => error_text(
            WorkerErrorCode::UnsupportedFlashRegion,
            format!(
                "image bytes {:#010x}..{:#010x} are outside main flash (unmapped)",
                range.start, range.end
            ),
            Known,
        ),
        FileDownloadError::IO(_) => error(WorkerErrorCode::ImageStagingFailed, failure, Known),
        FileDownloadError::Elf(_)
        | FileDownloadError::Object(_)
        | FileDownloadError::IhexRead(_)
        | FileDownloadError::NoLoadableSegments
        | FileDownloadError::Flash(FlashError::DataOverlaps { .. }) => {
            error(WorkerErrorCode::InvalidImageEncoding, failure, Known)
        }
        // Chip check against the attach registry, before any probe I/O
        FileDownloadError::ImageChip(refusal) => error_text(
            WorkerErrorCode::FlashFailed,
            image_chip_text(refusal),
            Known,
        ),
        // Not known harmless (flash_failed, Uncertain)
        FileDownloadError::Flash(_)
        | FileDownloadError::ImageFormatSpecific { .. }
        | FileDownloadError::IncompatibleImage { .. }
        | FileDownloadError::Other(_) => {
            error_or_loss(WorkerErrorCode::FlashFailed, failure, Uncertain)
        }
    }
}

// Image chip refusal in OPI's words (the engine's text names no chip)
fn image_chip_text(refusal: &ImageChipError) -> String {
    match refusal {
        ImageChipError::Mismatch { target, image_chip } => {
            format!("the image is built for {image_chip}, but the target is {target}")
        }
        ImageChipError::VariantMismatch { target, image_chip } => format!(
            "the image is built for {image_chip}, but the target is {target}; \
             attach with target {image_chip} if the image is right for this chip"
        ),
        ImageChipError::Registry(registry) => format!(
            "the image's chip could not be checked against the target: {}",
            chain_message(registry)
        ),
    }
}

// ELF32 Header Layout
const ELF32_HEADER_BYTES: usize = 52;
const EI_CLASS: usize = 4; // Identification class byte
const EI_DATA: usize = 5; // Identification data encoding byte
const E_MACHINE: usize = 18; // Machine field offset

// Arm Build Attribute Tags (ABI addenda, public aeabi tags)
const AEABI: &[u8] = b"aeabi";
const TAG_CPU_RAW_NAME: u64 = 4;
const TAG_CPU_NAME: u64 = 5;
const TAG_CPU_ARCH: u64 = 6;
const TAG_CPU_ARCH_PROFILE: u64 = 7;
const TAG_COMPATIBILITY: u64 = 32;

// Tag_CPU_arch Values
const CPU_ARCH_V7: u64 = 10;
const CPU_ARCH_V6_M: u64 = 11;
const CPU_ARCH_V6S_M: u64 = 12;
const CPU_ARCH_V7E_M: u64 = 13;
const CPU_ARCH_V8_A: u64 = 14;
const CPU_ARCH_V8_M_BASE: u64 = 16;
const CPU_ARCH_V8_M_MAIN: u64 = 17;
const CPU_ARCH_V8_1_M_MAIN: u64 = 21;

// Tag_CPU_arch_profile Values
const PROFILE_NONE: u64 = 0;
const PROFILE_A: u64 = 0x41; // Application
const PROFILE_R: u64 = 0x52; // Real-time
const PROFILE_M: u64 = 0x4D; // Microcontroller
const PROFILE_S: u64 = 0x53; // Application or real-time

/// Architecture Arm ELF names in its file-scope build attributes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CpuArch {
    pub(crate) arch: u64,
    pub(crate) profile: Option<u64>,
}

// Refuse ELF no target core type runs (header or Arm attributes)
//   path:   staged image file
//   target: session target description (no target I/O)
//   return: file bytes (non-ELF or passing image), or refusal
pub(crate) fn elf_gate(path: &Path, target: &Target) -> Result<Vec<u8>, Box<WorkerReply>> {
    let bytes = std::fs::read(path)
        .map_err(|failure| error(WorkerErrorCode::ImageStagingFailed, &failure, Known))?;
    let cores: Vec<CoreType> = target.cores.iter().map(|core| core.core_type).collect();
    check_elf(&bytes, &cores)?;
    Ok(bytes)
}

// Gate checks on the file bytes (see elf_gate)
//   cores: target core types in target order
pub(crate) fn check_elf(data: &[u8], cores: &[CoreType]) -> Result<(), Box<WorkerReply>> {
    // Short file or no ELF magic: leave to probe-rs
    let Some(head) = data
        .get(..ELF32_HEADER_BYTES)
        .filter(|head| head.starts_with(&ELFMAG))
    else {
        return Ok(());
    };
    let refuse = |detail: String| error_text(WorkerErrorCode::FlashGateRejected, detail, Known);
    let invalid = |step: &str, failure: object::Error| {
        error_text(
            WorkerErrorCode::InvalidImageEncoding,
            format!("{step}: {failure}"),
            Known,
        )
    };
    // Cortex-A and Cortex-R targets: class and machine only
    let class_only = cores.iter().any(|core| takes_any_arch(*core));
    let encoding = head[EI_DATA];
    let big_endian = class_only && encoding == ELFDATA2MSB;
    if encoding != ELFDATA2LSB && !big_endian {
        return Err(Box::new(refuse(format!(
            "ELF data encoding {encoding} is not little-endian"
        ))));
    }
    let class = head[EI_CLASS];
    let machine = [head[E_MACHINE], head[E_MACHINE + 1]];
    let machine = if big_endian {
        u16::from_be_bytes(machine)
    } else {
        u16::from_le_bytes(machine)
    };
    if !cores.iter().any(|core| header_runs(*core, class, machine)) {
        let image = format!("ELF e_machine {machine} class {class}");
        return Err(Box::new(refuse(refused_on(cores, &image))));
    }
    // Build attributes and ELF32 parse are Arm only
    if class_only || machine != EM_ARM {
        return Ok(());
    }
    let header = FileHeader32::<LittleEndian>::parse(data)
        .map_err(|failure| invalid("ELF header", failure))?;
    let sections = header
        .section_headers(LittleEndian, data)
        .map_err(|failure| invalid("ELF section table", failure))?;
    let Some(section) = sections
        .iter()
        .find(|section| section.sh_type(LittleEndian) == SHT_ARM_ATTRIBUTES)
    else {
        return Ok(());
    };
    let named = section
        .data(LittleEndian, data)
        .and_then(cpu_arch)
        .map_err(|failure| invalid("ELF build attributes", failure))?;
    let Some(CpuArch { arch, profile }) = named else {
        return Ok(());
    };
    arch_refusal(cores, arch, profile).map_or(Ok(()), |detail| Err(Box::new(refuse(detail))))
}

// Read Tag_CPU_arch and profile from file scope of aeabi attributes
//   section: .ARM.attributes section bytes
//   return:  architecture, or None when no Tag_CPU_arch
pub(crate) fn cpu_arch(section: &[u8]) -> object::Result<Option<CpuArch>> {
    let attributes = AttributesSection::<FileHeader32<LittleEndian>>::new(LittleEndian, section)?;
    let mut arch = None;
    let mut profile = None;
    let mut subsections = attributes.subsections()?;
    while let Some(subsection) = subsections.next()? {
        if subsection.vendor() != AEABI {
            continue;
        }
        let mut scopes = subsection.subsubsections();
        while let Some(scope) = scopes.next()? {
            if scope.tag() != Tag_File {
                continue;
            }
            let mut tags = scope.attributes();
            while let Some(tag) = tags.read_tag()? {
                // Skip unread tags by type (string or ULEB128)
                match tag {
                    TAG_CPU_ARCH => arch = Some(tags.read_integer()?),
                    TAG_CPU_ARCH_PROFILE => profile = Some(tags.read_integer()?),
                    TAG_CPU_RAW_NAME | TAG_CPU_NAME => {
                        tags.read_string()?;
                    }
                    TAG_COMPATIBILITY => {
                        tags.read_integer()?;
                        tags.read_string()?;
                    }
                    odd if odd > TAG_COMPATIBILITY && odd % 2 == 1 => {
                        tags.read_string()?;
                    }
                    _ => {
                        tags.read_integer()?;
                    }
                }
            }
        }
    }
    Ok(arch.map(|arch| CpuArch { arch, profile }))
}

// Whether the core takes an ELF of any Arm architecture and byte order
fn takes_any_arch(core: CoreType) -> bool {
    matches!(core, CoreType::Armv7a | CoreType::Armv7r | CoreType::Armv8a)
}

// Whether core type runs ELF of this class and machine
fn header_runs(core: CoreType, class: u8, machine: u16) -> bool {
    if core == CoreType::Armv8a && (class, machine) == (ELFCLASS64, EM_AARCH64) {
        return true;
    }
    let runs = match core {
        CoreType::Armv6m
        | CoreType::Armv7m
        | CoreType::Armv7em
        | CoreType::Armv8m
        | CoreType::Armv7a
        | CoreType::Armv7r
        | CoreType::Armv8a => (ELFCLASS32, EM_ARM),
        CoreType::Riscv => (ELFCLASS32, EM_RISCV),
        CoreType::Riscv64 => (ELFCLASS64, EM_RISCV),
        CoreType::Xtensa => (ELFCLASS32, EM_XTENSA),
    };
    runs == (class, machine)
}

// Whether core can run image built for arch and profile
pub(crate) fn core_runs(core: CoreType, arch: u64, profile: Option<u64>) -> bool {
    let runs: &[u64] = match core {
        CoreType::Armv6m => &[CPU_ARCH_V6_M, CPU_ARCH_V6S_M],
        CoreType::Armv7m => &[CPU_ARCH_V7, CPU_ARCH_V6_M, CPU_ARCH_V6S_M],
        CoreType::Armv7em => &[CPU_ARCH_V7, CPU_ARCH_V6_M, CPU_ARCH_V6S_M, CPU_ARCH_V7E_M],
        CoreType::Armv8m => &[
            CPU_ARCH_V7,
            CPU_ARCH_V6_M,
            CPU_ARCH_V6S_M,
            CPU_ARCH_V7E_M,
            CPU_ARCH_V8_M_BASE,
            CPU_ARCH_V8_M_MAIN,
            CPU_ARCH_V8_1_M_MAIN,
        ],
        // check_elf returns before it asks about A and R cores
        CoreType::Armv7a
        | CoreType::Armv7r
        | CoreType::Armv8a
        | CoreType::Riscv
        | CoreType::Riscv64
        | CoreType::Xtensa => &[],
    };
    runs.contains(&arch) && profile_fits(arch, profile)
}

// Profile M always, 0 or none except for v7 (shared with A and R)
fn profile_fits(arch: u64, profile: Option<u64>) -> bool {
    match profile {
        Some(PROFILE_M) => true,
        None | Some(PROFILE_NONE) => arch != CPU_ARCH_V7,
        Some(_) => false,
    }
}

// Refusal naming image arch and every distinct core type
//   cores:  target core types in target order
//   return: detail, or None when any core runs image
pub(crate) fn arch_refusal(cores: &[CoreType], arch: u64, profile: Option<u64>) -> Option<String> {
    if cores.iter().any(|core| core_runs(*core, arch, profile)) {
        return None;
    }
    let built = if profile_fits(arch, profile) {
        arch_name(arch)
    } else {
        format!("{} profile {}", arch_name(arch), profile_name(profile))
    };
    Some(refused_on(cores, &format!("image built for {built}")))
}

// Refusal naming image and every distinct core type (target order)
fn refused_on(cores: &[CoreType], image: &str) -> String {
    if cores.is_empty() {
        return "target names no core".to_owned();
    }
    let mut names: Vec<String> = Vec::new();
    for core in cores {
        let name = format!("{core:?}");
        if !names.contains(&name) {
            names.push(name);
        }
    }
    format!(
        "{image} cannot run on this target's {} core",
        names.join(" or ")
    )
}

fn arch_name(arch: u64) -> String {
    match arch {
        CPU_ARCH_V7 => "v7".to_owned(),
        CPU_ARCH_V6_M => "v6-M".to_owned(),
        CPU_ARCH_V6S_M => "v6S-M".to_owned(),
        CPU_ARCH_V7E_M => "v7E-M".to_owned(),
        CPU_ARCH_V8_A => "v8-A".to_owned(),
        CPU_ARCH_V8_M_BASE => "v8-M.base".to_owned(),
        CPU_ARCH_V8_M_MAIN => "v8-M.main".to_owned(),
        CPU_ARCH_V8_1_M_MAIN => "v8.1-M.main".to_owned(),
        other => format!("Tag_CPU_arch {other}"),
    }
}

fn profile_name(profile: Option<u64>) -> String {
    match profile {
        None => "none".to_owned(),
        Some(PROFILE_A) => "A".to_owned(),
        Some(PROFILE_R) => "R".to_owned(),
        Some(PROFILE_S) => "S".to_owned(),
        Some(PROFILE_M) => "M".to_owned(),
        Some(other) => other.to_string(),
    }
}

// Refuse erase without destructive authorization or of region not main
//   return: refusal, or None for every other command
pub(crate) fn erase_refusal(command: &WorkerCommand) -> Option<WorkerReply> {
    let WorkerCommand::FlashErase {
        region,
        authorize_destructive,
        ..
    } = command
    else {
        return None;
    };
    if !authorize_destructive {
        return Some(error_text(
            WorkerErrorCode::FlashGateRejected,
            "destructive authorization required",
            Known,
        ));
    }
    if *region != FlashRegion::Main {
        return Some(error_text(
            WorkerErrorCode::UnsupportedFlashRegion,
            "only the main NVM region is supported",
            Known,
        ));
    }
    None
}

/// Read memory at given width (probe-rs read when no width)
///
/// Width access port lacks is refused first (unsupported access width)
/// No width means aligned word access (SCS, peripherals, M0 CPUID)
/// Chunk bounds word-aligned (aligned range keeps width in every chunk)
pub(crate) fn read_memory<M: MemoryInterface + ?Sized>(
    memory: &mut M,
    address: u64,
    length: usize,
    width: Option<AccessWidth>,
    stop: impl Fn(u64) -> Option<WorkerReply>,
) -> Result<WorkerReply, probe_rs::Error> {
    if let Some(refusal) = unsupported_width(memory, width)? {
        return Ok(refusal);
    }
    read_in_chunks(address, length, stop, |at, bytes| {
        read_at(memory, width, at, bytes)
    })
}

/// Write memory at given width (probe-rs write when no width)
///
/// Same width refusal as [`read_memory`]
/// ADI 8-bit support is cached per AP (probe-rs checks it when unaligned)
pub(crate) fn write_memory<M: MemoryInterface + ?Sized>(
    memory: &mut M,
    address: u64,
    data: &[u8],
    width: Option<AccessWidth>,
    stop: impl Fn(u64) -> Option<WorkerReply>,
) -> Result<WorkerReply, probe_rs::Error> {
    if let Some(refusal) = unsupported_width(memory, width)? {
        return Ok(refusal);
    }
    let supports_8bit = memory.supports_8bit_transfers()?;
    write_in_chunks(address, data, supports_8bit, stop, |at, bytes| {
        write_at(memory, width, at, bytes)
    })
}

// Refuse 8- or 16-bit width without support (probe-rs has one flag)
// Never fall back to another width
// Answer first on ADI port where probe-rs refuses same calls
// On Armv7-A/R and Armv8-A probe-rs does them as 32-bit accesses
// Kept until probe-rs keeps the width on these cores
fn unsupported_width<M: MemoryInterface + ?Sized>(
    memory: &mut M,
    width: Option<AccessWidth>,
) -> Result<Option<WorkerReply>, probe_rs::Error> {
    let Some(width @ (AccessWidth::Bits8 | AccessWidth::Bits16)) = width else {
        return Ok(None);
    };
    if memory.supports_8bit_transfers()? {
        return Ok(None);
    }
    Ok(Some(error_text(
        WorkerErrorCode::UnsupportedAccessWidth,
        format!("the access port does no {}-bit transfers", width.bits()),
        Known,
    )))
}

// Read one chunk at width (wider values little-endian, as probe-rs read)
fn read_at<M: MemoryInterface + ?Sized>(
    memory: &mut M,
    width: Option<AccessWidth>,
    at: u64,
    bytes: &mut [u8],
) -> Result<(), probe_rs::Error> {
    match width {
        None => memory.read(at, bytes),
        Some(AccessWidth::Bits8) => memory.read_8(at, bytes),
        Some(AccessWidth::Bits16) => {
            let mut values = vec![0; bytes.len() / 2];
            memory.read_16(at, &mut values)?;
            fill(bytes, values.iter().map(|value| value.to_le_bytes()));
            Ok(())
        }
        Some(AccessWidth::Bits32) => {
            let mut values = vec![0; bytes.len() / 4];
            memory.read_32(at, &mut values)?;
            fill(bytes, values.iter().map(|value| value.to_le_bytes()));
            Ok(())
        }
    }
}

fn fill<const N: usize>(bytes: &mut [u8], values: impl Iterator<Item = [u8; N]>) {
    for (byte, value) in bytes.iter_mut().zip(values.flatten()) {
        *byte = value;
    }
}

// Write one chunk at width (bytes as little-endian values)
fn write_at<M: MemoryInterface + ?Sized>(
    memory: &mut M,
    width: Option<AccessWidth>,
    at: u64,
    bytes: &[u8],
) -> Result<(), probe_rs::Error> {
    match width {
        None => memory.write(at, bytes),
        Some(AccessWidth::Bits8) => memory.write_8(at, bytes),
        Some(AccessWidth::Bits16) => {
            let values: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes(pair.try_into().unwrap_or_default()))
                .collect();
            memory.write_16(at, &values)
        }
        Some(AccessWidth::Bits32) => {
            let values: Vec<u32> = bytes
                .chunks_exact(4)
                .map(|quad| u32::from_le_bytes(quad.try_into().unwrap_or_default()))
                .collect();
            memory.write_32(at, &values)
        }
    }
}

/// Write in chunks within [`WRITE_CHUNK_BYTES`] bounds
///
/// Stop asked before each chunk with bytes done (its reply ends it)
/// Overflow or unaligned without 8-bit refused first (probe-rs errors)
/// Access or ST-LINK fault: [`WorkerReply::WriteFault`], others returned
pub(crate) fn write_in_chunks(
    address: u64,
    data: &[u8],
    supports_8bit: bool,
    stop: impl Fn(u64) -> Option<WorkerReply>,
    mut write: impl FnMut(u64, &[u8]) -> Result<(), probe_rs::Error>,
) -> Result<WorkerReply, probe_rs::Error> {
    use probe_rs::architecture::arm::ArmError;
    let end = address
        .checked_add(data.len() as u64)
        .ok_or(probe_rs::Error::Arm(ArmError::OutOfBounds))?;
    let unaligned = !data.is_empty() && (!address.is_multiple_of(4) || !end.is_multiple_of(4));
    if unaligned && !supports_8bit {
        return Err(ArmError::alignment_error(address, 4).into());
    }
    let mut completed = 0;
    while completed < data.len() {
        if let Some(stopped) = stop(completed as u64) {
            return Ok(stopped);
        }
        let at = address + completed as u64;
        let length = chunk_length(at, data.len() - completed);
        if let Err(failure) = write(at, &data[completed..completed + length]) {
            if !chunk_refused(&failure, CoreCall::Mutation) {
                return Err(failure);
            }
            return Ok(WorkerReply::WriteFault {
                code: WorkerErrorCode::AccessFault,
                message: chain_message(&failure),
                target_state_uncertain: Known,
                address: at,
                completed_bytes: completed as u64,
            });
        }
        completed += length;
    }
    Ok(WorkerReply::ack(None))
}

/// Read chunks within [`WRITE_CHUNK_BYTES`] bounds (each once, in order)
///
/// `stop` asked before each chunk with 0 (its reply ends the read)
/// Range past address space end refused first (as for write)
/// Access or ST-LINK fault: [`WorkerReply::ReadFault`], others returned
pub(crate) fn read_in_chunks(
    address: u64,
    length: usize,
    stop: impl Fn(u64) -> Option<WorkerReply>,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), probe_rs::Error>,
) -> Result<WorkerReply, probe_rs::Error> {
    use probe_rs::architecture::arm::ArmError;
    address
        .checked_add(length as u64)
        .ok_or(probe_rs::Error::Arm(ArmError::OutOfBounds))?;
    let mut data = vec![0; length];
    let mut done = 0;
    while done < length {
        if let Some(stopped) = stop(0) {
            return Ok(stopped);
        }
        let at = address + done as u64;
        let size = chunk_length(at, length - done);
        if let Err(failure) = read(at, &mut data[done..done + size]) {
            if !chunk_refused(&failure, CoreCall::Read) {
                return Err(failure);
            }
            return Ok(WorkerReply::ReadFault {
                code: WorkerErrorCode::AccessFault,
                message: chain_message(&failure),
                target_state_uncertain: Known,
                address: at,
            });
        }
        done += size;
    }
    Ok(WorkerReply::Memory { address, data })
}

// Target refused the chunk (Arm, ST-LINK, RISC-V or Xtensa fault)
fn chunk_refused(failure: &probe_rs::Error, call: CoreCall) -> bool {
    classify(failure, call).0 == WorkerErrorCode::AccessFault
        || stlink_access_fault(failure)
        || non_arm_refusal(failure)
}

// Bytes to next chunk boundary (at most remaining)
fn chunk_length(at: u64, remaining: usize) -> usize {
    let room = WRITE_CHUNK_BYTES - at % WRITE_CHUNK_BYTES;
    usize::try_from(room).map_or(remaining, |room| room.min(remaining))
}
