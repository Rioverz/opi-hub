//! Main flash, program replies, erase refusal, chunked reads and writes
use std::ops::Range;
use std::path::Path;

use object::LittleEndian;
use object::elf::{
    ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFMAG, EM_ARM, EM_RISCV, EM_XTENSA, FileHeader32,
    SHT_ARM_ATTRIBUTES, Tag_File,
};
use object::read::elf::{AttributesSection, FileHeader, SectionHeader};
use object::{Object, ObjectSection};
use opi_protocol::TargetStateKnowledge::{Known, Uncertain};
use opi_protocol::{
    AccessWidth, FALLBACK_ERASE_WARNING, FLASH_BLANK_CHECK_STEP, FLASH_FIXED_STEP, FlashOutcome,
    FlashRegion, ImageFormat, ImageRun, WorkerCommand, WorkerErrorCode, WorkerReply,
    outside_boot_warnings,
};
use opi_target_catalog::algorithm_covers_region;
use opi_worker_runtime::stderr_line;
use probe_rs::config::{MemoryRegion, NvmRegion, RawFlashAlgorithm, Target};
use probe_rs::flashing::{
    BinLoader, BinOptions, DownloadOptions, ElfLoader, ElfOptions, EraseOptions, FileDownloadError,
    FlashError, FlashLoader, FlashProgress, HexLoader, build_loader,
};
use probe_rs::{CoreType, MemoryInterface, Session};

use crate::failure::{
    CoreCall, chain_message, classify, error, error_or_loss, error_or_loss_after, error_text,
    non_arm_refusal, stlink_access_fault,
};
use crate::probe_time::probed;
use crate::progress::{Report, erase_reporting};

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

/// Whole sectors of main flash that `range` meets
///
/// By the algorithm probe-rs picks: a region's only one or its default
/// An end no algorithm covers stays as asked
pub(crate) fn sectors_of(target: &Target, range: &Range<u64>) -> Range<u64> {
    let sector_at = |address: u64| {
        let region = boot_regions(&target.memory_map)
            .into_iter()
            .find(|region| region.range.contains(&address))?;
        let mut covering = target
            .flash_algorithms
            .iter()
            .filter(|algorithm| algorithm_covers_region(algorithm, region));
        let algorithm = covering
            .clone()
            .find(|algorithm| algorithm.default)
            .or_else(|| covering.next())?;
        algorithm.flash_properties.sector_info(address)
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
pub(crate) fn longest_flash_step(target: &Target) -> Option<u32> {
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
    } = flags;
    let mut options = DownloadOptions::default();
    options.verify = verify;
    options.preverify = preverify;
    options.disable_double_buffering = disable_double_buffering;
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

// Reply to loader commit, verify mismatch is a result (target answered)
// bytes_written counts image data, not correct bytes
pub(crate) fn program_reply(
    result: Result<(), FlashError>,
    verify: bool,
    bytes_written: u64,
    rtt_control_block: Option<u64>,
) -> WorkerReply {
    let outcome = match result {
        Ok(()) if verify => FlashOutcome::Verified,
        Ok(()) => FlashOutcome::Programmed,
        // Two-algorithm image overstates bytes here (no supported target)
        Err(FlashError::Verify) => FlashOutcome::VerifyFailed,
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
        warnings: Vec::new(),
    }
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

/// Erase each range keeping the core, then the reply for the whole erase
///
/// A refusal turns keeping off for that range and every later one
/// Any other failure is returned, never retried
pub(crate) fn erase_kept(
    ranges: &[Range<u64>],
    report: impl FnMut(Report),
    mut erase: impl FnMut(&mut FlashProgress<'_>, &Range<u64>, EraseOptions) -> Result<(), FlashError>,
) -> WorkerReply {
    let mut fell_back = false;
    let erased = erase_reporting(ranges, report, |progress, range| {
        if fell_back {
            return erase(progress, range, erase_options(false));
        }
        match erase(progress, range, erase_options(true)) {
            Err(FlashError::KeepCoreRefused { reason }) => {
                stderr_line(&format!(
                    "opi-probe-rs-worker: erase cannot keep the core, erasing as plain probe-rs: {reason}"
                ));
                fell_back = true;
                erase(progress, range, erase_options(false))
            }
            other => other,
        }
    });
    erased_reply(ranges, erased, fell_back)
}

// Reply to erase of ranges, fallback carries its warning
// Failure, link checked, names erased ranges and the failed one
pub(crate) fn erased_reply(
    ranges: &[Range<u64>],
    erased: Result<(), (usize, FlashError)>,
    fell_back: bool,
) -> WorkerReply {
    match erased {
        Ok(()) if fell_back => WorkerReply::erased(vec![FALLBACK_ERASE_WARNING.to_owned()]),
        Ok(()) => erase_reply(),
        Err((index, failure)) => error_or_loss_after(
            WorkerErrorCode::FlashEraseFailed,
            &erase_failed_ahead(ranges, index, &failure),
            &failure,
            Uncertain,
        ),
    }
}

// Banks text, then for a failed restore the reset the user must do
// The erase error of a failed restore is not in the source chain
fn erase_failed_ahead(ranges: &[Range<u64>], index: usize, failure: &FlashError) -> String {
    let banks = erase_banks(ranges, index);
    match failure {
        FlashError::KeepCoreRestoreFailed { run_error, .. } => {
            let mut ahead = format!("{banks}; the core was not restored, reset the target");
            if let Some(run_error) = run_error {
                ahead.push_str("; the erase failed too: ");
                ahead.push_str(&chain_message(run_error.as_ref()));
            }
            ahead
        }
        _ => banks,
    }
}

// Ranges erased before the failed one, then the failed one
fn erase_banks(ranges: &[Range<u64>], index: usize) -> String {
    let hex = |range: &Range<u64>| format!("{:#010x}..{:#010x}", range.start, range.end);
    let erased: Vec<String> = ranges.iter().take(index).map(hex).collect();
    let erased = if erased.is_empty() {
        "nothing".to_owned()
    } else {
        erased.join(", ")
    };
    let failed = ranges.get(index).map(hex).unwrap_or_default();
    format!("erased {erased}; erase failed in {failed}")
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
    /// One line per section name asked to skip
    pub(crate) skipped: Vec<String>,
}

/// Loader holding the image bytes (nothing written), and its RTT block
///
/// Client image parsed by its format, GDB load runs added as they are
///   `unsupported_operation`: sections to skip in an image that has none
///   `image_staging_failed`: file not read
///   `invalid_image_encoding`: runs not matching the file or format
pub(crate) fn image_loader(
    session: &mut Session,
    image: &ProgramImage<'_>,
) -> Result<LoadedImage, Box<WorkerReply>> {
    if !image.skip_sections.is_empty() && image.format != ImageFormat::Elf {
        return Err(Box::new(error_text(
            WorkerErrorCode::UnsupportedOperation,
            SKIP_SECTIONS_NEEDS_ELF,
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
            skipped = skipped_sections(&bytes, image.skip_sections);
            let options = ElfOptions {
                skip_sections: image.skip_sections.to_vec(),
            };
            probed(|| build_loader(session, path, ElfLoader(options), None))
        }
        ImageFormat::Hex => probed(|| build_loader(session, path, HexLoader, None)),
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

/// Line per section name asked to skip: not written, or not in the ELF
pub(crate) fn skipped_sections(elf: &[u8], names: &[String]) -> Vec<String> {
    if names.is_empty() {
        return Vec::new();
    }
    let present: Vec<String> = object::File::parse(elf)
        .map(|file| {
            file.sections()
                .filter_map(|section| section.name().ok().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    names
        .iter()
        .map(|name| {
            if present.contains(name) {
                format!("section {name} skipped, not written")
            } else {
                format!("section {name} is not in the image, nothing skipped for it")
            }
        })
        .collect()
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
        // Not known harmless (flash_failed, Uncertain)
        FileDownloadError::Flash(_)
        | FileDownloadError::ImageFormatSpecific { .. }
        | FileDownloadError::IncompatibleImage { .. }
        | FileDownloadError::IncompatibleImageChip { .. }
        | FileDownloadError::Other(_) => {
            error_or_loss(WorkerErrorCode::FlashFailed, failure, Uncertain)
        }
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
    let encoding = head[EI_DATA];
    if encoding != ELFDATA2LSB {
        return Err(Box::new(refuse(format!(
            "ELF data encoding {encoding} is not little-endian"
        ))));
    }
    let class = head[EI_CLASS];
    let machine = u16::from_le_bytes([head[E_MACHINE], head[E_MACHINE + 1]]);
    if !cores.iter().any(|core| header_runs(*core, class, machine)) {
        let image = format!("ELF e_machine {machine} class {class}");
        return Err(Box::new(refuse(refused_on(cores, &image))));
    }
    // Build attributes and ELF32 parse are Arm only
    if machine != EM_ARM {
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

// Whether core type runs ELF of this class and machine
fn header_runs(core: CoreType, class: u8, machine: u16) -> bool {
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
    Ok(WorkerReply::Ack { stop_reason: None })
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
