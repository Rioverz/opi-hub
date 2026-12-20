//! User target file checks (algorithm RAM, overlaps, sector tiling)
// Upstream commit 92325c7a4ec8a9141ba00a03438b055608628135
// Upstream file probe-rs/src/flashing/loader.rs#get_flash_algorithm_for_region
// probe-rs licence MIT OR Apache-2.0 (texts in licenses/probe-rs/)

use std::ops::Range;
use std::path::{Path, PathBuf};

use probe_rs::config::{
    MemoryRange, MemoryRegion, NvmRegion, RamRegion, RawFlashAlgorithm, Target,
};

/// One static check a user target file can fail (check order)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UserFileCheck {
    AlgorithmOutsideRam,
    RegionsOverlap,
    SectorsDoNotTile,
}

/// First failure of one check (what failed and the file)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserFileFailure {
    pub check: UserFileCheck,
    pub detail: String,
}

/// Failing checks of one user target variant (never empty, check order)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserFileReport {
    pub variant: String,
    pub path: PathBuf,
    pub failures: Vec<UserFileFailure>,
}

// Run every check (first failure of each, empty when target passes)
pub(crate) fn check_target(target: &Target, path: &Path) -> Vec<UserFileFailure> {
    let file = path.display();
    let checks = [
        (
            UserFileCheck::AlgorithmOutsideRam,
            algorithm_outside_ram(target),
        ),
        (UserFileCheck::RegionsOverlap, regions_overlap(target)),
        (UserFileCheck::SectorsDoNotTile, sectors_do_not_tile(target)),
    ];
    checks
        .into_iter()
        .filter_map(|(check, failure)| {
            failure.map(|what| UserFileFailure {
                check,
                detail: format!("target {} in {file}: {what}", target.name),
            })
        })
        .collect()
}

/// Whether an algorithm may program a whole NVM region on its first core
///
/// Repeats the range and core filter of the probe-rs algorithm pick
/// Takes the first region core as the probe-rs callers do
/// Remove when probe-rs exports that filter
pub fn algorithm_covers_region(algorithm: &RawFlashAlgorithm, region: &NvmRegion) -> bool {
    let Some(core) = region.cores.first() else {
        return false;
    };
    algorithm
        .flash_properties
        .address_range
        .contains_range(&region.range)
        && (algorithm.cores.is_empty() || algorithm.cores.contains(core))
}

// Algorithm serving an NVM region with no RAM probe-rs would run it from
// (probe-rs flashing/flash_algorithm.rs and loader.rs rules)
fn algorithm_outside_ram(target: &Target) -> Option<String> {
    for region in target
        .memory_map
        .iter()
        .filter_map(MemoryRegion::as_nvm_region)
    {
        let Some(core) = region.cores.first() else {
            continue;
        };
        let serving = target.flash_algorithms.iter().filter(|algorithm| {
            !algorithm.instructions.is_empty() && algorithm_covers_region(algorithm, region)
        });
        for algorithm in serving {
            let rams = core_ram(target, core);
            let code_fits = rams.iter().any(|ram| {
                ram.is_executable()
                    && algorithm
                        .load_address
                        .is_none_or(|address| ram.range.contains(&address))
            });
            if !code_fits {
                return Some(format!(
                    "flash algorithm {} has no executable RAM for core {core}{}",
                    algorithm.name,
                    algorithm
                        .load_address
                        .map(|address| format!(" holding its load address {address:#x}"))
                        .unwrap_or_default()
                ));
            }
            if let Some(address) = algorithm.data_load_address
                && !rams.iter().any(|ram| ram.range.contains(&address))
            {
                return Some(format!(
                    "flash algorithm {} data load address {address:#x} is in no RAM of core {core}",
                    algorithm.name
                ));
            }
        }
    }
    None
}

// RAM a core reaches
// Unmerged: probe-rs merging same-access regions changes no answer
fn core_ram<'a>(target: &'a Target, core: &str) -> Vec<&'a RamRegion> {
    target
        .memory_map
        .iter()
        .filter_map(MemoryRegion::as_ram_region)
        .filter(|ram| ram.accessible_by(core))
        .collect()
}

// Overlap of different-kind regions or same-core default algorithms
// Built-ins overlap same-kind views and banks, and algorithms on RAM
fn regions_overlap(target: &Target) -> Option<String> {
    let regions: Vec<&MemoryRegion> = target
        .memory_map
        .iter()
        .filter(|region| match region {
            MemoryRegion::Ram(ram) => !ram.is_alias,
            MemoryRegion::Nvm(nvm) => !nvm.is_alias,
            MemoryRegion::Generic(_) => true,
        })
        .collect();
    for (index, first) in regions.iter().enumerate() {
        for second in &regions[index + 1..] {
            if std::mem::discriminant(*first) != std::mem::discriminant(*second)
                && first
                    .address_range()
                    .intersects_range(&second.address_range())
            {
                return Some(format!(
                    "memory regions {} and {} overlap",
                    region_name(first),
                    region_name(second)
                ));
            }
        }
    }
    let defaults: Vec<&RawFlashAlgorithm> = target
        .flash_algorithms
        .iter()
        .filter(|algorithm| algorithm.default)
        .collect();
    for (index, first) in defaults.iter().enumerate() {
        for second in &defaults[index + 1..] {
            let shared_core = first.cores.is_empty()
                || second.cores.is_empty()
                || first.cores.iter().any(|core| second.cores.contains(core));
            if shared_core
                && first
                    .flash_properties
                    .address_range
                    .intersects_range(&second.flash_properties.address_range)
            {
                return Some(format!(
                    "default flash algorithms {} and {} overlap",
                    first.name, second.name
                ));
            }
        }
    }
    None
}

// Sector list that does not tile the algorithm range
fn sectors_do_not_tile(target: &Target) -> Option<String> {
    target.flash_algorithms.iter().find_map(|algorithm| {
        sector_fault(algorithm)
            .map(|fault| format!("flash algorithm {} sectors: {fault}", algorithm.name))
    })
}

fn sector_fault(algorithm: &RawFlashAlgorithm) -> Option<String> {
    let properties = &algorithm.flash_properties;
    let sectors = &properties.sectors;
    let range = &properties.address_range;
    let Some(length) = range.end.checked_sub(range.start) else {
        return Some(format!(
            "the range {} ends before it starts",
            hex_range(range)
        ));
    };
    let Some(first) = sectors.first() else {
        return Some("the sector list is empty".into());
    };
    if first.address != 0 {
        return Some(format!(
            "the first sector starts at {:#x}, not 0",
            first.address
        ));
    }
    if properties.page_size == 0 {
        return Some("the page size is 0".into());
    }
    for (index, sector) in sectors.iter().enumerate() {
        if sector.size == 0 {
            return Some(format!(
                "the sector group at {:#x} has size 0",
                sector.address
            ));
        }
        // The last group only has to start inside the range
        // (built-in OTP areas end on a partial sector)
        let Some(next) = sectors.get(index + 1) else {
            if sector.address >= length {
                return Some(format!(
                    "the last sector group starts at {:#x}, past the range",
                    sector.address
                ));
            }
            break;
        };
        if next.address <= sector.address {
            return Some(format!(
                "sector group addresses are not ascending at {:#x}",
                next.address
            ));
        }
        if (next.address - sector.address) % sector.size != 0 {
            return Some(format!(
                "the sector group at {:#x} (size {:#x}) does not end on a sector boundary",
                sector.address, sector.size
            ));
        }
    }
    None
}

fn region_name(region: &MemoryRegion) -> String {
    let name = match region {
        MemoryRegion::Ram(ram) => &ram.name,
        MemoryRegion::Nvm(nvm) => &nvm.name,
        MemoryRegion::Generic(generic) => &generic.name,
    };
    name.clone()
        .unwrap_or_else(|| hex_range(&region.address_range()))
}

fn hex_range(range: &Range<u64>) -> String {
    format!("{:#x}..{:#x}", range.start, range.end)
}
