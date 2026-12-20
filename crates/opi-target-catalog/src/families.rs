//! Built-in and user chip families (check, merge, claim, inspect)

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use probe_rs::config::{ChipFamily, Registry};

use crate::error::FIX_CONFLICT;
use crate::files::read;
use crate::user_file_checks::{UserFileReport, check_target};
use crate::{CatalogSource, SkippedTargetData, TargetError};

// Catalog Layers (load works on copy, kept only when registry builds)
#[derive(Debug, Clone, Default)]
pub(crate) struct CatalogLayers {
    pub(crate) sources: BTreeMap<String, CatalogSource>,
    // Owning family per target name (keyed like sources)
    pub(crate) target_families: BTreeMap<String, String>,
    external_families: BTreeSet<String>,
    // Accepted user families with files (load order)
    external: Vec<(PathBuf, ChipFamily)>,
    // Targets only a skipped user file would add (lower-cased, with file)
    pub(crate) skipped_targets: BTreeMap<String, PathBuf>,
    // Correction fields merge drops (by file then field)
    pub(crate) ignored_fields: BTreeSet<(PathBuf, &'static str)>,
    // Failing static checks per user target and package name (lower-cased)
    pub(crate) user_file_reports: BTreeMap<String, UserFileReport>,
}

// User family file after standalone checks (parse, merge, fork check)
pub(crate) struct CheckedFamily {
    path: PathBuf,
    // Family (merged for a correction)
    family: ChipFamily,
    source: CatalogSource,
    declared_variants: Vec<(String, Vec<String>)>,
    // Declared variants plus merged variants naming a flash algorithm the
    // correction redefines (sourced and checked as the correction)
    corrected_variants: Vec<(String, Vec<String>)>,
    // Target and package names defined (lower-cased)
    claims: BTreeSet<String>,
    // Target names added to registry (lower-cased)
    pub(crate) added: Vec<String>,
    // Correction fields merge drops
    ignored: Vec<&'static str>,
}

// Lower-cased target variant names (package aliases excluded)
pub(crate) fn variant_names(registry: &Registry) -> BTreeSet<String> {
    registry
        .families()
        .iter()
        .flat_map(|family| &family.variants)
        .map(|variant| variant.name.to_ascii_lowercase())
        .collect()
}

// Check one user file alone (pass 1, fork check on scratch registry)
//   registry: committed registry (read only, for correction base)
//   return: checked family, or skip and target names file would add
pub(crate) fn check_family(
    path: &Path,
    bytes: &[u8],
    registry: &Registry,
) -> Result<CheckedFamily, (SkippedTargetData, Vec<String>)> {
    let skip = |error: TargetError| SkippedTargetData::from_error(path, &error);
    let yaml = utf8_document(path, bytes).map_err(|error| (skip(error), Vec::new()))?;
    // Pack metadata never changes source, status or trust
    let correction: ChipFamily =
        parse_chip_family(path, yaml).map_err(|error| (skip(error), Vec::new()))?;
    let base = registry
        .families()
        .iter()
        .find(|family| family.name.eq_ignore_ascii_case(&correction.name));
    // Correction adds only variants its family lacks
    let added: Vec<String> = correction
        .variants
        .iter()
        .map(|variant| variant.name.to_ascii_lowercase())
        .filter(|name| {
            base.is_none_or(|base| {
                !base
                    .variants
                    .iter()
                    .any(|variant| variant.name.eq_ignore_ascii_case(name))
            })
        })
        .collect();
    let declared_variants: Vec<(String, Vec<String>)> = correction
        .variants
        .iter()
        .map(|variant| (variant.name.clone(), variant.package_variants.clone()))
        .collect();
    let redefined: BTreeSet<String> = correction
        .flash_algorithms
        .iter()
        .map(|algorithm| algorithm.name.to_ascii_lowercase())
        .collect();
    // Correction keeps built-in detection and manufacturer
    let ignored = [
        ("chip_detection", !correction.chip_detection.is_empty()),
        ("manufacturer", correction.manufacturer.is_some()),
    ]
    .into_iter()
    .filter(|&(_, set)| set && base.is_some())
    .map(|(field, _)| field)
    .collect();
    let checked = match base {
        Some(base) => {
            merge_family(base, correction, path).map(|family| (family, CatalogSource::Correction))
        }
        None => Ok((correction, CatalogSource::User)),
    };
    let (family, source) = checked.map_err(|error| (skip(error), added.clone()))?;
    if let Err(error) = registry_check(&family, path) {
        return Err((skip(error), added));
    }
    let mut corrected_variants = declared_variants.clone();
    for variant in &family.variants {
        let swapped = variant
            .flash_algorithms
            .iter()
            .any(|name| redefined.contains(&name.to_ascii_lowercase()));
        let declared = corrected_variants
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(&variant.name));
        if swapped && !declared {
            corrected_variants.push((variant.name.clone(), variant.package_variants.clone()));
        }
    }
    let claims = family
        .variants
        .iter()
        .flat_map(|variant| std::iter::once(&variant.name).chain(&variant.package_variants))
        .map(|name| name.to_ascii_lowercase())
        .collect();
    Ok(CheckedFamily {
        path: path.to_path_buf(),
        family,
        source,
        declared_variants,
        corrected_variants,
        claims,
        added,
        ignored,
    })
}

// Drop conflicting files (pass 2, result independent of file order)
pub(crate) fn drop_conflicts(
    checked: Vec<CheckedFamily>,
    layers: &CatalogLayers,
) -> (Vec<CheckedFamily>, Vec<SkippedTargetData>) {
    let mut skipped = Vec::new();
    let mut kept = Vec::new();
    for file in checked {
        let family = &file.family.name;
        let problem = if layers
            .external_families
            .contains(&family.to_ascii_lowercase())
        {
            Some(format!(
                "family {family} is already loaded from another user file"
            ))
        } else {
            file.claims.iter().find_map(|name| {
                layers
                    .target_families
                    .get(name)
                    .filter(|owner| !owner.eq_ignore_ascii_case(family))
                    .map(|owner| format!("target {name} belongs to family {owner}"))
            })
        };
        match problem {
            Some(problem) => skipped.push(SkippedTargetData::record(&file.path, problem)),
            None => kept.push(file),
        }
    }
    let mut conflicting = BTreeSet::new();
    for (members, shared) in conflict_groups(&kept) {
        let mut paths: Vec<PathBuf> = members
            .iter()
            .map(|&index| kept[index].path.clone())
            .collect();
        paths.sort();
        skipped.push(SkippedTargetData {
            paths,
            problem: format!("these files share {}", shared.join(", ")),
            fix: FIX_CONFLICT,
        });
        conflicting.extend(members);
    }
    let kept = kept
        .into_iter()
        .enumerate()
        .filter(|(index, _)| !conflicting.contains(index))
        .map(|(_, file)| file)
        .collect();
    (kept, skipped)
}

// File groups sharing family or declared name (two or more files)
//   return: member indices and shared names as first written
fn conflict_groups(files: &[CheckedFamily]) -> Vec<(Vec<usize>, Vec<String>)> {
    fn root(parents: &mut [usize], mut index: usize) -> usize {
        while parents[index] != index {
            index = parents[index];
        }
        index
    }
    // Declared names only (merged built-in targets conflict earlier)
    let keys = |file: &CheckedFamily| -> BTreeMap<String, String> {
        let family = &file.family.name;
        let targets = file
            .declared_variants
            .iter()
            .flat_map(|(name, packages)| std::iter::once(name).chain(packages));
        std::iter::once((
            format!("family {}", family.to_ascii_lowercase()),
            format!("family {family}"),
        ))
        .chain(targets.map(|name| {
            (
                format!("target {}", name.to_ascii_lowercase()),
                format!("target {name}"),
            )
        }))
        .collect()
    };
    let mut parents: Vec<usize> = (0..files.len()).collect();
    let mut first: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut shared: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for (index, file) in files.iter().enumerate() {
        for (key, written) in keys(file) {
            if let Some((other, written)) = first.get(&key) {
                let (a, b) = (root(&mut parents, index), root(&mut parents, *other));
                parents[a] = b;
                shared.insert(key, (*other, written.clone()));
            } else {
                first.insert(key, (index, written));
            }
        }
    }
    let mut groups: BTreeMap<usize, (Vec<usize>, Vec<String>)> = BTreeMap::new();
    for index in 0..files.len() {
        let group = root(&mut parents, index);
        groups.entry(group).or_default().0.push(index);
    }
    for (member, written) in shared.into_values() {
        let group = root(&mut parents, member);
        groups.entry(group).or_default().1.push(written);
    }
    groups
        .into_values()
        .filter(|(members, _)| members.len() > 1)
        .collect()
}

impl CatalogLayers {
    // Apply one kept family file
    pub(crate) fn add_family(&mut self, checked: CheckedFamily) -> Result<(), TargetError> {
        let CheckedFamily {
            path,
            family,
            source,
            corrected_variants,
            ignored,
            ..
        } = checked;
        self.ignored_fields
            .extend(ignored.into_iter().map(|field| (path.clone(), field)));
        self.external_families
            .insert(family.name.to_ascii_lowercase());
        // Claim targets (name owned by other family is ambiguous)
        claim_family_targets(&mut self.target_families, &family)?;
        if source == CatalogSource::User {
            record_family_sources(&mut self.sources, &family, source);
        } else {
            record_variant_sources(&mut self.sources, &corrected_variants, source);
        }
        let checked: Vec<(String, Vec<String>)> = if source == CatalogSource::User {
            family
                .variants
                .iter()
                .map(|variant| (variant.name.clone(), variant.package_variants.clone()))
                .collect()
        } else {
            corrected_variants
        };
        self.record_user_file_reports(&path, &family, &checked);
        self.external.push((path, family));
        Ok(())
    }

    // Static checks per variant, on registry holding only this family
    fn record_user_file_reports(
        &mut self,
        path: &Path,
        family: &ChipFamily,
        variants: &[(String, Vec<String>)],
    ) {
        let mut registry = Registry::default();
        // Family passed registry_check already
        if registry.add_target_family(family.clone()).is_err() {
            return;
        }
        for (name, packages) in variants {
            let Ok(target) = registry.get_target_by_name(name) else {
                continue;
            };
            let failures = check_target(&target, path);
            if failures.is_empty() {
                continue;
            }
            let report = UserFileReport {
                variant: name.clone(),
                path: path.to_path_buf(),
                failures,
            };
            for key in std::iter::once(name).chain(packages) {
                self.user_file_reports
                    .insert(key.to_ascii_lowercase(), report.clone());
            }
        }
    }

    pub(crate) fn registry(&self) -> Result<Registry, TargetError> {
        let mut registry = Registry::from_builtin_families();
        for (path, family) in &self.external {
            registry
                .add_target_family(family.clone())
                .map_err(|source| TargetError::FamilyRegistry {
                    path: path.clone(),
                    message: source.to_string(),
                })?;
        }
        Ok(registry)
    }

    // Plants a family with no check (rebuild failure tests)
    #[cfg(test)]
    pub(crate) fn add_unchecked(&mut self, path: PathBuf, family: ChipFamily) {
        self.external.push((path, family));
    }

    // Accepted families in apply order, for the worker
    pub(crate) fn external_bytes(&self) -> Result<Option<Vec<u8>>, TargetError> {
        if self.external.is_empty() {
            return Ok(None);
        }
        let families: Vec<&ChipFamily> = self.external.iter().map(|(_, family)| family).collect();
        bincode::serde::encode_to_vec(&families, bincode::config::standard())
            .map(Some)
            .map_err(TargetError::FamiliesEncode)
    }
}

// Correction replaces only the variants and algorithms it names
fn merge_family(
    base: &ChipFamily,
    correction: ChipFamily,
    path: &Path,
) -> Result<ChipFamily, TargetError> {
    reject_duplicate_names(
        correction.variants.iter().map(|v| v.name.as_str()),
        "variant",
        path,
    )?;
    reject_duplicate_names(
        correction.flash_algorithms.iter().map(|a| a.name.as_str()),
        "flash algorithm",
        path,
    )?;
    let mut merged = base.clone();
    for variant in correction.variants {
        if let Some(existing) = merged
            .variants
            .iter_mut()
            .find(|candidate| candidate.name.eq_ignore_ascii_case(&variant.name))
        {
            *existing = variant;
        } else {
            merged.variants.push(variant);
        }
    }
    for algorithm in correction.flash_algorithms {
        if let Some(existing) = merged
            .flash_algorithms
            .iter_mut()
            .find(|candidate| candidate.name.eq_ignore_ascii_case(&algorithm.name))
        {
            *existing = algorithm;
        } else {
            merged.flash_algorithms.push(algorithm);
        }
    }
    merged.generated_from_pack = false;
    merged.pack_file_release = None;
    Ok(merged)
}

fn parse_chip_family(path: &Path, yaml: &str) -> Result<ChipFamily, TargetError> {
    yaml_serde::from_str(yaml).map_err(|source| TargetError::FamilyYaml {
        path: path.to_path_buf(),
        source,
    })
}

// Decode UTF-8 (same failure as read_to_string)
fn utf8_document<'a>(path: &Path, bytes: &'a [u8]) -> Result<&'a str, TargetError> {
    std::str::from_utf8(bytes).map_err(|error| TargetError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
    })
}

// Family check by probe-rs (validate, then image format)
fn registry_check(family: &ChipFamily, path: &Path) -> Result<(), TargetError> {
    Registry::default()
        .add_target_family(family.clone())
        .map(|_| ())
        .map_err(|source| TargetError::FamilyRegistry {
            path: path.to_path_buf(),
            message: source.to_string(),
        })
}

/// Chip family file summary (name and target variants)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilySummary {
    pub name: String,
    pub targets: Vec<String>,
}

/// Parse and validate chip family YAML file
pub fn inspect_family_file(path: &Path) -> Result<FamilySummary, TargetError> {
    inspect_family(path, &read(path)?)
}

/// Inspect family document already in memory (path only labels it)
pub fn inspect_family(path: &Path, bytes: &[u8]) -> Result<FamilySummary, TargetError> {
    let family = parse_chip_family(path, utf8_document(path, bytes)?)?;
    registry_check(&family, path)?;
    Ok(FamilySummary {
        name: family.name,
        targets: family
            .variants
            .into_iter()
            .map(|variant| variant.name)
            .collect(),
    })
}

fn reject_duplicate_names<'a>(
    names: impl Iterator<Item = &'a str>,
    kind: &str,
    path: &Path,
) -> Result<(), TargetError> {
    let mut seen = BTreeSet::new();
    for name in names {
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(TargetError::Family {
                path: path.to_path_buf(),
                message: format!("duplicate {kind} {name}"),
            });
        }
    }
    Ok(())
}

// Claim target and package names (all checked first, none on reject)
pub(crate) fn claim_family_targets(
    target_families: &mut BTreeMap<String, String>,
    family: &ChipFamily,
) -> Result<(), TargetError> {
    let names: Vec<&String> = family
        .variants
        .iter()
        .flat_map(|variant| std::iter::once(&variant.name).chain(&variant.package_variants))
        .collect();
    for name in &names {
        if let Some(owner) = target_families.get(&name.to_ascii_lowercase())
            && !owner.eq_ignore_ascii_case(&family.name)
        {
            return Err(TargetError::TargetConflict {
                target: (*name).clone(),
                family: family.name.clone(),
                other: owner.clone(),
            });
        }
    }
    for name in names {
        target_families.insert(name.to_ascii_lowercase(), family.name.clone());
    }
    Ok(())
}

pub(crate) fn record_family_sources(
    sources: &mut BTreeMap<String, CatalogSource>,
    family: &ChipFamily,
    source: CatalogSource,
) {
    for variant in &family.variants {
        sources.insert(variant.name.to_ascii_lowercase(), source);
        for package in &variant.package_variants {
            sources.insert(package.to_ascii_lowercase(), source);
        }
    }
}

fn record_variant_sources(
    sources: &mut BTreeMap<String, CatalogSource>,
    variants: &[(String, Vec<String>)],
    source: CatalogSource,
) {
    for (name, packages) in variants {
        sources.insert(name.to_ascii_lowercase(), source);
        for package in packages {
            sources.insert(package.to_ascii_lowercase(), source);
        }
    }
}
