//! Offline catalog queries (load, entries, search)

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use probe_rs::config::{Chip, ChipFamily, Registry};

use crate::error::FIX_FOLDER;
use crate::families::{
    CatalogLayers, check_family, claim_family_targets, drop_conflicts, record_family_sources,
    variant_names,
};
use crate::files::{read, yaml_files};
use crate::{CatalogEntry, CatalogSource, SkippedTargetData, TargetError, UserFileReport};

// Search Match Rank (declaration order, best first)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MatchRank {
    ExactTarget,
    ExactAlias,
    TargetPrefix,
    AliasPrefix,
    TargetSubstring,
    AliasSubstring,
    Family,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NameMatch {
    Exact,
    Prefix,
    Substring,
}

impl MatchRank {
    fn target(found: NameMatch) -> Self {
        match found {
            NameMatch::Exact => Self::ExactTarget,
            NameMatch::Prefix => Self::TargetPrefix,
            NameMatch::Substring => Self::TargetSubstring,
        }
    }

    fn alias(found: NameMatch) -> Self {
        match found {
            NameMatch::Exact => Self::ExactAlias,
            NameMatch::Prefix => Self::AliasPrefix,
            NameMatch::Substring => Self::AliasSubstring,
        }
    }
}

// Match name against query (query already lower-cased)
fn name_match(name: &str, query: &str) -> Option<NameMatch> {
    let name = name.to_ascii_lowercase();
    if name == query {
        Some(NameMatch::Exact)
    } else if name.starts_with(query) {
        Some(NameMatch::Prefix)
    } else if name.contains(query) {
        Some(NameMatch::Substring)
    } else {
        None
    }
}

pub struct OfflineCatalog {
    // Registry (rebuilt from layers, never edited in place)
    pub(crate) registry: Registry,
    pub(crate) layers: CatalogLayers,
    skipped: Vec<SkippedTargetData>,
}

impl fmt::Debug for OfflineCatalog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OfflineCatalog")
            .field("family_count", &self.registry.families().len())
            .field("layers", &self.layers)
            .field("skipped", &self.skipped)
            .finish()
    }
}

impl OfflineCatalog {
    pub fn load(user_directory: Option<&Path>) -> Result<Self, TargetError> {
        let registry = Registry::from_builtin_families();
        if registry.families().is_empty() {
            return Err(TargetError::NoBuiltinTargets);
        }
        let mut layers = CatalogLayers::default();
        for family in registry.families() {
            claim_family_targets(&mut layers.target_families, family)?;
            record_family_sources(&mut layers.sources, family, CatalogSource::BuiltIn);
        }
        let mut catalog = Self {
            registry,
            layers,
            skipped: Vec::new(),
        };
        if let Some(directory) = user_directory {
            catalog.load_user_directory(directory)?;
        }
        Ok(catalog)
    }

    /// Skipped target data (load order)
    pub fn skipped(&self) -> &[SkippedTargetData] {
        &self.skipped
    }

    /// Ignored correction fields (one line per file and field)
    pub fn notes(&self) -> Vec<String> {
        self.layers
            .ignored_fields
            .iter()
            .map(|(path, field)| {
                format!(
                    "note {}: {field} is ignored in a correction; the built-in family's is kept",
                    path.display()
                )
            })
            .collect()
    }

    /// Accepted user and corrected families, encoded for the worker
    ///
    /// None when no user family was accepted
    pub fn target_families_bytes(&self) -> Result<Option<Vec<u8>>, TargetError> {
        self.layers.external_bytes()
    }
    pub fn family_count(&self) -> usize {
        self.registry.families().len()
    }

    /// Load YAML family files in folder (path order)
    ///
    /// Bad entries skipped (see [`Self::skipped`])
    ///   return: number of files loaded
    pub fn load_user_directory(&mut self, directory: &Path) -> Result<usize, TargetError> {
        if !directory.exists() {
            return Ok(0);
        }
        let paths = match yaml_files(directory) {
            Ok((paths, unread)) => {
                self.skipped.extend(unread);
                paths
            }
            Err(error) => {
                self.skipped.push(SkippedTargetData {
                    fix: FIX_FOLDER,
                    ..SkippedTargetData::from_error(directory, &error)
                });
                return Ok(0);
            }
        };
        let mut documents = Vec::new();
        for path in paths {
            match read(&path) {
                Ok(bytes) => documents.push((path, bytes)),
                Err(error) => self
                    .skipped
                    .push(SkippedTargetData::from_error(&path, &error)),
            }
        }
        self.load_user_documents(&documents)
    }

    /// Load family documents already in memory
    ///
    /// Each file applied or skipped whole (conflicting files all skipped)
    ///   documents: path labels and file bytes
    ///   return: number of files loaded
    pub fn load_user_documents(
        &mut self,
        documents: &[(PathBuf, Vec<u8>)],
    ) -> Result<usize, TargetError> {
        let mut checked = Vec::new();
        let mut skipped = Vec::new();
        let mut would_add = BTreeMap::new();
        for (path, bytes) in documents {
            match check_family(path, bytes, &self.registry) {
                Ok(family) => {
                    would_add.insert(path.clone(), family.added.clone());
                    checked.push(family);
                }
                Err((skip, added)) => {
                    would_add.insert(path.clone(), added);
                    skipped.push(skip);
                }
            }
        }
        let (accepted, conflicts) = drop_conflicts(checked, &self.layers);
        skipped.extend(conflicts);
        let loaded = accepted.len();
        let mut layers = self.layers.clone();
        for family in accepted {
            layers.add_family(family)?;
        }
        // Rebuild registry (failure is internal bug, still refuses load)
        let registry = layers.registry().map_err(|error| match error {
            TargetError::FamilyRegistry { path, message } => {
                TargetError::FamilyRegistryInternal { path, message }
            }
            other => other,
        })?;
        let held = variant_names(&registry);
        for skip in skipped {
            for path in &skip.paths {
                for name in would_add.get(path).into_iter().flatten() {
                    layers
                        .skipped_targets
                        .entry(name.clone())
                        .or_insert_with(|| path.clone());
                }
            }
            self.skipped.push(skip);
        }
        layers
            .skipped_targets
            .retain(|name, _| !held.contains(name));
        self.registry = registry;
        self.layers = layers;
        Ok(loaded)
    }

    /// Failing user file checks by lower-cased target or package name
    pub fn user_file_reports(&self) -> &BTreeMap<String, UserFileReport> {
        &self.layers.user_file_reports
    }

    pub fn source_for(&self, target: &str) -> Option<CatalogSource> {
        self.layers
            .sources
            .get(&target.to_ascii_lowercase())
            .copied()
    }

    pub fn targets_in_family(&self, family_name: &str) -> Result<Vec<String>, TargetError> {
        self.registry
            .get_targets_by_family_name(family_name)
            .map_err(|failure| TargetError::TargetUnavailable(failure.to_string()))
    }

    /// All target variants (sorted by name, case-insensitive)
    ///
    /// Package variant names are aliases (not listed)
    pub fn entries(&self) -> Result<Vec<CatalogEntry>, TargetError> {
        let mut entries = Vec::new();
        for family in self.registry.families() {
            for variant in &family.variants {
                entries.push(self.entry_for(family, variant)?);
            }
        }
        entries.sort_by_cached_key(|entry| {
            (
                entry.target.to_ascii_lowercase(),
                entry.target.clone(),
                entry.family.to_ascii_lowercase(),
                entry.family.clone(),
            )
        });
        Ok(entries)
    }

    // Entry of one variant, its source from the layers
    fn entry_for(&self, family: &ChipFamily, variant: &Chip) -> Result<CatalogEntry, TargetError> {
        let source = self
            .source_for(&variant.name)
            .ok_or_else(|| TargetError::TargetUnavailable(variant.name.clone()))?;
        Ok(CatalogEntry {
            target: variant.name.clone(),
            family: family.name.clone(),
            source,
        })
    }

    /// Entry a target name selects, and the stored name that matched
    ///
    /// A variant name in any ASCII case first (byte-smallest on a tie)
    /// Else probe-rs name lookup, its pick mapped to one variant
    pub fn find_target(&self, name: &str) -> Result<Option<(CatalogEntry, String)>, TargetError> {
        let mut listed: Option<(&ChipFamily, &Chip)> = None;
        for family in self.registry.families() {
            for variant in &family.variants {
                let smaller = match listed {
                    Some((_, best)) => variant.name < best.name,
                    None => true,
                };
                if smaller && variant.name.eq_ignore_ascii_case(name) {
                    listed = Some((family, variant));
                }
            }
        }
        if let Some((family, variant)) = listed {
            let stored = variant.name.clone();
            return Ok(Some((self.entry_for(family, variant)?, stored)));
        }
        // Not found or not unique is no entry
        let Ok(target) = self.registry.get_target_by_name(name) else {
            return Ok(None);
        };
        let stored = target.name;
        let mut holders = Vec::new();
        for family in self.registry.families() {
            for variant in &family.variants {
                if variant.name == stored {
                    return Ok(Some((self.entry_for(family, variant)?, stored)));
                }
                if variant.package_variants.contains(&stored) {
                    holders.push((family, variant));
                }
            }
        }
        // Package name held by more than one variant selects none
        match holders.as_slice() {
            [(family, variant)] => Ok(Some((self.entry_for(family, variant)?, stored))),
            _ => Ok(None),
        }
    }

    /// Search targets, aliases and families (ASCII case-insensitive)
    ///
    /// Best match first (exact, prefix, substring, then family)
    /// Target name before alias at same rank (each target listed once)
    /// [`Self::find_target`] pick ranks as exact alias at least
    /// Ties keep [`Self::entries`] order (blank query returns all)
    pub fn search(&self, query: &str) -> Result<Vec<CatalogEntry>, TargetError> {
        let name = query.trim_ascii();
        let query = name.to_ascii_lowercase();
        let mut entries = self.entries()?;
        if query.is_empty() {
            return Ok(entries);
        }
        // Lookup error adds nothing
        let selected = self.find_target(name).ok().flatten();
        let mut ranks = BTreeMap::new();
        for family in self.registry.families() {
            let family_match = family.name.to_ascii_lowercase().contains(&query);
            for variant in &family.variants {
                let target = name_match(&variant.name, &query).map(MatchRank::target);
                let alias = variant
                    .package_variants
                    .iter()
                    .filter_map(|alias| name_match(alias, &query))
                    .min()
                    .map(MatchRank::alias);
                let rank = target
                    .into_iter()
                    .chain(alias)
                    .chain(family_match.then_some(MatchRank::Family))
                    .min();
                if let Some(rank) = rank {
                    ranks.insert((family.name.as_str(), variant.name.as_str()), rank);
                }
            }
        }
        if let Some((entry, _)) = &selected {
            let rank = ranks
                .entry((entry.family.as_str(), entry.target.as_str()))
                .or_insert(MatchRank::ExactAlias);
            *rank = MatchRank::ExactAlias.min(*rank);
        }
        entries.retain(|entry| ranks.contains_key(&(entry.family.as_str(), entry.target.as_str())));
        // Stable sort (equal ranks keep entries order)
        entries.sort_by_key(|entry| ranks[&(entry.family.as_str(), entry.target.as_str())]);
        Ok(entries)
    }
}
