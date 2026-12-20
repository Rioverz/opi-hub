use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use opi_target_catalog::{
    CatalogEntry, CatalogSource, FamilySummary, HostPlatform, OfflineCatalog, TargetError,
    inspect_family_file, user_target_directory,
};

pub fn load() -> Result<usize, TargetError> {
    let catalog = OfflineCatalog::load(None)?;
    Ok(catalog.family_count())
}

// Exhaustive, so a search result can only carry fields that OPI owns
pub fn search(catalog: &OfflineCatalog, query: &str) -> Result<Vec<String>, TargetError> {
    let mut targets = Vec::new();
    for entry in catalog.search(query)? {
        let CatalogEntry {
            target,
            family,
            source,
        } = entry;
        let _: (String, CatalogSource) = (family, source);
        targets.push(target);
    }
    Ok(targets)
}

pub fn user_directory(environment: &BTreeMap<String, String>) -> Result<PathBuf, TargetError> {
    user_target_directory(HostPlatform::Linux, environment)
}

pub fn summary(path: &Path) -> Result<FamilySummary, TargetError> {
    inspect_family_file(path)
}
