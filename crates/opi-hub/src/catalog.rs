use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Debug;
use std::path::{Path, PathBuf};

use opi_protocol::{TargetCatalogEntry, TargetProvenance};
use opi_target_catalog::{
    CatalogEntry, CatalogSource, HostPlatform, OfflineCatalog, TargetError, UserFileCheck,
    UserFileReport, user_target_directory,
};
use thiserror::Error;

pub const USER_TARGET_DIR_ENV: &str = "OPI_HUB_USER_TARGET_DIR";

/// Catalog operations for RPC dispatch
///
/// Shared by all connections (never touches probes, workers or sessions)
pub trait TargetCatalogService: Debug + Send + Sync {
    /// All catalog targets (frozen target.list order)
    fn list_targets(&self) -> Result<Vec<TargetCatalogEntry>, TargetError>;

    /// Targets matching query (ranked as offline catalog search)
    ///
    /// Blank query returns all targets in list order
    fn search_targets(&self, query: &str) -> Result<Vec<TargetCatalogEntry>, TargetError>;

    /// Failing static checks of user target files, by lower-cased target name
    ///
    /// Default none (catalog without user files)
    fn user_file_reports(&self) -> BTreeMap<String, UserFileReport> {
        BTreeMap::new()
    }

    /// `target.list` entry a name selects, and the stored name it matched
    ///
    /// Shared by a named attach and the name probe-rs detected
    /// Default matches a listed name in any ASCII case, stored as listed
    fn find_target(&self, name: &str) -> Result<Option<(TargetCatalogEntry, String)>, TargetError> {
        Ok(self
            .list_targets()?
            .into_iter()
            .find(|entry| entry.target.eq_ignore_ascii_case(name))
            .map(|entry| {
                let stored = entry.target.clone();
                (entry, stored)
            }))
    }
}

/// Wire name of a catalog static check (no catch-all: new check fails build)
pub(crate) fn wire_check(check: UserFileCheck) -> opi_protocol::UserFileCheck {
    match check {
        UserFileCheck::AlgorithmOutsideRam => opi_protocol::UserFileCheck::AlgorithmOutsideRam,
        UserFileCheck::RegionsOverlap => opi_protocol::UserFileCheck::RegionsOverlap,
        UserFileCheck::SectorsDoNotTile => opi_protocol::UserFileCheck::SectorsDoNotTile,
    }
}

/// Production catalog (pinned built-in families plus user target dir)
///
/// Loaded once at startup, never changed
#[derive(Debug)]
pub struct HubTargetCatalog {
    catalog: OfflineCatalog,
}

impl HubTargetCatalog {
    /// Load and check catalog for target.list and target.resolve
    ///
    /// Fails before readiness only on internal catalog error
    /// Bad user files skipped with a startup warning
    pub fn load(config: &CatalogConfig) -> Result<Self, CatalogStartupError> {
        let failed = |source| CatalogStartupError::Load {
            user_target_dir: config.user_target_dir.clone(),
            source: Box::new(source),
        };
        let catalog = OfflineCatalog::load(Some(&config.user_target_dir)).map_err(failed)?;
        catalog.entries().map_err(failed)?;
        Ok(Self { catalog })
    }

    /// Startup warnings (printed by main)
    ///
    /// One line per skipped user file and per ignored correction field
    pub fn warnings(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .catalog
            .skipped()
            .iter()
            .map(ToString::to_string)
            .collect();
        lines.extend(self.catalog.notes());
        lines
    }

    /// Families for the worker ([`OfflineCatalog::target_families_bytes`])
    pub fn target_families_bytes(&self) -> Result<Option<Vec<u8>>, TargetError> {
        self.catalog.target_families_bytes()
    }
}

impl TargetCatalogService for HubTargetCatalog {
    fn list_targets(&self) -> Result<Vec<TargetCatalogEntry>, TargetError> {
        Ok(self
            .catalog
            .entries()?
            .into_iter()
            .map(catalog_entry)
            .collect())
    }

    fn search_targets(&self, query: &str) -> Result<Vec<TargetCatalogEntry>, TargetError> {
        Ok(self
            .catalog
            .search(query)?
            .into_iter()
            .map(catalog_entry)
            .collect())
    }

    fn user_file_reports(&self) -> BTreeMap<String, UserFileReport> {
        self.catalog.user_file_reports().clone()
    }

    fn find_target(&self, name: &str) -> Result<Option<(TargetCatalogEntry, String)>, TargetError> {
        Ok(self
            .catalog
            .find_target(name)?
            .map(|(entry, stored)| (catalog_entry(entry), stored)))
    }
}

/// Fixed in-memory catalog (tests and tools that load none)
#[derive(Debug, Clone, Default)]
pub struct StaticTargetCatalog {
    entries: Vec<TargetCatalogEntry>,
}

impl StaticTargetCatalog {
    pub fn new(entries: Vec<TargetCatalogEntry>) -> Self {
        Self { entries }
    }
}

impl TargetCatalogService for StaticTargetCatalog {
    fn list_targets(&self) -> Result<Vec<TargetCatalogEntry>, TargetError> {
        Ok(self.entries.clone())
    }

    // Target or family contains query (no aliases, no ranking, fixed order)
    fn search_targets(&self, query: &str) -> Result<Vec<TargetCatalogEntry>, TargetError> {
        let query = query.trim_ascii().to_ascii_lowercase();
        Ok(self
            .entries
            .iter()
            .filter(|entry| {
                entry.target.to_ascii_lowercase().contains(&query)
                    || entry.family.to_ascii_lowercase().contains(&query)
            })
            .cloned()
            .collect())
    }
}

fn catalog_entry(entry: CatalogEntry) -> TargetCatalogEntry {
    TargetCatalogEntry {
        target: entry.target,
        family: entry.family,
        provenance: match entry.source {
            CatalogSource::BuiltIn => TargetProvenance::Builtin,
            CatalogSource::User => TargetProvenance::User,
            CatalogSource::Correction => TargetProvenance::OpiCorrection,
        },
    }
}

#[derive(Debug, Error)]
pub enum CatalogStartupError {
    #[error("{setting} must be an absolute path, got {path:?}")]
    NotAbsolute {
        setting: &'static str,
        path: PathBuf,
    },
    #[error(
        "cannot find the user target directory ({0}); pass --user-target-dir <path> or set {USER_TARGET_DIR_ENV}"
    )]
    UserDirectory(String),
    #[error(
        "target catalog did not load (user targets {}): {source}",
        .user_target_dir.display()
    )]
    Load {
        user_target_dir: PathBuf,
        #[source]
        source: Box<TargetError>,
    },
}

/// Catalog settings at one precedence level (e.g. command line)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogSettings {
    pub user_target_dir: Option<PathBuf>,
}

/// Offline target catalog location
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogConfig {
    pub user_target_dir: PathBuf,
}

impl CatalogConfig {
    /// Resolve settings (command line, then environment, then default)
    ///
    /// User dir default: platform directory
    /// Missing user dir loads no user targets (never created here)
    pub fn resolve(
        cli: CatalogSettings,
        environment: &BTreeMap<String, OsString>,
        platform: HostPlatform,
    ) -> Result<Self, CatalogStartupError> {
        let from_env = |name: &str| environment.get(name).map(PathBuf::from);
        let user_target_dir = match cli
            .user_target_dir
            .or_else(|| from_env(USER_TARGET_DIR_ENV))
        {
            Some(directory) => directory,
            None => default_user_target_directory(environment, platform)?,
        };
        absolute("user target directory", &user_target_dir)?;
        Ok(Self { user_target_dir })
    }
}

fn absolute(setting: &'static str, path: &Path) -> Result<(), CatalogStartupError> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err(CatalogStartupError::NotAbsolute {
            setting,
            path: path.to_path_buf(),
        })
    }
}

fn default_user_target_directory(
    environment: &BTreeMap<String, OsString>,
    platform: HostPlatform,
) -> Result<PathBuf, CatalogStartupError> {
    let names: &[&str] = match platform {
        HostPlatform::Windows => &["LOCALAPPDATA"],
        HostPlatform::Linux => &["XDG_DATA_HOME", "HOME"],
    };
    let mut used = BTreeMap::new();
    for name in names {
        if let Some(value) = environment.get(*name) {
            let text = value.to_str().ok_or_else(|| {
                CatalogStartupError::UserDirectory(format!("{name} is not valid Unicode"))
            })?;
            used.insert((*name).to_owned(), text.to_owned());
        }
    }
    user_target_directory(platform, &used)
        .map_err(|error| CatalogStartupError::UserDirectory(error.to_string()))
}

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod tests;
