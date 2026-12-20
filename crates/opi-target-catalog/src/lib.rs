//! Offline target catalog (public items are OPI types only)

mod catalog;
mod entry;
mod error;
mod families;
mod files;
mod pin;
mod user_file_checks;

pub use catalog::OfflineCatalog;
pub use entry::{CatalogEntry, CatalogSource, HostPlatform, Transport, user_target_directory};
pub use error::{SkippedTargetData, TargetError};
pub use families::{FamilySummary, inspect_family, inspect_family_file};
pub use pin::{ProbeRsPin, probe_rs_pin};
pub use user_file_checks::{
    UserFileCheck, UserFileFailure, UserFileReport, algorithm_covers_region,
};

#[cfg(test)]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::fs;
#[cfg(test)]
use std::path::{Path, PathBuf};

#[cfg(test)]
use pin::{
    WORKSPACE_MANIFEST, opi_fork_revision, pinned_revision, pinned_upstream, pinned_version,
    probe_rs_version, upstream_revision,
};

#[cfg(test)]
mod tests;
