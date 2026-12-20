//! Catalog errors, fix hints and skipped target data

use std::fmt;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum TargetError {
    #[error("target record {} is invalid: {message}", .path.display())]
    Record { path: PathBuf, message: String },
    #[error("pinned probe-rs was built without built-in targets; reinstall OPI")]
    NoBuiltinTargets,
    #[error("user target directory cannot be resolved: {0}")]
    UserDirectory(String),
    #[error("target family {path} is invalid: {message}")]
    Family { path: PathBuf, message: String },
    #[error("target family {path} is invalid: {message}")]
    FamilyRegistry { path: PathBuf, message: String },
    // Registry rebuild refused a family that passed its own check (a bug)
    #[error("target family {path} is invalid: internal: {message}")]
    FamilyRegistryInternal { path: PathBuf, message: String },
    #[error("target families cannot be encoded: {0}")]
    FamiliesEncode(#[source] bincode::error::EncodeError),
    #[error("target family {0} conflicts with another user-supplied definition")]
    FamilyConflict(String),
    #[error("target {target} is defined by both family {family} and family {other}")]
    TargetConflict {
        target: String,
        family: String,
        other: String,
    },
    #[error("resolved probe-rs target is unavailable: {0}")]
    TargetUnavailable(String),
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot parse {path}: {source}")]
    FamilyYaml {
        path: PathBuf,
        #[source]
        source: yaml_serde::Error,
    },
    #[error("cannot parse {path}: {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
}

const FIX_RECORD: &str = "correct the field or remove the file";
pub(crate) const FIX_CONFLICT: &str = "keep one of these files or make them agree";
pub(crate) const FIX_FOLDER: &str = "make the folder readable or pass another --user-target-dir";
pub(crate) const FIX_UNREAD: &str = "rename or move it if it should be read";

/// Skipped target data and its fix
///
/// Loading never fails on one (opi-hub prints each at startup)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedTargetData {
    /// Files or folder at fault (sorted, several only on conflict)
    pub paths: Vec<PathBuf>,
    /// Problem (names the field)
    pub problem: String,
    /// Fix hint
    pub fix: &'static str,
}

impl SkippedTargetData {
    pub(crate) fn record(path: &Path, problem: String) -> Self {
        Self {
            paths: vec![path.to_path_buf()],
            problem,
            fix: FIX_RECORD,
        }
    }

    // Skip from load error (problem text without repeated path)
    pub(crate) fn from_error(path: &Path, error: &TargetError) -> Self {
        let problem = match error {
            TargetError::Record { message, .. } | TargetError::Family { message, .. } => {
                message.clone()
            }
            TargetError::FamilyRegistry { message, .. } => message.clone(),
            TargetError::FamilyRegistryInternal { message, .. } => format!("internal: {message}"),
            TargetError::Io { source, .. } => format!("cannot be read: {source}"),
            TargetError::FamilyYaml { source, .. } => format!("is not valid YAML: {source}"),
            other @ (TargetError::NoBuiltinTargets
            | TargetError::UserDirectory(_)
            | TargetError::FamiliesEncode(_)
            | TargetError::FamilyConflict(_)
            | TargetError::TargetConflict { .. }
            | TargetError::TargetUnavailable(_)
            | TargetError::Json { .. }) => other.to_string(),
        };
        Self::record(path, problem)
    }
}

impl fmt::Display for SkippedTargetData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let paths: Vec<String> = self
            .paths
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        write!(
            formatter,
            "skipped {}: {}; {}",
            paths.join(", "),
            self.problem,
            self.fix
        )
    }
}
