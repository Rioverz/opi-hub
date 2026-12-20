//! YAML file listing and reading

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::FIX_UNREAD;
use crate::{SkippedTargetData, TargetError};

// List YAML files in folder (top level, path order)
//   return: files and one skip per other entry
pub(crate) fn yaml_files(
    directory: &Path,
) -> Result<(Vec<PathBuf>, Vec<SkippedTargetData>), TargetError> {
    let entries = fs::read_dir(directory).map_err(|source| TargetError::Io {
        path: directory.to_path_buf(),
        source,
    })?;
    let mut paths = Vec::new();
    let mut unread = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| TargetError::Io {
            path: directory.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) == Some("yaml") && !path.is_dir() {
            paths.push(path);
        } else {
            unread.push(path);
        }
    }
    paths.sort();
    unread.sort();
    let skipped = unread
        .into_iter()
        .map(|path| SkippedTargetData {
            paths: vec![path],
            problem: "not read: only *.yaml at the top level".into(),
            fix: FIX_UNREAD,
        })
        .collect();
    Ok((paths, skipped))
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>, TargetError> {
    fs::read(path).map_err(|source| TargetError::Io {
        path: path.to_path_buf(),
        source,
    })
}
