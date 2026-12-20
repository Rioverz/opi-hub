//! Windows folders under LOCALAPPDATA

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

use super::{NoUserDirectory, OsRules, set};

pub(super) const RULES: OsRules = OsRules { folders };

// One OPI\Hub root holds the run and state folders
fn folders(
    environment: &BTreeMap<String, OsString>,
) -> Result<(PathBuf, PathBuf), NoUserDirectory> {
    let root = set(environment, "LOCALAPPDATA")
        .ok_or(NoUserDirectory("LOCALAPPDATA is not set"))?
        .join("OPI")
        .join("Hub");
    Ok((root.clone(), root))
}
