//! Linux folders under `XDG_STATE_HOME` or `HOME`

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

use super::{NoUserDirectory, OsRules, set};

pub(super) const RULES: OsRules = OsRules { folders };

// XDG state folder (or ~/.local/state) and XDG runtime folder
pub(super) fn folders(
    environment: &BTreeMap<String, OsString>,
) -> Result<(PathBuf, PathBuf), NoUserDirectory> {
    let state = set(environment, "XDG_STATE_HOME")
        .or_else(|| set(environment, "HOME").map(|home| home.join(".local/state")))
        .ok_or(NoUserDirectory("neither XDG_STATE_HOME nor HOME is set"))?
        .join("opi-hub");
    let run_dir = set(environment, "XDG_RUNTIME_DIR")
        .map_or_else(|| state.join("run"), |runtime| runtime.join("opi-hub"));
    Ok((run_dir, state))
}
