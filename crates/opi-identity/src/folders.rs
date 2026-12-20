//! opi-hub run and state folders, checked once at start

use std::path::Path;

use opi_crash::private::{FolderKind, FolderRefusal, PrivateFolder};

/// Run and state folders, each checked once at start
#[derive(Debug)]
pub struct HubFolders {
    pub run: PrivateFolder,
    pub state: PrivateFolder,
}

impl HubFolders {
    /// Check the state folder, then the run folder, before any lock
    ///
    /// One folder (a data folder override) is checked once
    /// A run folder inside the state folder gets the inner folder rule
    pub fn check(run_dir: &Path, state_dir: &Path) -> Result<Self, FolderRefusal> {
        if run_dir == state_dir {
            let run = PrivateFolder::check(run_dir, FolderKind::Run)?;
            let state = run.try_clone()?;
            return Ok(Self { run, state });
        }
        let state = PrivateFolder::check(state_dir, FolderKind::State)?;
        let run = if run_dir.starts_with(state_dir) {
            PrivateFolder::inner(run_dir, Some(FolderKind::Run))?
        } else {
            PrivateFolder::check(run_dir, FolderKind::Run)?
        };
        Ok(Self { run, state })
    }
}
