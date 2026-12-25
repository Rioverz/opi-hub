//! Named-file rule: a credential file named by path, not a folder
//!
//! A third account may own the file and the folders above it

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use super::{
    CheckMode, EntryOpen, EntryReason, Facts, FolderRefusal, OWNER_RULES, PrivateFolder, WalkEnd,
    file_verdict, kind_reason, not_checked, os, owner_name, trusted, volume_verdict,
};

/// What the named-file rule found at a credential path
#[derive(Debug)]
pub enum NamedFile {
    /// This account owns it, opened read-only and rechecked
    Own(File),
    /// Another account owns it, never opened (that account name)
    OtherOwner(String),
}

/// Folders and links of a third account a named-file walk passed
#[derive(Debug, Default)]
pub(super) struct Passed(Vec<(PathBuf, u32)>);

impl Passed {
    /// Note `owner` at `path` unless the rules trust it
    pub(super) fn record(&mut self, owner: u32, user: u32, path: &Path) {
        if !trusted(owner, user, &[]) {
            self.0.push((path.to_path_buf(), owner));
        }
    }
}

/// Whether a named check opens a file another account owns
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtherFile {
    /// Never opened, its owner given
    Closed,
    /// Opened read-only and rechecked as an own file is
    Open,
}

/// The file a named check found, by owner
#[derive(Debug)]
pub enum NamedEntry {
    /// This account owns it, opened read-only and rechecked
    Own(File),
    /// Another account owns it (that account name), opened when asked
    Other { owner: String, file: Option<File> },
}

/// A named check with the path spelled and the path walked
#[derive(Debug)]
pub struct NamedPath {
    /// The path as given, a .. step kept
    pub walked: PathBuf,
    /// Path the handles walked, links followed and .. steps applied
    pub resolved: PathBuf,
    pub entry: NamedEntry,
}

/// Check a credential file named by path, open only your own
///
/// Folders on the path may be open to read, a third owner passes
/// only where it owns the file too
pub fn check_named_file(path: &Path) -> Result<NamedFile, FolderRefusal> {
    Ok(match check_named_path(path, OtherFile::Closed)?.entry {
        NamedEntry::Own(file) => NamedFile::Own(file),
        NamedEntry::Other { owner, .. } => NamedFile::OtherOwner(owner),
    })
}

/// Named-file rule with both paths, opens a file of another owner on ask
///
/// The privacy rule binds a file of another account too
pub fn check_named_path(path: &Path, other: OtherFile) -> Result<NamedPath, FolderRefusal> {
    let user = os::user().ok_or_else(not_checked)?;
    let mut passed = Passed::default();
    let walk = PrivateFolder::walk_to(path, user, None, CheckMode::ReadOnly, Some(&mut passed))?;
    let (folder, shown, resolved, name) = match walk {
        WalkEnd::Name {
            folder,
            walked,
            resolved,
            name,
        } => (folder, walked, resolved, name),
        WalkEnd::Folder(_, walked) => return Err(refused(walked, EntryReason::Other)),
    };
    if let Some(reason) = volume_verdict(os::keeps_access_lists(&folder)?) {
        let held = shown
            .parent()
            .map_or_else(|| shown.clone(), Path::to_path_buf);
        return Err(refused(held, reason));
    }
    let Some(stat) = os::stat_at(&folder, &name)? else {
        return Err(io::Error::from(io::ErrorKind::NotFound).into());
    };
    if let Some(reason) = file_verdict(&stat) {
        return Err(refused(shown, reason));
    }
    passed_verdict(&passed.0, stat.owner, user)?;
    let own = OWNER_RULES.owner_ok(stat.owner, user);
    if !own && other == OtherFile::Closed {
        return Ok(NamedPath {
            walked: shown,
            resolved,
            entry: NamedEntry::Other {
                owner: owner_name(stat.owner),
                file: None,
            },
        });
    }
    let file = os::open_entry(&folder, &name, EntryOpen::Read)?;
    let opened = os::facts(&file)?.ok_or_else(not_checked)?;
    if let Some(reason) = reopened_verdict(&stat, &opened) {
        return Err(refused(shown, reason));
    }
    let entry = if own {
        NamedEntry::Own(file)
    } else {
        NamedEntry::Other {
            owner: owner_name(stat.owner),
            file: Some(file),
        }
    };
    Ok(NamedPath {
        walked: shown,
        resolved,
        entry,
    })
}

/// Each recorded owner must own the file too, else its path is refused
pub(crate) fn passed_verdict(
    passed: &[(PathBuf, u32)],
    file_owner: u32,
    user: u32,
) -> Result<(), FolderRefusal> {
    match passed
        .iter()
        .find(|(_, owner)| !trusted(*owner, user, &[file_owner]))
    {
        Some((path, owner)) => Err(FolderRefusal::Parent {
            kind: None,
            path: path.clone(),
            reason: EntryReason::Owner(*owner),
        }),
        None => Ok(()),
    }
}

/// Opened facts that differ from the stat: the file was swapped
pub(crate) fn reopened_verdict(stat: &Facts, opened: &Facts) -> Option<EntryReason> {
    if opened.kind != stat.kind {
        Some(kind_reason(opened.kind))
    } else if opened.owner != stat.owner {
        Some(EntryReason::Owner(opened.owner))
    } else if opened.links != stat.links {
        Some(EntryReason::Links(opened.links))
    } else if opened.mode != stat.mode {
        Some(EntryReason::Rights(opened.mode))
    } else {
        None
    }
}

fn refused(path: PathBuf, reason: EntryReason) -> FolderRefusal {
    FolderRefusal::Entry {
        kind: None,
        path,
        reason,
    }
}
