//! Private folders and their entries
//!
//! Start entries are used through a checked folder handle
//! The OS module answers handle questions, the rules live here

#[cfg(target_os = "linux")]
mod linux;
#[cfg(unix)]
pub(crate) mod posix;
#[cfg(all(unix, any(test, not(target_os = "linux"))))]
pub(crate) mod unsupported;
#[cfg(windows)]
pub(crate) mod windows;
// Credential files named by path (a third owner may hold them)
pub(crate) mod named;

#[cfg(target_os = "linux")]
use linux as os;
#[cfg(all(unix, not(target_os = "linux")))]
use unsupported as os;
#[cfg(windows)]
use windows as os;

// Owner rules of this OS (the rules' only OS difference)
#[cfg(windows)]
const OWNER_RULES: OwnerRules = OwnerRules::WINDOWS;
#[cfg(not(windows))]
const OWNER_RULES: OwnerRules = OwnerRules::POSIX;

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, MAIN_SEPARATOR_STR, Path, PathBuf};

use crate::{Durability, Temporary, write_step};
pub use named::{NamedEntry, NamedFile, NamedPath, OtherFile, check_named_file, check_named_path};

// Group and other rights
pub(crate) const LOOSE_BITS: u32 = 0o077;
// Write right of group and other
const OTHERS_WRITE: u32 = 0o022;
// Write right of other
const OTHER_WRITE: u32 = 0o002;
// Write right of group
const GROUP_WRITE: u32 = 0o020;
const STICKY: u32 = 0o1000;
const ROOT: u32 = 0;
// Hub settings that move its folders
const DATA_SETTING: &str = "--data-dir or OPI_HUB_DATA_DIR";
/// Step for a file or folder of the user that must be owner-only
pub const MAKE_OWNER_ONLY: &str = if cfg!(windows) {
    "Make it owner-only (`icacls <path> /reset`)"
} else {
    "Make it owner-only (`chmod go-rwx`)"
};
/// Step for a parent folder others may write (its owner may be root)
pub const CLOSE_PARENT: &str = if cfg!(windows) {
    "Its owner can take that away (`icacls <path> /reset`)"
} else {
    "Its owner can take that away (`chmod go-w`)"
};
// Links one walk may follow before it is refused (Linux's limit)
const MAX_LINKS: usize = 40;

/// Whether a mode lets another account write
pub fn lets_others_write(mode: u32) -> bool {
    mode & OTHERS_WRITE != 0
}

/// Folder whose kind the refusal texts name
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderKind {
    Run,
    State,
}

impl fmt::Display for FolderKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Run => "run",
            Self::State => "state",
        })
    }
}

/// Owner-only step whose failure the refusal text names
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerOnlyStep {
    Folder,
    File,
}

impl fmt::Display for OwnerOnlyStep {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Folder => "folder",
            Self::File => "file",
        })
    }
}

/// Whether a folder had group or other rights when first found
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderFound {
    Private,
    Loose,
}

/// How a start entry is opened (never truncated before its check)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryOpen {
    /// Read and write, made when missing (a kept lock)
    KeptLock,
    /// Write, made when missing
    Write,
    Read,
    /// Append only, made owner-only when missing
    Append,
}

/// Why an entry or folder is not used
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryReason {
    Link,
    Other,
    Owner(u32),
    Links(u64),
    Rights(u32),
    NoAccessLists,
}

impl EntryReason {
    /// Step that ends the refusal (names no setting)
    pub fn advice(self) -> &'static str {
        match self {
            Self::Link => "Put the file or folder itself there",
            Self::Other => "Move it out of the folder",
            Self::Owner(_) => "Give it back to your account (an administrator can)",
            Self::Links(_) => "Make it a file of its own: copy it, then move the copy over it",
            Self::Rights(_) => MAKE_OWNER_ONLY,
            Self::NoAccessLists => "It needs a drive that keeps access lists (NTFS)",
        }
    }
}

impl fmt::Display for EntryReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link => formatter.write_str("is a link"),
            Self::Other => formatter.write_str("is not a plain file"),
            Self::Owner(uid) => write!(formatter, "belongs to {}", owner_name(*uid)),
            Self::Links(_) => formatter.write_str("has another hard link"),
            Self::Rights(mode) if lets_others_write(*mode) => {
                formatter.write_str("is writable by other accounts")
            }
            Self::Rights(_) => formatter.write_str("is readable by other accounts"),
            Self::NoAccessLists => formatter.write_str("is on a drive that keeps no access lists"),
        }
    }
}

/// Folder or entry refused (owner or entry refusal), or I/O failure
#[derive(Debug)]
pub enum FolderRefusal {
    Owner {
        kind: FolderKind,
        path: PathBuf,
        owner: u32,
        you: u32,
    },
    /// The checked folder itself
    Folder {
        kind: Option<FolderKind>,
        path: PathBuf,
        reason: EntryReason,
    },
    /// Entry in the checked folder, or a file named by path
    Entry {
        kind: Option<FolderKind>,
        path: PathBuf,
        reason: EntryReason,
    },
    /// Folder or link above the checked folder or file
    Parent {
        kind: Option<FolderKind>,
        path: PathBuf,
        reason: EntryReason,
    },
    OwnerOnly {
        step: OwnerOnlyStep,
        path: PathBuf,
        error: io::Error,
    },
    Io(io::Error),
}

impl fmt::Display for FolderRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Owner {
                kind,
                path,
                owner,
                you,
            } => write!(
                formatter,
                "opi-hub will not use the {kind} folder: it belongs to {}, not to {}. \
                 Start opi-hub with {DATA_SETTING} set to a folder of yours. Folder: {}",
                owner_name(*owner),
                owner_name(*you),
                path.display()
            ),
            Self::Folder {
                kind: Some(kind),
                path,
                reason,
            } => {
                let advice = if matches!(reason, EntryReason::Rights(_)) {
                    format!("{}, or use {DATA_SETTING}", reason.advice())
                } else {
                    hub_advice(*reason)
                };
                write!(
                    formatter,
                    "opi-hub will not use the {kind} folder: it {reason}. {advice}. {}: {}",
                    label(*reason, "Folder"),
                    path.display()
                )
            }
            Self::Entry {
                kind: Some(kind),
                path,
                reason,
            } => write!(
                formatter,
                "opi-hub will not use {} in the {kind} folder: it {reason}. {}. {}: {}",
                last_name(path),
                hub_advice(*reason),
                label(*reason, "File"),
                path.display()
            ),
            // A client may print these, so no program or setting is named
            Self::Folder {
                kind: None,
                path,
                reason,
            } => write_unnamed(formatter, path, *reason, "Folder"),
            Self::Entry {
                kind: None,
                path,
                reason,
            } => write_unnamed(formatter, path, *reason, "File"),
            Self::Parent {
                kind: Some(kind),
                path,
                reason,
            } => write_parent(formatter, *kind, path, *reason),
            Self::Parent {
                kind: None,
                path,
                reason,
            } => {
                write!(
                    formatter,
                    "{}, a folder on the path to the file, {reason}, so the file will not be used. ",
                    path.display()
                )?;
                // A refused link depends on the rights of the folder holding it
                if matches!(reason, EntryReason::Rights(_)) {
                    write!(formatter, "{CLOSE_PARENT}, or choose another path.")
                } else {
                    formatter.write_str("Choose another path.")
                }
            }
            Self::OwnerOnly { step, path, error } => write!(
                formatter,
                "could not make the {step} {} owner-only: {error}",
                path.display()
            ),
            Self::Io(error) => error.fmt(formatter),
        }
    }
}

// Refusal of a folder above one opi-hub keeps
fn write_parent(
    formatter: &mut fmt::Formatter<'_>,
    kind: FolderKind,
    path: &Path,
    reason: EntryReason,
) -> fmt::Result {
    write!(
        formatter,
        "opi-hub will not use the {kind} folder: a folder above it {reason}"
    )?;
    let path = path.display();
    match reason {
        EntryReason::Rights(_) => write!(
            formatter,
            ". {CLOSE_PARENT}, or use {DATA_SETTING}. \
             Folder above: {path}"
        ),
        EntryReason::Link => write!(
            formatter,
            " opi-hub will not follow. Use {DATA_SETTING} with a path without it. \
             Link: {path}"
        ),
        EntryReason::Other
        | EntryReason::Owner(_)
        | EntryReason::Links(_)
        | EntryReason::NoAccessLists => write!(
            formatter,
            ". Use {DATA_SETTING} for a folder outside it. Folder above: {path}"
        ),
    }
}

// Refusal of a folder or entry whose caller gave no folder kind
fn write_unnamed(
    formatter: &mut fmt::Formatter<'_>,
    path: &Path,
    reason: EntryReason,
    shown: &str,
) -> fmt::Result {
    write!(
        formatter,
        "{} {reason}. {}. {}: {}",
        last_name(path),
        reason.advice(),
        label(reason, shown),
        path.display()
    )
}

// Advice for the folders of opi-hub, with its setting where it helps
fn hub_advice(reason: EntryReason) -> String {
    match reason {
        EntryReason::NoAccessLists => format!("Use {DATA_SETTING} for a folder on an NTFS drive"),
        EntryReason::Owner(_) => {
            format!(
                "{}, or use {DATA_SETTING} for a folder of yours",
                reason.advice()
            )
        }
        EntryReason::Link | EntryReason::Other => {
            format!("{}, or use {DATA_SETTING}", reason.advice())
        }
        EntryReason::Links(_) | EntryReason::Rights(_) => reason.advice().to_owned(),
    }
}

// Word before the path that ends a refusal
fn label(reason: EntryReason, shown: &str) -> &str {
    match reason {
        EntryReason::Link => "Link",
        EntryReason::Other => "Path",
        EntryReason::Owner(_)
        | EntryReason::Links(_)
        | EntryReason::Rights(_)
        | EntryReason::NoAccessLists => shown,
    }
}

// Last name of a path, the path when it has none
fn last_name(path: &Path) -> std::path::Display<'_> {
    path.file_name().map_or(path, Path::new).display()
}

impl std::error::Error for FolderRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) | Self::OwnerOnly { error, .. } => Some(error),
            Self::Owner { .. } | Self::Folder { .. } | Self::Entry { .. } | Self::Parent { .. } => {
                None
            }
        }
    }
}

impl From<io::Error> for FolderRefusal {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<FolderRefusal> for io::Error {
    fn from(refusal: FolderRefusal) -> Self {
        match refusal {
            FolderRefusal::Io(error) => error,
            FolderRefusal::OwnerOnly { step, path, error } => {
                io::Error::new(error.kind(), FolderRefusal::OwnerOnly { step, path, error })
            }
            refusal @ (FolderRefusal::Owner { .. }
            | FolderRefusal::Folder { .. }
            | FolderRefusal::Entry { .. }
            | FolderRefusal::Parent { .. }) => {
                io::Error::new(io::ErrorKind::PermissionDenied, refusal)
            }
        }
    }
}

/// What a handle or a no-follow stat shows
#[derive(Debug, Clone, Copy)]
pub(crate) struct Facts {
    pub(crate) kind: EntryKind,
    pub(crate) owner: u32,
    pub(crate) group: u32,
    pub(crate) mode: u32,
    pub(crate) links: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    windows,
    allow(dead_code, reason = "Windows reads any other kind as a file")
)]
pub(crate) enum EntryKind {
    File,
    Folder,
    Link,
    Other,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EntryVerdict {
    Use,
    OwnerOnly,
    Refuse(EntryReason),
}

#[cfg(any(windows, test))]
pub(crate) use map::*;

// Owner and access-list entries mapped to the rules' facts (Windows)
#[cfg(any(windows, test))]
mod map {
    use super::{LOOSE_BITS, OTHERS_WRITE, ROOT, STICKY};

    // Read bits: read data, generic read, generic all, maximum allowed
    pub(crate) const READ_RIGHTS: u32 = 0x1 | 0x8000_0000 | 0x1000_0000 | 0x0200_0000;
    // Change bits: write, append, extended attributes, delete child,
    // attributes, delete, access list, owner, generic write, all, maximum
    pub(crate) const CHANGE_RIGHTS: u32 = 0x2
        | 0x4
        | 0x10
        | 0x40
        | 0x100
        | 0x1_0000
        | 0x4_0000
        | 0x8_0000
        | 0x4000_0000
        | 0x1000_0000
        | 0x0200_0000;
    // Add a file and add a folder: the folder meaning of write and append
    pub(crate) const ADD_NAME_RIGHTS: u32 = 0x2 | 0x4;
    // Number of the process user (root stays 0, others from 2)
    pub(crate) const WINDOWS_USER: u32 = 1;
    // Read bits of group and other
    const OTHERS_READ: u32 = 0o044;

    /// Account an owner or access-list entry names (Windows)
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Account {
        User,
        System,
        Administrators,
        /// Another account, by its number in the account table
        Other(u32),
    }

    /// How an access-list entry treats its account
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum EntryAccess {
        Allow,
        Deny,
        /// Any other entry type, counted as allow (fails closed)
        Unknown,
    }

    /// One access-list entry (Windows)
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct AccessEntry {
        pub(crate) account: Account,
        pub(crate) access: EntryAccess,
        pub(crate) rights: u32,
        pub(crate) inherited: bool,
        pub(crate) inherit_only: bool,
    }

    /// Number the rules compare for an account (SYSTEM, Administrators: root)
    pub(crate) fn account_number(account: Account) -> u32 {
        match account {
            Account::User => WINDOWS_USER,
            Account::System | Account::Administrators => ROOT,
            Account::Other(number) => number,
        }
    }

    /// Group and other mode bits an access list grants (None when no list)
    ///
    ///   `folder`: add-name rights alone read as sticky write
    ///   `owner`: object owner, whose own entry is not others access
    pub(crate) fn access_bits_of(
        entries: Option<&[AccessEntry]>,
        folder: bool,
        owner: Option<Account>,
    ) -> u32 {
        let Some(entries) = entries else {
            return LOOSE_BITS;
        };
        let change = if folder {
            CHANGE_RIGHTS & !ADD_NAME_RIGHTS
        } else {
            CHANGE_RIGHTS
        };
        let (mut bits, mut add_names) = (0, false);
        for entry in entries {
            if entry.inherit_only
                || entry.access == EntryAccess::Deny
                || !matches!(entry.account, Account::Other(_))
                || Some(entry.account) == owner
            {
                continue;
            }
            if entry.access == EntryAccess::Unknown || entry.rights & READ_RIGHTS != 0 {
                bits |= OTHERS_READ;
            }
            if entry.rights & change != 0 {
                bits |= OTHERS_WRITE;
            } else if folder && entry.rights & ADD_NAME_RIGHTS != 0 {
                add_names = true;
            }
        }
        // Sticky only when no entry grants a change right
        if add_names && bits & OTHERS_WRITE == 0 {
            bits |= OTHERS_WRITE | STICKY;
        }
        bits
    }
}

/// Per-OS entry and owner rules (the rules' only OS difference)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OwnerRules {
    /// Root owns a run folder, state folder or entry as the user does
    pub(crate) root_owns: bool,
    /// A loose entry in a private folder is made owner-only
    pub(crate) fixes_loose_entry: bool,
}

impl OwnerRules {
    #[cfg(any(not(windows), test))]
    pub(crate) const POSIX: Self = Self {
        root_owns: false,
        fixes_loose_entry: true,
    };
    #[cfg(any(windows, test))]
    pub(crate) const WINDOWS: Self = Self {
        root_owns: true,
        fixes_loose_entry: false,
    };

    /// Whether `owner` passes the owner check for `user`
    pub(crate) fn owner_ok(self, owner: u32, user: u32) -> bool {
        if self.root_owns {
            trusted(owner, user, &[])
        } else {
            owner == user
        }
    }
}

/// Owner the rules trust: the user, root or a `credential` owner
///
///   `credential`: owners only the named-file rule passes, else empty
fn trusted(owner: u32, user: u32, credential: &[u32]) -> bool {
    owner == user || owner == ROOT || credential.contains(&owner)
}

/// Entry rule: a plain file of the user with one link
pub(crate) fn entry_verdict(facts: &Facts, user: u32, folder: FolderFound) -> EntryVerdict {
    entry_verdict_by(OWNER_RULES, facts, user, folder)
}

/// Entry rule under the given owner rules (`entry_verdict`: the OS ones)
pub(crate) fn entry_verdict_by(
    rules: OwnerRules,
    facts: &Facts,
    user: u32,
    folder: FolderFound,
) -> EntryVerdict {
    if facts.kind == EntryKind::File && !rules.owner_ok(facts.owner, user) {
        return EntryVerdict::Refuse(EntryReason::Owner(facts.owner));
    }
    match file_verdict(facts) {
        None => EntryVerdict::Use,
        Some(EntryReason::Rights(_))
            if folder == FolderFound::Private && rules.fixes_loose_entry =>
        {
            EntryVerdict::OwnerOnly
        }
        Some(reason) => EntryVerdict::Refuse(reason),
    }
}

/// File shape: one plain file, one link, no access for others
pub(crate) fn file_verdict(facts: &Facts) -> Option<EntryReason> {
    if facts.kind != EntryKind::File {
        Some(kind_reason(facts.kind))
    } else if facts.links != 1 {
        Some(EntryReason::Links(facts.links))
    } else if facts.mode & LOOSE_BITS != 0 {
        Some(EntryReason::Rights(facts.mode))
    } else {
        None
    }
}

/// Path-link rule: follow a link only the user or root could place
///
///   `own_group`: folder group holds the user alone
pub(crate) fn link_verdict(
    link_owner: u32,
    folder_owner: u32,
    folder_mode: u32,
    user: u32,
    own_group: bool,
) -> bool {
    link_verdict_for(link_owner, folder_owner, folder_mode, user, &[], own_group)
}

/// Path-link rule with the `credential` owners trusted too
pub(crate) fn link_verdict_for(
    link_owner: u32,
    folder_owner: u32,
    folder_mode: u32,
    user: u32,
    credential: &[u32],
    own_group: bool,
) -> bool {
    trusted(link_owner, user, credential)
        && trusted(folder_owner, user, credential)
        && folder_mode & others_write(own_group) == 0
}

/// Parent rule: the user's or root's, others may not write unless sticky
///
///   `own_group`: folder group holds the user alone
pub(crate) fn parent_verdict(owner: u32, mode: u32, user: u32, own_group: bool) -> bool {
    parent_verdict_for(owner, mode, user, &[], own_group)
}

/// Parent rule with the `credential` owners trusted too
pub(crate) fn parent_verdict_for(
    owner: u32,
    mode: u32,
    user: u32,
    credential: &[u32],
    own_group: bool,
) -> bool {
    trusted(owner, user, credential) && (mode & others_write(own_group) == 0 || mode & STICKY != 0)
}

/// Volume rule: a folder on a file system without access lists
pub(crate) fn volume_verdict(keeps_access_lists: bool) -> Option<EntryReason> {
    (!keeps_access_lists).then_some(EntryReason::NoAccessLists)
}

// Own group of the folder, asked only when its group may write
pub(crate) fn own_group(facts: &Facts) -> io::Result<bool> {
    Ok(facts.mode & GROUP_WRITE != 0 && os::own_group(facts.group)?)
}

// Write bits of accounts other than the user and root
fn others_write(own_group: bool) -> u32 {
    if own_group { OTHER_WRITE } else { OTHERS_WRITE }
}

/// Account name, or `user id <n>` when the system has none
pub fn owner_name(uid: u32) -> String {
    os::user_name(uid).unwrap_or_else(|| format!("user id {uid}"))
}

/// What a folder check may change on disk
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckMode {
    /// Make missing folders, make loose ones owner-only
    Fix,
    /// Change nothing, refuse what a fix would change
    ReadOnly,
}

/// Where a walk stopped, its last step left to the caller
enum WalkEnd {
    /// A last `..`: the folder it opened and the path walked
    Folder(os::Folder, PathBuf),
    /// Before a last name: its folder, the path with the name, the name
    Name {
        folder: os::Folder,
        walked: PathBuf,
        /// Path the handles walked, links followed and .. steps applied
        resolved: PathBuf,
        name: OsString,
    },
}

/// Checked folder handle its entries are used through
#[derive(Debug)]
pub struct PrivateFolder {
    handle: os::Folder,
    path: PathBuf,
    kind: Option<FolderKind>,
    found: FolderFound,
    mode: CheckMode,
}

impl PrivateFolder {
    /// Walk `path` from the root and check every folder on it
    ///
    /// Missing folders and a loose last folder are made 0700
    pub fn check(path: &Path, kind: FolderKind) -> Result<Self, FolderRefusal> {
        Self::walk(path, kind, CheckMode::Fix)
    }

    /// Walk `path` from the root and check every folder on it
    ///
    /// Changes nothing, refuses a missing or loose folder
    pub fn check_read_only(path: &Path, kind: FolderKind) -> Result<Self, FolderRefusal> {
        Self::walk(path, kind, CheckMode::ReadOnly)
    }

    // Walk of both checks, folders made or tightened only to fix
    fn walk(path: &Path, kind: FolderKind, mode: CheckMode) -> Result<Self, FolderRefusal> {
        let user = os::user().ok_or_else(not_checked)?;
        let (folder, walked, name) = match Self::walk_to(path, user, Some(kind), mode, None)? {
            WalkEnd::Folder(folder, walked) => {
                return Self::owned(folder, walked, Some(kind), user, true, mode);
            }
            WalkEnd::Name {
                folder,
                walked,
                resolved: _,
                name,
            } => (folder, walked, name),
        };
        let shown = os::stat_at(&folder, &name)?;
        if shown.is_some_and(|facts| facts.kind == EntryKind::Link) {
            return Err(FolderRefusal::Folder {
                kind: Some(kind),
                path: walked,
                reason: EntryReason::Link,
            });
        }
        if shown.is_none() && mode == CheckMode::Fix {
            make_missing(&folder, &name)?;
        }
        let handle = os::open_folder(&folder, &name, false)?;
        Self::owned(handle, walked, Some(kind), user, true, mode)
    }

    // Walk from the root to the last step, each folder below it checked
    //   passed: named-file walk record, None in a folder walk
    fn walk_to(
        path: &Path,
        user: u32,
        kind: Option<FolderKind>,
        mode: CheckMode,
        mut passed: Option<&mut named::Passed>,
    ) -> Result<WalkEnd, FolderRefusal> {
        let mut steps = steps_of(&std::path::absolute(path)?);
        // The walk starts at the path's root, opened here once
        let prefix = match steps.pop_front() {
            Some(Step::Root(prefix)) => prefix,
            Some(step) => {
                steps.push_front(step);
                None
            }
            None => None,
        };
        let mut current = os::root(prefix.as_deref())?;
        let mut trail = Trail::root(prefix.as_deref());
        let mut links = 0;
        // Link targets still being walked
        let mut targets = 0;
        while let Some(step) = steps.pop_front() {
            let last = steps.is_empty();
            let name = match step {
                Step::Name(name) => name,
                Step::Root(prefix) => {
                    current = os::root(prefix.as_deref())?;
                    trail = Trail::root(prefix.as_deref());
                    continue;
                }
                Step::Parent => {
                    current = os::open_folder(&current, OsStr::new(".."), false)?;
                    trail.parent();
                    if last {
                        return Ok(WalkEnd::Folder(current, trail.walked));
                    }
                    Self::parent_check(&current, &trail.walked, kind, user, passed.as_deref_mut())?;
                    continue;
                }
                Step::Resume(named) => {
                    targets -= 1;
                    trail.walked = named;
                    continue;
                }
            };
            trail.push(&name);
            if last {
                return Ok(WalkEnd::Name {
                    folder: current,
                    walked: trail.walked,
                    resolved: trail.resolved,
                    name,
                });
            }
            let refuse = |reason| FolderRefusal::Parent {
                kind,
                path: trail.walked.clone(),
                reason,
            };
            current = match os::stat_at(&current, &name)? {
                None => {
                    // A link's target is used as it is, never made
                    if targets == 0 && mode == CheckMode::Fix {
                        make_missing(&current, &name)?;
                    }
                    os::open_folder(&current, &name, false)?
                }
                Some(link) if link.kind == EntryKind::Link => {
                    let folder = os::facts(&current)?.ok_or_else(not_checked)?;
                    let own = own_group(&folder)?;
                    links += 1;
                    let followed = match passed.as_deref_mut() {
                        None => link_verdict(link.owner, folder.owner, folder.mode, user, own),
                        Some(passed) => {
                            let walked = &trail.walked;
                            passed.record(link.owner, user, walked);
                            passed.record(
                                folder.owner,
                                user,
                                walked.parent().unwrap_or(walked.as_path()),
                            );
                            let credential = [link.owner, folder.owner];
                            link_verdict_for(
                                link.owner,
                                folder.owner,
                                folder.mode,
                                user,
                                &credential,
                                own,
                            )
                        }
                    };
                    if links > MAX_LINKS || !followed {
                        return Err(refuse(EntryReason::Link));
                    }
                    // Target walked from the link's folder, then the named path again
                    let target = os::read_link_at(&current, &name)?;
                    steps.push_front(Step::Resume(trail.walked.clone()));
                    targets += 1;
                    for step in steps_of(&target).into_iter().rev() {
                        steps.push_front(step);
                    }
                    trail.pop_link();
                    continue;
                }
                Some(_) => os::open_folder(&current, &name, false)?,
            };
            Self::parent_check(&current, &trail.walked, kind, user, passed.as_deref_mut())?;
        }
        Err(io::Error::new(io::ErrorKind::InvalidInput, "no folder named").into())
    }

    /// Check the named folder only, made 0700 when missing
    pub fn inner(path: &Path, kind: Option<FolderKind>) -> Result<Self, FolderRefusal> {
        let user = os::user().ok_or_else(not_checked)?;
        os::make_path(path)?;
        if os::stat_path(path)?.is_some_and(|facts| facts.kind == EntryKind::Link) {
            return Err(FolderRefusal::Folder {
                kind,
                path: path.to_path_buf(),
                reason: EntryReason::Link,
            });
        }
        let handle = os::open_path(path)?;
        Self::owned(
            handle,
            path.to_path_buf(),
            kind,
            user,
            false,
            CheckMode::Fix,
        )
    }

    /// Open the existing folder of `path` (a bare name: the current one)
    ///
    /// No check or mode change, for a later write
    pub(crate) fn parent_of(path: &Path) -> io::Result<Self> {
        let folder = match path.parent() {
            Some(folder) if !folder.as_os_str().is_empty() => folder,
            _ => Path::new("."),
        };
        Ok(Self {
            handle: os::open_path(folder)?,
            path: folder.to_path_buf(),
            kind: None,
            found: FolderFound::Private,
            mode: CheckMode::Fix,
        })
    }

    // Check owner and rights of a folder, remove loose rights
    fn owned(
        handle: os::Folder,
        path: PathBuf,
        kind: Option<FolderKind>,
        user: u32,
        named_owner: bool,
        mode: CheckMode,
    ) -> Result<Self, FolderRefusal> {
        if let Some(reason) = volume_verdict(os::keeps_access_lists(&handle)?) {
            return Err(FolderRefusal::Folder { kind, path, reason });
        }
        let facts = os::facts(&handle)?.ok_or_else(not_checked)?;
        if !OWNER_RULES.owner_ok(facts.owner, user) {
            return Err(match kind {
                Some(kind) if named_owner => FolderRefusal::Owner {
                    kind,
                    path,
                    owner: facts.owner,
                    you: user,
                },
                _ => FolderRefusal::Folder {
                    kind,
                    path,
                    reason: EntryReason::Owner(facts.owner),
                },
            });
        }
        let found = if facts.mode & LOOSE_BITS == 0 {
            FolderFound::Private
        } else {
            if mode == CheckMode::ReadOnly {
                return Err(FolderRefusal::Folder {
                    kind,
                    path,
                    reason: EntryReason::Rights(facts.mode),
                });
            }
            owner_only(&handle, OwnerOnlyStep::Folder, &path)?;
            let again = os::facts(&handle)?.ok_or_else(not_checked)?;
            if again.mode & LOOSE_BITS != 0 {
                return Err(FolderRefusal::Folder {
                    kind,
                    path,
                    reason: EntryReason::Rights(again.mode),
                });
            }
            FolderFound::Loose
        };
        Ok(Self {
            handle,
            path,
            kind,
            found,
            mode,
        })
    }

    // Check a folder above the checked one by the parent rule
    //   passed: named-file walk record, an owner passes its own folder
    fn parent_check(
        folder: &os::Folder,
        walked: &Path,
        kind: Option<FolderKind>,
        user: u32,
        passed: Option<&mut named::Passed>,
    ) -> Result<(), FolderRefusal> {
        let facts = os::facts(folder)?.ok_or_else(not_checked)?;
        let own = own_group(&facts)?;
        let owner = [facts.owner];
        let (admitted, credential): (bool, &[u32]) = match passed {
            None => (parent_verdict(facts.owner, facts.mode, user, own), &[]),
            Some(passed) => {
                passed.record(facts.owner, user, walked);
                let admitted = parent_verdict_for(facts.owner, facts.mode, user, &owner, own);
                (admitted, &owner)
            }
        };
        if admitted {
            return Ok(());
        }
        let reason = if trusted(facts.owner, user, credential) {
            EntryReason::Rights(facts.mode)
        } else {
            EntryReason::Owner(facts.owner)
        };
        Err(FolderRefusal::Parent {
            kind,
            path: walked.to_path_buf(),
            reason,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the folder had group or other rights when found
    pub fn found(&self) -> FolderFound {
        self.found
    }

    /// Second handle on the same folder (same kind and answer)
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            handle: os::try_clone(&self.handle)?,
            path: self.path.clone(),
            kind: self.kind,
            found: self.found,
            mode: self.mode,
        })
    }

    /// Open a start entry through the folder
    ///
    /// Kind read first without following, then a no-follow open
    pub fn open_entry(&self, name: &str, how: EntryOpen) -> Result<File, FolderRefusal> {
        let shown = self.path.join(name);
        if let Some(facts) = os::stat_at(&self.handle, OsStr::new(name))?
            && facts.kind != EntryKind::File
        {
            return Err(FolderRefusal::Entry {
                kind: self.kind,
                path: shown,
                reason: kind_reason(facts.kind),
            });
        }
        let file = os::open_entry(&self.handle, OsStr::new(name), how)?;
        checked(file, &shown, self.kind, self.found, self.mode)
    }

    /// Bytes of an entry, none when missing
    pub fn read_entry(&self, name: &str) -> Result<Option<Vec<u8>>, FolderRefusal> {
        match self.read_existing(name) {
            Err(FolderRefusal::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            read => read.map(Some),
        }
    }

    /// Bytes of an entry read through its checked handle
    pub fn read_existing(&self, name: &str) -> Result<Vec<u8>, FolderRefusal> {
        let mut file = self.open_entry(name, EntryOpen::Read)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Write `bytes` to `name` owner-only, never read half
    ///
    /// Fresh temporary in the folder renamed over the name
    /// Failure up to the rename removes the temporary
    /// Callers serialize writes per name and temporary
    pub fn write_entry(
        &self,
        name: impl AsRef<OsStr>,
        bytes: &[u8],
        temporary: Temporary,
        durability: Durability,
    ) -> io::Result<()> {
        let name = name.as_ref();
        let staged = temporary_name(name, temporary);
        let _ = os::remove_at(&self.handle, &staged);
        let file = os::create_new_at(&self.handle, &staged)?;
        if let Err(error) = self.fill_and_rename(file, &staged, name, bytes, durability) {
            let _ = os::remove_at(&self.handle, &staged);
            return Err(error);
        }
        if durability == Durability::Synced {
            self.sync()?;
        }
        Ok(())
    }

    // Write, sync and rename staged file over the name
    fn fill_and_rename(
        &self,
        mut file: File,
        staged: &OsStr,
        name: &OsStr,
        bytes: &[u8],
        durability: Durability,
    ) -> io::Result<()> {
        file.write_all(bytes)?;
        write_step("write");
        if durability == Durability::Synced {
            file.sync_all()?;
            write_step("sync");
        }
        // Closed before the rename (Windows refuses to rename an open file)
        drop(file);
        os::rename_at(&self.handle, staged, name)?;
        write_step("rename");
        Ok(())
    }

    // Sync the folder so a rename survives a power cut
    pub(crate) fn sync(&self) -> io::Result<()> {
        if os::sync_folder(&self.handle)? {
            write_step("sync folder");
        }
        Ok(())
    }

    /// Rename an entry over another by name (links renamed, never followed)
    pub fn rename_entry(&self, from: impl AsRef<OsStr>, to: impl AsRef<OsStr>) -> io::Result<()> {
        os::rename_at(&self.handle, from.as_ref(), to.as_ref())
    }

    /// Remove an entry by name (a link itself, never its target)
    pub fn remove_entry(&self, name: impl AsRef<OsStr>) -> io::Result<()> {
        os::remove_at(&self.handle, name.as_ref())
    }

    /// Whether `name` is in the folder (a link counts, never followed)
    pub fn has_entry(&self, name: impl AsRef<OsStr>) -> io::Result<bool> {
        os::exists_at(&self.handle, name.as_ref())
    }

    /// Names in the folder, read through its handle
    pub fn names(&self) -> io::Result<Vec<OsString>> {
        os::names(&self.handle)
    }
}

/// Open an existing file by path with the entry checks
///
/// Kind read unfollowed before a no-follow non-blocking open and check
pub fn open_existing(path: &Path, options: &OpenOptions, folder: FolderFound) -> io::Result<File> {
    if let Some(facts) = os::stat_path(path)?
        && facts.kind != EntryKind::File
    {
        return Err(FolderRefusal::Entry {
            kind: None,
            path: path.to_path_buf(),
            reason: kind_reason(facts.kind),
        }
        .into());
    }
    let mut options = options.clone();
    os::guard_flags(&mut options);
    let file = options.open(path)?;
    Ok(checked(file, path, None, folder, CheckMode::Fix)?)
}

// One post-open check of open_entry and open_existing
fn checked(
    file: File,
    shown: &Path,
    kind: Option<FolderKind>,
    folder: FolderFound,
    mode: CheckMode,
) -> Result<File, FolderRefusal> {
    let user = os::user().ok_or_else(not_checked)?;
    let Some(facts) = os::facts(&file)? else {
        return Ok(file);
    };
    let refuse = |reason| FolderRefusal::Entry {
        kind,
        path: shown.to_path_buf(),
        reason,
    };
    match entry_verdict(&facts, user, folder) {
        EntryVerdict::Use => Ok(file),
        EntryVerdict::OwnerOnly if mode == CheckMode::ReadOnly => {
            Err(refuse(EntryReason::Rights(facts.mode)))
        }
        EntryVerdict::OwnerOnly => {
            owner_only(&file, OwnerOnlyStep::File, shown)?;
            let again = os::facts(&file)?.ok_or_else(not_checked)?;
            match entry_verdict(&again, user, folder) {
                EntryVerdict::Use => Ok(file),
                EntryVerdict::OwnerOnly => Err(refuse(EntryReason::Rights(again.mode))),
                EntryVerdict::Refuse(reason) => Err(refuse(reason)),
            }
        }
        EntryVerdict::Refuse(reason) => Err(refuse(reason)),
    }
}

fn kind_reason(kind: EntryKind) -> EntryReason {
    match kind {
        EntryKind::Link => EntryReason::Link,
        EntryKind::File | EntryKind::Folder | EntryKind::Other => EntryReason::Other,
    }
}

// One step of the folder walk
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    // A root, with its drive or share on Windows
    Root(Option<OsString>),
    Parent,
    Name(OsString),
    // Back on the named path after a link's target
    Resume(PathBuf),
}

// Steps of a path, "." dropped, a prefix and its root one step
pub(crate) fn steps_of(path: &Path) -> VecDeque<Step> {
    let mut steps = VecDeque::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                steps.push_back(Step::Root(Some(prefix.as_os_str().to_os_string())));
            }
            Component::RootDir => {
                if !matches!(steps.back(), Some(Step::Root(Some(_)))) {
                    steps.push_back(Step::Root(None));
                }
            }
            Component::ParentDir => steps.push_back(Step::Parent),
            Component::Normal(name) => steps.push_back(Step::Name(name.to_os_string())),
            Component::CurDir => {}
        }
    }
    steps
}

// Path a walk spelled and the path its handles walked
struct Trail {
    walked: PathBuf,
    resolved: PathBuf,
}

impl Trail {
    fn root(prefix: Option<&OsStr>) -> Trail {
        let walked = root_path(prefix);
        Trail {
            resolved: walked.clone(),
            walked,
        }
    }

    fn push(&mut self, name: &OsStr) {
        self.walked.push(name);
        self.resolved.push(name);
    }

    // A .. kept in the spelling, its name dropped from the resolved one
    fn parent(&mut self) {
        self.walked.push("..");
        self.resolved.pop();
    }

    // A link name left before its target is walked
    fn pop_link(&mut self) {
        self.walked.pop();
        self.resolved.pop();
    }
}

// Path shown for a walk at the root of `prefix` (a drive on Windows)
fn root_path(prefix: Option<&OsStr>) -> PathBuf {
    let mut path = prefix.map(OsStr::to_os_string).unwrap_or_default();
    path.push(MAIN_SEPARATOR_STR);
    PathBuf::from(path)
}

// Folder made, or made by another start at the same time
fn make_missing(parent: &os::Folder, name: &OsStr) -> io::Result<()> {
    match os::make_folder(parent, name) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        made => made,
    }
}

// Owner or rights not readable: never checked as private
fn not_checked() -> io::Error {
    io::Error::other("cannot read the owner and rights of a folder")
}

#[cfg(test)]
thread_local! {
    // OS error the next owner-only step on this thread fails with
    pub(crate) static OWNER_ONLY_FAULT: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
}

// Owner-only step on the handle, a failure named with its step and path
fn owner_only(handle: &File, step: OwnerOnlyStep, path: &Path) -> Result<(), FolderRefusal> {
    #[cfg(test)]
    let made = match OWNER_ONLY_FAULT.take() {
        Some(code) => Err(io::Error::from_raw_os_error(code)),
        None => os::make_owner_only(handle),
    };
    #[cfg(not(test))]
    let made = os::make_owner_only(handle);
    made.map_err(|error| FolderRefusal::OwnerOnly {
        step,
        path: path.to_path_buf(),
        error,
    })
}

/// Temporary name beside `name` (the private write gives it)
pub(crate) fn temporary_name(name: &OsStr, temporary: Temporary) -> OsString {
    let mut staged = OsString::from(name);
    if temporary == Temporary::PerProcess {
        staged.push(format!(".{}", std::process::id()));
    }
    staged.push(".tmp");
    staged
}
