//! Windows answers: handle facts and relative opens (opi-os-security)
//!
//! Owner and access list are mapped into the rules' facts here
#![allow(
    clippy::unnecessary_wraps,
    reason = "same signatures as the POSIX answers"
)]

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use opi_os_security::masks::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA, FILE_DELETE_CHILD,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
    GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, MAXIMUM_ALLOWED, READ_CONTROL, WRITE_DAC,
    WRITE_OWNER,
};
use opi_os_security::{AceKind, HandleFacts, OpenAt, Sid};

use super::{
    ADD_NAME_RIGHTS, AccessEntry, Account, CHANGE_RIGHTS, EntryAccess, EntryKind, EntryOpen, Facts,
    READ_RIGHTS, WINDOWS_USER, access_bits_of, account_number,
};

pub(crate) type Folder = File;

// The map's masks, built on Linux, equal the Windows ones
const _: () = assert!(READ_RIGHTS == FILE_READ_DATA | GENERIC_READ | GENERIC_ALL | MAXIMUM_ALLOWED);
const _: () = assert!(
    CHANGE_RIGHTS
        == FILE_WRITE_DATA
            | FILE_APPEND_DATA
            | FILE_WRITE_EA
            | FILE_DELETE_CHILD
            | FILE_WRITE_ATTRIBUTES
            | DELETE
            | WRITE_DAC
            | WRITE_OWNER
            | GENERIC_WRITE
            | GENERIC_ALL
            | MAXIMUM_ALLOWED
);
const _: () = assert!(ADD_NAME_RIGHTS == FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY);

// Account of an entry whose SID is not read (counted as another)
const UNREAD_ACCOUNT: u32 = u32::MAX;
// Number of the first account in the table
const FIRST_OTHER: u32 = 2;

// Other accounts by number, grow-only
static ACCOUNTS: Mutex<Vec<Sid>> = Mutex::new(Vec::new());

// Table lock, taken over when poisoned (entries never change)
fn accounts() -> MutexGuard<'static, Vec<Sid>> {
    ACCOUNTS.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn user() -> Option<u32> {
    Some(WINDOWS_USER)
}

/// Account name of a number, or its SID text when it has none
pub(crate) fn user_name(number: u32) -> Option<String> {
    let sid = if number == WINDOWS_USER {
        opi_os_security::user_sid().ok()?
    } else {
        let index = usize::try_from(number.checked_sub(FIRST_OTHER)?).ok()?;
        accounts().get(index)?.clone()
    };
    Some(sid.account_name().unwrap_or_else(|| sid.text()))
}

/// Root of the prefix's drive, or of the current drive
pub(crate) fn root(prefix: Option<&OsStr>) -> io::Result<Folder> {
    let mut path = prefix.map(OsStr::to_os_string).unwrap_or_default();
    path.push("\\");
    OpenOptions::new()
        .access_mode(FILE_GENERIC_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

pub(crate) fn open_folder(parent: &Folder, name: &OsStr, _: bool) -> io::Result<Folder> {
    opi_os_security::open_at(parent, name, OpenAt::Folder)
}

/// Folder by path, the last name never followed
pub(crate) fn open_path(path: &Path) -> io::Result<Folder> {
    OpenOptions::new()
        .access_mode(FILE_GENERIC_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

pub(crate) fn make_folder(parent: &Folder, name: &OsStr) -> io::Result<()> {
    opi_os_security::open_at(parent, name, OpenAt::CreateFolder).map(drop)
}

pub(crate) fn make_path(path: &Path) -> io::Result<()> {
    opi_os_security::create_folders(path)
}

pub(crate) fn try_clone(folder: &Folder) -> io::Result<Folder> {
    folder.try_clone()
}

pub(crate) fn read_link_at(folder: &Folder, name: &OsStr) -> io::Result<PathBuf> {
    opi_os_security::link_target(folder, name)
}

pub(crate) fn own_group(_: u32) -> io::Result<bool> {
    Ok(false)
}

// An open that finds nothing, as None
fn found(opened: io::Result<File>) -> io::Result<Option<File>> {
    match opened {
        Ok(entry) => Ok(Some(entry)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn exists_at(folder: &Folder, name: &OsStr) -> io::Result<bool> {
    Ok(found(opi_os_security::open_at(folder, name, OpenAt::Look))?.is_some())
}

pub(crate) fn stat_at(folder: &Folder, name: &OsStr) -> io::Result<Option<Facts>> {
    match found(opi_os_security::open_at(folder, name, OpenAt::Look))? {
        Some(entry) => facts(&entry),
        None => Ok(None),
    }
}

/// No-follow facts of a path, none when missing
pub(crate) fn stat_path(path: &Path) -> io::Result<Option<Facts>> {
    let opened = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path);
    match found(opened)? {
        Some(entry) => facts(&entry),
        None => Ok(None),
    }
}

pub(crate) fn facts(handle: &File) -> io::Result<Option<Facts>> {
    mapped(opi_os_security::handle_facts(handle)?).map(Some)
}

// Handle facts in the rules' shape
pub(crate) fn mapped(facts: HandleFacts) -> io::Result<Facts> {
    let user = opi_os_security::user_sid()?;
    let kind = if facts.reparse {
        EntryKind::Link
    } else if facts.folder {
        EntryKind::Folder
    } else {
        EntryKind::File
    };
    let owner = account_of(&facts.owner, &user);
    let entries: Option<Vec<AccessEntry>> = facts.access_list.map(|list| {
        list.iter()
            .map(|ace| AccessEntry {
                account: match &ace.sid {
                    // Grants access to the owner and no one else
                    Some(sid) if sid.is_owner_rights() => owner,
                    Some(sid) => account_of(sid, &user),
                    None => Account::Other(UNREAD_ACCOUNT),
                },
                access: match ace.kind {
                    AceKind::Allow => EntryAccess::Allow,
                    AceKind::Deny => EntryAccess::Deny,
                    AceKind::Other => EntryAccess::Unknown,
                },
                rights: ace.mask,
                inherited: ace.inherited,
                inherit_only: ace.inherit_only,
            })
            .collect()
    });
    // Own entry of the owner is not others access
    let bits = access_bits_of(entries.as_deref(), kind == EntryKind::Folder, Some(owner));
    Ok(Facts {
        kind,
        owner: account_number(owner),
        // Never the user's group: group bits always count
        group: u32::MAX,
        mode: 0o700 | bits,
        links: facts.links,
    })
}

// Account of a SID, another one numbered by the table
pub(crate) fn account_of(sid: &Sid, user: &Sid) -> Account {
    if sid == user {
        return Account::User;
    }
    if sid.is_system() {
        return Account::System;
    }
    if sid.is_administrators() {
        return Account::Administrators;
    }
    let mut table = accounts();
    let index = table
        .iter()
        .position(|known| known == sid)
        .unwrap_or_else(|| {
            table.push(sid.clone());
            table.len() - 1
        });
    let number = u32::try_from(index).map_or(u32::MAX, |index| index.saturating_add(FIRST_OTHER));
    Account::Other(number)
}

pub(crate) fn make_owner_only(handle: &File) -> io::Result<()> {
    opi_os_security::make_owner_only(handle)
}

pub(crate) fn open_entry(folder: &Folder, name: &OsStr, how: EntryOpen) -> io::Result<File> {
    let how = match how {
        EntryOpen::KeptLock => OpenAt::KeptLock,
        EntryOpen::Write => OpenAt::Write,
        EntryOpen::Read => OpenAt::Read,
        EntryOpen::Append => OpenAt::Append,
    };
    opi_os_security::open_at(folder, name, how)
}

pub(crate) fn create_new_at(folder: &Folder, name: &OsStr) -> io::Result<File> {
    opi_os_security::open_at(folder, name, OpenAt::CreateFile)
}

pub(crate) fn remove_at(folder: &Folder, name: &OsStr) -> io::Result<()> {
    opi_os_security::remove_at(folder, name)
}

pub(crate) fn rename_at(folder: &Folder, from: &OsStr, to: &OsStr) -> io::Result<()> {
    opi_os_security::rename_at(folder, from, to)
}

/// Sync the folder and say whether a sync was made
pub(crate) fn sync_folder(folder: &Folder) -> io::Result<bool> {
    opi_os_security::sync_folder(folder)?;
    Ok(true)
}

pub(crate) fn names(folder: &Folder) -> io::Result<Vec<OsString>> {
    opi_os_security::names(folder)
}

/// Last name never followed, for the guard
pub(crate) fn guard_flags(options: &mut OpenOptions) {
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}

pub(crate) fn keeps_access_lists(folder: &Folder) -> io::Result<bool> {
    opi_os_security::keeps_access_lists(folder)
}
