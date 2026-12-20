//! POSIX answers: handle facts from std, `*at` calls from nix

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, open, openat, readlinkat, renameat};
use nix::sys::stat::{FileStat, Mode, SFlag, fstatat, mkdirat};
use nix::unistd::{Gid, Group, Uid, UnlinkatFlags, User, getuid, unlinkat};

use super::{EntryKind, EntryOpen, Facts, LOOSE_BITS};

pub(crate) type Folder = File;

// Owner-only file mode
pub(crate) const OWNER_ONLY_FILE: u32 = 0o600;

// Owner-only folder mode
const FOLDER_MODE: u32 = 0o700;

fn folder_flags() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC
}

#[expect(clippy::unnecessary_wraps, reason = "Windows answers none")]
pub(crate) fn user() -> Option<u32> {
    Some(getuid().as_raw())
}

pub(crate) fn user_name(uid: u32) -> Option<String> {
    User::from_uid(Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|user| user.name)
}

pub(crate) fn root(_: Option<&OsStr>) -> io::Result<Folder> {
    Ok(open("/", folder_flags(), Mode::empty())?.into())
}

pub(crate) fn open_folder(parent: &Folder, name: &OsStr, follow: bool) -> io::Result<Folder> {
    let mut flags = folder_flags();
    if !follow {
        flags |= OFlag::O_NOFOLLOW;
    }
    Ok(openat(parent, name, flags, Mode::empty())?.into())
}

/// Folder by path, no-follow on its own name, directory only
pub(crate) fn open_path(path: &Path) -> io::Result<Folder> {
    Ok(open(path, folder_flags() | OFlag::O_NOFOLLOW, Mode::empty())?.into())
}

pub(crate) fn make_folder(parent: &Folder, name: &OsStr) -> io::Result<()> {
    Ok(mkdirat(
        parent,
        name,
        Mode::from_bits_truncate(FOLDER_MODE),
    )?)
}

/// Missing folders on the path made 0700 (an existing one is kept)
pub(crate) fn make_path(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(FOLDER_MODE)
        .create(path)
}

pub(crate) fn try_clone(folder: &Folder) -> io::Result<Folder> {
    folder.try_clone()
}

/// Target of the link `name` in the folder, as written
pub(crate) fn read_link_at(folder: &Folder, name: &OsStr) -> io::Result<PathBuf> {
    Ok(readlinkat(folder, name)?.into())
}

/// Whether `gid` is the user's primary group with no other member
pub(crate) fn own_group(gid: u32) -> io::Result<bool> {
    let Some(account) = User::from_uid(getuid())? else {
        return Ok(false);
    };
    if account.gid.as_raw() != gid {
        return Ok(false);
    }
    let Some(group) = Group::from_gid(Gid::from_raw(gid))? else {
        return Ok(false);
    };
    Ok(members_alone(&group.mem, &account.name))
}

/// Whether each listed group member is `user` (none listed is alone)
pub(crate) fn members_alone(members: &[String], user: &str) -> bool {
    members.iter().all(|member| member == user)
}

pub(crate) fn exists_at(folder: &Folder, name: &OsStr) -> io::Result<bool> {
    Ok(stat_at(folder, name)?.is_some())
}

pub(crate) fn stat_at(folder: &Folder, name: &OsStr) -> io::Result<Option<Facts>> {
    match fstatat(folder, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat_facts(&stat))),
        Err(Errno::ENOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// No-follow facts of a path, none when missing
pub(crate) fn stat_path(path: &Path) -> io::Result<Option<Facts>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata_facts(&metadata))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn facts(handle: &File) -> io::Result<Option<Facts>> {
    Ok(Some(metadata_facts(&handle.metadata()?)))
}

pub(crate) fn make_owner_only(handle: &File) -> io::Result<()> {
    let mode = handle.metadata()?.mode();
    handle.set_permissions(Permissions::from_mode(mode & !LOOSE_BITS & 0o7777))
}

pub(crate) fn open_entry(folder: &Folder, name: &OsStr, how: EntryOpen) -> io::Result<File> {
    let access = match how {
        EntryOpen::KeptLock => OFlag::O_RDWR | OFlag::O_CREAT,
        EntryOpen::Write => OFlag::O_WRONLY | OFlag::O_CREAT,
        EntryOpen::Read => OFlag::O_RDONLY,
        EntryOpen::Append => OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_APPEND,
    };
    open_file_at(folder, name, access | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK)
}

pub(crate) fn create_new_at(folder: &Folder, name: &OsStr) -> io::Result<File> {
    let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW;
    open_file_at(folder, name, flags)
}

// File in the folder, owner-only when made, closed on exec
fn open_file_at(folder: &Folder, name: &OsStr, flags: OFlag) -> io::Result<File> {
    let mode = Mode::from_bits_truncate(OWNER_ONLY_FILE);
    Ok(openat(folder, name, flags | OFlag::O_CLOEXEC, mode)?.into())
}

pub(crate) fn remove_at(folder: &Folder, name: &OsStr) -> io::Result<()> {
    Ok(unlinkat(folder, name, UnlinkatFlags::NoRemoveDir)?)
}

pub(crate) fn rename_at(folder: &Folder, from: &OsStr, to: &OsStr) -> io::Result<()> {
    Ok(renameat(folder, from, folder, to)?)
}

/// The mode bounds every POSIX access-list entry
#[expect(clippy::unnecessary_wraps, reason = "Windows reads the volume")]
pub(crate) fn keeps_access_lists(_: &Folder) -> io::Result<bool> {
    Ok(true)
}

/// Sync the folder and say whether a sync was made
pub(crate) fn sync_folder(folder: &Folder) -> io::Result<bool> {
    folder.sync_all()?;
    Ok(true)
}

pub(crate) fn names(folder: &Folder) -> io::Result<Vec<OsString>> {
    let mut listing = Dir::openat(folder, ".", folder_flags(), Mode::empty())?;
    let mut names = Vec::new();
    for entry in listing.iter() {
        let name = entry?.file_name().to_bytes().to_vec();
        if name != b"." && name != b".." {
            names.push(OsString::from_vec(name));
        }
    }
    Ok(names)
}

/// No-follow on the last name and non-blocking, for the guard
pub(crate) fn guard_flags(options: &mut OpenOptions) {
    options.custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits());
}

fn metadata_facts(metadata: &fs::Metadata) -> Facts {
    let kind = metadata.file_type();
    Facts {
        kind: entry_kind(kind.is_symlink(), kind.is_file(), kind.is_dir()),
        owner: metadata.uid(),
        group: metadata.gid(),
        mode: metadata.mode(),
        links: metadata.nlink(),
    }
}

#[allow(clippy::useless_conversion, reason = "nlink is u32 on some targets")]
fn stat_facts(stat: &FileStat) -> Facts {
    let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
    Facts {
        kind: entry_kind(
            kind == SFlag::S_IFLNK,
            kind == SFlag::S_IFREG,
            kind == SFlag::S_IFDIR,
        ),
        owner: stat.st_uid,
        group: stat.st_gid,
        mode: stat.st_mode,
        links: u64::from(stat.st_nlink),
    }
}

fn entry_kind(link: bool, file: bool, folder: bool) -> EntryKind {
    if link {
        EntryKind::Link
    } else if file {
        EntryKind::File
    } else if folder {
        EntryKind::Folder
    } else {
        EntryKind::Other
    }
}
