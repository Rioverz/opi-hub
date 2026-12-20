//! Crash-record test helpers for this crate's and the clients' tests

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

// Shorter values match too much text to mean anything
const HOME_MIN_LEN: usize = 2;
const USER_MIN_LEN: usize = 3;
const HOME_VARS: [&str; 2] = ["HOME", "USERPROFILE"];
const USER_VARS: [&str; 2] = ["USER", "USERNAME"];

/// Account a root run gives a file or folder it must refuse
#[cfg(unix)]
pub const OTHER_UID: u32 = 65534;

/// Owner-only file rights (unix permission bits)
#[cfg(unix)]
pub const OWNER_ONLY_FILE: u32 = 0o600;

/// Folder rights every account may change
#[cfg(unix)]
pub const OPEN_FOLDER: u32 = 0o777;

/// Open folder rights with the sticky bit
#[cfg(unix)]
pub const STICKY_OPEN_FOLDER: u32 = 0o1777;

/// Whether this process runs as root (root runs give files away)
#[cfg(unix)]
pub fn is_root() -> bool {
    nix::unistd::Uid::effective().is_root()
}

/// Set the rights of a path (unix permission bits)
#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// Rights of a path, file type bits left out
#[cfg(unix)]
pub fn mode(path: &Path) -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata(path)?.mode() & 0o7777)
}

/// Take and reset the write steps this thread made
pub fn take_write_steps() -> Vec<&'static str> {
    crate::WRITE_STEPS.take()
}

/// Lines of stderr that start with prefix
pub fn lines_with(stderr: &[u8], prefix: &str) -> Vec<String> {
    String::from_utf8_lossy(stderr)
        .lines()
        .filter(|line| line.starts_with(prefix))
        .map(str::to_owned)
        .collect()
}

/// Every file under dir at any depth, folders left out, sorted
pub fn files_under(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let mut folders = vec![dir.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder)? {
            let path = entry?.path();
            if path.is_dir() {
                folders.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

/// Home folder and user name values found in text, raw or JSON-escaped
pub fn user_traces(text: &str) -> Vec<String> {
    set_values(HOME_VARS, HOME_MIN_LEN)
        .chain(set_values(USER_VARS, USER_MIN_LEN))
        .filter(|value| {
            text.contains(value.as_str()) || text.contains(&value.replace('\\', "\\\\"))
        })
        .collect()
}

// Values of the set variables at least min_len bytes long
fn set_values(names: [&'static str; 2], min_len: usize) -> impl Iterator<Item = String> {
    names
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|value| value.to_string_lossy().into_owned())
        .filter(move |value| value.len() >= min_len)
}
