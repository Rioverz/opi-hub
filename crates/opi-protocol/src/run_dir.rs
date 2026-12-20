//! Per-user opi-hub file paths for opi-hub and clients (caller reads env)

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{DISCOVERY_FILE, SessionId, SessionProbe, TargetIdentity};

mod linux;
mod unsupported;
mod windows;

/// Host family the per-user rule depends on
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    Windows,
    Linux,
    /// OS with no module (the hub will not start)
    Unsupported,
}

impl HostOs {
    /// OS of this build (an OS with no module is Unsupported)
    pub fn current() -> Self {
        if cfg!(windows) {
            HostOs::Windows
        } else if cfg!(target_os = "linux") {
            HostOs::Linux
        } else {
            HostOs::Unsupported
        }
    }
}

/// opi-hub lock and discovery file folder (`run_dir`) and log folder
///
/// As the rule gives them, not absolute (that reads current directory)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubPaths {
    pub run_dir: PathBuf,
    pub log_dir: PathBuf,
}

impl HubPaths {
    /// Paths for a data dir root, else per-user paths of `os`
    ///
    /// Root from `--data-dir` or `OPI_HUB_DATA_DIR` (empty variable unset)
    /// Reads nothing (caller passes the environment)
    pub fn for_user(
        data_dir: Option<&Path>,
        environment: &BTreeMap<String, OsString>,
        os: HostOs,
    ) -> Result<Self, NoUserDirectory> {
        let (run_dir, state_dir) = folders(data_dir, environment, os)?;
        Ok(Self {
            run_dir,
            log_dir: state_dir.join("logs"),
        })
    }

    /// opi-hub state folder kept across restarts (parent of `logs`)
    ///
    /// `--data-dir` root, else on Windows the `OPI\Hub` root
    /// On Linux `$XDG_STATE_HOME/opi-hub` or `~/.local/state/opi-hub`
    pub fn state_dir(
        data_dir: Option<&Path>,
        environment: &BTreeMap<String, OsString>,
        os: HostOs,
    ) -> Result<PathBuf, NoUserDirectory> {
        folders(data_dir, environment, os).map(|(_, state_dir)| state_dir)
    }

    /// State folder of a client account (no data root override)
    ///
    /// The pin store lives here, whatever `OPI_HUB_DATA_DIR` says
    pub fn default_state_dir(
        environment: &BTreeMap<String, OsString>,
        os: HostOs,
    ) -> Result<PathBuf, NoUserDirectory> {
        Self::state_dir(None, environment, os)
    }

    pub fn discovery_path(&self) -> PathBuf {
        discovery_path_in(&self.run_dir)
    }
}

/// Discovery file of a hub run dir, the one place the join lives
pub fn discovery_path_in(run_dir: &Path) -> PathBuf {
    run_dir.join(DISCOVERY_FILE)
}

// Run folder and state folder of the per-user rule
fn folders(
    data_dir: Option<&Path>,
    environment: &BTreeMap<String, OsString>,
    os: HostOs,
) -> Result<(PathBuf, PathBuf), NoUserDirectory> {
    if let Some(root) = data_dir {
        return Ok((root.to_path_buf(), root.to_path_buf()));
    }
    (rules(os).folders)(environment)
}

// Variable as a path (an empty one counts as unset)
fn set(environment: &BTreeMap<String, OsString>, name: &str) -> Option<PathBuf> {
    environment
        .get(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

// Run folder and state folder from the environment
type FoldersFn = fn(&BTreeMap<String, OsString>) -> Result<(PathBuf, PathBuf), NoUserDirectory>;

// Folder rules one OS module gives
struct OsRules {
    folders: FoldersFn,
}

// The one place that picks the module of an OS
fn rules(os: HostOs) -> OsRules {
    match os {
        HostOs::Windows => windows::RULES,
        HostOs::Linux => linux::RULES,
        HostOs::Unsupported => unsupported::RULES,
    }
}

/// No per-user directory (message names the unset variables)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoUserDirectory(pub &'static str);

impl fmt::Display for NoUserDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for NoUserDirectory {}

const FAMILIES_FILE_PREFIX: &str = "target-families-";
const FAMILIES_FILE_SUFFIX: &str = ".bin";
const SHA256_HEX_LEN: usize = 64;

/// opi-hub target families file name for the sha256 of its bytes
pub fn families_file_name(sha256: &[u8; 32]) -> String {
    let mut name = String::from(FAMILIES_FILE_PREFIX);
    for byte in sha256 {
        let _ = write!(name, "{byte:02x}");
    }
    name.push_str(FAMILIES_FILE_SUFFIX);
    name
}

/// Lowercase hex sha256 a families file name carries, else `None`
pub fn families_file_digest(name: &str) -> Option<&str> {
    name.strip_prefix(FAMILIES_FILE_PREFIX)?
        .strip_suffix(FAMILIES_FILE_SUFFIX)
        .filter(|digest| {
            digest.len() == SHA256_HEX_LEN
                && digest
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// opi-hub log file name in the log folder
pub const HUB_LOG_FILE: &str = "hub.log";
/// Name the hub log rolls over to, once
pub const HUB_LOG_ROLLED_FILE: &str = "hub.log.1";
/// Session files folder in the log folder
pub const SESSIONS_DIR: &str = "sessions";
/// Session file suffix, a rolled segment adds a dot and its number
pub const SESSION_FILE_SUFFIX: &str = ".jsonl";

/// Session file format number (segment header `format`)
///
/// Raised only by a change readers cannot ignore
pub const SESSION_FILE_FORMAT: u32 = 2;

// Format of headers without a format member
const FORMAT_BEFORE_MEMBER: u32 = 1;

/// Session file name `<start>-<session>.jsonl`, segments add `.<n>`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionFileName {
    /// First event's Unix time in milliseconds
    pub start: u64,
    pub session: SessionId,
    /// None for the current file, else the rolled segment, at least 1
    pub segment: Option<u64>,
}

impl SessionFileName {
    /// Name read back, None unless the hub could have written it
    pub fn parse(name: &str) -> Option<Self> {
        let (stem, segment) = if let Some(stem) = name.strip_suffix(SESSION_FILE_SUFFIX) {
            (stem, None)
        } else {
            let (stem, segment) = name.rsplit_once('.')?;
            let stem = stem.strip_suffix(SESSION_FILE_SUFFIX)?;
            if segment.is_empty() || !segment.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            (
                stem,
                Some(segment.parse().ok().filter(|&segment| segment >= 1)?),
            )
        };
        let (start, session) = stem.split_once('-')?;
        if start.is_empty() || !start.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        Some(Self {
            start: start.parse().ok()?,
            session: session.parse().ok()?,
            segment,
        })
    }
}

impl fmt::Display for SessionFileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            start,
            session,
            segment,
        } = self;
        match segment {
            Some(segment) => write!(f, "{start}-{session}{SESSION_FILE_SUFFIX}.{segment}"),
            None => write!(f, "{start}-{session}{SESSION_FILE_SUFFIX}"),
        }
    }
}

/// Params of the segment header line that starts each session file
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentHeader {
    pub session_id: SessionId,
    pub first_event_seq: u64,
    pub values: bool,
    pub target: Option<TargetIdentity>,
    pub probe: Option<SessionProbe>,
    /// File format number (header without it reads as 1)
    #[serde(default = "first_format")]
    pub format: u32,
}

fn first_format() -> u32 {
    FORMAT_BEFORE_MEMBER
}
