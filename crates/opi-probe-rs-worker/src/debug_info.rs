//! Debug info of ELF loaded for attached session (parsed once, kept)
use std::fmt;

use opi_protocol::TargetStateKnowledge::Known;
use opi_protocol::{WorkerErrorCode, WorkerReply};
use probe_rs_debug::{DebugError, DebugInfo};

use crate::failure::error;

/// Parsed debug info worker keeps for its session
pub(crate) struct LoadedDebugInfo {
    // Maps ELF file for as long as it lives
    info: DebugInfo,
    /// Length of ELF file it was parsed from
    pub(crate) elf_bytes: u64,
}

impl LoadedDebugInfo {
    /// Parsed debug info the stack walk reads
    pub(crate) fn info(&self) -> &DebugInfo {
        &self.info
    }
}

// Probe-rs type has no Debug (adapter derives it)
impl fmt::Debug for LoadedDebugInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedDebugInfo")
            .field("elf_bytes", &self.elf_bytes)
            .finish_non_exhaustive()
    }
}

/// Parse ELF at `elf_path` and keep it in `held`
///
/// Failed read or parse leaves `held` as it was
///   `image_staging_failed`: file cannot be read
///   `invalid_debug_info`: probe-rs cannot parse it
pub(crate) fn load(held: &mut Option<LoadedDebugInfo>, elf_path: &str) -> WorkerReply {
    let elf_bytes = match std::fs::metadata(elf_path) {
        Ok(file) => file.len(),
        Err(failure) => return error(WorkerErrorCode::ImageStagingFailed, &failure, Known),
    };
    match DebugInfo::from_file(elf_path) {
        Ok(info) => {
            *held = Some(LoadedDebugInfo { info, elf_bytes });
            WorkerReply::DebugInfoLoaded { elf_bytes }
        }
        Err(failure @ DebugError::Io(_)) => {
            error(WorkerErrorCode::ImageStagingFailed, &failure, Known)
        }
        Err(failure) => error(WorkerErrorCode::InvalidDebugInfo, &failure, Known),
    }
}
