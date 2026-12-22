//! Public catalog types (platform, transport, status)

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::TargetError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPlatform {
    Windows,
    Linux,
}

pub fn user_target_directory(
    platform: HostPlatform,
    environment: &BTreeMap<String, String>,
) -> Result<PathBuf, TargetError> {
    match platform {
        HostPlatform::Windows => environment
            .get("LOCALAPPDATA")
            .map(|root| Path::new(root).join("OPI").join("targets"))
            .ok_or_else(|| TargetError::UserDirectory("LOCALAPPDATA is not set".into())),
        HostPlatform::Linux => {
            if let Some(root) = environment
                .get("XDG_DATA_HOME")
                .filter(|value| !value.is_empty())
            {
                return Ok(Path::new(root).join("opi").join("targets"));
            }
            environment
                .get("HOME")
                .map(|root| Path::new(root).join(".local/share/opi/targets"))
                .ok_or_else(|| {
                    TargetError::UserDirectory("neither XDG_DATA_HOME nor HOME is set".into())
                })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogSource {
    BuiltIn,
    User,
    Correction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Swd,
    Jtag,
    Cjtag,
    CjtagShort,
}

/// Offline catalog target (before any probe is attached)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    pub target: String,
    pub family: String,
    pub source: CatalogSource,
}
