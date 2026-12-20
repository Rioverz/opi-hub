//! One target registry per worker: built-ins, the opi-hub families file
// The hub names the file only when user families were accepted
use std::fmt;
use std::path::Path;

use opi_protocol::{families_file_digest, families_file_name};
use probe_rs::Target;
use probe_rs::config::{ChipFamily, Registry, RegistryError};
use sha2::{Digest, Sha256};

// Decode cap: a damaged length prefix cannot ask for more
const MAX_FAMILIES_BYTES: usize = 64 * 1024 * 1024;

/// Registry the worker attaches and looks targets up with
pub(crate) struct TargetRegistry(Registry);

impl Default for TargetRegistry {
    // Built-ins only, as when the hub names no file
    fn default() -> Self {
        Self(Registry::from_builtin_families())
    }
}

impl fmt::Debug for TargetRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TargetRegistry")
            .field("families", &self.0.families().len())
            .finish()
    }
}

impl TargetRegistry {
    pub(crate) fn registry(&self) -> &Registry {
        &self.0
    }

    pub(crate) fn get(&self, name: &str) -> Result<Target, RegistryError> {
        self.0.get_target_by_name(name)
    }
}

/// Built-ins plus every family of the hub file, in file order
///
/// Refuses a file whose name, sha256, encoding or families are wrong
pub(crate) fn from_file(path: &Path) -> Result<TargetRegistry, String> {
    let shown = path.display();
    let Some(name) = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| families_file_digest(name).is_some())
    else {
        return Err(format!("{shown}: name is not a families file"));
    };
    let bytes = std::fs::read(path).map_err(|error| format!("{shown}: {error}"))?;
    let actual = families_file_name(&Sha256::digest(&bytes).into());
    if actual != name {
        let digest = families_file_digest(&actual).unwrap_or_default();
        return Err(format!("{shown}: sha256 {digest} does not match its name"));
    }
    let config = bincode::config::standard().with_limit::<MAX_FAMILIES_BYTES>();
    let (families, used): (Vec<ChipFamily>, usize) =
        bincode::serde::decode_from_slice(&bytes, config)
            .map_err(|error| format!("{shown}: {error}"))?;
    if used != bytes.len() {
        return Err(format!(
            "{shown}: {} bytes follow the families",
            bytes.len() - used
        ));
    }
    let mut registry = Registry::from_builtin_families();
    for family in families {
        let name = family.name.clone();
        registry
            .add_target_family(family)
            .map_err(|error| format!("{shown}: family {name}: {error}"))?;
    }
    Ok(TargetRegistry(registry))
}
