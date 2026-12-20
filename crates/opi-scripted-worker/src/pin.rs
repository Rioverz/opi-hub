//! Probe-rs version pin from workspace manifest

use std::sync::OnceLock;

// Root Cargo.toml (its probe-rs line pins crate version)
pub(crate) const WORKSPACE_MANIFEST: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"));

// Pinned probe-rs version (read once from root Cargo.toml)
pub(crate) fn probe_rs_version() -> &'static str {
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION.get_or_init(|| {
        pinned_version(WORKSPACE_MANIFEST)
            .unwrap_or_else(|problem| panic!("root Cargo.toml: {problem}"))
    })
}

// Probe-rs line version (exact =MAJOR.MINOR.PATCH) or why not
pub(crate) fn pinned_version(manifest: &str) -> Result<String, &'static str> {
    let line = manifest
        .lines()
        .find(|line| line.starts_with("probe-rs = {"))
        .ok_or("no probe-rs dependency line")?;
    let (_, rest) = line
        .split_once("version = \"")
        .ok_or("the probe-rs line has no version")?;
    let (requirement, _) = rest
        .split_once('"')
        .ok_or("the probe-rs version is not closed")?;
    let version = requirement
        .strip_prefix('=')
        .ok_or("the probe-rs version is not =MAJOR.MINOR.PATCH")?;
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        Ok(version.to_owned())
    } else {
        Err("the probe-rs version is not =MAJOR.MINOR.PATCH")
    }
}
