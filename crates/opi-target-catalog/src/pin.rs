//! probe-rs pins (fork, version, upstream) from workspace manifest

use std::sync::OnceLock;

// Root Cargo.toml (pins probe-rs fork, version and upstream base)
pub(crate) const WORKSPACE_MANIFEST: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"));

// Pinned fork revision (read once)
pub(crate) fn opi_fork_revision() -> &'static str {
    static REVISION: OnceLock<String> = OnceLock::new();
    REVISION.get_or_init(|| {
        pinned_revision(WORKSPACE_MANIFEST)
            .unwrap_or_else(|problem| panic!("root Cargo.toml: {problem}"))
    })
}

// Parse probe-rs rev (one-line form only, table form refused)
//   return: 40 lower-case hex or problem text
pub(crate) fn pinned_revision(manifest: &str) -> Result<String, &'static str> {
    let line = manifest
        .lines()
        .find(|line| line.starts_with("probe-rs = {"))
        .ok_or("no probe-rs dependency line")?;
    let (_, rest) = line
        .split_once("rev = \"")
        .ok_or("the probe-rs line has no rev")?;
    let (revision, _) = rest
        .split_once('"')
        .ok_or("the probe-rs rev is not closed")?;
    if revision.len() == 40
        && revision
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(revision.to_owned())
    } else {
        Err("the probe-rs rev is not 40 lower-case hex")
    }
}

// Pinned probe-rs version (read once)
pub(crate) fn probe_rs_version() -> &'static str {
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION.get_or_init(|| {
        pinned_version(WORKSPACE_MANIFEST)
            .unwrap_or_else(|problem| panic!("root Cargo.toml: {problem}"))
    })
}

// Parse probe-rs version (exactly =MAJOR.MINOR.PATCH)
//   return: version without = or problem text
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

// Pinned upstream base revision (read once)
pub(crate) fn upstream_revision() -> &'static str {
    static REVISION: OnceLock<String> = OnceLock::new();
    REVISION.get_or_init(|| {
        pinned_upstream(WORKSPACE_MANIFEST)
            .unwrap_or_else(|problem| panic!("root Cargo.toml: {problem}"))
    })
}

// Parse upstream-revision in probe-rs-fork metadata table
//   return: 40 lower-case hex or problem text
pub(crate) fn pinned_upstream(manifest: &str) -> Result<String, &'static str> {
    let mut lines = manifest
        .lines()
        .skip_while(|line| *line != "[workspace.metadata.probe-rs-fork]");
    lines
        .next()
        .ok_or("no [workspace.metadata.probe-rs-fork] table")?;
    let value = lines
        .take_while(|line| !line.starts_with('['))
        .find_map(|line| line.strip_prefix("upstream-revision = \""))
        .ok_or("the probe-rs-fork table has no upstream-revision")?;
    let (revision, _) = value
        .split_once('"')
        .ok_or("the upstream-revision is not closed")?;
    if revision.len() == 40
        && revision
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(revision.to_owned())
    } else {
        Err("the upstream-revision is not 40 lower-case hex")
    }
}

/// probe-rs base the workspace pins (crate version, fork, upstream)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeRsPin {
    /// Crate version without the `=` (MAJOR.MINOR.PATCH)
    pub version: &'static str,
    /// OPI fork revision, 40 lower-case hex
    pub fork_revision: &'static str,
    /// Upstream base revision, 40 lower-case hex
    pub upstream_revision: &'static str,
}

/// Pinned probe-rs base, read once (panics on a bad pin)
pub fn probe_rs_pin() -> ProbeRsPin {
    ProbeRsPin {
        version: probe_rs_version(),
        fork_revision: opi_fork_revision(),
        upstream_revision: upstream_revision(),
    }
}
