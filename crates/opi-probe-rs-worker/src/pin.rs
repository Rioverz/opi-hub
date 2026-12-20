//! probe-rs fork pins and compile-time checks of copied values
use std::sync::OnceLock;

use opi_protocol::{
    CMSIS_DAP_USB_TIMEOUT_MS, FLASH_BLANK_CHECK_STEP, FLASH_FIXED_STEP, JLINK_USB_TIMEOUT_MS,
    STLINK_USB_TIMEOUT_MS, STLINK_WAIT_ATTEMPTS, STLINK_WAIT_BACKOFF_US,
};
use probe_rs::flashing::{BLANK_CHECK_TIMEOUT, READ_FLASH_TIMEOUT, VERIFY_TIMEOUT};
use probe_rs::probe::{cmsisdap, jlink, stlink};

// Each probe-rs value the opi-hub deadline math copies must match it
const _: () = assert!(
    cmsisdap::DEFAULT_USB_TIMEOUT.as_millis() == CMSIS_DAP_USB_TIMEOUT_MS as u128,
    "CMSIS-DAP USB timeout differs from CMSIS_DAP_USB_TIMEOUT_MS"
);
const _: () = assert!(
    stlink::USB_TIMEOUT.as_millis() == STLINK_USB_TIMEOUT_MS as u128,
    "ST-LINK USB timeout differs from STLINK_USB_TIMEOUT_MS"
);
const _: () = assert!(
    jlink::TIMEOUT_DEFAULT.as_millis() == JLINK_USB_TIMEOUT_MS as u128,
    "jlink driver USB timeout differs from JLINK_USB_TIMEOUT_MS"
);
const _: () = assert!(
    stlink::WAIT_RETRY_ATTEMPTS == STLINK_WAIT_ATTEMPTS,
    "ST-LINK WAIT attempts differ from STLINK_WAIT_ATTEMPTS"
);
const _: () = assert!(
    stlink::WAIT_RETRY_FIRST_BACKOFF.as_micros() == STLINK_WAIT_BACKOFF_US as u128,
    "ST-LINK WAIT back-off differs from STLINK_WAIT_BACKOFF_US"
);
const _: () = assert!(
    READ_FLASH_TIMEOUT.as_millis() == FLASH_FIXED_STEP.as_millis(),
    "flash read timeout differs from FLASH_FIXED_STEP"
);
const _: () = assert!(
    VERIFY_TIMEOUT.as_millis() == FLASH_FIXED_STEP.as_millis(),
    "flash verify timeout differs from FLASH_FIXED_STEP"
);
const _: () = assert!(
    BLANK_CHECK_TIMEOUT.as_millis() == FLASH_BLANK_CHECK_STEP.as_millis(),
    "blank check timeout differs from FLASH_BLANK_CHECK_STEP"
);

// Root Cargo.toml (pins probe-rs fork rev and crate version)
pub(crate) const WORKSPACE_MANIFEST: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"));

// Pinned fork revision (read once from root Cargo.toml)
pub(crate) fn fork_revision() -> &'static str {
    static REVISION: OnceLock<String> = OnceLock::new();
    REVISION.get_or_init(|| {
        pinned_revision(WORKSPACE_MANIFEST)
            .unwrap_or_else(|problem| panic!("root Cargo.toml: {problem}"))
    })
}

// Rev of probe-rs dependency line (40 lowercase hex, or error)
// Only one-line form of root manifest read (table form refused)
// (Python reader tools/fork_revision.py reads table form)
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

// Built probe-rs crate version (printed by --identity, read once)
pub(crate) fn probe_rs_version() -> &'static str {
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION.get_or_init(|| {
        pinned_version(WORKSPACE_MANIFEST)
            .unwrap_or_else(|problem| panic!("root Cargo.toml: {problem}"))
    })
}

// Version of probe-rs dependency line (exactly =MAJOR.MINOR.PATCH)
// Returned without leading equals sign, or error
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
