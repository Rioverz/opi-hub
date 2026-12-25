//! Saved opi-hub pins of named key files (read checked, written locked)

use std::io;
use std::path::Path;
use std::sync::Arc;

use opi_crash::private::{CLOSE_PARENT, EntryReason, FolderKind, FolderRefusal, PrivateFolder};
use opi_crash::{Durability, Temporary};
use opi_identity::{Fingerprint, lock_kept};
use opi_protocol::HostOs;
use serde::{Deserialize, Serialize};

use crate::error::AccessError;

/// Saved pins in the state folder
pub(crate) const CLIENT_PINS_FILE: &str = "client-pins.json";
/// Lock a pin save holds (never the state lock of the hub)
pub(crate) const CLIENT_PINS_LOCK: &str = "client-pins.lock";
/// Error text the client gives a pin lock another client holds
pub(crate) const PINS_HELD: &str = "held by another client";
/// Store format this client reads and writes
const PINS_FORMAT: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct Store {
    // Old stores name it schema
    #[serde(alias = "schema")]
    format: u32,
    pins: Vec<Pin>,
}

// Key file path, matched per host, and its pin
#[derive(Debug, Serialize, Deserialize)]
struct Pin {
    path: String,
    #[serde(with = "colon_form")]
    fingerprint: Fingerprint,
}

// A pin as its colon form text, refused when the text does not read
mod colon_form {
    use opi_identity::Fingerprint;
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub(super) fn serialize<S: Serializer>(pin: &Fingerprint, to: S) -> Result<S::Ok, S::Error> {
        to.collect_str(pin)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Fingerprint, D::Error> {
        String::deserialize(from)?
            .parse()
            .map_err(de::Error::custom)
    }
}

/// Pin saved for a resolved key file, none when no store
///
///   return: the store error for a store or folder that does not read
pub(crate) fn saved_pin(
    state_dir: &Path,
    resolved: &Path,
) -> Result<Option<Fingerprint>, AccessError> {
    saved_pin_on(HostOs::current(), state_dir, resolved)
}

/// Save pin of a resolved key file under pins lock, one per file
///
///   return: the store error for a held lock, a store that does not
///           read or a failed write (the store left as it was)
pub(crate) fn save_pin(
    state_dir: &Path,
    resolved: &str,
    pin: Fingerprint,
) -> Result<(), AccessError> {
    save_pin_on(HostOs::current(), state_dir, resolved, pin)
}

// Same key file on this host (ASCII case folded on Windows)
//   Case-sensitive Windows folders share one pin
fn same_key_file(host: HostOs, saved: &str, resolved: &str) -> bool {
    match host {
        HostOs::Windows => saved.eq_ignore_ascii_case(resolved),
        HostOs::Linux | HostOs::Unsupported => saved == resolved,
    }
}

fn saved_pin_on(
    host: HostOs,
    state_dir: &Path,
    resolved: &Path,
) -> Result<Option<Fingerprint>, AccessError> {
    let store_path = state_dir.join(CLIENT_PINS_FILE);
    let folder = match PrivateFolder::check_read_only(state_dir, FolderKind::State) {
        Ok(folder) => folder,
        // No state folder yet, so no pins
        Err(FolderRefusal::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(refusal) => return Err(refused_store(&store_path, refusal)),
    };
    let Some(store) = read_store(&folder, &store_path)? else {
        return Ok(None);
    };
    // A path that is not UTF-8 is never saved
    let Some(resolved) = resolved.to_str() else {
        return Ok(None);
    };
    // Exact spelling first for a store saved before the fold
    let saved = store
        .pins
        .iter()
        .find(|pin| pin.path == resolved)
        .or_else(|| {
            store
                .pins
                .iter()
                .find(|pin| same_key_file(host, &pin.path, resolved))
        });
    Ok(saved.map(|pin| pin.fingerprint))
}

fn save_pin_on(
    host: HostOs,
    state_dir: &Path,
    resolved: &str,
    pin: Fingerprint,
) -> Result<(), AccessError> {
    let store_path = state_dir.join(CLIENT_PINS_FILE);
    let folder = PrivateFolder::check(state_dir, FolderKind::State)
        .map_err(|refusal| refused_store(&store_path, refusal))?;
    let lock_path = state_dir.join(CLIENT_PINS_LOCK);
    let Some(_lock) = lock_kept(&folder, CLIENT_PINS_LOCK).map_err(|error| {
        // A refused lock file comes back inside the I/O error
        let refusal = error.downcast().unwrap_or_else(FolderRefusal::Io);
        refused_store(&lock_path, refusal)
    })?
    else {
        let held = io::Error::new(io::ErrorKind::WouldBlock, PINS_HELD);
        return Err(pin_store(&lock_path, held));
    };
    let mut store = read_store(&folder, &store_path)?.unwrap_or_else(|| Store {
        format: PINS_FORMAT,
        pins: Vec::new(),
    });
    store
        .pins
        .retain(|saved| !same_key_file(host, &saved.path, resolved));
    store.pins.push(Pin {
        path: resolved.to_owned(),
        fingerprint: pin,
    });
    let bytes = serde_json::to_vec_pretty(&store)
        .map_err(|error| pin_store(&store_path, io::Error::other(error)))?;
    folder
        .write_entry(
            CLIENT_PINS_FILE,
            &bytes,
            Temporary::Fixed,
            Durability::Synced,
        )
        .map_err(|error| pin_store(&store_path, error))
}

// Store in the folder, none when the file is missing
fn read_store(folder: &PrivateFolder, store_path: &Path) -> Result<Option<Store>, AccessError> {
    let read = folder
        .read_entry(CLIENT_PINS_FILE)
        .map_err(|refusal| refused_store(store_path, refusal))?;
    read.map(|bytes| parse_store(&bytes, store_path))
        .transpose()
}

// Store of read bytes, JSON of this format with pins that read
fn parse_store(bytes: &[u8], path: &Path) -> Result<Store, AccessError> {
    let store: Store =
        serde_json::from_slice(bytes).map_err(|error| pin_store(path, invalid(error)))?;
    if store.format != PINS_FORMAT {
        let text = format!("format {} is not one this client reads", store.format);
        return Err(pin_store(path, invalid(text)));
    }
    Ok(store)
}

pub(crate) fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

pub(crate) fn pin_store(path: &Path, source: io::Error) -> AccessError {
    AccessError::PinStore {
        path: path.to_path_buf(),
        advice: None,
        source: Arc::new(source),
    }
}

// Refused pins file or folder (no hub setting moves the pins)
fn refused_store(path: &Path, refusal: FolderRefusal) -> AccessError {
    let folder = |path: &Path, reason| format!("the folder {} {reason}", path.display());
    let (shown, advice) = match &refusal {
        FolderRefusal::Owner { path, owner, .. } => {
            let reason = EntryReason::Owner(*owner);
            (folder(path, reason), Some(reason.advice()))
        }
        FolderRefusal::Folder { path, reason, .. } => {
            (folder(path, *reason), Some(reason.advice()))
        }
        FolderRefusal::Entry { reason, .. } => (format!("it {reason}"), Some(reason.advice())),
        FolderRefusal::Parent { path, reason, .. } => (
            format!("{}, a folder above it, {reason}", path.display()),
            matches!(reason, EntryReason::Rights(_)).then_some(CLOSE_PARENT),
        ),
        FolderRefusal::OwnerOnly { .. } | FolderRefusal::Io(_) => {
            return pin_store(path, refusal.into());
        }
    };
    AccessError::PinStore {
        path: path.to_path_buf(),
        advice,
        source: Arc::new(io::Error::new(io::ErrorKind::PermissionDenied, shown)),
    }
}

#[cfg(test)]
mod tests;
