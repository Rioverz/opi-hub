//! Fixed GDB port per probe serial (kept in state folder across restarts)

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use crate::lifecycle::{
    Durability, FolderFound, Temporary, hub_log, read_guarded, write_private_atomic,
};

/// First GDB port of range (`OpenOCD` default)
pub(crate) const GDB_PORT_RANGE_START: u16 = 3333;
/// Port range size (more probes than a bench has)
pub(crate) const GDB_PORT_RANGE_SIZE: u16 = 32;
/// Port table file name in opi-hub state folder
pub(crate) const GDB_PORTS_FILE: &str = "gdb-ports.json";

/// Saved ports and range for new ones
///
/// Choose and save under own lock, never under opi-hub lock
#[derive(Debug)]
pub(crate) struct PortTable {
    path: PathBuf,
    first: u16,
    count: u16,
    saved: Mutex<BTreeMap<String, u16>>,
}

impl PortTable {
    /// Read `gdb-ports.json` in `state_dir` once
    ///
    /// Missing file is empty table
    /// Bad file logs one hub line, empty table replaced whole at next save
    ///   found: state folder check result from hub start
    pub(crate) fn load(state_dir: &Path, found: FolderFound, first: u16, count: u16) -> Self {
        let path = state_dir.join(GDB_PORTS_FILE);
        let saved = match read_guarded(&path, found) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                hub_log(&format!(
                    "gdb: port table {}: malformed, starting empty: {error}",
                    path.display()
                ));
                BTreeMap::new()
            }),
            Err(error) if error.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => {
                hub_log(&format!(
                    "gdb: port table {}: unreadable, starting empty: {error}",
                    path.display()
                ));
                BTreeMap::new()
            }
        };
        Self {
            path,
            first,
            count,
            saved: Mutex::new(saved),
        }
    }

    /// Saved port of `serial`, else lowest free range port (saved now)
    ///
    /// Failed save: one hub log line, port still used for this hub run
    ///   return: None when range is full
    pub(crate) fn port_for(&self, serial: &str) -> Option<u16> {
        let mut saved = self.saved.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&port) = saved.get(serial) {
            return Some(port);
        }
        let port = (0..self.count)
            .filter_map(|offset| self.first.checked_add(offset))
            .find(|port| !saved.values().any(|taken| taken == port))?;
        saved.insert(serial.to_owned(), port);
        if let Err(error) = self.save(&saved) {
            hub_log(&format!(
                "gdb: port table {}: not saved, port {port} kept for this run: {error}",
                self.path.display()
            ));
        }
        Some(port)
    }

    // Write whole table to temp name then rename (no reader sees half)
    fn save(&self, saved: &BTreeMap<String, u16>) -> std::io::Result<()> {
        let mut encoded = serde_json::to_vec_pretty(saved)?;
        encoded.push(b'\n');
        write_private_atomic(&self.path, &encoded, Temporary::Fixed, Durability::Plain)
    }
}
