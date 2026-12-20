use std::fs::{File, TryLockError};
use std::io::{self, Write};

use opi_crash::private::{EntryOpen, PrivateFolder};

/// State lock file (kept for good, OS frees lock when holder dies)
pub const STATE_LOCK_FILE: &str = "hub.state.lock";

/// Open the kept lock file and lock it, None while held
pub fn lock_kept(folder: &PrivateFolder, name: &str) -> io::Result<Option<File>> {
    let instance = folder.open_entry(name, EntryOpen::KeptLock)?;
    match instance.try_lock() {
        Ok(()) => Ok(Some(instance)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

/// Take the state lock and write own pid in it, None while held
pub fn lock_state(state: &PrivateFolder) -> io::Result<Option<File>> {
    let Some(mut lock) = lock_kept(state, STATE_LOCK_FILE)? else {
        return Ok(None);
    };
    lock.set_len(0)?;
    lock.write_all(format!("{}\n", std::process::id()).as_bytes())?;
    Ok(Some(lock))
}
