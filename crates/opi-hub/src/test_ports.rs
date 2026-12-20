//! Test port runs reserved across test processes
//! (exclusive file lock per port, kept until the process ends)

use std::fs::{File, TryLockError};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU16, Ordering};

// Locks this process holds (OS drops them at exit, crashed or not)
static HELD: Mutex<Vec<File>> = Mutex::new(Vec::new());

// Lock count ports from next, below end, and return the first
// Check loopback too for holders outside these tests
pub(crate) fn free_ports(next: &AtomicU16, end: u16, count: u16) -> u16 {
    loop {
        let first = next.fetch_add(count, Ordering::Relaxed);
        assert!(first + count <= end, "no free test ports left");
        let locks: Option<Vec<File>> = (first..first + count).map(lock).collect();
        let free = |port| TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok();
        if let Some(locks) = locks
            && (first..first + count).all(free)
        {
            HELD.lock().unwrap().extend(locks);
            return first;
        }
    }
}

// Lock on the port's file, or None while another process holds it
fn lock(port: u16) -> Option<File> {
    let path = std::env::temp_dir().join(format!("opi-hub-test-port-{port}.lock"));
    let file = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    match file.try_lock() {
        Ok(()) => Some(file),
        Err(TryLockError::WouldBlock) => None,
        Err(TryLockError::Error(err)) => panic!("{}: {err}", path.display()),
    }
}
