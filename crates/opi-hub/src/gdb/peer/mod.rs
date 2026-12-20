//! Door peer account seam (one module per OS behind one trait)

#[cfg(target_os = "linux")]
pub(crate) mod linux;
mod unsupported;
#[cfg_attr(
    all(not(windows), not(test)),
    expect(dead_code, reason = "only a Windows build reads the TCP table")
)]
pub(crate) mod windows;

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use opi_protocol::HostOs;

/// Why a peer account is unknown
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "some variants come only from the Linux module")
)]
pub(crate) enum UnknownReason {
    /// No socket of the connection found (peer gone or not on this PC)
    NoRow,
    /// Kernel answer unreadable or an error
    Unparsed(Unreadable),
    /// OS with no account check
    Unsupported,
    /// No process owns the connection row as from WSL or a VM
    NoProcess,
    /// Process found but its OS account unreadable
    ProcessUnreadable {
        pid: u32,
        program: Option<String>,
        cause: Unreadable,
    },
    /// Row or process changed during the check
    Changed {
        pid: Option<u32>,
        program: Option<String>,
    },
}

/// Cause of an unreadable answer (for the opi-hub log line)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "some variants come only from the Linux module")
)]
pub(crate) enum Unreadable {
    /// Socket call or kernel error number
    Errno(i32),
    /// Reply that does not decode
    Decode(&'static str),
    /// Query task panicked
    QueryPanicked,
    /// Windows error code
    Win32(i32),
}

/// Account of a door connection's peer
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(not(target_os = "linux"), not(windows), not(test)),
    expect(dead_code, reason = "only the Linux and Windows modules give these")
)]
pub(crate) enum Peer {
    /// opi-hub's own OS account
    Same,
    /// Another OS account (name or uid when it has none)
    Other {
        account: String,
        /// Peer process number where the OS gives one
        pid: Option<u32>,
    },
    Unknown {
        reason: UnknownReason,
    },
}

/// Account of the loopback listener on a port
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(not(target_os = "linux"), not(windows), not(test)),
    expect(dead_code, reason = "only the Linux and Windows modules give these")
)]
pub(crate) enum Holder {
    Same,
    Other {
        account: String,
    },
    /// No listener found, or the cause its account was unreadable
    Unknown(Option<Unreadable>),
}

/// Peer account answers of one OS
pub(crate) trait PeerAccounts: Send + Sync + fmt::Debug {
    /// Account of the peer of an accepted connection
    ///
    ///   local: door end of the connection
    ///   remote: peer end of the connection
    fn peer(&self, local: SocketAddr, remote: SocketAddr) -> Peer;
    /// Account of the loopback or wildcard listener on `port`
    fn listener(&self, port: u16) -> Holder;
    /// opi-hub's own account name for the refusal texts
    fn own_account(&self) -> &str;
}

/// OS module for `os`, each OS by its own arm
pub(crate) fn select(os: HostOs) -> Arc<dyn PeerAccounts> {
    match os {
        HostOs::Linux => linux_module(),
        HostOs::Windows => windows_module(),
        HostOs::Unsupported => Arc::new(unsupported::Unsupported),
    }
}

#[cfg(windows)]
fn windows_module() -> Arc<dyn PeerAccounts> {
    Arc::new(windows::Windows::new(windows::OsCalls))
}

// Windows asked of a build without the Windows calls
#[cfg(not(windows))]
fn windows_module() -> Arc<dyn PeerAccounts> {
    Arc::new(unsupported::Unsupported)
}

#[cfg(target_os = "linux")]
fn linux_module() -> Arc<dyn PeerAccounts> {
    Arc::new(linux::Linux::new())
}

// Linux asked of a build without the Linux module
#[cfg(not(target_os = "linux"))]
fn linux_module() -> Arc<dyn PeerAccounts> {
    Arc::new(unsupported::Unsupported)
}

/// GDB text refusing a peer (None for the hub's own account)
pub(crate) fn refusal_text(peer: &Peer, hub: &str) -> Option<String> {
    match peer {
        Peer::Same => None,
        Peer::Other { account, .. } => Some(format!(
            "opi-hub: this GDB door belongs to OS account {hub}; your debugger runs as {account}. \
             Start OPI as {account}, or run the debugger as {hub}."
        )),
        Peer::Unknown {
            reason: UnknownReason::NoRow,
        } => Some(
            "opi-hub: this connection's socket was not found on this PC, so the door refuses it. \
             Connect the debugger again from this PC."
                .to_owned(),
        ),
        Peer::Unknown {
            reason: UnknownReason::NoProcess,
        } => Some(
            "opi-hub: this connection comes from outside this PC's processes (WSL or a VM), so \
             the door refuses it. Run the debugger on Windows."
                .to_owned(),
        ),
        Peer::Unknown {
            reason:
                UnknownReason::Unparsed(_)
                | UnknownReason::Unsupported
                | UnknownReason::Changed { pid: None, .. },
        } => Some(unreadable_text("a process", hub)),
        Peer::Unknown {
            reason:
                UnknownReason::ProcessUnreadable { pid, program, .. }
                | UnknownReason::Changed {
                    pid: Some(pid),
                    program,
                },
        } => Some(unreadable_text(
            &process_words(*pid, program.as_deref()),
            hub,
        )),
    }
}

// Refusal text for an unreadable process
fn unreadable_text(process: &str, hub: &str) -> String {
    format!(
        "opi-hub: {process} connected, but its OS account could not be read, so the door \
         refuses it. Run the debugger without elevation, or as {hub}."
    )
}

// Process words with the program name when known
fn process_words(pid: u32, program: Option<&str>) -> String {
    match program {
        Some(program) => format!("process {pid} ({program})"),
        None => format!("process {pid}"),
    }
}

/// opi-hub log line of a refused connection (None for the hub's account)
pub(crate) fn refusal_log_line(port: u16, peer: &Peer, hub: &str) -> Option<String> {
    let line = match peer {
        Peer::Same => return None,
        Peer::Other { account, pid } => format!(
            "gdb: door {port}: refused a connection of OS account {account} (opi-hub account {hub}), {}",
            pid_words(*pid)
        ),
        Peer::Unknown {
            reason: UnknownReason::NoRow,
        } => format!(
            "gdb: door {port}: refused a connection whose socket was not found, pid unknown"
        ),
        Peer::Unknown {
            reason: UnknownReason::Unparsed(cause),
        } => format!(
            "gdb: door {port}: refused a connection whose OS account could not be read ({}), \
             pid unknown",
            cause_text(cause)
        ),
        Peer::Unknown {
            reason: UnknownReason::Unsupported,
        } => format!(
            "gdb: door {port}: refused a connection, no account check on this OS, pid unknown"
        ),
        Peer::Unknown {
            reason: UnknownReason::NoProcess,
        } => format!("gdb: door {port}: refused a connection with no local process, pid unknown"),
        Peer::Unknown {
            reason: UnknownReason::ProcessUnreadable { pid, cause, .. },
        } => format!(
            "gdb: door {port}: refused a connection whose OS account could not be read ({}), \
             pid {pid}",
            cause_text(cause)
        ),
        Peer::Unknown {
            reason: UnknownReason::Changed { pid, .. },
        } => format!(
            "gdb: door {port}: refused a connection whose row or process changed during the \
             check, {}",
            pid_words(*pid)
        ),
    };
    Some(line)
}

// Pid words of a log line
fn pid_words(pid: Option<u32>) -> String {
    match pid {
        Some(pid) => format!("pid {pid}"),
        None => "pid unknown".to_owned(),
    }
}

/// opi-hub log line of a fixed port whose holder could not be read
pub(crate) fn unreadable_holder_line(port: u16, cause: &Unreadable) -> String {
    format!(
        "gdb: port {port}: the account holding it could not be read ({})",
        cause_text(cause)
    )
}

// Log text of an unreadable cause
fn cause_text(cause: &Unreadable) -> String {
    match cause {
        Unreadable::Errno(errno) => format!("errno {errno}"),
        Unreadable::Decode(reason) => format!("reply: {reason}"),
        Unreadable::QueryPanicked => "query panicked".to_owned(),
        Unreadable::Win32(code) => format!("win32 error {code}"),
    }
}

// Same address after v4-mapped folding and same port
pub(super) fn same_end(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port() && a.ip().to_canonical() == b.ip().to_canonical()
}

// Listener address the fixed port check counts
pub(super) fn listener_address(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || ip.is_unspecified()
}

/// opi-hub account words when the hub cannot name its own account
pub(super) const UNNAMED_HUB_ACCOUNT: &str = "opi-hub's OS account";

#[cfg(test)]
pub(crate) mod scripted {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    use tokio::runtime::Handle;

    use super::{Holder, Peer, PeerAccounts};
    use crate::rpc::transport::JobHold;

    /// Scripted answers and what the door asked
    #[derive(Debug)]
    pub(crate) struct ScriptedAccounts {
        pub(crate) peer: Peer,
        pub(crate) holder: Holder,
        /// Peer answer waits for its release
        pub(crate) hold: Option<Arc<JobHold>>,
        /// Peer call panics (a failed query task)
        pub(crate) panics: bool,
        /// Ends each peer call was asked with (local then remote)
        pub(crate) asked: Mutex<Vec<(SocketAddr, SocketAddr)>>,
        pub(crate) listener_calls: AtomicUsize,
    }

    // Answers with no hold and no panic
    fn answers(peer: Peer, holder: Holder) -> ScriptedAccounts {
        ScriptedAccounts {
            peer,
            holder,
            hold: None,
            panics: false,
            asked: Mutex::default(),
            listener_calls: AtomicUsize::new(0),
        }
    }

    /// Module giving `peer` and `holder` at once
    pub(crate) fn scripted(peer: Peer, holder: Holder) -> Arc<ScriptedAccounts> {
        Arc::new(answers(peer, holder))
    }

    /// Module whose peer answer waits for `hold`'s release
    pub(crate) fn held(peer: Peer, hold: Arc<JobHold>) -> Arc<ScriptedAccounts> {
        Arc::new(ScriptedAccounts {
            hold: Some(hold),
            ..answers(peer, Holder::Unknown(None))
        })
    }

    /// Module whose peer call panics
    pub(crate) fn panicking() -> Arc<ScriptedAccounts> {
        Arc::new(ScriptedAccounts {
            panics: true,
            ..answers(Peer::Same, Holder::Unknown(None))
        })
    }

    impl PeerAccounts for ScriptedAccounts {
        fn peer(&self, local: SocketAddr, remote: SocketAddr) -> Peer {
            // Lock in its own scope so a panic leaves it unpoisoned
            {
                let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
                asked.push((local, remote));
            }
            assert!(!self.panics, "scripted peer query fails");
            if let Some(hold) = &self.hold {
                hold.reached.notify_one();
                Handle::current().block_on(hold.release.notified());
            }
            self.peer.clone()
        }

        fn listener(&self, _port: u16) -> Holder {
            self.listener_calls.fetch_add(1, Ordering::Relaxed);
            self.holder.clone()
        }

        fn own_account(&self) -> &'static str {
            "hub-account"
        }
    }
}
