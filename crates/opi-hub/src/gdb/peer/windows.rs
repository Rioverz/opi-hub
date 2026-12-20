//! Windows peer accounts from the TCP table and the process token

use std::fmt;
use std::io;
use std::net::SocketAddr;

use super::{
    Holder, Peer, PeerAccounts, UNNAMED_HUB_ACCOUNT, UnknownReason, Unreadable, cause_text,
    listener_address, same_end,
};

/// IP family of a TCP table
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    V4,
    V6,
}

/// One TCP table row with its owning process
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TableRow {
    pub(crate) local: SocketAddr,
    pub(crate) remote: SocketAddr,
    pub(crate) listening: bool,
    pub(crate) pid: u32,
}

/// OS calls the Windows rule asks
pub(crate) trait WindowsCalls: Send + Sync + fmt::Debug {
    /// Open process kept for the whole check
    type Process;
    /// Token user compared by identity
    type User: PartialEq + fmt::Debug + Send + Sync;
    fn rows(&self, family: Family) -> io::Result<Vec<TableRow>>;
    fn open(&self, pid: u32) -> io::Result<Self::Process>;
    fn has_ended(&self, process: &Self::Process) -> io::Result<bool>;
    fn token_user(&self, process: &Self::Process) -> io::Result<Self::User>;
    fn program_name(&self, process: &Self::Process) -> io::Result<String>;
    fn own_user(&self) -> io::Result<Self::User>;
    /// Account name of a user or its SID text without one
    fn account_name(&self, user: &Self::User) -> String;
}

/// Windows module with the opi-hub user read once at start
#[derive(Debug)]
pub(crate) struct Windows<C: WindowsCalls> {
    calls: C,
    own: Result<C::User, Unreadable>,
    account: String,
}

// Why a row check failed and the open process when there is one
enum Failed<P> {
    Unopened(Unreadable),
    Changed(P),
    Unread(P, Unreadable),
}

impl<C: WindowsCalls> Windows<C> {
    /// Module over `calls` with the hub user read once
    pub(crate) fn new(calls: C) -> Self {
        let own = calls.own_user().map_err(|error| cause(&error));
        let account = match &own {
            Ok(user) => calls.account_name(user),
            Err(unread) => {
                crate::lifecycle::hub_log(&own_unread_line(*unread));
                UNNAMED_HUB_ACCOUNT.to_owned()
            }
        };
        Self {
            calls,
            own,
            account,
        }
    }

    // Peer row of a connection in one table
    //   return: the row if any or an unknown reason
    fn peer_row(
        &self,
        family: Family,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Option<TableRow>, UnknownReason> {
        let rows = self
            .calls
            .rows(family)
            .map_err(|error| UnknownReason::Unparsed(cause(&error)))?;
        let mut found = rows
            .into_iter()
            .filter(|row| same_end(row.local, remote) && same_end(row.remote, local));
        match (found.next(), found.next()) {
            (None, _) => Ok(None),
            (Some(row), None) => Ok(Some(row)),
            (Some(_), Some(_)) => Err(UnknownReason::Changed {
                pid: None,
                program: None,
            }),
        }
    }

    // Check one row from open to token read
    fn checked(&self, family: Family, row: TableRow) -> Result<C::User, Failed<C::Process>> {
        let process = self
            .calls
            .open(row.pid)
            .map_err(|error| Failed::Unopened(cause(&error)))?;
        let again = match self.calls.rows(family) {
            Ok(rows) => rows,
            Err(error) => return Err(Failed::Unread(process, cause(&error))),
        };
        let mut same = again.into_iter().filter(|again| {
            same_end(again.local, row.local)
                && same_end(again.remote, row.remote)
                && again.listening == row.listening
        });
        let held =
            matches!((same.next(), same.next()), (Some(again), None) if again.pid == row.pid);
        if !held {
            return Err(Failed::Changed(process));
        }
        match self.calls.has_ended(&process) {
            Ok(false) => {}
            Ok(true) => return Err(Failed::Changed(process)),
            Err(error) => return Err(Failed::Unread(process, cause(&error))),
        }
        match self.calls.token_user(&process) {
            Ok(user) => Ok(user),
            Err(error) => Err(Failed::Unread(process, cause(&error))),
        }
    }

    // Unknown reason of a failed peer check with its program name
    fn peer_reason(&self, pid: u32, failed: Failed<C::Process>) -> UnknownReason {
        match failed {
            Failed::Unopened(cause) => UnknownReason::ProcessUnreadable {
                pid,
                program: None,
                cause,
            },
            Failed::Changed(process) => UnknownReason::Changed {
                pid: Some(pid),
                program: self.calls.program_name(&process).ok(),
            },
            Failed::Unread(process, cause) => UnknownReason::ProcessUnreadable {
                pid,
                program: self.calls.program_name(&process).ok(),
                cause,
            },
        }
    }
}

impl<C: WindowsCalls> PeerAccounts for Windows<C> {
    fn peer(&self, local: SocketAddr, remote: SocketAddr) -> Peer {
        let found = match self.peer_row(Family::V4, local, remote) {
            Ok(None) => self
                .peer_row(Family::V6, local, remote)
                .map(|row| row.map(|row| (Family::V6, row))),
            Ok(Some(row)) => Ok(Some((Family::V4, row))),
            Err(reason) => Err(reason),
        };
        let (family, row) = match found {
            Ok(Some((family, row))) if row.pid != 0 => (family, row),
            Ok(_) => {
                return Peer::Unknown {
                    reason: UnknownReason::NoProcess,
                };
            }
            Err(reason) => return Peer::Unknown { reason },
        };
        let own = match &self.own {
            Ok(own) => own,
            Err(cause) => {
                return Peer::Unknown {
                    reason: UnknownReason::ProcessUnreadable {
                        pid: row.pid,
                        program: None,
                        cause: *cause,
                    },
                };
            }
        };
        match self.checked(family, row) {
            Ok(user) if user == *own => Peer::Same,
            Ok(user) => Peer::Other {
                account: self.calls.account_name(&user),
                pid: Some(row.pid),
            },
            Err(failed) => Peer::Unknown {
                reason: self.peer_reason(row.pid, failed),
            },
        }
    }

    fn listener(&self, port: u16) -> Holder {
        let own = match &self.own {
            Ok(own) => own,
            Err(cause) => return Holder::Unknown(Some(*cause)),
        };
        let (v4, v6) = match (self.calls.rows(Family::V4), self.calls.rows(Family::V6)) {
            (Ok(v4), Ok(v6)) => (v4, v6),
            (Err(error), _) | (_, Err(error)) => return Holder::Unknown(Some(cause(&error))),
        };
        let listeners = v4
            .into_iter()
            .map(|row| (Family::V4, row))
            .chain(v6.into_iter().map(|row| (Family::V6, row)))
            .filter(|(_, row)| {
                row.listening && row.local.port() == port && listener_address(row.local.ip())
            });
        let mut same = false;
        let mut unknown = None;
        for (family, row) in listeners {
            match self.checked(family, row) {
                Ok(user) if user == *own => same = true,
                Ok(user) => {
                    return Holder::Other {
                        account: self.calls.account_name(&user),
                    };
                }
                Err(failed) => {
                    unknown.get_or_insert(match failed {
                        Failed::Unopened(cause) | Failed::Unread(_, cause) => Some(cause),
                        Failed::Changed(_) => None,
                    });
                }
            }
        }
        match unknown {
            Some(cause) => Holder::Unknown(cause),
            None if same => Holder::Same,
            None => Holder::Unknown(None),
        }
    }

    fn own_account(&self) -> &str {
        &self.account
    }
}

/// Real OS calls through opi-os-security
#[cfg(windows)]
#[derive(Debug)]
pub(crate) struct OsCalls;

#[cfg(windows)]
impl WindowsCalls for OsCalls {
    type Process = opi_os_security::ProcessHandle;
    type User = opi_os_security::Sid;

    fn rows(&self, family: Family) -> io::Result<Vec<TableRow>> {
        let family = match family {
            Family::V4 => opi_os_security::TcpFamily::V4,
            Family::V6 => opi_os_security::TcpFamily::V6,
        };
        Ok(opi_os_security::tcp_rows(family)?
            .into_iter()
            .map(|row| TableRow {
                local: row.local,
                remote: row.remote,
                listening: row.listening,
                pid: row.pid,
            })
            .collect())
    }

    fn open(&self, pid: u32) -> io::Result<Self::Process> {
        opi_os_security::open_process(pid)
    }

    fn has_ended(&self, process: &Self::Process) -> io::Result<bool> {
        opi_os_security::has_ended(process)
    }

    fn token_user(&self, process: &Self::Process) -> io::Result<Self::User> {
        opi_os_security::token_user(process)
    }

    fn program_name(&self, process: &Self::Process) -> io::Result<String> {
        opi_os_security::program_name(process).map(|name| name.to_string_lossy().into_owned())
    }

    fn own_user(&self) -> io::Result<Self::User> {
        opi_os_security::user_sid()
    }

    fn account_name(&self, user: &Self::User) -> String {
        user.account_name().unwrap_or_else(|| user.text())
    }
}

// Cause of a failed OS call for the hub log line
pub(in crate::gdb) fn cause(error: &io::Error) -> Unreadable {
    error
        .raw_os_error()
        .map_or(Unreadable::Decode("no OS error code"), Unreadable::Win32)
}

// opi-hub log line of an unreadable opi-hub account
pub(in crate::gdb) fn own_unread_line(cause: Unreadable) -> String {
    format!(
        "gdb: opi-hub's own OS account could not be read ({}), so every door connection is refused",
        cause_text(&cause)
    )
}

#[cfg(test)]
pub(crate) mod scripted {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::{Arc, Mutex, PoisonError};

    use super::{Family, TableRow, WindowsCalls};

    // Error code of a token read of a pid with no scripted user
    const ACCESS_DENIED: i32 = 5;

    /// One call the rule asked
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Call {
        Rows(Family),
        Open(u32),
        Ended(u32),
        Token(u32),
        Program(u32),
        Own,
        Name,
    }

    /// Scripted OS answers and the calls asked
    #[derive(Debug)]
    pub(crate) struct ScriptedCalls {
        /// Table answers per read in turn then empty tables
        pub(crate) v4: Mutex<VecDeque<Result<Vec<TableRow>, i32>>>,
        pub(crate) v6: Mutex<VecDeque<Result<Vec<TableRow>, i32>>>,
        /// Pids whose open fails with an error code
        pub(crate) unopenable: Vec<(u32, i32)>,
        /// Alive check answer per pid with absent as not ended
        pub(crate) ended: Vec<(u32, Result<bool, i32>)>,
        /// Token user per pid
        pub(crate) users: Vec<(u32, Result<&'static str, i32>)>,
        pub(crate) own: Result<&'static str, i32>,
        pub(crate) program: Result<&'static str, i32>,
        pub(crate) asked: Mutex<Vec<Call>>,
    }

    impl ScriptedCalls {
        // Note one call the rule asked
        fn ask(&self, call: Call) {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(call);
        }
    }

    /// Pid the script reads as the hub user
    pub(crate) const PEER_PID: u32 = 4242;

    /// Script of the hub user at the peer pid with empty tables
    pub(crate) fn hub_script() -> ScriptedCalls {
        ScriptedCalls {
            v4: Mutex::default(),
            v6: Mutex::default(),
            unopenable: Vec::new(),
            ended: Vec::new(),
            users: vec![(PEER_PID, Ok("PC\\hub"))],
            own: Ok("PC\\hub"),
            program: Ok("gdb.exe"),
            asked: Mutex::default(),
        }
    }

    impl WindowsCalls for Arc<ScriptedCalls> {
        type Process = u32;
        type User = &'static str;

        fn rows(&self, family: Family) -> io::Result<Vec<TableRow>> {
            self.ask(Call::Rows(family));
            let table = match family {
                Family::V4 => &self.v4,
                Family::V6 => &self.v6,
            };
            let answer = table
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front();
            answer
                .unwrap_or_else(|| Ok(Vec::new()))
                .map_err(io::Error::from_raw_os_error)
        }

        fn open(&self, pid: u32) -> io::Result<u32> {
            self.ask(Call::Open(pid));
            match self
                .unopenable
                .iter()
                .find(|(unopenable, _)| *unopenable == pid)
            {
                Some((_, code)) => Err(io::Error::from_raw_os_error(*code)),
                None => Ok(pid),
            }
        }

        fn has_ended(&self, process: &u32) -> io::Result<bool> {
            self.ask(Call::Ended(*process));
            self.ended
                .iter()
                .find(|(pid, _)| pid == process)
                .map_or(Ok(false), |(_, ended)| {
                    ended.map_err(io::Error::from_raw_os_error)
                })
        }

        fn token_user(&self, process: &u32) -> io::Result<&'static str> {
            self.ask(Call::Token(*process));
            self.users
                .iter()
                .find(|(pid, _)| pid == process)
                .map_or(Err(ACCESS_DENIED), |(_, user)| *user)
                .map_err(io::Error::from_raw_os_error)
        }

        fn program_name(&self, process: &u32) -> io::Result<String> {
            self.ask(Call::Program(*process));
            self.program
                .map(str::to_owned)
                .map_err(io::Error::from_raw_os_error)
        }

        fn own_user(&self) -> io::Result<&'static str> {
            self.ask(Call::Own);
            self.own.map_err(io::Error::from_raw_os_error)
        }

        fn account_name(&self, user: &&'static str) -> String {
            self.ask(Call::Name);
            (*user).to_owned()
        }
    }
}
