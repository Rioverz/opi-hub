//! opi-hub GDB server (door: loopback listener per session, attach to close)
//!
//! Client acquires control on first valid packet, only of a Free session
//! Client finding session held is told the holder and closed
//! gdbstub serves entered client via session queue (worker owns probe)

mod arch;
mod client;
mod errno;
mod load;
mod packet;
pub(crate) mod peer;
pub(crate) mod ports;
mod stub;
mod target;
#[cfg(test)]
mod tests;

use std::fmt;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use opi_protocol::{
    GDB_FIRST_PACKET_BOUND, GDB_REFUSAL_ACK_BOUND, GDB_WRITE_STALL_BOUND, GdbDoorWithheld, HostOs,
};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::watch;

use crate::rpc::transport::accept_pause;
use crate::sessions::ProbeSerial;
use crate::{RpcState, SessionId};
use ports::PortTable;

/// Fixed-port wait for a rebuilt door (old listener lets port go)
///
/// Old accept loop drops its listener one wake after the loss
pub(crate) const GDB_PORT_RELEASE_WAIT: Duration = Duration::from_millis(250);
/// Retry step while the fixed port is still in use
pub(crate) const GDB_PORT_RELEASE_STEP: Duration = Duration::from_millis(5);

/// GDB door bounds (opi-hub defaults, tests pass shorter via the builder)
#[derive(Debug, Clone)]
pub(crate) struct Limits {
    /// Max reply write time with client taking no byte
    pub(crate) write_stall: Duration,
    /// Accepted client send buffer in bytes (None: OS default)
    pub(crate) send_buffer: Option<u32>,
    /// Max wait for new connection first packet
    pub(crate) first_packet: Duration,
    /// Max wait for refused client to acknowledge refusal
    pub(crate) refusal_ack: Duration,
    /// Peer account answers (OS module picked once per opi-hub)
    pub(crate) accounts: Arc<dyn peer::PeerAccounts>,
    /// One-shot door fault (tests only)
    ///
    /// Copied into `Door` by `bind`, serve loop takes it at first accept
    /// For `Bind` and `FixedBind` the `bind` call itself fails
    #[cfg(test)]
    pub(crate) fault: Option<DoorFault>,
    /// Accept calls of every door bound with these limits (tests only)
    #[cfg(test)]
    pub(crate) accepts: Arc<AtomicUsize>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            write_stall: GDB_WRITE_STALL_BOUND,
            send_buffer: None,
            first_packet: GDB_FIRST_PACKET_BOUND,
            refusal_ack: GDB_REFUSAL_ACK_BOUND,
            accounts: peer::select(HostOs::current()),
            #[cfg(test)]
            fault: None,
            #[cfg(test)]
            accepts: Arc::default(),
        }
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum DoorFault {
    /// System-port bind fails as OS would
    Bind,
    /// Fixed-port bind fails as OS would (system-port bind still works)
    FixedBind,
    /// Fixed-port bind denied as OS would (system-port bind still works)
    FixedBindDenied,
    /// Next listener accept fails with this kind
    Accept(ErrorKind),
    /// Every listener accept fails with this kind
    AcceptEvery(ErrorKind),
}

/// Loopback listener for a session being installed
///
/// Serves only once session recorded it, closed if attach fails
#[derive(Debug)]
pub(crate) struct Door {
    listener: TcpListener,
    runtime: Handle,
    address: SocketAddr,
    #[cfg(test)]
    fault: Option<DoorFault>,
    #[cfg(test)]
    accepts: Arc<AtomicUsize>,
}

/// Bind outcome (a door or none for a fixed port another holds)
#[derive(Debug)]
pub(crate) enum Bound {
    /// Door listening and why it is not on the fixed port
    Open(Door, Option<Fallback>),
    /// No door for a fixed port another or unnamed account holds
    Withheld(GdbDoorWithheld),
}

/// Why door is on system port, not probe table port
#[derive(Debug)]
pub(crate) enum Fallback {
    NoSerial,
    SharedSerial,
    RangeFull,
    /// Probe port bind failed (wildcard test bind or loopback bind)
    Refused {
        port: u16,
        error: std::io::Error,
    },
}

impl fmt::Display for Fallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSerial => f.write_str("no probe serial"),
            Self::SharedSerial => f.write_str("probe serial shared"),
            Self::RangeFull => f.write_str("port range full"),
            Self::Refused { port, error } => write!(f, "port {port} refused: {error}"),
        }
    }
}

/// Bind a door (table port for unique `serial`, else system port)
///
/// System port also when table port bind fails
/// Fallback is Some only with a `table`
/// Fixed port in use asks its listener account first
///   runtime: serves the door (held, so any thread may bind)
///   `release_wait`: table port still in use retried this long
///   return: Err for no runtime or failed system-port bind
pub(crate) fn bind(
    limits: &Limits,
    table: Option<&PortTable>,
    serial: &ProbeSerial,
    runtime: Option<&Handle>,
    release_wait: Duration,
) -> std::io::Result<Bound> {
    let fixed = table.map(|table| match serial {
        ProbeSerial::Unique(serial) => table.port_for(serial).ok_or(Fallback::RangeFull),
        ProbeSerial::Missing => Err(Fallback::NoSerial),
        ProbeSerial::Shared => Err(Fallback::SharedSerial),
    });
    let runtime = runtime
        .cloned()
        .ok_or_else(|| std::io::Error::other("no reactor running"))?;
    let (listener, fallback) = {
        let _entered = runtime.enter();
        match fixed {
            None => (bind_system(limits)?, None),
            Some(Ok(port)) => match bind_fixed_within(limits, port, release_wait) {
                Ok(listener) => (listener, None),
                Err(error) if error.kind() == ErrorKind::AddrInUse => {
                    match limits.accounts.listener(port) {
                        peer::Holder::Same => {
                            crate::lifecycle::hub_log(&same_account_line(port));
                            bind_after(limits, Fallback::Refused { port, error })?
                        }
                        peer::Holder::Other { account } => {
                            return Ok(Bound::Withheld(GdbDoorWithheld {
                                port,
                                holder: Some(account),
                            }));
                        }
                        peer::Holder::Unknown(cause) => {
                            if let Some(cause) = cause {
                                crate::lifecycle::hub_log(&peer::unreadable_holder_line(
                                    port, &cause,
                                ));
                            }
                            return Ok(Bound::Withheld(GdbDoorWithheld { port, holder: None }));
                        }
                    }
                }
                Err(error) => bind_after(limits, Fallback::Refused { port, error })?,
            },
            Some(Err(fallback)) => bind_after(limits, fallback)?,
        }
    };
    let address = listener.local_addr()?;
    let door = Door {
        listener,
        runtime,
        address,
        #[cfg(test)]
        fault: limits.fault,
        #[cfg(test)]
        accepts: Arc::clone(&limits.accepts),
    };
    Ok(Bound::Open(door, fallback))
}

// Warning of a fixed port another program of this account holds
fn same_account_line(port: u16) -> String {
    format!(
        "gdb: port {port} is held by another program of this OS account; the door falls back to a system port"
    )
}

// Loopback listener on system-picked port
fn bind_system(limits: &Limits) -> std::io::Result<TcpListener> {
    #[cfg(test)]
    if let Some(DoorFault::Bind) = limits.fault {
        return Err(ErrorKind::AddrNotAvailable.into());
    }
    listen(limits.send_buffer, 0)
}

// System-port bind after fallback (error names fallback too)
fn bind_after(
    limits: &Limits,
    fallback: Fallback,
) -> std::io::Result<(TcpListener, Option<Fallback>)> {
    match bind_system(limits) {
        Ok(listener) => Ok((listener, Some(fallback))),
        Err(error) => Err(std::io::Error::new(
            error.kind(),
            format!("{error} (after port fallback: {fallback})"),
        )),
    }
}

// Retry fixed-port bind while port is in use, until wait has passed
// Sleeps the thread, so call only off async runtime threads
fn bind_fixed_within(limits: &Limits, port: u16, wait: Duration) -> std::io::Result<TcpListener> {
    let started = Instant::now();
    loop {
        match bind_fixed(limits, port) {
            Err(error) if error.kind() == ErrorKind::AddrInUse && started.elapsed() < wait => {
                std::thread::sleep(GDB_PORT_RELEASE_STEP);
            }
            bound => return bound,
        }
    }
}

// Loopback listener after wildcard test bind (never listens, dropped)
// Test bind finds a wildcard holder that would take port clients
fn bind_fixed(limits: &Limits, port: u16) -> std::io::Result<TcpListener> {
    #[cfg(test)]
    match limits.fault {
        Some(DoorFault::FixedBind) => return Err(ErrorKind::AddrInUse.into()),
        Some(DoorFault::FixedBindDenied) => return Err(ErrorKind::PermissionDenied.into()),
        Some(DoorFault::Bind | DoorFault::Accept(_) | DoorFault::AcceptEvery(_)) | None => {}
    }
    let wildcard = TcpSocket::new_v4()?;
    #[cfg(not(windows))]
    wildcard.set_reuseaddr(true)?;
    wildcard.bind((Ipv4Addr::UNSPECIFIED, port).into())?;
    drop(wildcard);
    listen(limits.send_buffer, port)
}

impl Door {
    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    /// Serve door recorded as `door` of `session` until it closes
    ///
    /// `closed` taken before recording (no later close missed)
    pub(crate) fn serve(
        self,
        state: &RpcState,
        session: SessionId,
        door: u64,
        closed: watch::Receiver<u64>,
    ) {
        let runtime = self.runtime.clone();
        runtime.spawn(serve(state.clone(), session, door, self, closed));
    }

    async fn accept(&mut self) -> std::io::Result<(TcpStream, SocketAddr)> {
        #[cfg(test)]
        {
            self.accepts.fetch_add(1, Ordering::Relaxed);
            match self.fault {
                Some(DoorFault::Accept(kind)) => {
                    self.fault = None;
                    return Err(kind.into());
                }
                Some(DoorFault::AcceptEvery(kind)) => return Err(kind.into()),
                Some(DoorFault::Bind | DoorFault::FixedBind | DoorFault::FixedBindDenied)
                | None => {}
            }
        }
        self.listener.accept().await
    }
}

// Loopback listener on port, 0 for free one, send buffer inherited
// Off Windows reuse TIME_WAIT address (as std listener does there)
fn listen(send_buffer: Option<u32>, port: u16) -> std::io::Result<TcpListener> {
    let Some(bytes) = send_buffer else {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        listener.set_nonblocking(true)?;
        return TcpListener::from_std(listener);
    };
    let socket = TcpSocket::new_v4()?;
    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    socket.set_send_buffer_size(bytes)?;
    socket.bind((Ipv4Addr::LOCALHOST, port).into())?;
    socket.listen(crate::rpc::LISTEN_BACKLOG)
}

// Door still the session open GDB door
fn is_open(state: &RpcState, session: SessionId, door: u64) -> bool {
    state
        .with_hub(|hub| hub.gdb_endpoint(session))
        .is_some_and(|open| open.id == door)
}

// Accept GDB clients until door closes (session control decides entry)
// Accept error logged, door accepts again (after pause, as opi-hub port)
async fn serve(
    state: RpcState,
    session: SessionId,
    door: u64,
    mut listening: Door,
    mut closed: watch::Receiver<u64>,
) {
    loop {
        tokio::select! {
            changed = closed.changed() => {
                if changed.is_err() || !is_open(&state, session, door) {
                    break;
                }
            }
            accepted = listening.accept() => match accepted {
                Ok((stream, peer)) if peer.ip().is_loopback() => {
                    let local = listening.address();
                    tokio::spawn(admit(state.clone(), session, door, stream, local, peer));
                }
                Ok(_) => {}
                Err(error) => {
                    let pause = accept_pause(error.kind());
                    crate::lifecycle::hub_log(&format!(
                        "gdb: session {session}: accept failed ({:?}): {error}; {}",
                        error.kind(),
                        if pause.is_some() { "retrying after the pause" } else { "retrying" }
                    ));
                    if let Some(pause) = pause
                        && closes_within(&state, session, door, &mut closed, pause).await
                    {
                        break;
                    }
                }
            },
        }
    }
    // Close door however listener ended
    state.with_hub(|hub| hub.close_gdb_endpoint(session, door));
}

// Serve a loopback connection only when its peer is the hub account
async fn admit(
    state: RpcState,
    session: SessionId,
    door: u64,
    mut stream: TcpStream,
    local: SocketAddr,
    remote: SocketAddr,
) {
    // Hold open until check and serve end (hub stop notice waits for it)
    let _open = state.gdb_open();
    let accounts = Arc::clone(&state.gdb.accounts);
    let asked = Arc::clone(&accounts);
    let peer = tokio::task::spawn_blocking(move || asked.peer(local, remote))
        .await
        .unwrap_or(peer::Peer::Unknown {
            reason: peer::UnknownReason::Unparsed(peer::Unreadable::QueryPanicked),
        });
    // Refusal text alone decides, so door refuses when in doubt
    let Some(text) = peer::refusal_text(&peer, accounts.own_account()) else {
        client::serve(state, session, door, stream).await;
        return;
    };
    if let Some(line) = peer::refusal_log_line(local.port(), &peer, accounts.own_account()) {
        crate::lifecycle::hub_log(&line);
    }
    client::refuse_on(&mut stream, &state.gdb, &text).await;
}

// Door closes before pause ends (other hub events keep waiting)
async fn closes_within(
    state: &RpcState,
    session: SessionId,
    door: u64,
    closed: &mut watch::Receiver<u64>,
    pause: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + pause;
    loop {
        tokio::select! {
            changed = closed.changed() => {
                if changed.is_err() || !is_open(state, session, door) {
                    return true;
                }
            }
            () = tokio::time::sleep_until(deadline) => return false,
        }
    }
}

#[cfg(test)]
pub(crate) mod frames {
    use super::packet::{Framer, Received};

    /// Whole RSP frame bodies the hub sent, panic on bad unit
    pub(crate) fn frame_bodies(bytes: &[u8]) -> Vec<String> {
        let mut framer = Framer::default();
        framer.extend(bytes);
        let mut bodies = Vec::new();
        loop {
            match framer.next() {
                Ok(Some(Received::Packet(packet))) => {
                    bodies.push(String::from_utf8_lossy(packet.body()).into_owned());
                }
                Ok(Some(Received::Interrupt)) => panic!("an interrupt from opi-hub: {bytes:?}"),
                Ok(None) => return bodies,
                Err(malformed) => panic!("{malformed:?} in opi-hub bytes: {bytes:?}"),
            }
        }
    }
}
