//! Linux peer accounts from the kernel socket diagnostics query

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;

use nix::errno::Errno;
use nix::libc;
use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, sendto, socket,
};
use nix::unistd::{Uid, User, geteuid};

use super::{Holder, Peer, PeerAccounts, UnknownReason, Unreadable, listener_address, same_end};

// Request header values, sized for the request bytes
pub(crate) const NLM_F_REQUEST: u16 = 0x0001; // Request flag
pub(crate) const NLM_F_DUMP: u16 = 0x0300; // Dump flags for every match
pub(crate) const AF_INET: u8 = 2;
pub(crate) const AF_INET6: u8 = 10;
pub(crate) const IPPROTO_TCP: u8 = 6;
// Not in libc 0.2.191
const SOCK_DIAG_BY_FAMILY: u16 = 20; // Socket query message type
const TCP_LISTEN: u8 = 10; // Listening socket state
const ANY_STATE: u32 = u32::MAX;
const HEADER_BYTES: usize = 16; // Netlink message header
pub(crate) const REQUEST_BYTES: usize = 72;
const REQUEST_SEQUENCE: u32 = 1;
const NO_COOKIE: [u8; 8] = [0xff; 8]; // Socket cookie not asked
const ROW_BYTES: usize = 88; // Header and socket row
const UID_AT: usize = 80; // Row uid offset
const ERROR_AT: usize = 16; // Error number offset of an error message
const MESSAGE_ALIGN: usize = 4;
const REPLY_CHUNK_BYTES: usize = 32 * 1024;
const MAX_REPLY_CHUNKS: usize = 64; // Dump reads before giving up

/// Linux module (opi-hub uid and name read once)
#[derive(Debug)]
pub(crate) struct Linux {
    uid: u32,
    account: String,
}

/// One socket row of a reply
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) state: u8,
    pub(crate) source: SocketAddr,
    pub(crate) destination: SocketAddr,
    pub(crate) uid: u32,
}

/// Matching row's uid, none, or an unreadable answer
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Found {
    Uid(u32),
    NoRow,
    Unparsed(Unreadable),
}

impl Linux {
    pub(crate) fn new() -> Self {
        let uid = geteuid().as_raw();
        Self {
            uid,
            account: account_name(uid),
        }
    }
}

impl PeerAccounts for Linux {
    // One IPv4 exact query that finds dual-stack clients too
    fn peer(&self, local: SocketAddr, remote: SocketAddr) -> Peer {
        let found = match exchange(&peer_request(local, remote), false) {
            Ok(reply) => peer_found(&reply, local, remote),
            Err(error) => Found::Unparsed(Unreadable::Errno(error as i32)),
        };
        peer_of(found, self.uid)
    }

    // Both families (a dual-stack listener on [::] is IPv6 only)
    fn listener(&self, port: u16) -> Holder {
        let mut replies = Vec::new();
        for family in [AF_INET, AF_INET6] {
            match exchange(&listener_request(family, port), true) {
                Ok(reply) => replies.extend_from_slice(&reply),
                Err(error) => {
                    return holder_of(Found::Unparsed(Unreadable::Errno(error as i32)), self.uid);
                }
            }
        }
        holder_of(listener_found(&replies, port, self.uid), self.uid)
    }

    fn own_account(&self) -> &str {
        &self.account
    }
}

// Request header and family, the query fields left zero
fn request(flags: u16, family: u8) -> [u8; REQUEST_BYTES] {
    let mut request = [0; REQUEST_BYTES];
    let length = u32::try_from(REQUEST_BYTES).unwrap_or(u32::MAX);
    request[0..4].copy_from_slice(&length.to_ne_bytes());
    request[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request[6..8].copy_from_slice(&flags.to_ne_bytes());
    request[8..12].copy_from_slice(&REQUEST_SEQUENCE.to_ne_bytes());
    request[16] = family;
    request[17] = IPPROTO_TCP;
    request[64..72].copy_from_slice(&NO_COOKIE);
    request
}

// IPv4 bytes of an end (zero for an end with no IPv4 form)
fn v4_octets(end: SocketAddr) -> [u8; 4] {
    match end.ip().to_canonical() {
        IpAddr::V4(address) => address.octets(),
        IpAddr::V6(_) => [0; 4],
    }
}

/// IPv4 peer query with the peer end as source and door as destination
pub(crate) fn peer_request(local: SocketAddr, remote: SocketAddr) -> [u8; REQUEST_BYTES] {
    let mut request = request(NLM_F_REQUEST, AF_INET);
    request[20..24].copy_from_slice(&ANY_STATE.to_ne_bytes());
    request[24..26].copy_from_slice(&remote.port().to_be_bytes());
    request[26..28].copy_from_slice(&local.port().to_be_bytes());
    request[28..32].copy_from_slice(&v4_octets(remote));
    request[44..48].copy_from_slice(&v4_octets(local));
    request
}

/// Dump of listening sockets on `port`
pub(crate) fn listener_request(family: u8, port: u16) -> [u8; REQUEST_BYTES] {
    let mut request = request(NLM_F_REQUEST | NLM_F_DUMP, family);
    request[20..24].copy_from_slice(&(1u32 << TCP_LISTEN).to_ne_bytes());
    request[24..26].copy_from_slice(&port.to_be_bytes());
    request
}

/// Socket rows of a reply (kernel no-such-socket answer is none)
///
/// Done and no-such-socket messages end one answer
/// Replies of two queries read as one buffer
pub(crate) fn rows(reply: &[u8]) -> Result<Vec<Row>, Unreadable> {
    let mut rows = Vec::new();
    let mut at = 0;
    while at < reply.len() {
        let Some((length, kind)) = header(reply, at) else {
            return Err(Unreadable::Decode("message length"));
        };
        if length < HEADER_BYTES || at + length > reply.len() {
            return Err(Unreadable::Decode("message length"));
        }
        let message = &reply[at..at + length];
        if kind == libc::NLMSG_ERROR {
            let Some(error) = four_bytes(message, ERROR_AT) else {
                return Err(Unreadable::Decode("short error"));
            };
            let error = i32::from_ne_bytes(error);
            if error != 0 && error != -(Errno::ENOENT as i32) {
                return Err(Unreadable::Errno(-error));
            }
        } else if kind == i32::from(SOCK_DIAG_BY_FAMILY) {
            rows.push(row(message)?);
        }
        at += length.next_multiple_of(MESSAGE_ALIGN);
    }
    Ok(rows)
}

// Length and type of the message at an offset (None past the end)
fn header(reply: &[u8], at: usize) -> Option<(usize, i32)> {
    let length = u32::from_ne_bytes(four_bytes(reply, at)?);
    let kind = reply.get(at + 4..at + 6)?;
    Some((
        usize::try_from(length).unwrap_or(usize::MAX),
        i32::from(u16::from_ne_bytes([kind[0], kind[1]])),
    ))
}

// Four bytes at an offset (None past the end)
fn four_bytes(bytes: &[u8], at: usize) -> Option<[u8; 4]> {
    bytes.get(at..at + 4)?.try_into().ok()
}

// Row of one socket message by its own family
fn row(message: &[u8]) -> Result<Row, Unreadable> {
    if message.len() < ROW_BYTES {
        return Err(Unreadable::Decode("short row"));
    }
    let address = |at: usize| -> Result<IpAddr, Unreadable> {
        match message[16] {
            AF_INET => Ok(IpAddr::V4(Ipv4Addr::from(
                four_bytes(message, at).ok_or(Unreadable::Decode("short row"))?,
            ))),
            AF_INET6 => {
                let mut octets = [0; 16];
                octets.copy_from_slice(&message[at..at + 16]);
                Ok(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            _ => Err(Unreadable::Decode("family")),
        }
    };
    let port = |at: usize| u16::from_be_bytes([message[at], message[at + 1]]);
    Ok(Row {
        state: message[17],
        source: SocketAddr::new(address(24)?, port(20)),
        destination: SocketAddr::new(address(40)?, port(22)),
        uid: u32::from_ne_bytes(
            four_bytes(message, UID_AT).ok_or(Unreadable::Decode("short row"))?,
        ),
    })
}

/// Uid of the peer's row (source and destination both match)
pub(crate) fn peer_found(reply: &[u8], local: SocketAddr, remote: SocketAddr) -> Found {
    match rows(reply) {
        Ok(rows) => rows
            .iter()
            .find(|row| same_end(row.source, remote) && same_end(row.destination, local))
            .map_or(Found::NoRow, |row| Found::Uid(row.uid)),
        Err(cause) => Found::Unparsed(cause),
    }
}

/// Listener uid on `port` with another account's uid first
pub(crate) fn listener_found(reply: &[u8], port: u16, own: u32) -> Found {
    let rows = match rows(reply) {
        Ok(rows) => rows,
        Err(cause) => return Found::Unparsed(cause),
    };
    let mut found = Found::NoRow;
    for row in rows.iter().filter(|row| {
        row.state == TCP_LISTEN && row.source.port() == port && listener_address(row.source.ip())
    }) {
        if row.uid != own {
            return Found::Uid(row.uid);
        }
        found = Found::Uid(own);
    }
    found
}

/// Peer answer of a found uid
pub(crate) fn peer_of(found: Found, own: u32) -> Peer {
    match found {
        Found::Uid(uid) if uid == own => Peer::Same,
        Found::Uid(uid) => Peer::Other {
            account: account_name(uid),
            pid: None,
        },
        Found::NoRow => Peer::Unknown {
            reason: UnknownReason::NoRow,
        },
        Found::Unparsed(cause) => Peer::Unknown {
            reason: UnknownReason::Unparsed(cause),
        },
    }
}

/// Holder answer of a found uid (the peer answer's own compare)
pub(crate) fn holder_of(found: Found, own: u32) -> Holder {
    match peer_of(found, own) {
        Peer::Same => Holder::Same,
        Peer::Other { account, .. } => Holder::Other { account },
        Peer::Unknown {
            reason: UnknownReason::Unparsed(cause),
        } => Holder::Unknown(Some(cause)),
        Peer::Unknown {
            reason:
                UnknownReason::NoRow
                | UnknownReason::Unsupported
                | UnknownReason::NoProcess
                | UnknownReason::ProcessUnreadable { .. }
                | UnknownReason::Changed { .. },
        } => Holder::Unknown(None),
    }
}

// Send one request and read until its answer ends
fn exchange(request: &[u8], dump: bool) -> nix::Result<Vec<u8>> {
    let socket = socket(
        AddressFamily::Netlink,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkSockDiag,
    )?;
    sendto(
        socket.as_raw_fd(),
        request,
        &NetlinkAddr::new(0, 0),
        MsgFlags::empty(),
    )?;
    let mut reply = Vec::new();
    let mut chunk = vec![0; REPLY_CHUNK_BYTES];
    for _ in 0..MAX_REPLY_CHUNKS {
        let read = recv(socket.as_raw_fd(), &mut chunk, MsgFlags::empty())?;
        let got = &chunk[..read];
        reply.extend_from_slice(got);
        if !dump || answer_ended(got) {
            return Ok(reply);
        }
    }
    Err(Errno::EMSGSIZE)
}

// Chunk holds a done or error message (last of a dump)
pub(crate) fn answer_ended(chunk: &[u8]) -> bool {
    let mut at = 0;
    while let Some((length, kind)) = header(chunk, at) {
        if kind == libc::NLMSG_DONE || kind == libc::NLMSG_ERROR || length < HEADER_BYTES {
            return true;
        }
        at += length.next_multiple_of(MESSAGE_ALIGN);
    }
    false
}

// Account name of a uid, or the uid number when it has none
fn account_name(uid: u32) -> String {
    User::from_uid(Uid::from_raw(uid))
        .ok()
        .flatten()
        .map_or_else(|| format!("uid {uid}"), |user| user.name)
}
