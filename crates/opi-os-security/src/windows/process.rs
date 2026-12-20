//! TCP table rows and process handles

use std::ffi::{OsStr, OsString};
use std::io;
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, SocketAddr};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, FALSE, NO_ERROR, WAIT_OBJECT_0, WAIT_TIMEOUT, WIN32_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP_STATE_LISTEN, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    QueryFullProcessImageNameW, WaitForSingleObject,
};

use super::{Sid, bytes_at, process_user, win32_bool, win32_code};

/// Table reads before giving up on a table that keeps growing
const TABLE_TRIES: usize = 4;
// Longest image path in UTF-16 units
const IMAGE_CHARS: u32 = 32_768;

/// IP family of a TCP table
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpFamily {
    V4,
    V6,
}

/// One TCP table row and its owning process
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpRow {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub listening: bool,
    pub pid: u32,
}

/// Open process handle with query and wait rights
#[derive(Debug)]
pub struct ProcessHandle(OwnedHandle);

/// TCP rows of one family with their owning process
pub fn tcp_rows(family: TcpFamily) -> io::Result<Vec<TcpRow>> {
    let af = u32::from(match family {
        TcpFamily::V4 => AF_INET,
        TcpFamily::V6 => AF_INET6,
    });
    let bytes = table_bytes(|buffer, size| {
        // SAFETY: buffer holds size bytes and the call writes within them
        unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                size,
                FALSE,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        }
    })?;
    table_rows(&bytes, family)
}

/// Open a process by number with query and wait rights
pub fn open_process(pid: u32) -> io::Result<ProcessHandle> {
    let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    // SAFETY: plain open by number that answers a handle or null
    let raw = unsafe { OpenProcess(access, FALSE, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is an open handle from a successful OpenProcess
    Ok(ProcessHandle(unsafe { OwnedHandle::from_raw_handle(raw) }))
}

/// Whether the process has ended by a zero wait on its handle
pub fn has_ended(process: &ProcessHandle) -> io::Result<bool> {
    // SAFETY: the handle is open with wait rights and the wait is zero
    match unsafe { WaitForSingleObject(process.0.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Token user of an open process
pub fn token_user(process: &ProcessHandle) -> io::Result<Sid> {
    process_user(process.0.as_raw_handle())
}

/// File name of the process image
pub fn program_name(process: &ProcessHandle) -> io::Result<OsString> {
    let mut path = vec![0u16; IMAGE_CHARS as usize];
    let mut len = IMAGE_CHARS;
    // SAFETY: the handle is open and path holds len UTF-16 units
    let read = unsafe {
        QueryFullProcessImageNameW(
            process.0.as_raw_handle(),
            PROCESS_NAME_WIN32,
            path.as_mut_ptr(),
            &raw mut len,
        )
    };
    win32_bool(read)?;
    let path = PathBuf::from(OsString::from_wide(
        path.get(..len as usize).unwrap_or_default(),
    ));
    path.file_name()
        .map(OsStr::to_os_string)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "image path without file name"))
}

// Table bytes from an OS read that sets size when the buffer is short
//   return: table bytes, or OS error (buffer too short after the tries)
pub(super) fn table_bytes(
    mut call: impl FnMut(&mut [u32], &mut u32) -> WIN32_ERROR,
) -> io::Result<Vec<u8>> {
    let mut buffer: Vec<u32> = Vec::new();
    for _ in 0..TABLE_TRIES {
        let mut size = u32::try_from(buffer.len() * size_of::<u32>()).map_err(io::Error::other)?;
        match call(&mut buffer, &mut size) {
            NO_ERROR => {
                return Ok(buffer
                    .iter()
                    .flat_map(|word| word.to_ne_bytes())
                    .take(size as usize)
                    .collect());
            }
            ERROR_INSUFFICIENT_BUFFER => buffer = vec![0; (size as usize).div_ceil(4)],
            code => win32_code(code)?,
        }
    }
    Err(io::Error::from_raw_os_error(
        ERROR_INSUFFICIENT_BUFFER.cast_signed(),
    ))
}

// Where a family table keeps its rows and their fields
struct Layout {
    start: usize,
    size: usize,
    local: usize,
    local_port: usize,
    remote: usize,
    remote_port: usize,
    state: usize,
    pid: usize,
}

// Layout of a family table from its Windows structs
fn layout(family: TcpFamily) -> Layout {
    match family {
        TcpFamily::V4 => Layout {
            start: offset_of!(MIB_TCPTABLE_OWNER_PID, table),
            size: size_of::<MIB_TCPROW_OWNER_PID>(),
            local: offset_of!(MIB_TCPROW_OWNER_PID, dwLocalAddr),
            local_port: offset_of!(MIB_TCPROW_OWNER_PID, dwLocalPort),
            remote: offset_of!(MIB_TCPROW_OWNER_PID, dwRemoteAddr),
            remote_port: offset_of!(MIB_TCPROW_OWNER_PID, dwRemotePort),
            state: offset_of!(MIB_TCPROW_OWNER_PID, dwState),
            pid: offset_of!(MIB_TCPROW_OWNER_PID, dwOwningPid),
        },
        TcpFamily::V6 => Layout {
            start: offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
            size: size_of::<MIB_TCP6ROW_OWNER_PID>(),
            local: offset_of!(MIB_TCP6ROW_OWNER_PID, ucLocalAddr),
            local_port: offset_of!(MIB_TCP6ROW_OWNER_PID, dwLocalPort),
            remote: offset_of!(MIB_TCP6ROW_OWNER_PID, ucRemoteAddr),
            remote_port: offset_of!(MIB_TCP6ROW_OWNER_PID, dwRemotePort),
            state: offset_of!(MIB_TCP6ROW_OWNER_PID, dwState),
            pid: offset_of!(MIB_TCP6ROW_OWNER_PID, dwOwningPid),
        },
    }
}

// Rows of a table answer
pub(super) fn table_rows(bytes: &[u8], family: TcpFamily) -> io::Result<Vec<TcpRow>> {
    let count = u32_at(bytes, 0)? as usize;
    let layout = layout(family);
    let rows = bytes
        .get(layout.start..)
        .unwrap_or_default()
        .chunks_exact(layout.size);
    if rows.len() < count {
        return Err(short_table());
    }
    rows.take(count)
        .map(|row| row_at(row, family, &layout))
        .collect()
}

// One row read field by field at its layout offsets
fn row_at(row: &[u8], family: TcpFamily, layout: &Layout) -> io::Result<TcpRow> {
    let end = |address: usize, port: usize| -> io::Result<SocketAddr> {
        let ip = match family {
            TcpFamily::V4 => IpAddr::from(bytes_at::<4>(row, address, short_table)?),
            TcpFamily::V6 => IpAddr::from(bytes_at::<16>(row, address, short_table)?),
        };
        Ok(SocketAddr::new(ip, port_at(row, port)?))
    };
    Ok(TcpRow {
        local: end(layout.local, layout.local_port)?,
        remote: end(layout.remote, layout.remote_port)?,
        listening: listening_at(row, layout.state)?,
        pid: u32_at(row, layout.pid)?,
    })
}

// Port in the first two bytes of its field in network order
fn port_at(row: &[u8], at: usize) -> io::Result<u16> {
    bytes_at(row, at, short_table).map(u16::from_be_bytes)
}

// Whether the state field says listening
fn listening_at(row: &[u8], at: usize) -> io::Result<bool> {
    Ok(u32_at(row, at)? == MIB_TCP_STATE_LISTEN.cast_unsigned())
}

// Native-endian field of a row
fn u32_at(row: &[u8], at: usize) -> io::Result<u32> {
    bytes_at(row, at, short_table).map(u32::from_ne_bytes)
}

fn short_table() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "TCP table shorter than its rows",
    )
}
