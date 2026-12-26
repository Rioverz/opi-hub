//! Windows security calls behind a safe API (owned handles)
#![allow(unsafe_code, reason = "Windows security calls have no safe binding")]

use std::ffi::{OsStr, OsString, c_void};
use std::fmt::Write as _;
use std::fs::File;
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::OnceLock;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
    FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
    FileRenameInformation, NtCreateFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_NO_MORE_FILES, HANDLE, HLOCAL, LocalFree,
    NTSTATUS, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING, WIN32_ERROR,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACL, ACL_REVISION, AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
    GetLengthSid, GetTokenInformation, INHERIT_ONLY_ACE, INHERITED_ACE, InitializeAcl,
    InitializeSecurityDescriptor, LookupAccountSidW, OBJECT_INHERIT_ACE,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SID_NAME_USE,
    SetKernelObjectSecurity, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, DELETE, FILE_ALL_ACCESS,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DISPOSITION_INFO, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_BOTH_DIR_INFO,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_WRITE_DATA, FileDispositionInfo, FileIdBothDirectoryInfo,
    FileIdBothDirectoryRestartInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    GetVolumeInformationByHandleW, MAXIMUM_REPARSE_DATA_BUFFER_SIZE, READ_CONTROL, SYNCHRONIZE,
    SetFileInformationByHandle, WRITE_DAC,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;
use windows_sys::Win32::System::SystemServices::{
    FILE_PERSISTENT_ACLS, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
    SECURITY_DESCRIPTOR_REVISION,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::BOOL;

/// Access-mask and open-flag bits opi-crash names, from their one source
pub mod masks {
    pub use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_READ, GENERIC_WRITE};
    pub use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA, FILE_DELETE_CHILD,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        FILE_WRITE_EA, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };
    pub use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;
}

// SID of SYSTEM (S-1-5-18)
const SYSTEM_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
// SID of the Administrators group (S-1-5-32-544)
const ADMINISTRATORS_SID: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0];
// SID of OWNER RIGHTS (S-1-3-4), whoever owns the object
const OWNER_RIGHTS_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0];
// SID of Everyone (S-1-1-0)
#[cfg(feature = "test-support")]
const EVERYONE_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
// SID of Authenticated Users (S-1-5-11)
#[cfg(any(test, feature = "test-support"))]
const AUTHENTICATED_USERS_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0];
// Bytes of a SID before its sub-authorities
const SID_HEADER: usize = 8;
// Bytes of an access list header
const ACL_HEADER: usize = 8;
// Offset of an allow or deny entry SID (header and mask before it)
const ACE_SID: usize = 8;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
// Mount point data: four name fields, then the names
const MOUNT_POINT_NAMES: usize = 16;
// Symbolic link data: four name fields and the flags, then the names
const SYMLINK_NAMES: usize = 20;
const SYMLINK_FLAG_RELATIVE: u32 = 1;
// Prefix an NT path carries before a drive path
const NT_PREFIX: &str = r"\??\";
// Bytes of one directory listing read
const LISTING_BYTES: usize = 64 * 1024;
// Account and domain name length asked of LookupAccountSidW
const NAME_CHARS: u32 = 256;

/// How `open_at` opens a name (never following it)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenAt {
    Folder,
    /// Attributes and security only
    Look,
    Read,
    /// Made owner-only when missing
    Write,
    /// Read and write, made owner-only when missing
    KeptLock,
    /// Append only (every write at the end), made owner-only when missing
    Append,
    CreateFile,
    CreateFolder,
}

/// What one handle shows
#[derive(Debug, Clone)]
pub struct HandleFacts {
    pub reparse: bool,
    pub folder: bool,
    pub links: u64,
    pub owner: Sid,
    /// None when the object has no access list
    pub access_list: Option<Vec<Ace>>,
}

/// One access-list entry
#[derive(Debug, Clone)]
pub struct Ace {
    /// None for an entry type whose SID is not read
    pub sid: Option<Sid>,
    pub kind: AceKind,
    pub mask: u32,
    pub inherited: bool,
    pub inherit_only: bool,
}

/// Entry type: allow, deny, or any other (no SID read)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AceKind {
    Allow,
    Deny,
    Other,
}

/// Security identifier, by its bytes
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sid(Vec<u8>);

impl Sid {
    /// Text form S-1-5-21 and so on
    pub fn text(&self) -> String {
        let bytes = &self.0;
        let (Some(revision), Some(authority)) = (bytes.first(), bytes.get(2..SID_HEADER)) else {
            return "S-?".to_owned();
        };
        let authority = authority
            .iter()
            .fold(0u64, |value, byte| value << 8 | u64::from(*byte));
        let mut text = format!("S-{revision}-{authority}");
        for part in bytes.get(SID_HEADER..).unwrap_or_default().chunks_exact(4) {
            let mut word = [0; 4];
            word.copy_from_slice(part);
            let _ = write!(text, "-{}", u32::from_le_bytes(word));
        }
        text
    }

    /// Account name DOMAIN\name, None when unknown
    pub fn account_name(&self) -> Option<String> {
        let mut sid = self.0.clone();
        let mut name = vec![0u16; NAME_CHARS as usize];
        let mut domain = vec![0u16; NAME_CHARS as usize];
        let (mut name_len, mut domain_len) = (NAME_CHARS, NAME_CHARS);
        let mut use_kind: SID_NAME_USE = 0;
        // SAFETY: sid holds SID bytes, the buffers hold the lengths passed
        let found = unsafe {
            LookupAccountSidW(
                ptr::null(),
                sid.as_mut_ptr().cast(),
                name.as_mut_ptr(),
                &raw mut name_len,
                domain.as_mut_ptr(),
                &raw mut domain_len,
                &raw mut use_kind,
            )
        };
        if found == 0 {
            return None;
        }
        let name = String::from_utf16_lossy(name.get(..name_len as usize)?);
        let domain = String::from_utf16_lossy(domain.get(..domain_len as usize)?);
        Some(if domain.is_empty() {
            name
        } else {
            format!("{domain}\\{name}")
        })
    }

    pub fn is_system(&self) -> bool {
        self.0 == SYSTEM_SID
    }

    pub fn is_administrators(&self) -> bool {
        self.0 == ADMINISTRATORS_SID
    }

    pub fn is_owner_rights(&self) -> bool {
        self.0 == OWNER_RIGHTS_SID
    }

    // SID at the start of bytes, cut to its own length (None when short)
    fn parsed(bytes: &[u8]) -> Option<Self> {
        let parts = usize::from(*bytes.get(1)?);
        Some(Self(bytes.get(..SID_HEADER + 4 * parts)?.to_vec()))
    }

    // Copy of the SID a pointer names (an error when there is none)
    fn copied(sid: PSID) -> io::Result<Self> {
        if sid.is_null() {
            return Err(not_a_sid());
        }
        // SAFETY: sid is not null and names a SID the caller keeps alive
        let len = unsafe { GetLengthSid(sid) } as usize;
        // SAFETY: GetLengthSid gave the SID byte length at that pointer
        let bytes = unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), len) };
        Self::parsed(bytes).ok_or_else(not_a_sid)
    }
}

/// The process token's user
pub fn user_sid() -> io::Result<Sid> {
    static USER: OnceLock<Sid> = OnceLock::new();
    if let Some(sid) = USER.get() {
        return Ok(sid.clone());
    }
    // SAFETY: pseudo handle of this process needs no close
    let current = unsafe { GetCurrentProcess() };
    let sid = process_user(current)?;
    Ok(USER.get_or_init(|| sid).clone())
}

fn process_user(process: HANDLE) -> io::Result<Sid> {
    let mut raw: HANDLE = ptr::null_mut();
    // SAFETY: process is an open handle and the out pointer a live local
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken succeeded, so raw is an open handle we own
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut len = 0u32;
    // SAFETY: a null buffer of length 0 asks only for the needed length
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &raw mut len,
        )
    };
    let mut buffer = vec![0u64; (len as usize).div_ceil(8)];
    let size = u32::try_from(buffer.len() * 8).map_err(io::Error::other)?;
    // SAFETY: buffer is 8-aligned and holds size bytes
    let read = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &raw mut len,
        )
    };
    win32_bool(read)?;
    // SAFETY: the call filled a TOKEN_USER at the buffer start
    let user = unsafe { buffer.as_ptr().cast::<TOKEN_USER>().read() };
    Sid::copied(user.User.Sid)
}

/// Open `name` in `folder` without following it
pub fn open_at(folder: &File, name: &OsStr, how: OpenAt) -> io::Result<File> {
    let look = READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let (access, disposition, options, made) = match how {
        OpenAt::Folder => (
            look | FILE_LIST_DIRECTORY,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
            None,
        ),
        OpenAt::Look => (look, FILE_OPEN, 0, None),
        OpenAt::Read => (FILE_GENERIC_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE, None),
        OpenAt::Write => (
            FILE_GENERIC_WRITE | look,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
            Some(false),
        ),
        OpenAt::KeptLock => (
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
            Some(false),
        ),
        OpenAt::Append => (
            (FILE_GENERIC_WRITE & !FILE_WRITE_DATA) | look,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
            Some(false),
        ),
        OpenAt::CreateFile => (
            FILE_GENERIC_WRITE | look,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE,
            Some(false),
        ),
        OpenAt::CreateFolder => (
            look | FILE_LIST_DIRECTORY,
            FILE_CREATE,
            FILE_DIRECTORY_FILE,
            Some(true),
        ),
    };
    let name = plain_name(name)?;
    match made {
        Some(folder_made) => with_owner_only(folder_made, |descriptor| {
            native_open(folder, name, access, disposition, options, descriptor)
        }),
        None => native_open(folder, name, access, disposition, options, ptr::null()),
    }
}

// NtCreateFile relative to the handle, never following the name
fn native_open(
    folder: &File,
    mut name: Vec<u16>,
    access: u32,
    disposition: u32,
    options: u32,
    descriptor: *const SECURITY_DESCRIPTOR,
) -> io::Result<File> {
    let bytes = u16::try_from(name.len() * 2)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name too long"))?;
    let counted = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: struct_bytes::<OBJECT_ATTRIBUTES>(),
        RootDirectory: folder.as_raw_handle(),
        ObjectName: &raw const counted,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: descriptor,
        SecurityQualityOfService: ptr::null(),
    };
    let mut raw: HANDLE = ptr::null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: pointers name live locals, the name holds Length bytes
    let status = unsafe {
        NtCreateFile(
            &raw mut raw,
            access,
            &raw const attributes,
            &raw mut status_block,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            disposition,
            options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            ptr::null(),
            0,
        )
    };
    nt_result(status)?;
    // SAFETY: NtCreateFile succeeded, so raw is an open handle we own
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(raw) }))
}

// UTF-16 of one plain name: no separator, never "." or ".."
fn plain_name(name: &OsStr) -> io::Result<Vec<u16>> {
    let wide: Vec<u16> = name.encode_wide().collect();
    let separator = |unit: &u16| *unit == u16::from(b'\\') || *unit == u16::from(b'/');
    if wide.is_empty() || name == "." || name == ".." || wide.iter().any(separator) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a plain name in the folder",
        ));
    }
    Ok(wide)
}

// Win32 BOOL answer as a result (failure: last OS error of the thread)
fn win32_bool(answer: BOOL) -> io::Result<()> {
    if answer == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// Win32 error code answer as a result
fn win32_code(code: WIN32_ERROR) -> io::Result<()> {
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    Ok(())
}

// Text of UTF-16 little-endian bytes
fn wide_text(bytes: &[u8]) -> OsString {
    let wide: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
        .collect();
    OsString::from_wide(&wide)
}

// Byte size of a Windows struct as the calls take it
fn struct_bytes<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
}

fn nt_result(status: NTSTATUS) -> io::Result<()> {
    if status >= 0 {
        return Ok(());
    }
    // SAFETY: a plain status-to-code lookup
    let code = unsafe { RtlNtStatusToDosError(status) };
    Err(io::Error::from_raw_os_error(code.cast_signed()))
}

// Owner-only descriptor (protected list, user as owner) passed to call
fn with_owner_only<T>(
    folder: bool,
    call: impl FnOnce(*const SECURITY_DESCRIPTOR) -> io::Result<T>,
) -> io::Result<T> {
    let mut sid = user_sid()?.0;
    let sid_ptr: PSID = sid.as_mut_ptr().cast();
    let size = ACL_HEADER + ACE_SID + sid.len();
    let mut acl = vec![0u64; size.div_ceil(8)];
    let acl_ptr = acl.as_mut_ptr().cast::<ACL>();
    let flags = if folder {
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    } else {
        0
    };
    let size = u32::try_from(size).map_err(io::Error::other)?;
    // SAFETY: acl is 8-aligned and holds size bytes, sid_ptr a valid SID
    let built = unsafe {
        InitializeAcl(acl_ptr, size, ACL_REVISION) != 0
            && AddAccessAllowedAceEx(acl_ptr, ACL_REVISION, flags, FILE_ALL_ACCESS, sid_ptr) != 0
    };
    if !built {
        return Err(io::Error::last_os_error());
    }
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let descriptor_ptr: PSECURITY_DESCRIPTOR = (&raw mut descriptor).cast();
    // SAFETY: descriptor is live and absolute, acl and sid outlive it
    let set = unsafe {
        InitializeSecurityDescriptor(descriptor_ptr, SECURITY_DESCRIPTOR_REVISION) != 0
            && SetSecurityDescriptorOwner(descriptor_ptr, sid_ptr, 0) != 0
            && SetSecurityDescriptorDacl(descriptor_ptr, 1, acl_ptr, 0) != 0
            && SetSecurityDescriptorControl(descriptor_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED)
                != 0
    };
    if !set {
        return Err(io::Error::last_os_error());
    }
    call(&raw const descriptor)
}

// Descriptor GetSecurityInfo gave, freed on every path
struct Descriptor {
    raw: PSECURITY_DESCRIPTOR,
    owner: PSID,
    dacl: *mut ACL,
}

impl Descriptor {
    fn of(file: &File, parts: u32) -> io::Result<Self> {
        let mut read = Self {
            raw: ptr::null_mut(),
            owner: ptr::null_mut(),
            dacl: ptr::null_mut(),
        };
        // SAFETY: the handle is open and the out pointers are live fields
        let code = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                parts,
                &raw mut read.owner,
                ptr::null_mut(),
                &raw mut read.dacl,
                ptr::null_mut(),
                &raw mut read.raw,
            )
        };
        win32_code(code)?;
        Ok(read)
    }

    // Entries of the access list, None when there is none
    fn entries(&self) -> io::Result<Option<Vec<Ace>>> {
        if self.dacl.is_null() {
            return Ok(None);
        }
        // SAFETY: a non-null access list starts with its 8-byte header
        let header = unsafe { std::slice::from_raw_parts(self.dacl.cast::<u8>(), ACL_HEADER) };
        let size = usize::from(u16_at(header, 2)?);
        // SAFETY: the header size field is the list byte length
        let bytes = unsafe { std::slice::from_raw_parts(self.dacl.cast::<u8>(), size) };
        parse_entries(bytes).map(Some)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: raw came from GetSecurityInfo, freed once here
            unsafe { LocalFree(self.raw as HLOCAL) };
        }
    }
}

// Entries of an access list read from its bytes
fn parse_entries(bytes: &[u8]) -> io::Result<Vec<Ace>> {
    let count = u16_at(bytes, 4)?;
    let mut entries = Vec::with_capacity(usize::from(count));
    let mut at = ACL_HEADER;
    for _ in 0..count {
        let entry = bytes.get(at..).ok_or_else(bad_list)?;
        let (Some(&kind), Some(&flags)) = (entry.first(), entry.get(1)) else {
            return Err(bad_list());
        };
        let size = usize::from(u16_at(entry, 2)?);
        let entry = entry.get(..size).ok_or_else(bad_list)?;
        let mask = u32_at(entry, 4)?;
        let kind = match kind {
            ACCESS_ALLOWED_ACE_TYPE => AceKind::Allow,
            ACCESS_DENIED_ACE_TYPE => AceKind::Deny,
            _ => AceKind::Other,
        };
        // Other entry types keep their SID elsewhere: none is read
        let sid = match kind {
            AceKind::Allow | AceKind::Deny => {
                let bytes = entry.get(ACE_SID..).ok_or_else(bad_list)?;
                Some(Sid::parsed(bytes).ok_or_else(bad_list)?)
            }
            AceKind::Other => None,
        };
        entries.push(Ace {
            sid,
            kind,
            mask,
            inherited: u32::from(flags) & INHERITED_ACE != 0,
            inherit_only: u32::from(flags) & INHERIT_ONLY_ACE != 0,
        });
        at += size.max(1);
    }
    Ok(entries)
}

fn not_a_sid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "no SID or a SID shorter than its parts",
    )
}

fn bad_list() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "access list shorter than its entries",
    )
}

// N bytes at an offset or the given error past the end
fn bytes_at<const N: usize>(
    bytes: &[u8],
    at: usize,
    short: fn() -> io::Error,
) -> io::Result<[u8; N]> {
    bytes
        .get(at..at + N)
        .and_then(|field| field.try_into().ok())
        .ok_or_else(short)
}

fn u16_at(bytes: &[u8], at: usize) -> io::Result<u16> {
    Ok(u16::from_le_bytes(bytes_at(bytes, at, bad_list)?))
}

fn u32_at(bytes: &[u8], at: usize) -> io::Result<u32> {
    Ok(u32::from_le_bytes(bytes_at(bytes, at, bad_list)?))
}

/// Attributes, link count, owner and access list of a handle
///
/// A denied read is tried once more on a reopened handle
pub fn handle_facts(file: &File) -> io::Result<HandleFacts> {
    match read_facts(file) {
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED.cast_signed()) => {
            read_facts(&reopen(file, READ_CONTROL | FILE_READ_ATTRIBUTES)?)
        }
        read => read,
    }
}

fn read_facts(file: &File) -> io::Result<HandleFacts> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open and info a live local
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let descriptor = Descriptor::of(file, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)?;
    Ok(HandleFacts {
        reparse: info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
        folder: info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
        links: u64::from(info.nNumberOfLinks),
        owner: Sid::copied(descriptor.owner)?,
        access_list: descriptor.entries()?,
    })
}

// Second handle on the same object with the given access
//
// An empty name opens the object itself (ReOpenFile refuses folders)
fn reopen(file: &File, access: u32) -> io::Result<File> {
    let access = access | SYNCHRONIZE;
    native_open(file, Vec::new(), access, FILE_OPEN, 0, ptr::null())
}

/// Set the protected owner-only access list on a handle's object
///
/// Files inside a folder keep their entries, so an open one is still refused
/// Microsoft advises `SetSecurityInfo` for files, not used here on purpose:
/// it would take the inherited entries of the files inside away
pub fn make_owner_only(file: &File) -> io::Result<()> {
    let writable = reopen(file, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)?;
    with_owner_only(writable.metadata()?.is_dir(), |descriptor| {
        // SAFETY: handle has WRITE_DAC, descriptor and its list live for the call
        win32_bool(unsafe {
            SetKernelObjectSecurity(
                writable.as_raw_handle(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor.cast_mut().cast(),
            )
        })
    })
}

/// Whether the handle's volume keeps access lists
pub fn keeps_access_lists(file: &File) -> io::Result<bool> {
    let mut flags = 0u32;
    // SAFETY: the handle is open, null buffers of length 0 stay unread
    let read = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut flags,
            ptr::null_mut(),
            0,
        )
    };
    win32_bool(read)?;
    Ok(flags & FILE_PERSISTENT_ACLS != 0)
}

/// Target of the junction or symbolic link `name` in the folder
pub fn link_target(folder: &File, name: &OsStr) -> io::Result<PathBuf> {
    let link = open_at(folder, name, OpenAt::Look)?;
    let mut buffer = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE as usize];
    let size = u32::try_from(buffer.len()).map_err(io::Error::other)?;
    let mut returned = 0u32;
    // SAFETY: the handle is open and the out buffer holds size bytes
    let read = unsafe {
        DeviceIoControl(
            link.as_raw_handle(),
            FSCTL_GET_REPARSE_POINT,
            ptr::null(),
            0,
            buffer.as_mut_ptr().cast(),
            size,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    win32_bool(read)?;
    buffer.truncate(returned as usize);
    reparse_target(&buffer)
}

// Target named by reparse data (a junction or a symbolic link only)
fn reparse_target(data: &[u8]) -> io::Result<PathBuf> {
    let tag = u32_at(data, 0)?;
    let names = match tag {
        IO_REPARSE_TAG_MOUNT_POINT => MOUNT_POINT_NAMES,
        IO_REPARSE_TAG_SYMLINK => SYMLINK_NAMES,
        _ => return Err(not_a_link()),
    };
    let offset = usize::from(u16_at(data, 8)?);
    let length = usize::from(u16_at(data, 10)?);
    let start = names + offset;
    let text = data.get(start..start + length).ok_or_else(not_a_link)?;
    let target = wide_text(text);
    let relative = tag == IO_REPARSE_TAG_SYMLINK && u32_at(data, 16)? & SYMLINK_FLAG_RELATIVE != 0;
    if relative {
        return Ok(PathBuf::from(target));
    }
    let text = target.to_string_lossy();
    let drive_path = text.strip_prefix(NT_PREFIX).filter(|path| {
        let path = path.as_bytes();
        path.len() >= 3 && path[0].is_ascii_alphabetic() && path[1] == b':' && path[2] == b'\\'
    });
    match drive_path {
        Some(path) => Ok(PathBuf::from(path)),
        None => Err(not_a_link()),
    }
}

fn not_a_link() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "not a junction or symbolic link to a drive path",
    )
}

/// Rename `from` over `to` in the same folder (replacing it)
pub fn rename_at(folder: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let moved = native_open(
        folder,
        plain_name(from)?,
        DELETE | SYNCHRONIZE,
        FILE_OPEN,
        0,
        ptr::null(),
    )?;
    let name = plain_name(to)?;
    let fixed = offset_of!(FILE_RENAME_INFORMATION, FileName);
    let bytes = fixed + name.len() * 2;
    let mut buffer = vec![
        0u64;
        bytes
            .div_ceil(8)
            .max(size_of::<FILE_RENAME_INFORMATION>() / 8)
    ];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    let name_bytes = u32::try_from(name.len() * 2).map_err(io::Error::other)?;
    let length = u32::try_from(buffer.len() * 8).map_err(io::Error::other)?;
    // SAFETY: buffer is 8-aligned and holds the fixed part and the name
    unsafe {
        (*info).Anonymous.ReplaceIfExists = true;
        (*info).RootDirectory = folder.as_raw_handle();
        (*info).FileNameLength = name_bytes;
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*info).FileName).cast(),
            name.len(),
        );
    }
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the handle has DELETE and info holds length bytes
    let status = unsafe {
        NtSetInformationFile(
            moved.as_raw_handle(),
            &raw mut status_block,
            info.cast::<c_void>(),
            length,
            FileRenameInformation,
        )
    };
    nt_result(status)
}

/// Flush the folder to the disk, on a second handle that may write to it
pub fn sync_folder(folder: &File) -> io::Result<()> {
    reopen(folder, folder_sync_access())?.sync_all()
}

// The right to add a file, which the flush accepts as write access
#[cfg(not(feature = "test-support"))]
fn folder_sync_access() -> u32 {
    FILE_WRITE_DATA
}

// Without the write right the flush itself is refused
#[cfg(feature = "test-support")]
fn folder_sync_access() -> u32 {
    if test_support::FAIL_FOLDER_SYNCS.get() {
        FILE_READ_ATTRIBUTES
    } else {
        FILE_WRITE_DATA
    }
}

/// Remove `name` itself (never a link's target)
pub fn remove_at(folder: &File, name: &OsStr) -> io::Result<()> {
    let gone = native_open(
        folder,
        plain_name(name)?,
        DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
        FILE_OPEN,
        0,
        ptr::null(),
    )?;
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the handle has DELETE and the info is a live local
    let set = unsafe {
        SetFileInformationByHandle(
            gone.as_raw_handle(),
            FileDispositionInfo,
            (&raw const disposition).cast(),
            struct_bytes::<FILE_DISPOSITION_INFO>(),
        )
    };
    win32_bool(set)?;
    Ok(())
}

/// Names in the folder, read through its handle
pub fn names(folder: &File) -> io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    let mut class = FileIdBothDirectoryRestartInfo;
    let mut buffer = vec![0u64; LISTING_BYTES / 8];
    let size = u32::try_from(LISTING_BYTES).map_err(io::Error::other)?;
    loop {
        // SAFETY: the handle is open, buffer is 8-aligned with size bytes
        let read = unsafe {
            GetFileInformationByHandleEx(
                folder.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast(),
                size,
            )
        };
        if read == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_MORE_FILES.cast_signed()) {
                return Ok(names);
            }
            return Err(error);
        }
        class = FileIdBothDirectoryInfo;
        let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
        listing_names(&bytes, &mut names)?;
    }
}

// Names of one listing read, "." and ".." dropped
fn listing_names(bytes: &[u8], names: &mut Vec<OsString>) -> io::Result<()> {
    let name_length = offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength);
    let name_start = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
    let mut at = 0;
    loop {
        let entry = bytes.get(at..).ok_or_else(bad_listing)?;
        let next = u32_at(entry, 0).map_err(|_| bad_listing())? as usize;
        let length = u32_at(entry, name_length).map_err(|_| bad_listing())? as usize;
        let text = entry
            .get(name_start..name_start + length)
            .ok_or_else(bad_listing)?;
        let name = wide_text(text);
        if name != "." && name != ".." {
            names.push(name);
        }
        if next == 0 {
            return Ok(());
        }
        at += next;
    }
}

fn bad_listing() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "folder listing shorter than its entries",
    )
}

/// Missing folders on the path made owner-only (an existing one is kept)
pub fn create_folders(path: &Path) -> io::Result<()> {
    let missing: Vec<&Path> = path
        .ancestors()
        .take_while(|folder| !folder.as_os_str().is_empty() && !folder.is_dir())
        .collect();
    for folder in missing.into_iter().rev() {
        let wide: Vec<u16> = folder.as_os_str().encode_wide().chain([0]).collect();
        with_owner_only(true, |descriptor| {
            let attributes = SECURITY_ATTRIBUTES {
                nLength: struct_bytes::<SECURITY_ATTRIBUTES>(),
                lpSecurityDescriptor: descriptor.cast_mut().cast(),
                bInheritHandle: 0,
            };
            // SAFETY: wide ends in a NUL, attributes and descriptor are live
            if unsafe { CreateDirectoryW(wide.as_ptr(), &raw const attributes) } != 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            // Another hub made the folder first (a file there is an error)
            if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS.cast_signed()) && folder.is_dir() {
                return Ok(());
            }
            Err(error)
        })?;
    }
    Ok(())
}

#[cfg(feature = "test-support")]
mod test_support {
    use std::cell::Cell;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;

    use windows_sys::Win32::Foundation::{GENERIC_WRITE, HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GRANT_ACCESS, SE_FILE_OBJECT, SetEntriesInAclW, SetSecurityInfo,
        TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl,
        OBJECT_INHERIT_ACE, SE_DACL_PROTECTED, UNPROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL, WRITE_DAC,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
    use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_MOUNT_POINT;

    use super::{
        AUTHENTICATED_USERS_SID, Descriptor, EVERYONE_SID, NT_PREFIX, OWNER_RIGHTS_SID, Sid,
        win32_bool, win32_code,
    };

    thread_local! {
        pub(super) static FAIL_FOLDER_SYNCS: Cell<bool> = const { Cell::new(false) };
    }

    /// Make Windows refuse every folder sync of this thread, until set back
    pub fn fail_folder_syncs(fail: bool) {
        FAIL_FOLDER_SYNCS.set(fail);
    }

    /// The Everyone group (S-1-1-0)
    pub fn everyone() -> Sid {
        Sid(EVERYONE_SID.to_vec())
    }

    /// The Authenticated Users group (S-1-5-11)
    pub fn authenticated_users() -> Sid {
        Sid(AUTHENTICATED_USERS_SID.to_vec())
    }

    /// OWNER RIGHTS (S-1-3-4)
    pub fn owner_rights() -> Sid {
        Sid(OWNER_RIGHTS_SID.to_vec())
    }

    /// Make `link` a junction to the folder `target`
    pub fn plant_junction(link: &Path, target: &Path) -> io::Result<()> {
        std::fs::create_dir(link)?;
        let handle = OpenOptions::new()
            .access_mode(GENERIC_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(link)?;
        let print: Vec<u16> = target.as_os_str().encode_wide().collect();
        let substitute: Vec<u16> = NT_PREFIX
            .encode_utf16()
            .chain(print.iter().copied())
            .collect();
        let to_bytes = |units: &[u16]| -> Vec<u8> {
            units.iter().flat_map(|unit| unit.to_le_bytes()).collect()
        };
        let (substitute, print) = (to_bytes(&substitute), to_bytes(&print));
        // Each name ends in a NUL the lengths leave out
        let names_len = substitute.len() + 2 + print.len() + 2;
        let field = |value: usize| u16::try_from(value).map_err(io::Error::other);
        let mut data = Vec::new();
        data.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        data.extend_from_slice(&field(8 + names_len)?.to_le_bytes());
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&field(substitute.len())?.to_le_bytes());
        data.extend_from_slice(&field(substitute.len() + 2)?.to_le_bytes());
        data.extend_from_slice(&field(print.len())?.to_le_bytes());
        data.extend_from_slice(&substitute);
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&print);
        data.extend_from_slice(&[0, 0]);
        let size = u32::try_from(data.len()).map_err(io::Error::other)?;
        let mut returned = 0u32;
        // SAFETY: the handle is open for writing and data holds size bytes
        let set = unsafe {
            DeviceIoControl(
                handle.as_raw_handle(),
                FSCTL_SET_REPARSE_POINT,
                data.as_ptr().cast(),
                size,
                ptr::null_mut(),
                0,
                &raw mut returned,
                ptr::null_mut(),
            )
        };
        win32_bool(set)?;
        Ok(())
    }

    /// Add one allow entry for Everyone to the path's access list
    pub fn grant_everyone(path: &Path, mask: u32) -> io::Result<()> {
        add_everyone(path, mask, 0)
    }

    /// Add one allow entry for Everyone that new files and folders inside inherit
    pub fn grant_everyone_inherited(path: &Path, mask: u32) -> io::Result<()> {
        add_everyone(path, mask, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
    }

    fn add_everyone(path: &Path, mask: u32, inheritance: u32) -> io::Result<()> {
        let file = OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let old = Descriptor::of(&file, DACL_SECURITY_INFORMATION)?;
        let mut everyone = EVERYONE_SID;
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: everyone.as_mut_ptr().cast(),
            },
        };
        let mut new: *mut ACL = ptr::null_mut();
        // SAFETY: entry and old list are live, new gets a LocalAlloc list
        let code = unsafe { SetEntriesInAclW(1, &raw const entry, old.dacl, &raw mut new) };
        win32_code(code)?;
        // SAFETY: the handle has WRITE_DAC and new is the list just made
        let code = unsafe {
            SetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                new,
                ptr::null(),
            )
        };
        // SAFETY: new came from SetEntriesInAclW, freed once here
        unsafe { LocalFree(new as HLOCAL) };
        win32_code(code)?;
        Ok(())
    }

    /// Whether the handle's access list is protected from inheritance
    pub fn dacl_protected(file: &File) -> io::Result<bool> {
        let descriptor = Descriptor::of(file, DACL_SECURITY_INFORMATION)?;
        let (mut control, mut revision) = (0u16, 0u32);
        // SAFETY: descriptor.raw is live and the out pointers are locals
        let read = unsafe {
            GetSecurityDescriptorControl(descriptor.raw, &raw mut control, &raw mut revision)
        };
        win32_bool(read)?;
        Ok(control & SE_DACL_PROTECTED != 0)
    }
}

#[cfg(feature = "test-support")]
pub use test_support::{
    authenticated_users, dacl_protected, everyone, fail_folder_syncs, grant_everyone,
    grant_everyone_inherited, owner_rights, plant_junction,
};

mod process;
pub use process::{
    ProcessHandle, TcpFamily, TcpRow, has_ended, open_process, program_name, tcp_rows, token_user,
};

#[cfg(test)]
mod tests;
