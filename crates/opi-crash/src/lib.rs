//! Panic hook and crash records (one JSON file per panic)
//! Private file writes (temporary beside, renamed over target)
//! Private folder and entry checks (owner, rights, links)
//! Any program crate may depend on it
//! Never depends on opi-hub, tokio, probe-rs or protocol (no stdout)

use std::cell::Cell;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::panic::{self, AssertUnwindSafe, PanicHookInfo};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use findshlibs::{Segment, SharedLibrary, SharedLibraryId, TargetSharedLibrary};
use serde::{Deserialize, Serialize};

/// Worker environment name holding the crash folder
pub const CRASH_DIR_ENV: &str = "OPI_CRASH_DIR";

const DIAGNOSTICS_DIR: &str = "diagnostics";
const RECORD_MAX_BYTES: usize = 256 * 1024;
const RECORDS_KEPT_AT_START: usize = 31;
const NO_MODULE: &str = "?";

thread_local! {
    // Set while an expected panic may happen on this thread
    static EXPECTED: Cell<bool> = const { Cell::new(false) };
}

/// Format number of the records this crate writes
pub const RECORD_FORMAT: u32 = 1;
/// Program member of the crash records opi-mcp writes
pub const OPI_MCP_PROGRAM: &str = "opi-mcp";

/// One panic as written to its record file
///
/// Readers ignore unknown fields
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashRecord {
    pub format: u32,
    pub program: String,
    pub version: String,
    pub time: String,
    pub pid: u32,
    pub thread: String,
    pub message: String,
    pub site: Option<Site>,
    pub frames: Vec<Frame>,
    pub modules: Vec<Module>,
    pub cut: Cut,
}

/// Panic site with its file reduced (no home folder or user name)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    pub file: String,
    pub line: u32,
    pub column: u32,
}

/// Backtrace frame as module file name and offset in it
///
/// No offset when no loaded module holds the frame
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    pub module: String,
    pub offset: Option<usize>,
}

/// Loaded module named by a frame, with its build id when it has one
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Module {
    pub name: String,
    pub build_id: Option<String>,
    /// PDB GUID and age on Windows, as the debug id text
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug_id: Option<String>,
    /// PDB file name on Windows, never a folder
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug_file: Option<String>,
}

/// PDB debug id as GUID text from its stored bytes, a dash, age in hex
pub fn pdb_debug_id(guid: &[u8; 16], age: u32) -> String {
    let data1 = u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]);
    let data2 = u16::from_le_bytes([guid[4], guid[5]]);
    let data3 = u16::from_le_bytes([guid[6], guid[7]]);
    format!(
        "{data1:08x}-{data2:04x}-{data3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}-{age:x}",
        guid[8], guid[9], guid[10], guid[11], guid[12], guid[13], guid[14], guid[15]
    )
}

/// File name after the last slash or backslash, none when empty
pub fn pdb_file_name(text: &str) -> Option<String> {
    let name = text.rsplit(['\\', '/']).next().unwrap_or_default();
    (!name.is_empty()).then(|| name.to_owned())
}

/// Message bytes and tail frames dropped to fit the size
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cut {
    pub message_bytes: usize,
    pub frames: usize,
}

/// Crash folder under a log folder
pub fn diagnostics_dir(log_dir: &Path) -> PathBuf {
    log_dir.join(DIAGNOSTICS_DIR)
}

/// Create a private folder (POSIX 0700, Windows profile ACL)
///
/// An existing folder gets the folder rule (link, owner, rights)
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    private::PrivateFolder::inner(path, None)?;
    Ok(())
}

/// Create the crash folder private and keep its newest records
///
/// Files not named as records are left and not counted
pub fn prepare(dir: &Path) -> io::Result<()> {
    create_private_dir(dir)?;
    let mut records = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(is_record_name) {
            records.push(entry.path());
        }
    }
    records.sort();
    let past = records.len().saturating_sub(RECORDS_KEPT_AT_START);
    for record in &records[..past] {
        fs::remove_file(record)?;
    }
    Ok(())
}

/// Install the process panic hook for this program
///
/// Runs the previous hook first, then writes a record into `dir`
/// and one stderr line naming it (write errors ignored)
pub fn install(program: &'static str, version: &'static str, dir: Option<PathBuf>) {
    let previous = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        previous(info);
        if EXPECTED.try_with(Cell::get).unwrap_or(false) {
            return;
        }
        let line = match &dir {
            None => format!("{program}: no crash record written: no crash folder given\n"),
            Some(dir) => match write_record(dir, program, version, info) {
                Ok(path) => format!(
                    "{program}: crash record written: {}; send it with opi diagnostics create\n",
                    path.display()
                ),
                Err(error) => format!("{program}: no crash record written: {error}\n"),
            },
        };
        let _ = io::stderr().write_all(line.as_bytes());
    }));
}

/// Run work whose panic is expected (no record written for it)
///
/// A drop guard restores the flag, so a later panic writes one
pub fn expected<R>(work: impl FnOnce() -> R) -> thread::Result<R> {
    let outer = EXPECTED.with(|flag| flag.replace(true));
    let _span = ExpectedSpan(outer);
    panic::catch_unwind(AssertUnwindSafe(work))
}

// Restores the flag as it was before expected began
struct ExpectedSpan(bool);

impl Drop for ExpectedSpan {
    fn drop(&mut self) {
        let _ = EXPECTED.try_with(|flag| flag.set(self.0));
    }
}

fn write_record(
    dir: &Path,
    program: &str,
    version: &str,
    info: &PanicHookInfo<'_>,
) -> io::Result<PathBuf> {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let time = UtcTime::from_millis(since_epoch.as_millis());
    let pid = std::process::id();
    let (frames, modules) = capture();
    let record = CrashRecord {
        format: RECORD_FORMAT,
        program: program.to_owned(),
        version: version.to_owned(),
        time: time.text(),
        pid,
        thread: thread::current().name().unwrap_or("<unnamed>").to_owned(),
        message: info.payload_as_str().unwrap_or("Box<dyn Any>").to_owned(),
        site: info.location().map(|location| Site {
            file: reduce_site(location.file()),
            line: location.line(),
            column: location.column(),
        }),
        frames,
        modules,
        cut: Cut::default(),
    };
    let path = dir.join(format!("{}-{program}-{pid}.json", time.compact()));
    let mut file = private_file(OpenOptions::new().write(true).create_new(true)).open(&path)?;
    file.write_all(&fit(record))?;
    Ok(path)
}

/// Open options giving a file only its owner may read (0600 on Unix)
pub fn private_file(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(private::posix::OWNER_ONLY_FILE);
    }
    options
}

/// Whether a write must survive a power cut once it returns
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// Renamed only (a file the next writer writes again)
    Plain,
    /// File synced before the rename, its folder after it
    Synced,
}

/// Name of the temporary file written beside the target
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Temporary {
    /// `<file name>.tmp` with one writer per target
    Fixed,
    /// `<file name>.<pid>.tmp`, writers in several processes
    PerProcess,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    // Steps of the private writes this thread made since last take
    pub(crate) static WRITE_STEPS: std::cell::RefCell<Vec<&'static str>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn write_step(step: &'static str) {
    WRITE_STEPS.with_borrow_mut(|steps| steps.push(step));
}

#[cfg(not(any(test, feature = "test-support")))]
pub(crate) fn write_step(_: &'static str) {}

/// Write `bytes` to `path` owner-only, never read half
///
/// Temporary beside the target renamed over it
/// Failure up to the rename removes the temporary
/// Callers serialize writes per target and temporary name
pub fn write_private_atomic(
    path: &Path,
    bytes: &[u8],
    temporary: Temporary,
    durability: Durability,
) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    private::PrivateFolder::parent_of(path)?.write_entry(name, bytes, temporary, durability)
}

// Sync the folder of path (a bare name: the current folder)
#[cfg(all(unix, test))]
fn sync_folder(path: &Path) -> io::Result<()> {
    private::PrivateFolder::parent_of(path)?.sync()
}

// Name shape yyyymmddThhmmss.mmmZ-<program>-<pid>.json
fn is_record_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let stamp = "ddddddddTdddddd.dddZ-".as_bytes();
    bytes.len() > stamp.len()
        && Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "json")
        && stamp.iter().zip(bytes).all(|(shape, byte)| match shape {
            b'd' => byte.is_ascii_digit(),
            other => other == byte,
        })
}

/// Reduce a compiler source path so no home folder stays in it
pub fn reduce_site(file: &str) -> String {
    let unified = file.replace('\\', "/");
    let bytes = unified.as_bytes();
    let drive = bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if !unified.starts_with('/') && !drive {
        return file.to_owned();
    }
    let kept_from = if let Some(rest) = unified.strip_prefix("/rustc/") {
        rest.find('/')
            .map(|slash| file.len() - rest.len() + slash + 1)
    } else {
        ["/registry/src/", "/git/checkouts/"]
            .iter()
            .find_map(|folder| {
                let after = unified.find(folder)? + folder.len();
                unified[after..].find('/').map(|slash| after + slash + 1)
            })
    };
    let start = kept_from.unwrap_or_else(|| unified.rfind('/').map_or(0, |slash| slash + 1));
    file[start..].to_owned()
}

// Loaded segment of one module
struct Loaded {
    start: usize,
    end: usize,
    bias: usize,
    name: String,
    id: Option<String>,
    debug_id: Option<String>,
    debug_file: Option<String>,
}

// Frames as module and offset, and the modules they name
fn capture() -> (Vec<Frame>, Vec<Module>) {
    let mut loaded = Vec::new();
    TargetSharedLibrary::each(|library| {
        let bias = library.virtual_memory_bias().0;
        let name = file_name(library.name());
        let id = library.id().map(|id| id.to_string());
        // Linux gives its GNU id here, so only a PDB signature counts
        let (debug_id, debug_file) =
            if let Some(SharedLibraryId::PdbSignature(guid, age)) = library.debug_id() {
                (
                    Some(pdb_debug_id(&guid, age)),
                    library
                        .debug_name()
                        .and_then(|name| pdb_file_name(&name.to_string_lossy())),
                )
            } else {
                (None, None)
            };
        for segment in library.segments().filter(Segment::is_load) {
            let start = segment.actual_virtual_memory_address(library).0;
            loaded.push(Loaded {
                start,
                end: start.wrapping_add(segment.len()),
                bias,
                name: name.clone(),
                id: id.clone(),
                debug_id: debug_id.clone(),
                debug_file: debug_file.clone(),
            });
        }
    });
    let mut modules: Vec<Module> = Vec::new();
    let frames = backtrace::Backtrace::new_unresolved()
        .frames()
        .iter()
        .map(|frame| {
            let address = frame.ip().addr();
            let Some(holder) = loaded
                .iter()
                .find(|segment| segment.start <= address && address < segment.end)
            else {
                return Frame {
                    module: NO_MODULE.to_owned(),
                    offset: None,
                };
            };
            if !modules.iter().any(|module| module.name == holder.name) {
                modules.push(Module {
                    debug_id: holder.debug_id.clone(),
                    debug_file: holder.debug_file.clone(),
                    ..module_entry(&holder.name, holder.id.as_deref())
                });
            }
            Frame {
                module: holder.name.clone(),
                offset: Some(address.wrapping_sub(holder.bias)),
            }
        })
        .collect();
    (frames, modules)
}

fn file_name(path: &std::ffi::OsStr) -> String {
    Path::new(path).file_name().map_or_else(
        || NO_MODULE.to_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

// Empty build id written as none
fn module_entry(name: &str, id: Option<&str>) -> Module {
    Module {
        name: name.to_owned(),
        build_id: id.filter(|id| !id.is_empty()).map(str::to_owned),
        debug_id: None,
        debug_file: None,
    }
}

// Record bytes within the size cap (message cut first, then tail frames)
fn fit(mut record: CrashRecord) -> Vec<u8> {
    loop {
        let bytes = serde_json::to_vec_pretty(&record).unwrap_or_default();
        let over = bytes.len().saturating_sub(RECORD_MAX_BYTES);
        if over == 0 {
            return bytes;
        }
        if !record.message.is_empty() {
            let mut keep = record.message.len().saturating_sub(over);
            while !record.message.is_char_boundary(keep) {
                keep -= 1;
            }
            record.cut.message_bytes += record.message.len() - keep;
            record.message.truncate(keep);
        } else if record.frames.pop().is_some() {
            record.cut.frames += 1;
        } else {
            return bytes;
        }
    }
}

// UTC calendar time from Unix milliseconds
struct UtcTime {
    year: u128,
    month: u128,
    day: u128,
    hour: u128,
    minute: u128,
    second: u128,
    millis: u128,
}

impl UtcTime {
    const MILLIS_PER_DAY: u128 = 86_400_000;

    // Days to civil date (proleptic Gregorian, eras of 400 years)
    fn from_millis(millis: u128) -> Self {
        let days = millis / Self::MILLIS_PER_DAY;
        let of_day = millis % Self::MILLIS_PER_DAY;
        let shifted = days + 719_468;
        let era = shifted / 146_097;
        let of_era = shifted - era * 146_097;
        let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
        let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_index = (5 * of_year + 2) / 153;
        let day = of_year - (153 * month_index + 2) / 5 + 1;
        let month = if month_index < 10 {
            month_index + 3
        } else {
            month_index - 9
        };
        let year = year_of_era + era * 400 + u128::from(month <= 2);
        Self {
            year,
            month,
            day,
            hour: of_day / 3_600_000,
            minute: of_day / 60_000 % 60,
            second: of_day / 1000 % 60,
            millis: of_day % 1000,
        }
    }

    fn text(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second, self.millis
        )
    }

    fn compact(&self) -> String {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}.{:03}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second, self.millis
        )
    }
}

pub mod private;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;
