// Frame lines of a crash record from release symbol files

use std::borrow::Cow;
use std::collections::HashMap;
use std::error::Error;
use std::fmt::{self, Write as _};
use std::fs::File;
use std::path::Path;
use std::rc::Rc;

use gimli::{EndianRcSlice, Reader, RunTimeEndian};
use object::{Object, ObjectSection};
use opi_crash::{CrashRecord, Module};
use pdb_addr2line::pdb::{FallibleIterator, IdData, PDB};
use pdb_addr2line::{ContextPdbData, TypeFormatterFlags};

type SectionReader = EndianRcSlice<RunTimeEndian>;

// Split symbol file beside a binary: <name>.debug
const SPLIT_EXTENSION: &str = "debug";
pub(crate) const LINE_SECTION: &str = ".debug_line";
const WINDOWS_EXTENSIONS: [&str; 2] = ["exe", "dll"];
const PDB_EXTENSION: &str = "pdb";
const UNKNOWN: &str = "?";

// Why a frame prints no file and line
#[derive(Debug)]
pub(crate) enum Unresolved {
    NoModule,
    NotInFolder,
    RecordHasNoId,
    FileHasNoId,
    IdMismatch,
    RecordHasNoDebugId,
    FileHasNoDebugId,
    DebugIdMismatch,
    NoLineTables,
    Unreadable(Box<dyn Error>),
}

impl fmt::Display for Unresolved {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoModule => formatter.write_str("frame in no loaded module"),
            Self::NotInFolder => formatter.write_str("no symbol file in the folder"),
            Self::RecordHasNoId => formatter.write_str("record has no build id"),
            Self::FileHasNoId => formatter.write_str("symbol file has no build id"),
            Self::IdMismatch => formatter.write_str("build id does not match"),
            Self::RecordHasNoDebugId => formatter.write_str("record has no debug id"),
            Self::FileHasNoDebugId => formatter.write_str("symbol file has no debug id"),
            Self::DebugIdMismatch => formatter.write_str("debug id does not match"),
            Self::NoLineTables => formatter.write_str("symbol file has no line tables"),
            Self::Unreadable(cause) => write!(formatter, "symbol file unreadable: {cause}"),
        }
    }
}

impl<E: Error + 'static> From<E> for Unresolved {
    fn from(cause: E) -> Self {
        Self::Unreadable(Box::new(cause))
    }
}

// Line tables of one module's symbol file
pub(crate) struct Symbols {
    context: addr2line::Context<SectionReader>,
}

// PDB of one Windows module and its compile folders
pub(crate) struct PdbFile {
    data: ContextPdbData<'static, 'static, File>,
    folders: Vec<String>,
}

// Opened symbol file of one module
pub(crate) enum Opened {
    Dwarf(Symbols),
    Pdb(Box<PdbFile>),
}

// Line lookup ready for frames, a PDB context borrows its file
enum Lines<'a> {
    Dwarf(&'a Symbols),
    Pdb(Box<pdb_addr2line::Context<'a, 'static>>, &'a [String]),
}

// Printed lines, one per frame and per inlined frame
pub(crate) fn resolve(record: &CrashRecord, dir: &Path) -> Vec<String> {
    let mut opened: HashMap<&str, Result<Opened, Unresolved>> = HashMap::new();
    for frame in record.frames.iter().filter(|frame| frame.offset.is_some()) {
        opened.entry(frame.module.as_str()).or_insert_with(|| {
            let module = record
                .modules
                .iter()
                .find(|module| module.name == frame.module);
            open_module(dir, &frame.module, module)
        });
    }
    let ready: HashMap<&str, Result<Lines<'_>, String>> = opened
        .iter()
        .map(|(name, opened)| (*name, lines_for(opened)))
        .collect();
    let mut lines = Vec::new();
    for (index, frame) in record.frames.iter().enumerate() {
        let Some(offset) = frame.offset else {
            lines.push(format!(
                "#{index} {} unresolved: {}",
                frame.module,
                Unresolved::NoModule
            ));
            continue;
        };
        let head = format!("#{index} {}+{offset:#x}", frame.module);
        // Probe one byte back for return addresses past the first frame
        let probe = if index == 0 {
            offset
        } else {
            offset.saturating_sub(1)
        };
        // Every module of a frame with an offset was opened above
        match &ready[frame.module.as_str()] {
            Ok(Lines::Dwarf(symbols)) => symbols.frame_lines(probe as u64, &head, &mut lines),
            Ok(Lines::Pdb(context, folders)) => {
                pdb_frame_lines(context, folders, probe, &head, &mut lines);
            }
            Err(reason) => close_frame(&head, Err(reason), lines.len(), &mut lines),
        }
    }
    lines
}

// PDB name form, no return type and no argument list as on Linux
pub(crate) fn pdb_name_flags() -> TypeFormatterFlags {
    TypeFormatterFlags::default() | TypeFormatterFlags::NO_ARGUMENTS
}

// Frame line source for one opened module, or why it has none
fn lines_for(opened: &Result<Opened, Unresolved>) -> Result<Lines<'_>, String> {
    match opened {
        Ok(Opened::Dwarf(symbols)) => Ok(Lines::Dwarf(symbols)),
        Ok(Opened::Pdb(pdb)) => pdb
            .data
            .make_context_with_formatter_flags(pdb_name_flags())
            .map(|context| Lines::Pdb(Box::new(context), &pdb.folders))
            .map_err(|error| Unresolved::from(error).to_string()),
        Err(reason) => Err(reason.to_string()),
    }
}

// Open a module's symbol file and check its build or debug id
//   name:   module file name from the record
//   module: the record's entry for the module
//   return: line tables or why there are none
pub(crate) fn open_module(
    dir: &Path,
    name: &str,
    module: Option<&Module>,
) -> Result<Opened, Unresolved> {
    let windows = Path::new(name).extension().is_some_and(|extension| {
        WINDOWS_EXTENSIONS
            .iter()
            .any(|windows| extension.eq_ignore_ascii_case(windows))
    });
    if windows {
        return open_pdb(dir, name, module).map(|pdb| Opened::Pdb(Box::new(pdb)));
    }
    let split = dir.join(format!("{name}.{SPLIT_EXTENSION}"));
    let path = if split.is_file() {
        split
    } else {
        dir.join(name)
    };
    if !path.is_file() {
        return Err(Unresolved::NotInFolder);
    }
    let build_id = module
        .and_then(|module| module.build_id.as_deref())
        .ok_or(Unresolved::RecordHasNoId)?;
    let bytes = std::fs::read(&path)?;
    let file = object::File::parse(&*bytes)?;
    let file_id = file.build_id()?.ok_or(Unresolved::FileHasNoId)?;
    if !hex(file_id).eq_ignore_ascii_case(build_id) {
        return Err(Unresolved::IdMismatch);
    }
    if file.section_by_name(LINE_SECTION).is_none() {
        return Err(Unresolved::NoLineTables);
    }
    let endian = if file.is_little_endian() {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    let dwarf = gimli::Dwarf::load(|id| -> Result<SectionReader, object::Error> {
        let data = match file.section_by_name(id.name()) {
            Some(section) => section.uncompressed_data()?,
            None => Cow::Borrowed(&[][..]),
        };
        Ok(EndianRcSlice::new(Rc::from(&*data), endian))
    })?;
    Ok(Opened::Dwarf(Symbols {
        context: addr2line::Context::from_dwarf(dwarf)?,
    }))
}

// PDB by the record's file name, else by crate name, its id checked
fn open_pdb(dir: &Path, name: &str, module: Option<&Module>) -> Result<PdbFile, Unresolved> {
    let named = module
        .and_then(|module| module.debug_file.as_deref())
        .and_then(opi_crash::pdb_file_name)
        .map(|file| dir.join(file))
        .filter(|path| path.is_file());
    let path = named.unwrap_or_else(|| {
        let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
        dir.join(format!("{}.{PDB_EXTENSION}", stem.replace('-', "_")))
    });
    if !path.is_file() {
        return Err(Unresolved::NotInFolder);
    }
    let debug_id = module
        .and_then(|module| module.debug_id.as_deref())
        .ok_or(Unresolved::RecordHasNoDebugId)?;
    let mut pdb = PDB::open(File::open(&path)?)?;
    let guid = pdb.pdb_information()?.guid.to_bytes_le();
    // DBI age, the one the linker writes with the image's id
    let age = pdb
        .debug_information()?
        .age()
        .ok_or(Unresolved::FileHasNoDebugId)?;
    if !opi_crash::pdb_debug_id(&guid, age).eq_ignore_ascii_case(debug_id) {
        return Err(Unresolved::DebugIdMismatch);
    }
    let folders = compile_folders(&mut pdb)?;
    Ok(PdbFile {
        data: ContextPdbData::try_from_pdb(pdb)?,
        folders,
    })
}

// Compile folders, the first argument of each build info record
fn compile_folders(pdb: &mut PDB<'static, File>) -> Result<Vec<String>, Unresolved> {
    let ids = pdb.id_information()?;
    let mut finder = ids.finder();
    let mut items = ids.iter();
    let mut folders = Vec::new();
    while let Some(item) = items.next()? {
        finder.update(&items);
        if let Ok(IdData::BuildInfo(info)) = item.parse()
            && let Some(first) = info.arguments.first()
            && let Ok(IdData::String(folder)) = finder.find(*first).and_then(|item| item.parse())
        {
            folders.push(folder.name.to_string().into_owned());
        }
    }
    folders.sort();
    folders.dedup();
    Ok(folders)
}

// Lines for one frame from a PDB, inlined callers first
fn pdb_frame_lines(
    context: &pdb_addr2line::Context<'_, '_>,
    folders: &[String],
    probe: usize,
    head: &str,
    lines: &mut Vec<String>,
) {
    let found = u32::try_from(probe)
        .map_err(Unresolved::from)
        .and_then(|probe| context.find_frames(probe).map_err(Unresolved::from));
    let first = lines.len();
    let outcome = found.map(|function| {
        for frame in function.map(|function| function.frames).unwrap_or_default() {
            let file = frame
                .file
                .map(|file| shown_path(&file, compile_folder(&file, folders)));
            lines.push(frame_line(head, frame.function, file, frame.line));
        }
    });
    close_frame(head, outcome, first, lines);
}

// One frame line, a question mark for each part not known
fn frame_line(
    head: &str,
    function: Option<String>,
    file: Option<String>,
    line: Option<u32>,
) -> String {
    let function = function.unwrap_or_else(|| UNKNOWN.to_owned());
    let file = file.unwrap_or_else(|| UNKNOWN.to_owned());
    let line = line.map_or_else(|| UNKNOWN.to_owned(), |line| line.to_string());
    format!("{head} {function} at {file}:{line}")
}

// Ends a frame with its error line, or a line of question marks
fn close_frame(
    head: &str,
    outcome: Result<(), impl fmt::Display>,
    first: usize,
    lines: &mut Vec<String>,
) {
    match outcome {
        Err(reason) => lines.push(format!("{head} unresolved: {reason}")),
        Ok(()) if lines.len() == first => lines.push(frame_line(head, None, None, None)),
        Ok(()) => {}
    }
}

impl Symbols {
    fn frame_lines(&self, probe: u64, head: &str, lines: &mut Vec<String>) {
        let comp_dir = self
            .context
            .find_dwarf_and_unit(probe)
            .skip_all_loads()
            .and_then(|unit| unit.comp_dir.clone())
            .and_then(|dir| dir.to_string_lossy().ok().map(Cow::into_owned));
        let first = lines.len();
        let outcome = self
            .context
            .find_frames(probe)
            .skip_all_loads()
            .and_then(|mut frames| {
                while let Some(frame) = frames.next()? {
                    let function = frame
                        .function
                        .as_ref()
                        .and_then(|function| function.raw_name().ok())
                        .map(|name| format!("{:#}", rustc_demangle::demangle(&name)));
                    let file = frame
                        .location
                        .as_ref()
                        .and_then(|location| location.file)
                        .map(|file| shown_path(file, comp_dir.as_deref()));
                    let line = frame.location.and_then(|location| location.line);
                    lines.push(frame_line(head, function, file, line));
                }
                Ok(())
            });
        close_frame(head, outcome.map_err(Unresolved::from), first, lines);
    }
}

// Printed path: first rule keeping more than the file name
//   file:     line-table path, joined to its compile directory when known
//   comp_dir: compile directory of the frame's unit
//   return:   site-rule path, else relative to comp_dir, else file name
pub(crate) fn shown_path(file: &str, comp_dir: Option<&str>) -> String {
    // Windows paths mix both separators
    let file = file.replace('\\', "/");
    let comp_dir = comp_dir.map(|dir| dir.replace('\\', "/"));
    let reduced = opi_crash::reduce_site(&file);
    if reduced != file && reduced.contains('/') {
        return reduced;
    }
    let relative = comp_dir
        .as_deref()
        .and_then(|dir| file.strip_prefix(dir))
        .and_then(|rest| rest.strip_prefix('/'));
    if let Some(relative) = relative {
        return relative.to_owned();
    }
    Path::new(&file)
        .file_name()
        .map_or_else(|| file.clone(), |name| name.to_string_lossy().into_owned())
}

// Longest compile folder holding the file, either separator
pub(crate) fn compile_folder<'f>(file: &str, folders: &'f [String]) -> Option<&'f str> {
    let file = file.replace('\\', "/");
    folders
        .iter()
        .filter(|folder| {
            file.strip_prefix(&folder.replace('\\', "/"))
                .is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|folder| folder.len())
        .map(String::as_str)
}

// Build id as lowercase hex, as records write it
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}
