//! ELF symbol table lookup (what nm prints, no DWARF)

use std::path::{Path, PathBuf};

use object::elf::{
    EM_ARM, FileHeader32, FileHeader64, STT_FILE, STT_FUNC, STT_OBJECT, STT_SECTION,
};
use object::read::elf::{ElfFile, FileHeader, Sym};
use object::{Endianness, FileKind};

#[cfg(any(test, feature = "test-support"))]
pub mod test_elf;
#[cfg(test)]
mod tests;

/// Cause of a not ELF failure
type Source = Box<dyn std::error::Error + Send + Sync>;

/// Defined symbols of one ELF file sorted by address
#[derive(Debug)]
pub struct Symbols {
    symbols: Vec<Symbol>,
}

/// One symbol table entry as nm shows it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub kind: Kind,
}

/// Symbol type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Function,
    Object,
    Other,
}

impl Kind {
    /// Name used in command output
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Object => "object",
            Self::Other => "other",
        }
    }

    fn from_st_type(st_type: u8) -> Self {
        match st_type {
            STT_FUNC => Self::Function,
            STT_OBJECT => Self::Object,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot read {}: {source}", path.display())]
    Unreadable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("not an ELF file")]
    NotElf(#[source] Option<Source>),
    #[error("the ELF file has no symbol table (.symtab), it may be stripped")]
    NoSymbolTable,
}

impl Error {
    /// Name a script can branch on
    pub fn name(&self) -> &'static str {
        match self {
            Self::Unreadable { .. } => "unreadable_file",
            Self::NotElf(_) => "not_elf",
            Self::NoSymbolTable => "no_symbol_table",
        }
    }
}

impl Symbols {
    /// Read the symbol table of the ELF file at path
    pub fn read(path: &Path) -> Result<Self, Error> {
        let data = std::fs::read(path).map_err(|source| Error::Unreadable {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&data)
    }

    /// Read the symbol table of ELF file bytes
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let mut symbols = match FileKind::parse(data) {
            Ok(FileKind::Elf32) => elf_symbols::<FileHeader32<Endianness>>(data)?,
            Ok(FileKind::Elf64) => elf_symbols::<FileHeader64<Endianness>>(data)?,
            Ok(_) => return Err(Error::NotElf(None)),
            Err(error) => return Err(Error::NotElf(Some(error.into()))),
        };
        symbols
            .sort_by(|left, right| (left.address, &left.name).cmp(&(right.address, &right.name)));
        Ok(Self { symbols })
    }

    /// Symbols with exactly this name
    pub fn by_name(&self, name: &str) -> Vec<&Symbol> {
        self.symbols
            .iter()
            .filter(|symbol| symbol.name == name)
            .collect()
    }

    /// Symbols that hold the address and the offset into each
    pub fn at(&self, address: u64) -> Vec<(&Symbol, u64)> {
        self.symbols
            .iter()
            .filter_map(|symbol| {
                let offset = address.checked_sub(symbol.address)?;
                (offset < symbol.size).then_some((symbol, offset))
            })
            .collect()
    }
}

/// Defined symbols of one ELF class
fn elf_symbols<Elf: FileHeader<Endian = Endianness>>(data: &[u8]) -> Result<Vec<Symbol>, Error> {
    let not_elf = |error: object::Error| Error::NotElf(Some(error.into()));
    let file = ElfFile::<Elf>::parse(data).map_err(not_elf)?;
    let endian = file.endian();
    let table = file.elf_symbol_table();
    if table.is_empty() {
        return Err(Error::NoSymbolTable);
    }
    let arm = file.elf_header().e_machine(endian) == EM_ARM;
    let mut symbols = Vec::new();
    for symbol in table.iter() {
        let st_type = symbol.st_type();
        if symbol.is_undefined(endian) || st_type == STT_SECTION || st_type == STT_FILE {
            continue;
        }
        let name = String::from_utf8_lossy(table.symbol_name(endian, symbol).map_err(not_elf)?);
        if mapping(&name) {
            continue;
        }
        let mut address = symbol.st_value(endian).into();
        // Thumb functions carry bit 0 in their value
        if arm && st_type == STT_FUNC {
            address &= !1;
        }
        symbols.push(Symbol {
            name: name.into_owned(),
            address,
            size: symbol.st_size(endian).into(),
            kind: Kind::from_st_type(st_type),
        });
    }
    Ok(symbols)
}

/// Arm mapping symbol such as $t or $d.1
fn mapping(name: &str) -> bool {
    matches!(name.split('.').next(), Some("$a" | "$t" | "$d"))
}
