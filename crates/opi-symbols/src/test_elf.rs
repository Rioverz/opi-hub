//! Small ELF32 Arm file writer for symbol tests

use object::elf::{
    ELFCLASS32, ELFDATA2LSB, EM_ARM, ET_EXEC, EV_CURRENT, SHF_ALLOC, SHF_EXECINSTR, SHT_NOBITS,
    SHT_STRTAB, SHT_SYMTAB,
};

/// ELF header size
const HEADER_SIZE: u16 = 52;
/// Section header size
const SECTION_HEADER_SIZE: u16 = 40;
/// Symbol table entry size
const SYMBOL_SIZE: u32 = 16;
/// Start of the empty text section
const TEXT_ADDRESS: u32 = 0x0800_0000;
/// Size of the empty text section
const TEXT_SIZE: u32 = 0x1000;
/// Section index of the string table the symbol table names
const STRTAB_INDEX: u32 = 3;

/// One symbol table entry as written
#[derive(Debug)]
struct TestSymbol {
    name: String,
    value: u32,
    size: u32,
    st_info: u8,
    st_shndx: u16,
}

/// ELF32 little endian Arm file with a symbol table
#[derive(Debug, Default)]
pub struct TestElf {
    symbols: Vec<TestSymbol>,
    stripped: bool,
}

/// Section header fields as written
#[derive(Debug, Default)]
struct Section {
    name: u32,
    kind: u32,
    flags: u32,
    address: u32,
    offset: u32,
    size: u32,
    link: u32,
    info: u32,
    align: u32,
    entry_size: u32,
}

impl TestElf {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a symbol table entry in order
    #[must_use]
    pub fn symbol(mut self, name: &str, value: u32, size: u32, st_info: u8, st_shndx: u16) -> Self {
        self.symbols.push(TestSymbol {
            name: name.to_owned(),
            value,
            size,
            st_info,
            st_shndx,
        });
        self
    }

    /// Leave out the symbol and string tables
    #[must_use]
    pub fn without_symtab(mut self) -> Self {
        self.stripped = true;
        self
    }

    /// File bytes
    pub fn bytes(&self) -> Vec<u8> {
        let mut section_names = vec![0];
        let mut sections = vec![
            Section::default(),
            Section {
                name: push_name(&mut section_names, ".text"),
                kind: SHT_NOBITS,
                flags: SHF_ALLOC | SHF_EXECINSTR,
                address: TEXT_ADDRESS,
                size: TEXT_SIZE,
                align: 4,
                ..Section::default()
            },
        ];
        let mut body = Vec::new();
        if !self.stripped {
            let (table, strings) = self.tables();
            sections.push(Section {
                name: push_name(&mut section_names, ".symtab"),
                kind: SHT_SYMTAB,
                offset: offset(&body),
                size: size(&table),
                link: STRTAB_INDEX,
                info: 1,
                align: 4,
                entry_size: SYMBOL_SIZE,
                ..Section::default()
            });
            body.extend(table);
            sections.push(Section {
                name: push_name(&mut section_names, ".strtab"),
                kind: SHT_STRTAB,
                offset: offset(&body),
                size: size(&strings),
                align: 1,
                ..Section::default()
            });
            body.extend(strings);
        }
        let names_index = sections.len();
        sections.push(Section {
            name: push_name(&mut section_names, ".shstrtab"),
            kind: SHT_STRTAB,
            offset: offset(&body),
            size: size(&section_names),
            align: 1,
            ..Section::default()
        });
        body.extend(&section_names);
        body.resize(body.len().next_multiple_of(4), 0);
        let mut file = header(offset(&body), sections.len(), names_index);
        file.extend(body);
        for section in &sections {
            section.write(&mut file);
        }
        file
    }

    /// Symbol table and its string table
    fn tables(&self) -> (Vec<u8>, Vec<u8>) {
        let mut strings = vec![0];
        let mut table = vec![0; SYMBOL_SIZE as usize];
        for symbol in &self.symbols {
            let name = push_name(&mut strings, &symbol.name);
            for word in [name, symbol.value, symbol.size] {
                table.extend(word.to_le_bytes());
            }
            table.extend([symbol.st_info, 0]);
            table.extend(symbol.st_shndx.to_le_bytes());
        }
        (table, strings)
    }
}

impl Section {
    fn write(&self, file: &mut Vec<u8>) {
        for word in [
            self.name,
            self.kind,
            self.flags,
            self.address,
            self.offset,
            self.size,
            self.link,
            self.info,
            self.align,
            self.entry_size,
        ] {
            file.extend(word.to_le_bytes());
        }
    }
}

/// ELF header for sections at section offset
fn header(section_offset: u32, sections: usize, names_index: usize) -> Vec<u8> {
    let mut header = vec![0x7f, b'E', b'L', b'F', ELFCLASS32, ELFDATA2LSB, EV_CURRENT];
    header.resize(16, 0);
    header.extend(ET_EXEC.to_le_bytes());
    header.extend(EM_ARM.to_le_bytes());
    header.extend(u32::from(EV_CURRENT).to_le_bytes());
    // Entry and program header offsets then section offset and flags
    for word in [0_u32, 0, section_offset, 0] {
        header.extend(word.to_le_bytes());
    }
    // Header sizes and counts then the section name table index
    for value in [
        HEADER_SIZE,
        0,
        0,
        SECTION_HEADER_SIZE,
        half(sections),
        half(names_index),
    ] {
        header.extend(value.to_le_bytes());
    }
    header
}

/// Append a name and its nul and give its offset
fn push_name(strings: &mut Vec<u8>, name: &str) -> u32 {
    let at = size(strings);
    strings.extend(name.as_bytes());
    strings.push(0);
    at
}

/// File offset of the next body byte
fn offset(body: &[u8]) -> u32 {
    u32::from(HEADER_SIZE) + size(body)
}

/// Byte count as an ELF32 word (test files stay tiny)
fn size(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX)
}

/// Count as an ELF half word (test files stay tiny)
fn half(count: usize) -> u16 {
    u16::try_from(count).unwrap_or(u16::MAX)
}
