//! gdbstub register layout (from worker core description at run time)
//!
//! Upstream github.com/probe-rs/probe-rs v0.32.0
//! Upstream commit 48f5e4d53c690a1d40c2454033c6f785b4f4f95c
//! Upstream file probe-rs-tools/src/bin/probe-rs/cmd/gdb_server/arch.rs

// probe-rs licence MIT OR Apache-2.0 (texts in licenses/probe-rs/)
// Upstream deltas noted on items, items pub(super) for workspace lints

use gdbstub::arch::{Arch, RegId, Registers};

/// Architecture gdbstub sees (registers from description)
pub(super) enum RuntimeArch {}

/// Runtime-evaluated architecture
impl Arch for RuntimeArch {
    // 64-bit address space
    type Usize = u64;
    type Registers = RuntimeRegisters;
    type BreakpointKind = usize;
    type RegId = RuntimeRegId;
}

#[derive(Clone, Default, Debug, PartialEq)]
pub(super) struct RuntimeRegisters {
    pub(super) pc: u64,
    // Unreadable byte None (sent as xx, never made up, upstream delta)
    pub(super) regs: Vec<Option<u8>>,
}

impl Registers for RuntimeRegisters {
    type ProgramCounter = u64;

    fn pc(&self) -> Self::ProgramCounter {
        self.pc
    }

    fn gdb_serialize(&self, mut write_byte: impl FnMut(Option<u8>)) {
        for b in &self.regs {
            write_byte(*b);
        }
    }

    fn gdb_deserialize(&mut self, bytes: &[u8]) -> Result<(), ()> {
        self.regs = bytes.iter().copied().map(Some).collect();

        Ok(())
    }
}

// Number kept as usize (one number accessor, upstream has From impls)
#[derive(Debug)]
pub(super) struct RuntimeRegId(usize);

impl RuntimeRegId {
    /// Register GDB number
    pub(super) fn number(&self) -> usize {
        self.0
    }
}

impl RegId for RuntimeRegId {
    fn from_raw_id(id: usize) -> Option<(Self, Option<std::num::NonZeroUsize>)> {
        Some((Self(id), None))
    }
}
