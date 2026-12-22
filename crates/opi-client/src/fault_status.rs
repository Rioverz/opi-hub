//! Arm fault status (CFSR, HFSR and the fault addresses, decoded)

use std::fmt;

/// Address of CFSR, the first of the five fault status words
pub(crate) const FAULT_STATUS_BASE: u64 = 0xE000_ED28;
/// CFSR, HFSR, DFSR, MMFAR and BFAR, one 32-bit word each
pub(crate) const FAULT_STATUS_LENGTH: usize = 20;
/// Bytes in one fault status word
pub(crate) const FAULT_STATUS_WORD_BYTES: usize = 4;

// Word positions in the block (word 2 is DFSR, read but not kept)
pub(crate) const CFSR_WORD: usize = 0;
pub(crate) const HFSR_WORD: usize = 1;
pub(crate) const MMFAR_WORD: usize = 3;
pub(crate) const BFAR_WORD: usize = 4;

// CFSR, MemManage part
const CFSR_IACCVIOL: u32 = 1 << 0;
const CFSR_DACCVIOL: u32 = 1 << 1;
const CFSR_MUNSTKERR: u32 = 1 << 3;
const CFSR_MSTKERR: u32 = 1 << 4;
const CFSR_MLSPERR: u32 = 1 << 5;
const CFSR_MMARVALID: u32 = 1 << 7;
// CFSR, BusFault part
const CFSR_IBUSERR: u32 = 1 << 8;
const CFSR_PRECISERR: u32 = 1 << 9;
const CFSR_IMPRECISERR: u32 = 1 << 10;
const CFSR_UNSTKERR: u32 = 1 << 11;
const CFSR_STKERR: u32 = 1 << 12;
const CFSR_LSPERR: u32 = 1 << 13;
const CFSR_BFARVALID: u32 = 1 << 15;
// CFSR, UsageFault part
const CFSR_UNDEFINSTR: u32 = 1 << 16;
const CFSR_INVSTATE: u32 = 1 << 17;
const CFSR_INVPC: u32 = 1 << 18;
const CFSR_NOCP: u32 = 1 << 19;
const CFSR_STKOF: u32 = 1 << 20;
const CFSR_UNALIGNED: u32 = 1 << 24;
const CFSR_DIVBYZERO: u32 = 1 << 25;
// HFSR
const HFSR_VECTTBL: u32 = 1 << 1;
const HFSR_FORCED: u32 = 1 << 30;
const HFSR_DEBUGEVT: u32 = 1 << 31;

// CFSR cause bits in bit order; the two address causes are filled by causes()
const CFSR_CAUSES: [(u32, FaultCause); 18] = [
    (CFSR_IACCVIOL, FaultCause::Iaccviol),
    (CFSR_DACCVIOL, FaultCause::Daccviol { address: None }),
    (CFSR_MUNSTKERR, FaultCause::Munstkerr),
    (CFSR_MSTKERR, FaultCause::Mstkerr),
    (CFSR_MLSPERR, FaultCause::Mlsperr),
    (CFSR_IBUSERR, FaultCause::Ibuserr),
    (CFSR_PRECISERR, FaultCause::Preciserr { address: None }),
    (CFSR_IMPRECISERR, FaultCause::Impreciserr),
    (CFSR_UNSTKERR, FaultCause::Unstkerr),
    (CFSR_STKERR, FaultCause::Stkerr),
    (CFSR_LSPERR, FaultCause::Lsperr),
    (CFSR_UNDEFINSTR, FaultCause::Undefinstr),
    (CFSR_INVSTATE, FaultCause::Invstate),
    (CFSR_INVPC, FaultCause::Invpc),
    (CFSR_NOCP, FaultCause::Nocp),
    (CFSR_STKOF, FaultCause::Stkof),
    (CFSR_UNALIGNED, FaultCause::Unaligned),
    (CFSR_DIVBYZERO, FaultCause::Divbyzero),
];

// HFSR cause bits in bit order
const HFSR_CAUSES: [(u32, FaultCause); 3] = [
    (HFSR_VECTTBL, FaultCause::Vecttbl),
    (HFSR_FORCED, FaultCause::Forced),
    (HFSR_DEBUGEVT, FaultCause::Debugevt),
];

/// Fault status of an Armv7-M or Armv8-M Mainline core, as read
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultStatus {
    /// Configurable Fault Status Register
    pub cfsr: u32,
    /// Hard fault status register (HFSR)
    pub hfsr: u32,
    /// Memory management fault address, MMFAR (only when CFSR says it is valid)
    pub mmfar: Option<u32>,
    /// Bus fault address, BFAR (only when CFSR says it is valid)
    pub bfar: Option<u32>,
}

impl FaultStatus {
    /// Status from the raw words (an address is kept only when its valid bit is set)
    pub fn from_words(cfsr: u32, hfsr: u32, mmfar_raw: u32, bfar_raw: u32) -> Self {
        Self {
            cfsr,
            hfsr,
            mmfar: (cfsr & CFSR_MMARVALID != 0).then_some(mmfar_raw),
            bfar: (cfsr & CFSR_BFARVALID != 0).then_some(bfar_raw),
        }
    }

    /// Causes of the set bits, CFSR then HFSR, each in bit order (empty when none)
    pub fn causes(&self) -> Vec<FaultCause> {
        let cfsr = CFSR_CAUSES
            .iter()
            .filter(|(mask, _)| self.cfsr & mask != 0)
            .map(|&(_, cause)| match cause {
                FaultCause::Daccviol { .. } => FaultCause::Daccviol {
                    address: self.mmfar,
                },
                FaultCause::Preciserr { .. } => FaultCause::Preciserr { address: self.bfar },
                other => other,
            });
        let hfsr = HFSR_CAUSES
            .iter()
            .filter(|(mask, _)| self.hfsr & mask != 0)
            .map(|&(_, cause)| cause);
        cfsr.chain(hfsr).collect()
    }
}

/// One fault cause, named after its Arm status bit
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultCause {
    Iaccviol,
    Daccviol { address: Option<u32> },
    Munstkerr,
    Mstkerr,
    Mlsperr,
    Ibuserr,
    Preciserr { address: Option<u32> },
    Impreciserr,
    Unstkerr,
    Stkerr,
    Lsperr,
    Undefinstr,
    Invstate,
    Invpc,
    Nocp,
    Stkof,
    Unaligned,
    Divbyzero,
    Vecttbl,
    Forced,
    Debugevt,
}

impl fmt::Display for FaultCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, meaning) = match self {
            Self::Iaccviol => (
                "IACCVIOL",
                "instruction fetch from a region that forbids execution (MPU or execute-never)",
            ),
            Self::Daccviol { .. } => ("DACCVIOL", "data access the MPU forbids"),
            Self::Munstkerr => (
                "MUNSTKERR",
                "MPU fault while unstacking on exception return",
            ),
            Self::Mstkerr => ("MSTKERR", "MPU fault while stacking on exception entry"),
            Self::Mlsperr => ("MLSPERR", "MPU fault during lazy floating-point state save"),
            Self::Ibuserr => ("IBUSERR", "bus error on an instruction fetch"),
            Self::Preciserr { .. } => ("PRECISERR", "precise data bus error"),
            Self::Impreciserr => (
                "IMPRECISERR",
                "imprecise data bus error, address not recorded",
            ),
            Self::Unstkerr => ("UNSTKERR", "bus error while unstacking on exception return"),
            Self::Stkerr => ("STKERR", "bus error while stacking on exception entry"),
            Self::Lsperr => ("LSPERR", "bus error during lazy floating-point state save"),
            Self::Undefinstr => ("UNDEFINSTR", "undefined instruction"),
            Self::Invstate => (
                "INVSTATE",
                "invalid execution state, for example the Thumb bit clear",
            ),
            Self::Invpc => ("INVPC", "invalid PC or EXC_RETURN on exception return"),
            Self::Nocp => (
                "NOCP",
                "coprocessor instruction with the coprocessor off or absent",
            ),
            Self::Stkof => ("STKOF", "stack limit overflow (Armv8-M)"),
            Self::Unaligned => (
                "UNALIGNED",
                "unaligned access the core cannot do, or one trapped by UNALIGN_TRP",
            ),
            Self::Divbyzero => ("DIVBYZERO", "divide by zero (trap on)"),
            Self::Vecttbl => ("VECTTBL", "bus fault reading the vector table"),
            Self::Forced => ("FORCED", "fault escalated to HardFault"),
            Self::Debugevt => ("DEBUGEVT", "debug event while halting debug was off"),
        };
        write!(formatter, "{name}: {meaning}")?;
        match self {
            Self::Daccviol {
                address: Some(address),
            } => write!(formatter, " at 0x{address:08x} (MMFAR)"),
            Self::Preciserr {
                address: Some(address),
            } => write!(formatter, " at 0x{address:08x} (BFAR)"),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;
