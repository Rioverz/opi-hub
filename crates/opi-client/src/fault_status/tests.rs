use super::{FaultCause, FaultStatus};

/// Fault address words, distinct so a swap or a dropped word shows
const MMFAR_RAW: u32 = 0x2000_1004;
const BFAR_RAW: u32 = 0x4002_3800;

/// CFSR bits as the Armv7-M manual numbers them (not the module's constants)
const DACCVIOL: u32 = 1 << 1;
const MMARVALID: u32 = 1 << 7;
const PRECISERR: u32 = 1 << 9;
const BFARVALID: u32 = 1 << 15;
const INVSTATE: u32 = 1 << 17;
const FORCED: u32 = 1 << 30;

fn causes(cfsr: u32, hfsr: u32) -> Vec<FaultCause> {
    FaultStatus::from_words(cfsr, hfsr, MMFAR_RAW, BFAR_RAW).causes()
}

// Each cause bit alone gives its one cause and nothing else
#[test]
fn every_cause_bit_alone_gives_exactly_its_one_cause() {
    let cfsr_bits = [
        (0, FaultCause::Iaccviol),
        (1, FaultCause::Daccviol { address: None }),
        (3, FaultCause::Munstkerr),
        (4, FaultCause::Mstkerr),
        (5, FaultCause::Mlsperr),
        (8, FaultCause::Ibuserr),
        (9, FaultCause::Preciserr { address: None }),
        (10, FaultCause::Impreciserr),
        (11, FaultCause::Unstkerr),
        (12, FaultCause::Stkerr),
        (13, FaultCause::Lsperr),
        (16, FaultCause::Undefinstr),
        (17, FaultCause::Invstate),
        (18, FaultCause::Invpc),
        (19, FaultCause::Nocp),
        (20, FaultCause::Stkof),
        (24, FaultCause::Unaligned),
        (25, FaultCause::Divbyzero),
    ];
    for (bit, cause) in cfsr_bits {
        assert_eq!(causes(1 << bit, 0), [cause], "CFSR bit {bit}");
    }
    let hfsr_bits = [
        (1, FaultCause::Vecttbl),
        (30, FaultCause::Forced),
        (31, FaultCause::Debugevt),
    ];
    for (bit, cause) in hfsr_bits {
        assert_eq!(causes(0, 1 << bit), [cause], "HFSR bit {bit}");
    }
}

// MMFAR kept only with MMARVALID, BFAR only with BFARVALID, each to its own cause
#[test]
fn an_address_is_kept_only_with_its_valid_bit_and_goes_to_its_own_cause() {
    let without = FaultStatus::from_words(DACCVIOL | PRECISERR, 0, MMFAR_RAW, BFAR_RAW);
    assert_eq!((without.mmfar, without.bfar), (None, None));
    assert_eq!(
        without.causes(),
        [
            FaultCause::Daccviol { address: None },
            FaultCause::Preciserr { address: None },
        ]
    );

    let mem = FaultStatus::from_words(DACCVIOL | MMARVALID, 0, MMFAR_RAW, BFAR_RAW);
    assert_eq!((mem.mmfar, mem.bfar), (Some(MMFAR_RAW), None));
    assert_eq!(
        mem.causes(),
        [FaultCause::Daccviol {
            address: Some(MMFAR_RAW)
        }]
    );

    let bus = FaultStatus::from_words(PRECISERR | BFARVALID, 0, MMFAR_RAW, BFAR_RAW);
    assert_eq!((bus.mmfar, bus.bfar), (None, Some(BFAR_RAW)));
    assert_eq!(
        bus.causes(),
        [FaultCause::Preciserr {
            address: Some(BFAR_RAW)
        }]
    );

    let both = FaultStatus::from_words(
        DACCVIOL | MMARVALID | PRECISERR | BFARVALID,
        FORCED,
        MMFAR_RAW,
        BFAR_RAW,
    );
    assert_eq!(
        both,
        FaultStatus {
            cfsr: DACCVIOL | MMARVALID | PRECISERR | BFARVALID,
            hfsr: FORCED,
            mmfar: Some(MMFAR_RAW),
            bfar: Some(BFAR_RAW),
        }
    );
    assert_eq!(
        both.causes(),
        [
            FaultCause::Daccviol {
                address: Some(MMFAR_RAW)
            },
            FaultCause::Preciserr {
                address: Some(BFAR_RAW)
            },
            FaultCause::Forced,
        ]
    );
}

// Several bits: CFSR causes first, then HFSR, each in bit order
#[test]
fn several_bits_give_cfsr_causes_then_hfsr_causes_each_in_bit_order() {
    assert_eq!(
        causes(INVSTATE, FORCED),
        [FaultCause::Invstate, FaultCause::Forced]
    );
    assert_eq!(
        causes(1 << 25 | 1, 1 << 31 | 1 << 1),
        [
            FaultCause::Iaccviol,
            FaultCause::Divbyzero,
            FaultCause::Vecttbl,
            FaultCause::Debugevt,
        ]
    );
}

// No set cause bit gives no cause: zero, undefined bits, valid bits alone
#[test]
fn undefined_and_valid_bits_alone_give_no_cause() {
    assert_eq!(causes(0, 0), []);
    let bits = |numbers: &[u32]| numbers.iter().fold(0u32, |mask, bit| mask | 1 << bit);
    let cfsr_cause_bits = [
        0, 1, 3, 4, 5, 8, 9, 10, 11, 12, 13, 16, 17, 18, 19, 20, 24, 25,
    ];
    let cfsr_no_cause = !bits(&cfsr_cause_bits);
    let hfsr_no_cause = !bits(&[1, 30, 31]);
    assert_eq!(
        cfsr_no_cause & (MMARVALID | BFARVALID),
        MMARVALID | BFARVALID
    );
    assert_eq!(cfsr_no_cause & (1 << 2), 1 << 2, "CFSR bit 2 is in the set");
    assert_eq!(causes(cfsr_no_cause, hfsr_no_cause), []);
    let valid_only = FaultStatus::from_words(MMARVALID | BFARVALID, 0, MMFAR_RAW, BFAR_RAW);
    assert_eq!(
        (valid_only.mmfar, valid_only.bfar, valid_only.causes()),
        (Some(MMFAR_RAW), Some(BFAR_RAW), vec![])
    );
}

// Display: NAME: meaning, address suffix only when the address is known
#[test]
fn each_cause_prints_its_name_and_meaning() {
    let texts = [
        (
            FaultCause::Iaccviol,
            "IACCVIOL: instruction fetch from a region that forbids execution (MPU or execute-never)",
        ),
        (
            FaultCause::Daccviol { address: None },
            "DACCVIOL: data access the MPU forbids",
        ),
        (
            FaultCause::Munstkerr,
            "MUNSTKERR: MPU fault while unstacking on exception return",
        ),
        (
            FaultCause::Mstkerr,
            "MSTKERR: MPU fault while stacking on exception entry",
        ),
        (
            FaultCause::Mlsperr,
            "MLSPERR: MPU fault during lazy floating-point state save",
        ),
        (
            FaultCause::Ibuserr,
            "IBUSERR: bus error on an instruction fetch",
        ),
        (
            FaultCause::Preciserr { address: None },
            "PRECISERR: precise data bus error",
        ),
        (
            FaultCause::Impreciserr,
            "IMPRECISERR: imprecise data bus error, address not recorded",
        ),
        (
            FaultCause::Unstkerr,
            "UNSTKERR: bus error while unstacking on exception return",
        ),
        (
            FaultCause::Stkerr,
            "STKERR: bus error while stacking on exception entry",
        ),
        (
            FaultCause::Lsperr,
            "LSPERR: bus error during lazy floating-point state save",
        ),
        (FaultCause::Undefinstr, "UNDEFINSTR: undefined instruction"),
        (
            FaultCause::Invstate,
            "INVSTATE: invalid execution state, for example the Thumb bit clear",
        ),
        (
            FaultCause::Invpc,
            "INVPC: invalid PC or EXC_RETURN on exception return",
        ),
        (
            FaultCause::Nocp,
            "NOCP: coprocessor instruction with the coprocessor off or absent",
        ),
        (FaultCause::Stkof, "STKOF: stack limit overflow (Armv8-M)"),
        (
            FaultCause::Unaligned,
            "UNALIGNED: unaligned access the core cannot do, or one trapped by UNALIGN_TRP",
        ),
        (FaultCause::Divbyzero, "DIVBYZERO: divide by zero (trap on)"),
        (
            FaultCause::Vecttbl,
            "VECTTBL: bus fault reading the vector table",
        ),
        (FaultCause::Forced, "FORCED: fault escalated to HardFault"),
        (
            FaultCause::Debugevt,
            "DEBUGEVT: debug event while halting debug was off",
        ),
        (
            FaultCause::Daccviol {
                address: Some(0x0000_00a0),
            },
            "DACCVIOL: data access the MPU forbids at 0x000000a0 (MMFAR)",
        ),
        (
            FaultCause::Preciserr {
                address: Some(BFAR_RAW),
            },
            "PRECISERR: precise data bus error at 0x40023800 (BFAR)",
        ),
    ];
    for (cause, text) in texts {
        assert_eq!(cause.to_string(), text);
    }
}
