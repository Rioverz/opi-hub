// Probe faults, timeouts by call, and flash, erase and attach losses

use crate::classification_tests::{
    CHUNK_TWO_AT, CHUNK_TWO_DONE, CHUNK_TWO_INDEX, CHUNK_TWO_LEN, CHUNK_TWO_START, Level, chunked,
    chunked_read, read_fault, write_fault,
};
use crate::failure::{
    CoreCall, MESSAGE_MAX_CHARS, STLINK_JTAG_NO_DEVICE, STLINK_JTAG_UNKNOWN_CHAIN,
    STLINK_SWD_AP_FAULT, STLINK_SWD_AP_STICKY, STLINK_SWD_AP_STICKY_OVERRUN, STLINK_SWD_AP_WAIT,
    STLINK_SWD_AP_WDATA_ERROR, STLINK_SWD_DP_FAULT, STLINK_SWD_DP_WAIT, STLINK_SWD_NO_IDCODE,
    attach_failure, chain_message, classify, classify_call,
};
use crate::flash::{erased_reply, load_refusal, program_reply};
use crate::test_support::flash_touched;
use opi_protocol::{FlashOutcome, WorkerReply};
use probe_rs::architecture::arm::ap::AccessPortError;
use probe_rs::architecture::arm::dp::DebugPortError;
use probe_rs::architecture::arm::{ArmError, FullyQualifiedApAddress};
use probe_rs::architecture::riscv::communication_interface::{
    AbstractCommandErrorKind, DebugModuleVersion, RiscvBusAccess, RiscvError,
};
use probe_rs::architecture::xtensa::communication_interface::XtensaError;
use probe_rs::architecture::xtensa::xdm::{DebugRegisterError, Error as XdmError};
use probe_rs::flashing::{FileDownloadError, FlashError};
use probe_rs::probe::stlink::StlinkError;
use probe_rs::probe::{BoxedProbeError, DebugProbeError};

// ST-LINK statuses taken as target side, with the probe-rs name
const TARGET_SIDE: [(u8, &str); 6] = [
    (STLINK_SWD_AP_WAIT, "SwdApWait"),
    (STLINK_SWD_AP_FAULT, "SwdApFault"),
    (STLINK_SWD_DP_WAIT, "SwdDpWait"),
    (STLINK_SWD_DP_FAULT, "SwdDpFault"),
    (STLINK_SWD_AP_STICKY, "SwdApStickyError"),
    (STLINK_SWD_AP_STICKY_OVERRUN, "SwdApStickyorunError"),
];
// ST-LINK status that is no target fault (SwdApError)
pub(crate) const STLINK_OTHER_STATUS: u8 = 0x12;
// ST-LINK no-device and no-IDCODE statuses, with the probe-rs name
const NO_DEVICE: [(u8, &str); 3] = [
    (STLINK_JTAG_UNKNOWN_CHAIN, "JtagUnknownJtagChain"),
    (STLINK_JTAG_NO_DEVICE, "JtagNoDeviceConnected"),
    (STLINK_SWD_NO_IDCODE, "JtagGetIdcodeError"),
];

type Source = Box<dyn std::error::Error + Send + Sync>;

// Code and uncertainty as plain values
fn class(failure: &probe_rs::Error, call: CoreCall) -> (&'static str, bool) {
    let (code, knowledge) = classify(failure, call);
    (code.as_str(), knowledge.is_uncertain())
}

fn call(failure: &probe_rs::Error, call: CoreCall) -> (&'static str, bool) {
    let (code, knowledge) = classify_call(failure, call);
    (code.as_str(), knowledge.is_uncertain())
}

// Code, uncertainty and message of an error reply
fn reply(reply: WorkerReply) -> (&'static str, bool, String) {
    match reply {
        WorkerReply::Error {
            code,
            message,
            target_state_uncertain,
            ..
        } => (
            code.as_str(),
            target_state_uncertain.is_uncertain(),
            message,
        ),
        other => panic!("not an error reply: {other:?}"),
    }
}

pub(crate) fn stlink(status: u8) -> DebugProbeError {
    DebugProbeError::from(StlinkError::CommandFailed(status.into()))
}

// ST-LINK no-device and no-IDCODE statuses as probe errors
fn no_device_probes() -> [fn() -> DebugProbeError; 3] {
    [
        || stlink(STLINK_JTAG_UNKNOWN_CHAIN),
        || stlink(STLINK_JTAG_NO_DEVICE),
        || stlink(STLINK_SWD_NO_IDCODE),
    ]
}

// ST-LINK fault statuses (probe-rs is_target_fault) as probe errors
pub(crate) fn stlink_fault_probes() -> [fn() -> DebugProbeError; 4] {
    [
        || stlink(STLINK_SWD_AP_FAULT),
        || stlink(STLINK_SWD_DP_FAULT),
        || stlink(STLINK_SWD_AP_STICKY),
        || stlink(STLINK_SWD_AP_STICKY_OVERRUN),
    ]
}

fn in_access_port(error: AccessPortError) -> probe_rs::Error {
    probe_rs::Error::Arm(ArmError::from_access_port(
        error,
        &FullyQualifiedApAddress::v1_with_default_dp(0),
    ))
}

fn in_register(source: Source) -> probe_rs::Error {
    in_access_port(AccessPortError::RegisterRead {
        address: 0xd0c,
        name: "DRW",
        source,
    })
}

// The probe error at each level a core call can return it
pub(crate) fn wrapped(probe: fn() -> DebugProbeError) -> Vec<probe_rs::Error> {
    vec![
        probe_rs::Error::Probe(probe()),
        probe_rs::Error::Arm(ArmError::Probe(probe())),
        probe_rs::Error::Arm(ArmError::DebugPort(DebugPortError::DebugProbe(probe()))),
        in_register(Box::new(probe())),
        in_register(Box::new(ArmError::Probe(probe()))),
        in_register(Box::new(DebugPortError::DebugProbe(probe()))),
        in_access_port(AccessPortError::Flush(probe())),
        in_access_port(AccessPortError::DebugPort(DebugPortError::DebugProbe(
            probe(),
        ))),
    ]
}

fn probe_faults() -> Vec<fn() -> DebugProbeError> {
    vec![
        || DebugProbeError::NotAttached,
        || DebugProbeError::Usb(std::io::Error::other("unplugged")),
        || stlink(STLINK_OTHER_STATUS),
    ]
}

// A probe fault at any level is probe_failed, known for a read only
#[test]
fn a_probe_fault_anywhere_in_the_chain_is_probe_failed() {
    for probe in probe_faults() {
        for failure in wrapped(probe) {
            assert_eq!(
                class(&failure, CoreCall::Read),
                ("probe_failed", false),
                "{failure:?}"
            );
            assert_eq!(
                class(&failure, CoreCall::Mutation),
                ("probe_failed", true),
                "{failure:?}"
            );
            assert_eq!(
                call(&failure, CoreCall::Read),
                ("probe_failed", false),
                "{failure:?}"
            );
            for core_call in [
                CoreCall::Mutation,
                CoreCall::CoreWait,
                CoreCall::ResetHalt,
                CoreCall::Settle,
            ] {
                assert_eq!(
                    call(&failure, core_call),
                    ("probe_failed", true),
                    "{failure:?}"
                );
            }
        }
    }
}

// ST-LINK target fault or spent wait is target side, at any level
#[test]
fn an_stlink_target_fault_or_wait_is_target_lost_not_probe_failed() {
    let target_side: [fn() -> DebugProbeError; 6] = [
        || stlink(STLINK_SWD_AP_WAIT),
        || stlink(STLINK_SWD_AP_FAULT),
        || stlink(STLINK_SWD_DP_WAIT),
        || stlink(STLINK_SWD_DP_FAULT),
        || stlink(STLINK_SWD_AP_STICKY),
        || stlink(STLINK_SWD_AP_STICKY_OVERRUN),
    ];
    for probe in target_side {
        for failure in wrapped(probe) {
            assert_eq!(
                class(&failure, CoreCall::Read),
                ("target_lost", false),
                "{failure:?}"
            );
            assert_eq!(
                class(&failure, CoreCall::Mutation),
                ("target_lost", true),
                "{failure:?}"
            );
        }
    }
}

// ST-LINK fault status outside chunk loops keeps its loss, any level
#[test]
fn an_stlink_fault_status_outside_the_chunk_loops_keeps_its_loss_for_every_call() {
    assert_probe_rs_names(&[(STLINK_SWD_AP_WDATA_ERROR, "SwdApWdataError")]);
    let waits = [CoreCall::CoreWait, CoreCall::ResetHalt, CoreCall::Settle];
    for probe in stlink_fault_probes() {
        for failure in wrapped(probe) {
            for kind in waits {
                assert_eq!(class(&failure, kind), ("target_lost", true), "{failure:?}");
            }
        }
    }
    for failure in wrapped(|| stlink(STLINK_SWD_AP_WDATA_ERROR)) {
        assert_eq!(
            class(&failure, CoreCall::Read),
            ("probe_failed", false),
            "{failure:?}"
        );
        for kind in [CoreCall::Mutation].into_iter().chain(waits) {
            assert_eq!(class(&failure, kind), ("probe_failed", true), "{failure:?}");
        }
    }
}

// Each status byte in statuses is the one probe-rs names
fn assert_probe_rs_names(statuses: &[(u8, &str)]) {
    for &(byte, name) in statuses {
        let text = format!("{:?}", StlinkError::CommandFailed(byte.into()));
        assert!(text.contains(name), "{byte:#04x}: {text}");
    }
}

// Each status byte is the one probe-rs names (a renumbering fails here)
#[test]
fn each_stlink_target_side_status_is_the_one_probe_rs_names() {
    assert_probe_rs_names(&TARGET_SIDE);
    let text = format!(
        "{:?}",
        StlinkError::CommandFailed(STLINK_OTHER_STATUS.into())
    );
    assert!(text.contains("SwdApError"), "{text}");
}

// Each no-device or no-IDCODE byte is the one probe-rs names
#[test]
fn each_stlink_jtag_no_device_status_is_the_one_probe_rs_names() {
    assert_probe_rs_names(&NO_DEVICE);
}

fn outer_timeouts() -> [probe_rs::Error; 4] {
    [
        probe_rs::Error::Timeout,
        probe_rs::Error::Arm(ArmError::Timeout),
        probe_rs::Error::Riscv(RiscvError::Timeout),
        probe_rs::Error::Xtensa(XtensaError::Timeout),
    ]
}

// Timeouts found below the outer level, a loss for every call
fn deeper_timeouts() -> [probe_rs::Error; 4] {
    [
        in_register(Box::new(ArmError::Timeout)),
        probe_rs::Error::Arm(ArmError::NoTargetResponse {
            source: Box::new(ArmError::Timeout),
        }),
        in_register(Box::new(RiscvError::Timeout)),
        in_register(Box::new(XtensaError::Timeout)),
    ]
}

// Outer timeout is core_not_halted, known for halt and step only
#[test]
fn an_outer_timeout_of_halt_step_or_reset_halt_is_core_not_halted() {
    for failure in outer_timeouts() {
        assert_eq!(
            call(&failure, CoreCall::CoreWait),
            ("core_not_halted", false),
            "{failure:?}"
        );
        assert_eq!(
            call(&failure, CoreCall::ResetHalt),
            ("core_not_halted", true),
            "{failure:?}"
        );
    }
}

// Outer timeout of run or reset: core did not settle, state unknown
// The same failure elsewhere stays a loss
#[test]
fn an_outer_timeout_of_run_or_reset_is_target_operation_failed() {
    for failure in outer_timeouts() {
        assert_eq!(
            call(&failure, CoreCall::Settle),
            ("target_operation_failed", true),
            "{failure:?}"
        );
        assert_eq!(
            call(&failure, CoreCall::Mutation),
            ("target_lost", true),
            "{failure:?}"
        );
        assert_eq!(
            call(&failure, CoreCall::Read),
            ("target_lost", false),
            "{failure:?}"
        );
    }
}

#[test]
fn a_timeout_below_the_outer_level_stays_a_loss_for_every_call() {
    for failure in deeper_timeouts() {
        for core_call in [CoreCall::CoreWait, CoreCall::ResetHalt, CoreCall::Settle] {
            assert_eq!(
                call(&failure, core_call),
                ("target_lost", true),
                "{failure:?}"
            );
        }
    }
}

// RISC-V request not acknowledged: resume or reset-halt wait ran out
// Outer: core wait as Arm timeout, else own class, deeper: no loss
#[test]
fn a_riscv_request_not_acknowledged_is_a_wait_not_a_loss() {
    let outer = probe_rs::Error::Riscv(RiscvError::RequestNotAcknowledged);
    assert_eq!(call(&outer, CoreCall::CoreWait), ("core_not_halted", false));
    assert_eq!(call(&outer, CoreCall::ResetHalt), ("core_not_halted", true));
    assert_eq!(
        call(&outer, CoreCall::Settle),
        ("target_operation_failed", true)
    );
    assert_eq!(call(&outer, CoreCall::Read), ("read_failed", false));
    assert_eq!(
        call(&outer, CoreCall::Mutation),
        ("target_operation_failed", true)
    );
    let deeper = in_register(Box::new(RiscvError::RequestNotAcknowledged));
    for core_call in [
        CoreCall::Read,
        CoreCall::Mutation,
        CoreCall::CoreWait,
        CoreCall::ResetHalt,
        CoreCall::Settle,
    ] {
        assert_ne!(call(&deeper, core_call).0, "target_lost", "{core_call:?}");
    }
}

fn xdm(source: DebugRegisterError) -> XtensaError {
    XtensaError::XdmError(XdmError::Xdm {
        narsel: 0,
        access: "read",
        source,
    })
}

// Table row: lost or kept, and a maker (fork errors are not Clone)
type Row<E> = (bool, fn() -> E);

const LOST: bool = true;
const KEPT: bool = false;

// RISC-V rows of the loss table, DebugProbe left out
fn riscv_rows() -> Vec<Row<RiscvError>> {
    use AbstractCommandErrorKind as Kind;
    vec![
        (LOST, || RiscvError::DtmOperationFailed),
        (KEPT, || RiscvError::DtmOperationInProcess),
        (LOST, || RiscvError::Timeout),
        (KEPT, || RiscvError::AbstractCommand(Kind::Busy)),
        (KEPT, || RiscvError::AbstractCommand(Kind::NotSupported)),
        (KEPT, || RiscvError::AbstractCommand(Kind::Exception)),
        (KEPT, || RiscvError::AbstractCommand(Kind::HaltResume)),
        (KEPT, || RiscvError::AbstractCommand(Kind::Bus)),
        (KEPT, || RiscvError::AbstractCommand(Kind::_Reserved)),
        (KEPT, || RiscvError::AbstractCommand(Kind::Other)),
        (KEPT, || RiscvError::AbstractArgumentOutOfRange(0)),
        (KEPT, || RiscvError::RequestNotAcknowledged),
        (KEPT, || {
            RiscvError::UnsupportedDebugTransportModuleVersion(0)
        }),
        (KEPT, || {
            RiscvError::UnsupportedDebugModuleVersion(DebugModuleVersion::Unknown(0))
        }),
        (KEPT, || RiscvError::UnsupportedCsrAddress(0)),
        (KEPT, || RiscvError::UnsupportedProgramBufferRegister(0)),
        (KEPT, || RiscvError::ProgramBufferTooSmall {
            required: 2,
            actual: 1,
        }),
        (KEPT, || {
            RiscvError::UnsupportedBusAccessWidth(RiscvBusAccess::A128)
        }),
        (KEPT, || RiscvError::SystemBusAccess),
        (KEPT, || RiscvError::UnexpectedTriggerType(0)),
        (LOST, || RiscvError::NoRiscvTarget),
        (KEPT, || RiscvError::ResetHaltRequestNotSupported),
        (KEPT, || RiscvError::BatchedResultNotAvailable),
        (LOST, || RiscvError::HartUnavailable),
    ]
}

// Xtensa rows of the loss table, DebugProbe left out
fn xtensa_rows() -> Vec<Row<XtensaError>> {
    vec![
        (KEPT, || xdm(DebugRegisterError::Busy)),
        (KEPT, || xdm(DebugRegisterError::Error)),
        (LOST, || xdm(DebugRegisterError::Unexpected(0b11))),
        (KEPT, || XtensaError::XdmError(XdmError::ExecException)),
        (KEPT, || XtensaError::XdmError(XdmError::ExecBusy)),
        (KEPT, || XtensaError::XdmError(XdmError::ExecOverrun)),
        (KEPT, || XtensaError::XdmError(XdmError::InstructionIgnored)),
        (LOST, || XtensaError::XdmError(XdmError::XdmPoweredOff)),
        (LOST, || XtensaError::CoreDisabled),
        (LOST, || XtensaError::Timeout),
        (LOST, || XtensaError::NoXtensaTarget),
        (KEPT, || XtensaError::RegisterNotAvailable),
        (KEPT, || XtensaError::BatchedResultNotAvailable),
        (KEPT, || XtensaError::BreakpointOutOfBounds(0)),
        (KEPT, || XtensaError::UnsupportedDebugLevel(0)),
    ]
}

// Each RISC-V and Xtensa row: loss is target_lost, one level deeper too
// Others unknown call class, DebugProbe skipped: core gives Error::Probe
#[test]
fn every_riscv_and_xtensa_failure_answers_its_class_at_any_depth() {
    let riscv: &[Row<RiscvError>] = &riscv_rows();
    let xtensa: &[Row<XtensaError>] = &xtensa_rows();
    // Table rows without DebugProbe
    assert_eq!((riscv.len(), xtensa.len()), (24, 15));
    let mut failures: Vec<(bool, probe_rs::Error, Source)> = Vec::new();
    for (lost, make) in riscv {
        failures.push((*lost, probe_rs::Error::Riscv(make()), Box::new(make())));
    }
    for (lost, make) in xtensa {
        failures.push((*lost, probe_rs::Error::Xtensa(make()), Box::new(make())));
    }
    for (lost, outer, inner) in failures {
        let (read, mutation) = if lost {
            (("target_lost", false), ("target_lost", true))
        } else {
            (("read_failed", false), ("target_operation_failed", true))
        };
        assert_eq!(class(&outer, CoreCall::Read), read, "{outer:?}");
        assert_eq!(class(&outer, CoreCall::Mutation), mutation, "{outer:?}");
        if lost {
            let deeper = in_register(inner);
            assert_eq!(class(&deeper, CoreCall::Read), read, "{deeper:?}");
            assert_eq!(class(&deeper, CoreCall::Mutation), mutation, "{deeper:?}");
        }
    }
}

// Refusals of the RISC-V and Xtensa rows the chunk answers as a fault
const NON_ARM_REFUSALS: usize = 4;

// A RISC-V or Xtensa refusal in chunk 2 is a fault there at any depth
// Every other row and a loss that holds a refusal return their error
#[test]
fn a_riscv_or_xtensa_refusal_is_a_fault_at_its_chunk_and_nothing_else_moves() {
    use AbstractCommandErrorKind as Kind;
    type Make = Box<dyn Fn() -> probe_rs::Error>;
    let mut failures: Vec<(bool, Make)> = Vec::new();
    for (_, make) in riscv_rows() {
        let refused = matches!(
            make(),
            RiscvError::SystemBusAccess | RiscvError::AbstractCommand(Kind::Exception | Kind::Bus)
        );
        failures.push((refused, Box::new(move || probe_rs::Error::Riscv(make()))));
        failures.push((refused, Box::new(move || in_register(Box::new(make())))));
    }
    for (_, make) in xtensa_rows() {
        let refused = matches!(make(), XtensaError::XdmError(XdmError::ExecException));
        failures.push((refused, Box::new(move || probe_rs::Error::Xtensa(make()))));
        failures.push((refused, Box::new(move || in_register(Box::new(make())))));
    }
    let refusals = failures.iter().filter(|(refused, _)| *refused).count();
    assert_eq!(refusals, 2 * NON_ARM_REFUSALS);
    failures.push((
        false,
        Box::new(|| {
            probe_rs::Error::Probe(DebugProbeError::ProbeSpecific(BoxedProbeError::from(
                Level {
                    text: "probe failed",
                    below: Some(Box::new(RiscvError::SystemBusAccess)),
                },
            )))
        }),
    ));
    for (refused, failure) in &failures {
        let (read, calls) = chunked_read(
            CHUNK_TWO_START,
            CHUNK_TWO_LEN,
            Some((CHUNK_TWO_INDEX, failure.as_ref())),
        );
        let (write, written, _) = chunked(
            CHUNK_TWO_START,
            CHUNK_TWO_LEN,
            false,
            Some((CHUNK_TWO_INDEX, failure.as_ref())),
        );
        assert_eq!((calls.len(), written.len()), (2, 2), "{:?}", failure());
        if *refused {
            assert_eq!(read.unwrap(), read_fault(&failure(), CHUNK_TWO_AT));
            let fault = write_fault(&failure(), CHUNK_TWO_AT, CHUNK_TWO_DONE);
            assert_eq!(write.unwrap(), fault);
        } else {
            let expected = format!("{:?}", failure());
            assert_eq!(format!("{:?}", read.unwrap_err()), expected);
            assert_eq!(format!("{:?}", write.unwrap_err()), expected);
        }
    }
}

// Flash failures by cause, with the code a routine failure keeps
fn flash_failures() -> Vec<(&'static str, FlashError)> {
    vec![
        (
            "probe_failed",
            FlashError::Core(probe_rs::Error::Probe(DebugProbeError::NotAttached)),
        ),
        (
            "probe_failed",
            FlashError::Core(probe_rs::Error::Arm(ArmError::Probe(
                DebugProbeError::NotAttached,
            ))),
        ),
        (
            "target_lost",
            FlashError::Core(probe_rs::Error::Probe(stlink(STLINK_SWD_DP_FAULT))),
        ),
        (
            "target_lost",
            FlashError::Core(probe_rs::Error::CoreDisabled(0)),
        ),
        (
            "target_lost",
            FlashError::Core(probe_rs::Error::Arm(ArmError::DebugPort(
                DebugPortError::Timeout,
            ))),
        ),
        ("routine", FlashError::Core(probe_rs::Error::Timeout)),
        (
            "routine",
            FlashError::Core(probe_rs::Error::Arm(ArmError::Timeout)),
        ),
        (
            "routine",
            FlashError::Core(probe_rs::Error::Other("x".into())),
        ),
        (
            "target_lost",
            FlashError::Core(probe_rs::Error::Riscv(RiscvError::DtmOperationFailed)),
        ),
        (
            "target_lost",
            FlashError::Core(probe_rs::Error::Xtensa(XtensaError::CoreDisabled)),
        ),
        (
            "routine",
            FlashError::Core(probe_rs::Error::Riscv(RiscvError::Timeout)),
        ),
        (
            "routine",
            FlashError::Core(probe_rs::Error::Xtensa(XtensaError::Timeout)),
        ),
    ]
}

// Code of a cause, the site code for a routine failure
fn expected(cause: &'static str, site: &'static str) -> &'static str {
    if cause == "routine" { site } else { cause }
}

// Message is the whole chain within the cap
fn assert_chain(message: &str, failure: &(dyn std::error::Error + 'static)) {
    assert_eq!(message, chain_message(failure));
    assert!(message.chars().count() <= MESSAGE_MAX_CHARS, "{message}");
}

#[test]
fn a_program_failure_answers_its_probe_fault_or_loss_else_flash_failed() {
    for (cause, failure) in flash_failures() {
        let message_of = chain_message(&failure);
        let (code, uncertain, message) = reply(program_reply(
            Err(failure),
            &flash_touched(),
            true,
            16,
            None,
        ));
        assert_eq!(code, expected(cause, "flash_failed"), "{message}");
        assert!(uncertain, "{message}");
        assert_eq!(message, message_of);
    }
    assert_eq!(
        program_reply(Err(FlashError::Verify), &flash_touched(), true, 16, None),
        WorkerReply::FlashResult {
            bytes_written: 16,
            outcome: FlashOutcome::VerifyFailed,
            restarted: false,
            rtt_control_block: None,
            lowest_address: None,
            warnings: Vec::new(),
            reset_halted: false,
            verify_effect: None,
        }
    );
}

// STM32H743 flash banks, erased in this order
const BANKS: [std::ops::Range<u64>; 2] = [0x0800_0000..0x0810_0000, 0x0810_0000..0x0820_0000];
const BANK_2_FAILED: &str = "erased 0x08000000..0x08100000; erase failed in \
                             0x08100000..0x08200000 before any erase step started in it: ";

// Bank 2 failing names bank 1 erased and bank 2 failed, then the chain
#[test]
fn an_erase_failure_answers_its_probe_fault_or_loss_else_flash_erase_failed() {
    for (cause, failure) in flash_failures() {
        let message_of = chain_message(&failure);
        let (code, uncertain, message) =
            reply(erased_reply(&BANKS, Err((1, failure)), false, false));
        assert_eq!(code, expected(cause, "flash_erase_failed"), "{message}");
        assert!(uncertain, "{message}");
        assert_eq!(message, format!("{BANK_2_FAILED}{message_of}"));
    }
}

// Failure in the first bank names no erased range
#[test]
fn an_erase_failure_in_the_first_bank_names_no_erased_range() {
    let failure = FlashError::Core(probe_rs::Error::Other("x".into()));
    let message_of = chain_message(&failure);
    let (code, _, message) = reply(erased_reply(&BANKS, Err((0, failure)), false, false));
    assert_eq!(code, "flash_erase_failed");
    assert_eq!(
        message,
        format!(
            "erase failed in 0x08000000..0x08100000 before any erase step started: {message_of}"
        )
    );
}

#[test]
fn a_load_failure_answers_its_probe_fault_or_loss_else_flash_failed() {
    for (cause, failure) in flash_failures() {
        let failure = FileDownloadError::Flash(failure);
        let (code, uncertain, message) = reply(load_refusal(&failure));
        assert_eq!(code, expected(cause, "flash_failed"), "{message}");
        assert!(uncertain, "{message}");
        assert_chain(&message, &failure);
    }
    let failure = FileDownloadError::Other(probe_rs::Error::Probe(DebugProbeError::NotAttached));
    assert_eq!(reply(load_refusal(&failure)).0, "probe_failed");
}

// An image built for another chip is refused before any write: flash_failed,
// the target known, the engine's words in the message
#[test]
fn an_image_for_another_chip_is_refused_flash_failed_with_the_target_known() {
    use probe_rs::config::RegistryError;
    use probe_rs::meta::ImageChipError;

    let not_found = RegistryError::ChipNotFound("NOT-A-CHIP".into());
    let refusals = [
        (
            ImageChipError::Mismatch {
                target: "STM32H743ZITx".into(),
                image_chip: "STM32F072RBTx".into(),
            },
            "the image is built for STM32F072RBTx, but the target is STM32H743ZITx".to_owned(),
        ),
        (
            ImageChipError::VariantMismatch {
                target: "STM32H743ZITx".into(),
                image_chip: "STM32H743VITx".into(),
            },
            "the image is built for STM32H743VITx, but the target is STM32H743ZITx; \
             attach with target STM32H743VITx if the image is right for this chip"
                .to_owned(),
        ),
        (
            ImageChipError::Registry(RegistryError::ChipNotFound("NOT-A-CHIP".into())),
            format!(
                "the image's chip could not be checked against the target: {}",
                chain_message(&not_found)
            ),
        ),
    ];
    for (refusal, expected) in refusals {
        let failure = FileDownloadError::ImageChip(refusal);
        let (code, uncertain, message) = reply(load_refusal(&failure));
        assert_eq!(code, "flash_failed", "{message}");
        assert!(!uncertain, "{message}");
        assert_eq!(message, expected);
        assert!(message.chars().count() <= MESSAGE_MAX_CHARS, "{message}");
    }
}

// Attach: probe fault or loss known, timeout and others keep their code
#[test]
fn an_attach_failure_answers_its_probe_fault_or_loss_known() {
    let failures = [
        (
            "probe_failed",
            probe_rs::Error::Probe(DebugProbeError::NotAttached),
        ),
        (
            "probe_failed",
            probe_rs::Error::Arm(ArmError::Probe(DebugProbeError::NotAttached)),
        ),
        (
            "target_lost",
            probe_rs::Error::Probe(stlink(STLINK_SWD_AP_FAULT)),
        ),
        (
            "target_lost",
            probe_rs::Error::Arm(ArmError::DebugPort(DebugPortError::Timeout)),
        ),
        ("target_attach_failed", probe_rs::Error::Timeout),
        (
            "target_attach_failed",
            probe_rs::Error::Arm(ArmError::Timeout),
        ),
        (
            "target_lost",
            probe_rs::Error::Riscv(RiscvError::HartUnavailable),
        ),
        (
            "target_lost",
            probe_rs::Error::Xtensa(XtensaError::CoreDisabled),
        ),
        (
            "target_attach_failed",
            probe_rs::Error::Riscv(RiscvError::Timeout),
        ),
        (
            "target_attach_failed",
            probe_rs::Error::Xtensa(XtensaError::Timeout),
        ),
    ];
    for (expected, failure) in failures {
        let (code, uncertain, message) = reply(attach_failure(&failure));
        assert_eq!(code, expected, "{message}");
        assert!(!uncertain, "{message}");
        assert_chain(&message, &failure);
    }
    let locked = probe_rs::Error::MissingPermissions("locked".into());
    assert_eq!(reply(attach_failure(&locked)).0, "target_locked");
}

// No target on the scan chain is an attach failure, not the probe
#[test]
fn an_attach_that_finds_no_target_is_not_probe_failed() {
    for failure in [
        probe_rs::Error::Probe(DebugProbeError::TargetNotFound),
        probe_rs::Error::Arm(ArmError::Probe(DebugProbeError::TargetNotFound)),
        probe_rs::Error::Riscv(RiscvError::NoRiscvTarget),
        probe_rs::Error::Xtensa(XtensaError::NoXtensaTarget),
    ] {
        let (code, uncertain, message) = reply(attach_failure(&failure));
        assert_eq!(code, "target_attach_failed", "{message}");
        assert!(!uncertain, "{message}");
        assert_chain(&message, &failure);
    }
}

// Outside attach, no target on the scan chain is target_lost
#[test]
fn a_core_call_that_finds_no_target_is_target_lost() {
    for failure in [
        probe_rs::Error::Probe(DebugProbeError::TargetNotFound),
        probe_rs::Error::Arm(ArmError::Probe(DebugProbeError::TargetNotFound)),
    ] {
        assert_eq!(class(&failure, CoreCall::Read), ("target_lost", false));
        assert_eq!(class(&failure, CoreCall::Mutation), ("target_lost", true));
    }
}

// ST-LINK no device or no IDCODE fails attach, not the probe
#[test]
fn an_stlink_jtag_attach_with_no_device_is_target_attach_failed() {
    for probe in no_device_probes() {
        for failure in wrapped(probe) {
            let (code, uncertain, message) = reply(attach_failure(&failure));
            assert_eq!(code, "target_attach_failed", "{failure:?}: {message}");
            assert!(!uncertain, "{message}");
            assert_chain(&message, &failure);
        }
    }
}

// Outside attach no-device and no-IDCODE stay probe_failed
#[test]
fn an_stlink_jtag_no_device_status_outside_attach_stays_probe_failed() {
    for probe in no_device_probes() {
        for failure in wrapped(probe) {
            assert_eq!(
                class(&failure, CoreCall::Read),
                ("probe_failed", false),
                "{failure:?}"
            );
            assert_eq!(
                class(&failure, CoreCall::Mutation),
                ("probe_failed", true),
                "{failure:?}"
            );
        }
    }
}

// A long cause chain is cut within the cap on the loss path too
#[test]
fn a_long_chain_under_a_probe_fault_stays_within_the_cap() {
    let failure = FlashError::Core(probe_rs::Error::Probe(DebugProbeError::Other(
        "x".repeat(2 * MESSAGE_MAX_CHARS),
    )));
    let (code, _, message) = reply(erased_reply(&BANKS, Err((1, failure)), false, false));
    assert_eq!(code, "probe_failed");
    assert!(message.chars().count() <= MESSAGE_MAX_CHARS, "{message}");
    // The cut takes the tail of the chain, never the bank names
    assert!(message.starts_with(BANK_2_FAILED), "{message}");
}
