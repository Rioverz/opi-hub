//! Error classification and error replies
use opi_protocol::TargetStateKnowledge::{Known, Uncertain};
use opi_protocol::{HostOs, ProbeProtocol, TargetStateKnowledge, WorkerErrorCode, WorkerReply};
use probe_rs::probe::DebugProbeError;

// Error message limit (whole source chain, in chars)
pub(crate) const MESSAGE_MAX_CHARS: usize = 512;
pub(crate) const MESSAGE_CUT_MARK: &str = "...";

// What a failed core call was doing
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoreCall {
    Read,
    Mutation,
    // Halt or step
    CoreWait,
    ResetHalt,
    // Run or reset
    Settle,
}

// Wait of the call timed out, link answering
//   halt, step: halt request stays set, state known
//   reset halt: reset sent, state unknown
//   run, reset: core did not settle, state unknown
//   outer shape only, a timeout found deeper in the chain is a loss
pub(crate) fn classify_call(
    failure: &probe_rs::Error,
    call: CoreCall,
) -> (WorkerErrorCode, TargetStateKnowledge) {
    match (call, failure) {
        (CoreCall::CoreWait, failure) if outer_timeout(failure) => {
            (WorkerErrorCode::CoreNotHalted, Known)
        }
        (CoreCall::ResetHalt, failure) if outer_timeout(failure) => {
            (WorkerErrorCode::CoreNotHalted, Uncertain)
        }
        (CoreCall::Settle, failure) if outer_timeout(failure) => {
            (WorkerErrorCode::TargetOperationFailed, Uncertain)
        }
        (
            CoreCall::Read
            | CoreCall::Mutation
            | CoreCall::CoreWait
            | CoreCall::ResetHalt
            | CoreCall::Settle,
            _,
        ) => classify(failure, call),
    }
}

// Outer timeout as the call returns it
// probe-rs lifts the Arm timeout, RISC-V and Xtensa return their own
fn outer_timeout(failure: &probe_rs::Error) -> bool {
    use probe_rs::architecture::arm::ArmError;
    use probe_rs::architecture::riscv::communication_interface::RiscvError;
    use probe_rs::architecture::xtensa::communication_interface::XtensaError;
    matches!(
        failure,
        probe_rs::Error::Timeout
            | probe_rs::Error::Arm(ArmError::Timeout)
            | probe_rs::Error::Riscv(RiscvError::Timeout | RiscvError::RequestNotAcknowledged)
            | probe_rs::Error::Xtensa(XtensaError::Timeout)
    )
}

// Classify failed core operation
//   loss anywhere in the source chain: target_lost or probe_failed
//   loss knowledge from the call, known for a read
//   uncertain for any other call (a loss opi-hub recovers from)
//   refused while running or target fault: reported, session kept
//   other failure of any other call: state unknown
pub(crate) fn classify(
    failure: &probe_rs::Error,
    call: CoreCall,
) -> (WorkerErrorCode, TargetStateKnowledge) {
    use probe_rs::architecture::arm::ArmError;
    // Unknown failure answer and loss knowledge (only a read is known)
    let (unknown, loss_knowledge) = match call {
        CoreCall::Read => ((WorkerErrorCode::ReadFailed, Known), Known),
        CoreCall::Mutation | CoreCall::CoreWait | CoreCall::ResetHalt | CoreCall::Settle => (
            (WorkerErrorCode::TargetOperationFailed, Uncertain),
            Uncertain,
        ),
    };
    if let Some(code) = chain_loss(failure, LossTimeouts::Count) {
        return (code, loss_knowledge);
    }
    match failure {
        probe_rs::Error::Arm(ArmError::CoreNotHalted) => (WorkerErrorCode::CoreNotHalted, Known),
        // Refused before any comparator write, the others stay set
        probe_rs::Error::Arm(ArmError::UnsupportedBreakpointAddress(_)) => {
            (WorkerErrorCode::TargetOperationFailed, Known)
        }
        // Refused by fork before comparator write
        // Clear of missing comparator never arrives (gone_comparator_cleared)
        probe_rs::Error::WatchpointOperation(refused) => match refused_words(refused) {
            Some((code, _)) => (code, Known),
            None if matches!(refused, probe_rs::WatchpointError::NoFreeUnit) => {
                (WorkerErrorCode::WatchpointUnitsExhausted, Known)
            }
            None => (WorkerErrorCode::TargetOperationFailed, Known),
        },
        // From<ArmError> lifts the alignment refusal to the top level
        probe_rs::Error::MemoryNotAligned(_) => (WorkerErrorCode::AccessFault, Known),
        _ if refusal_in_chain(failure) => (WorkerErrorCode::AccessFault, Known),
        _ => unknown,
    }
}

// Watchpoint refusal in the user's words (no comparator written)
// None for any other failure
pub(crate) fn watchpoint_refusal(failure: &probe_rs::Error) -> Option<WorkerReply> {
    let probe_rs::Error::WatchpointOperation(refused) = failure else {
        return None;
    };
    let (code, words) = refused_words(refused)?;
    Some(error_text(code, words, Known))
}

// Code and words of a refusal the user can act on, the only mapping
fn refused_words(refused: &probe_rs::WatchpointError) -> Option<(WorkerErrorCode, String)> {
    use probe_rs::WatchpointError;
    let refusal = match refused {
        WatchpointError::WatchpointLength { max, .. } => (
            WorkerErrorCode::WatchpointRefused,
            format!(
                "length must be 1, 2, 4 or a power of two up to {max}, and the address a multiple of the length"
            ),
        ),
        WatchpointError::WatchpointLengthUnread { .. } => (
            WorkerErrorCode::WatchpointRefused,
            "the largest watchpoint length could not be read at attach, so length must be 1, 2 or 4, and the address a multiple of the length"
                .to_owned(),
        ),
        WatchpointError::WatchpointConflict { address } => (
            WorkerErrorCode::WatchpointRefused,
            format!("a different watchpoint is already set at {address:#010x}; clear it first"),
        ),
        WatchpointError::WatchpointUnitsHeldByFirmware => (
            WorkerErrorCode::WatchpointUnitsExhausted,
            "all free watchpoint units are used by the firmware".to_owned(),
        ),
        WatchpointError::NoFreeUnit | WatchpointError::NotFound(_) => return None,
    };
    Some(refusal)
}

// Clear of gone comparator succeeds (as OpenOCD and probe-rs debugger)
// Gone: cleared by target code or memory write
pub(crate) fn gone_comparator_cleared(
    cleared: Result<(), probe_rs::Error>,
    architecture: probe_rs::Architecture,
) -> Result<(), probe_rs::Error> {
    use probe_rs::{Architecture, BreakpointError, WatchpointError};
    match cleared {
        // Odd address cleared on Xtensa only (IBREAKA keeps every bit)
        // Arm and RISC-V may drop bit 0, opi-hub sends no odd one to Cortex-M
        Err(probe_rs::Error::BreakpointOperation(BreakpointError::NotFound(address)))
            if address % 2 == 0 || matches!(architecture, Architecture::Xtensa) =>
        {
            Ok(())
        }
        // A watchpoint the engine no longer has is cleared already
        Err(probe_rs::Error::WatchpointOperation(WatchpointError::NotFound(_))) => Ok(()),
        other => other,
    }
}

// Whether a timeout in the chain is a lost link
#[derive(Debug, Clone, Copy)]
enum LossTimeouts {
    Count,
    // Flash algorithm or attach timeout, not the wire
    Skip,
}

// First probe error of the chain
fn chain_probe<'a>(failure: &'a (dyn std::error::Error + 'static)) -> Option<&'a DebugProbeError> {
    source_chain(failure).find_map(|error| error.downcast_ref::<DebugProbeError>())
}

// Probe fault anywhere in the chain first, then a lost link
fn chain_loss(
    failure: &(dyn std::error::Error + 'static),
    timeouts: LossTimeouts,
) -> Option<WorkerErrorCode> {
    let chain = || std::iter::successors(Some(failure), |error| error.source());
    if let Some(probe) = chain_probe(failure) {
        return Some(if probe_reports_target_side(probe) {
            WorkerErrorCode::TargetLost
        } else {
            WorkerErrorCode::ProbeFailed
        });
    }
    chain().find_map(|error| link_loss(error, timeouts))
}

// ST-LINK statuses taken as target side
//   four faults, as probe-rs is_target_fault
//   two spent waits, a stalled target bus (probe-rs: probe error)
pub(crate) const STLINK_SWD_AP_WAIT: u8 = 0x10;
pub(crate) const STLINK_SWD_AP_FAULT: u8 = 0x11;
pub(crate) const STLINK_SWD_DP_WAIT: u8 = 0x14;
pub(crate) const STLINK_SWD_DP_FAULT: u8 = 0x15;
pub(crate) const STLINK_SWD_AP_STICKY: u8 = 0x19;
pub(crate) const STLINK_SWD_AP_STICKY_OVERRUN: u8 = 0x1A;
const STLINK_TARGET_SIDE: [u8; 6] = [
    STLINK_SWD_AP_WAIT,
    STLINK_SWD_AP_FAULT,
    STLINK_SWD_DP_WAIT,
    STLINK_SWD_DP_FAULT,
    STLINK_SWD_AP_STICKY,
    STLINK_SWD_AP_STICKY_OVERRUN,
];

// ST-LINK statuses of an access the target refused
//   four faults, as probe-rs is_target_fault, and 0x18
pub(crate) const STLINK_SWD_AP_WDATA_ERROR: u8 = 0x18;
const STLINK_ACCESS_FAULTS: [u8; 5] = [
    STLINK_SWD_AP_FAULT,
    STLINK_SWD_DP_FAULT,
    STLINK_SWD_AP_STICKY,
    STLINK_SWD_AP_STICKY_OVERRUN,
    STLINK_SWD_AP_WDATA_ERROR,
];

// ST-LINK statuses of no device or no IDCODE (JTAG or SWD)
//   probe-rs JtagUnknownJtagChain and JtagNoDeviceConnected
pub(crate) const STLINK_JTAG_UNKNOWN_CHAIN: u8 = 0x04;
pub(crate) const STLINK_JTAG_NO_DEVICE: u8 = 0x05;
// probe-rs JtagGetIdcodeError
//   seen on an SWD attach with no target on the wires
pub(crate) const STLINK_SWD_NO_IDCODE: u8 = 0x09;
const STLINK_NO_DEVICE: [u8; 3] = [
    STLINK_JTAG_UNKNOWN_CHAIN,
    STLINK_JTAG_NO_DEVICE,
    STLINK_SWD_NO_IDCODE,
];

// Probe answered but target did not: no target on the chain
// or an ST-LINK target-side status, not no-device or no-IDCODE
fn probe_reports_target_side(probe: &DebugProbeError) -> bool {
    matches!(probe, DebugProbeError::TargetNotFound) || stlink_status_in(probe, &STLINK_TARGET_SIDE)
}

// ST-LINK command status of the probe error is one of statuses
fn stlink_status_in(probe: &DebugProbeError, statuses: &[u8]) -> bool {
    use probe_rs::probe::stlink::StlinkError;
    let DebugProbeError::ProbeSpecific(boxed) = probe else {
        return false;
    };
    let Some(StlinkError::CommandFailed(status)) = boxed.downcast_ref::<StlinkError>() else {
        return false;
    };
    statuses.iter().any(|&byte| *status == byte.into())
}

// First probe error is an ST-LINK fault of the access
pub(crate) fn stlink_access_fault(failure: &probe_rs::Error) -> bool {
    chain_probe(failure).is_some_and(|probe| stlink_status_in(probe, &STLINK_ACCESS_FAULTS))
}

// Lost link or gone core at this level of the chain
// No or garbled answer on the wire
// Probe errors never reach it (chain_loss finds them first)
fn link_loss(
    error: &(dyn std::error::Error + 'static),
    timeouts: LossTimeouts,
) -> Option<WorkerErrorCode> {
    use probe_rs::architecture::arm::dp::DebugPortError;
    use probe_rs::architecture::arm::{ArmError, DapError};
    use probe_rs::architecture::riscv::communication_interface::RiscvError;
    use probe_rs::architecture::xtensa::communication_interface::XtensaError;
    let timeout_lost = matches!(timeouts, LossTimeouts::Count);
    let lost = if let Some(top) = error.downcast_ref::<probe_rs::Error>() {
        match top {
            probe_rs::Error::CoreDisabled(_) | probe_rs::Error::CoreNotFound(_) => true,
            probe_rs::Error::Timeout => timeout_lost,
            _ => false,
        }
    } else if let Some(arm) = error.downcast_ref::<ArmError>() {
        if matches!(arm, ArmError::Timeout) {
            return timeout_lost.then_some(WorkerErrorCode::TargetLost);
        }
        matches!(
            arm,
            ArmError::DebugPort(_)
                | ArmError::ReAttachRequired
                | ArmError::NoArmTarget
                | ArmError::CoreDisabled
                | ArmError::NoTargetResponse { .. }
                | ArmError::Dap(
                    DapError::NoAcknowledge
                        | DapError::Protocol(_)
                        | DapError::IncorrectParity
                        | DapError::WaitResponse,
                )
        )
    } else if let Some(dap) = error.downcast_ref::<DapError>() {
        matches!(
            dap,
            DapError::NoAcknowledge
                | DapError::Protocol(_)
                | DapError::IncorrectParity
                | DapError::WaitResponse
        )
    } else if let Some(riscv) = error.downcast_ref::<RiscvError>() {
        if matches!(riscv, RiscvError::Timeout) {
            return timeout_lost.then_some(WorkerErrorCode::TargetLost);
        }
        riscv_lost(riscv)
    } else if let Some(xtensa) = error.downcast_ref::<XtensaError>() {
        if matches!(xtensa, XtensaError::Timeout) {
            return timeout_lost.then_some(WorkerErrorCode::TargetLost);
        }
        xtensa_lost(xtensa)
    } else {
        error.is::<DebugPortError>()
    };
    lost.then_some(WorkerErrorCode::TargetLost)
}

// RISC-V error that means the link or hart is gone
// Every variant named: a new fork variant fails to build until classed
fn riscv_lost(error: &probe_rs::architecture::riscv::communication_interface::RiscvError) -> bool {
    use probe_rs::architecture::riscv::communication_interface::{
        AbstractCommandErrorKind, RiscvError,
    };
    match error {
        // DMI failed on the wire, no RISC-V target, or hart gone
        // Memory-AP transport maps target-side Arm errors here (recoverable)
        RiscvError::DtmOperationFailed | RiscvError::NoRiscvTarget | RiscvError::HartUnavailable => {
            true
        }
        // Handled by the caller (timeout rule)
        RiscvError::Timeout
        // Never built, or never reaches here (a probe error is found first)
        | RiscvError::DtmOperationInProcess
        | RiscvError::DebugProbe(_)
        // Target answered: retried and refused, faulted, or bus error
        // HaltResume is not a known not-halted state (fork retries it)
        | RiscvError::AbstractCommand(
            AbstractCommandErrorKind::Busy
            | AbstractCommandErrorKind::NotSupported
            | AbstractCommandErrorKind::Exception
            | AbstractCommandErrorKind::HaltResume
            | AbstractCommandErrorKind::Bus
            | AbstractCommandErrorKind::_Reserved
            | AbstractCommandErrorKind::Other,
        )
        | RiscvError::SystemBusAccess
        // Below the outer level: a resume or reset-halt wait ran out
        | RiscvError::RequestNotAcknowledged
        // Argument, version or unsupported feature
        | RiscvError::AbstractArgumentOutOfRange(_)
        | RiscvError::UnsupportedDebugTransportModuleVersion(_)
        | RiscvError::UnsupportedDebugModuleVersion(_)
        | RiscvError::UnsupportedCsrAddress(_)
        | RiscvError::UnsupportedProgramBufferRegister(_)
        | RiscvError::ProgramBufferTooSmall { .. }
        | RiscvError::UnsupportedBusAccessWidth(_)
        | RiscvError::UnexpectedTriggerType(_)
        | RiscvError::ResetHaltRequestNotSupported
        // Follows an earlier error
        | RiscvError::BatchedResultNotAvailable => false,
    }
}

// Xtensa error that means the link or core is gone
// Every variant named: a new fork variant fails to build until classed
fn xtensa_lost(
    error: &probe_rs::architecture::xtensa::communication_interface::XtensaError,
) -> bool {
    use probe_rs::architecture::xtensa::communication_interface::XtensaError;
    use probe_rs::architecture::xtensa::xdm::{DebugRegisterError, Error as XdmError};
    match error {
        // Register status all ones (TDO high: target unpowered or unplugged)
        // Debug module off, core off, or no target
        XtensaError::XdmError(
            XdmError::Xdm {
                source: DebugRegisterError::Unexpected(_),
                ..
            }
            | XdmError::XdmPoweredOff,
        )
        | XtensaError::CoreDisabled
        | XtensaError::NoXtensaTarget => true,
        // Handled by the caller (timeout rule)
        XtensaError::Timeout
        // Never reaches here (a probe error is found first)
        | XtensaError::DebugProbe(_)
        // Target answered: busy (retried), register error, exception, overrun
        // Instruction ignored is not a known not-halted state
        | XtensaError::XdmError(
            XdmError::Xdm {
                source: DebugRegisterError::Busy | DebugRegisterError::Error,
                ..
            }
            | XdmError::ExecException
            | XdmError::ExecBusy
            | XdmError::ExecOverrun
            | XdmError::InstructionIgnored,
        )
        // Register set, unit index or target description
        | XtensaError::RegisterNotAvailable
        | XtensaError::BreakpointOutOfBounds(_)
        | XtensaError::UnsupportedDebugLevel(_)
        // Follows an earlier error
        | XtensaError::BatchedResultNotAvailable => false,
    }
}

// Failure and each source below it, outer first
fn source_chain<'a>(
    failure: &'a (dyn std::error::Error + 'static),
) -> impl Iterator<Item = &'a (dyn std::error::Error + 'static)> {
    std::iter::successors(
        Some(failure as &(dyn std::error::Error + 'static)),
        |error| error.source(),
    )
}

// Target answered and refused access
fn is_refusal(error: &probe_rs::architecture::arm::ArmError) -> bool {
    use probe_rs::architecture::arm::{ArmError, DapError};
    matches!(
        error,
        ArmError::MemoryNotAligned(_)
            | ArmError::OutOfBounds
            | ArmError::Dap(DapError::FaultResponse)
    )
}

/// Find target refusal in source chain
///
/// Such as fault response inside access port register error
fn refusal_in_chain(failure: &probe_rs::Error) -> bool {
    use probe_rs::architecture::arm::ArmError;
    source_chain(failure)
        .filter_map(|error| error.downcast_ref::<ArmError>())
        .any(is_refusal)
}

/// RISC-V or Xtensa target refused the access (no loss in the chain)
pub(crate) fn non_arm_refusal(failure: &probe_rs::Error) -> bool {
    chain_loss(failure, LossTimeouts::Count).is_none() && source_chain(failure).any(non_arm_refused)
}

// RISC-V bus or exception refusal or Xtensa exec exception here
fn non_arm_refused(error: &(dyn std::error::Error + 'static)) -> bool {
    use probe_rs::architecture::riscv::communication_interface::{
        AbstractCommandErrorKind, RiscvError,
    };
    use probe_rs::architecture::xtensa::communication_interface::XtensaError;
    use probe_rs::architecture::xtensa::xdm::Error as XdmError;
    if let Some(riscv) = error.downcast_ref::<RiscvError>() {
        return matches!(
            riscv,
            RiscvError::SystemBusAccess
                | RiscvError::AbstractCommand(
                    AbstractCommandErrorKind::Exception | AbstractCommandErrorKind::Bus
                )
        );
    }
    error
        .downcast_ref::<XtensaError>()
        .is_some_and(|xtensa| matches!(xtensa, XtensaError::XdmError(XdmError::ExecException)))
}

/// Failure and every cause on one line
///
/// Cut to `MESSAGE_MAX_CHARS` (so evidence names inner error)
pub(crate) fn chain_message(failure: &(dyn std::error::Error + 'static)) -> String {
    cut_message(chain_text(failure))
}

// Failure and every cause joined, uncut
fn chain_text(failure: &(dyn std::error::Error + 'static)) -> String {
    std::iter::successors(Some(failure), |error| error.source())
        .map(|error| fold_lines(&error.to_string()))
        .collect::<Vec<_>>()
        .join(": ")
}

// Line breaks and the spaces around them as one space
fn fold_lines(text: &str) -> String {
    if !text.contains('\n') {
        return text.to_owned();
    }
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

// Cut to MESSAGE_MAX_CHARS with the cut mark at the end
fn cut_message(message: String) -> String {
    cut_to(message, MESSAGE_MAX_CHARS)
}

// Cut to max_chars with the cut mark at the end
fn cut_to(message: String, max_chars: usize) -> String {
    if message.chars().count() <= max_chars {
        return message;
    }
    let mut cut: String = message
        .chars()
        .take(max_chars.saturating_sub(MESSAGE_CUT_MARK.len()))
        .collect();
    cut.push_str(MESSAGE_CUT_MARK);
    cut
}

const ZADIG_ADVICE: &str = "A probe is connected but its USB interface is probably not on the WinUSB driver: bind \
                            it with Zadig (https://zadig.akeo.ie): Options, List All Devices, pick the probe's \
                            debug interface, choose WinUSB, Install Driver. Rebinding can stop other debug tools \
                            that use the vendor's driver.";
const ZADIG_NEXT_STEP: &str = "Then reconnect the probe and attach again.";

// Probe open failure reply (cause chain includes OS error)
// Driver advice after it for a CMSIS-DAP interface not on WinUSB
pub(crate) fn open_failure(
    failure: &DebugProbeError,
    protocol: Option<ProbeProtocol>,
    host: HostOs,
) -> WorkerReply {
    let other_driver =
        nusb_text(failure).is_some_and(|text| on_other_driver(&text, protocol, host));
    open_refused(failure, failure.is_busy(), other_driver)
}

// Text of the nusb error an io error in the chain was made from
// (io::Error::source skips it)
pub(crate) fn nusb_text(failure: &DebugProbeError) -> Option<String> {
    source_chain(failure)
        .filter_map(|error| error.downcast_ref::<std::io::Error>())
        .find_map(|error| error.get_ref()?.downcast_ref::<nusb::Error>())
        .map(ToString::to_string)
}

// nusb 0.2.9 texts for an interface with another driver or none
// (windows_winusb enumeration.rs:294, :302 and device.rs:220)
const OTHER_DRIVER_TEXTS: [&str; 3] = [
    "could not determine driver for interface",
    "incompatible driver is installed for this interface",
    "incompatible driver is installed for this device",
];

// Windows CMSIS-DAP claim refused because of the driver
pub(crate) fn on_other_driver(
    nusb_text: &str,
    protocol: Option<ProbeProtocol>,
    host: HostOs,
) -> bool {
    host == HostOs::Windows
        && protocol == Some(ProbeProtocol::CmsisDap)
        && OTHER_DRIVER_TEXTS
            .iter()
            .any(|text| nusb_text.starts_with(text))
}

// Open failure reply for a probe held elsewhere or on another driver
pub(crate) fn open_refused(
    failure: &DebugProbeError,
    busy: bool,
    other_driver: bool,
) -> WorkerReply {
    let code = if busy {
        WorkerErrorCode::ProbeBusy
    } else {
        WorkerErrorCode::ProbeOpenFailed
    };
    if !other_driver {
        return error(code, failure, Known);
    }
    // The chain is cut, so the advice is kept whole
    let advice = format!("{ZADIG_ADVICE} {ZADIG_NEXT_STEP}");
    let room = MESSAGE_MAX_CHARS - ": ".len() - advice.len();
    let refusal = cut_to(chain_text(failure), room);
    error_text(code, format!("{refusal}: {advice}"), Known)
}

// Locked-chip text ahead of the cause chain
pub(crate) const LOCKED_MESSAGE: &str =
    "the chip is locked and needs an erase to attach; OPI does not unlock it";

// Reply for failed attach: target_not_detected when no target named
// and auto selection found none or several chips, else attach_failure
// A link loss after an asked clock names the clock and the next steps
pub(crate) fn failed_attach(
    target: Option<&str>,
    speed_khz: Option<u32>,
    failure: &probe_rs::Error,
) -> WorkerReply {
    if target.is_none() && matches!(failure, probe_rs::Error::ChipNotFound(_)) {
        return error(WorkerErrorCode::TargetNotDetected, failure, Known);
    }
    match (speed_khz, attach_failure(failure)) {
        (
            Some(speed_khz),
            WorkerReply::Error {
                code: WorkerErrorCode::TargetLost,
                target_state_uncertain,
                ..
            },
        ) => lost_at_clock(speed_khz, failure, target_state_uncertain),
        (_, reply) => reply,
    }
}

// Loss text with the asked clock and the next steps ahead of the chain
// Joined text cut once, so the text ahead is kept whole
fn lost_at_clock(
    speed_khz: u32,
    failure: &probe_rs::Error,
    target_state_uncertain: TargetStateKnowledge,
) -> WorkerReply {
    let message = cut_message(format!(
        "no answer from the target at {speed_khz} kHz: check its power and wiring, \
         then attach at a lower speed or without one: {}",
        chain_text(failure)
    ));
    error_text(WorkerErrorCode::TargetLost, message, target_state_uncertain)
}

/// Failed session attach reply
///
/// Chip probe-rs reports locked: `target_locked`
/// Probe fault: `probe_failed`, target-side or link loss: `target_lost`
/// No target found, or any other failure: `target_attach_failed`
pub(crate) fn attach_failure(failure: &probe_rs::Error) -> WorkerReply {
    use probe_rs::architecture::arm::ArmError;
    let locked = matches!(
        failure,
        probe_rs::Error::Arm(ArmError::MissingPermissions(_))
            | probe_rs::Error::MissingPermissions(_)
    );
    if !locked && no_target_found(failure) {
        return error(WorkerErrorCode::TargetAttachFailed, failure, Known);
    }
    if !locked {
        return error_or_loss(WorkerErrorCode::TargetAttachFailed, failure, Known);
    }
    let message = format!("{LOCKED_MESSAGE}: {}", chain_text(failure));
    error_text(WorkerErrorCode::TargetLocked, cut_message(message), Known)
}

// No target: probe found none, ST-LINK no device or no IDCODE,
// or no RISC-V or Xtensa target (never attached, so not lost)
fn no_target_found(failure: &probe_rs::Error) -> bool {
    use probe_rs::architecture::riscv::communication_interface::RiscvError;
    use probe_rs::architecture::xtensa::communication_interface::XtensaError;
    chain_probe(failure).is_some_and(|probe| {
        matches!(probe, DebugProbeError::TargetNotFound)
            || stlink_status_in(probe, &STLINK_NO_DEVICE)
    }) || source_chain(failure).any(|error| {
        matches!(
            error.downcast_ref::<RiscvError>(),
            Some(RiscvError::NoRiscvTarget)
        ) || matches!(
            error.downcast_ref::<XtensaError>(),
            Some(XtensaError::NoXtensaTarget)
        )
    })
}

/// Error reply with failure and its cause chain
///
/// Cut at `MESSAGE_MAX_CHARS`
pub(crate) fn error(
    code: WorkerErrorCode,
    failure: &(dyn std::error::Error + 'static),
    target_state_uncertain: TargetStateKnowledge,
) -> WorkerReply {
    error_text(code, chain_message(failure), target_state_uncertain)
}

/// Error reply, probe fault or lost link in chain first
///
/// Timeout in chain not a loss (flash algorithm timeout)
pub(crate) fn error_or_loss(
    code: WorkerErrorCode,
    failure: &(dyn std::error::Error + 'static),
    target_state_uncertain: TargetStateKnowledge,
) -> WorkerReply {
    let code = chain_loss(failure, LossTimeouts::Skip).unwrap_or(code);
    error(code, failure, target_state_uncertain)
}

/// Error reply with worker text ahead of the chain, loss in chain first
///
/// Joined text cut once, so the text ahead is kept whole
pub(crate) fn error_or_loss_after(
    code: WorkerErrorCode,
    ahead: &str,
    failure: &(dyn std::error::Error + 'static),
    target_state_uncertain: TargetStateKnowledge,
) -> WorkerReply {
    let code = chain_loss(failure, LossTimeouts::Skip).unwrap_or(code);
    let message = cut_message(format!("{ahead}: {}", chain_text(failure)));
    error_text(code, message, target_state_uncertain)
}

/// Error reply as `error_or_loss`, worker text after the chain
///
/// The chain is cut first, so the text after is kept whole
pub(crate) fn error_or_loss_then(
    code: WorkerErrorCode,
    failure: &(dyn std::error::Error + 'static),
    after: &str,
    target_state_uncertain: TargetStateKnowledge,
) -> WorkerReply {
    let code = chain_loss(failure, LossTimeouts::Skip).unwrap_or(code);
    let room = MESSAGE_MAX_CHARS.saturating_sub(after.chars().count());
    let message = format!("{}{after}", cut_to(chain_text(failure), room));
    error_text(code, message, target_state_uncertain)
}

/// Failed probe clock reply, the request ahead of the cause chain
///
/// A USB failure on the way is a probe fault, as any probe error
/// Anything else is the driver refusing the asked clock
/// Joined text cut once, as the other error replies cut it
pub(crate) fn speed_refused(speed_khz: u32, failure: &DebugProbeError) -> WorkerReply {
    let usb_failed = source_chain(failure).any(<dyn std::error::Error>::is::<std::io::Error>);
    if usb_failed {
        return error(WorkerErrorCode::ProbeFailed, failure, Known);
    }
    let message = cut_message(format!(
        "speed {speed_khz} kHz refused: {}",
        chain_text(failure)
    ));
    error_text(WorkerErrorCode::UnsupportedSpeed, message, Known)
}

/// Error reply with worker text as given
pub(crate) fn error_text(
    code: WorkerErrorCode,
    message: impl std::fmt::Display,
    target_state_uncertain: TargetStateKnowledge,
) -> WorkerReply {
    WorkerReply::Error {
        code,
        message: message.to_string(),
        target_state_uncertain,
        flash_unchanged: false,
        verify_effect: None,
    }
}
