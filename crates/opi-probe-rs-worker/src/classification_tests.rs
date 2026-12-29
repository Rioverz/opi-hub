use super::{
    MESSAGE_CUT_MARK, MESSAGE_MAX_CHARS, WRITE_CHUNK_BYTES, chain_message, classify, error,
    error_text, program_reply, write_in_chunks,
};
use crate::failure::{
    CoreCall, LOCKED_MESSAGE, STLINK_SWD_AP_WAIT, STLINK_SWD_AP_WDATA_ERROR, STLINK_SWD_DP_WAIT,
    attach_failure, failed_attach,
};
use crate::flash::{read_memory, write_memory};
use crate::loss_classification_tests::{
    STLINK_OTHER_STATUS, stlink, stlink_fault_probes, wrapped as probe_levels,
};
use crate::test_support::flash_touched;
use opi_protocol::{AccessWidth, FlashOutcome, TargetStateKnowledge, WorkerErrorCode, WorkerReply};
use probe_rs::MemoryInterface;
use probe_rs::architecture::arm::ap::AccessPortError;
use probe_rs::architecture::arm::dp::DebugPortError;
use probe_rs::architecture::arm::{ArmError, DapError, FullyQualifiedApAddress};
use probe_rs::config::RegistryError;
use probe_rs::probe::{DebugProbeError, ProbeError, WireProtocol};

// Differing readback is verify_failed of staged length
// Other commit failure uncertain, success names verified or not
#[test]
fn a_commit_whose_readback_differs_answers_verify_failed() {
    let result = |outcome, bytes_written| WorkerReply::FlashResult {
        bytes_written,
        outcome,
        restarted: false,
        rtt_control_block: None,
        lowest_address: None,
        warnings: Vec::new(),
        reset_halted: false,
        verify_effect: None,
    };
    assert_eq!(
        program_reply(
            Err(probe_rs::flashing::FlashError::Verify),
            &flash_touched(),
            true,
            16,
            None
        ),
        result(FlashOutcome::VerifyFailed, 16)
    );
    match program_reply(
        Err(probe_rs::flashing::FlashError::Core(
            probe_rs::Error::Timeout,
        )),
        &flash_touched(),
        true,
        16,
        None,
    ) {
        WorkerReply::Error {
            code,
            target_state_uncertain,
            ..
        } => {
            assert_eq!(code, WorkerErrorCode::FlashFailed);
            assert_eq!(target_state_uncertain, TargetStateKnowledge::Uncertain);
        }
        other => panic!("not an error reply: {other:?}"),
    }
    assert_eq!(
        program_reply(Ok(()), &flash_touched(), true, 16, None),
        result(FlashOutcome::Verified, 16)
    );
    assert_eq!(
        program_reply(Ok(()), &flash_touched(), false, 16, None),
        result(FlashOutcome::Programmed, 16)
    );
}

// A program that failed before probe-rs started any step that may
// change flash says so, flash_unchanged true, core still uncertain
#[test]
fn a_program_that_failed_before_any_flash_step_says_nothing_was_written() {
    let failure = || probe_rs::flashing::FlashError::PageWrite {
        page_address: 0x0800_0400,
        source: "the flash algorithm returned 1".into(),
    };
    assert_eq!(
        program_reply(
            Err(failure()),
            &probe_rs::flashing::TargetEffects::default(),
            true,
            16,
            None
        ),
        WorkerReply::Error {
            code: WorkerErrorCode::FlashFailed,
            message: format!(
                "{}; nothing was written to flash",
                chain_message(&failure())
            ),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
            flash_unchanged: true,
            verify_effect: None,
        }
    );
}

// A program that may have written answers today's error, no mark
#[test]
fn a_program_that_may_have_written_answers_flash_failed_without_flash_unchanged() {
    let failure = || probe_rs::flashing::FlashError::PageWrite {
        page_address: 0x0800_0400,
        source: "the flash algorithm returned 1".into(),
    };
    assert_eq!(
        program_reply(Err(failure()), &flash_touched(), true, 16, None),
        WorkerReply::Error {
            code: WorkerErrorCode::FlashFailed,
            message: chain_message(&failure()),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
            flash_unchanged: false,
            verify_effect: None,
        }
    );
}

// Page write failure keeps probe-rs page address (state uncertain)
#[test]
fn a_flash_failure_message_names_its_page_address() {
    let failure = probe_rs::flashing::FlashError::PageWrite {
        page_address: 0x0800_0400,
        source: "the flash algorithm returned 1".into(),
    };
    match error(
        WorkerErrorCode::FlashFailed,
        &failure,
        TargetStateKnowledge::Uncertain,
    ) {
        WorkerReply::Error {
            code,
            message,
            target_state_uncertain,
            ..
        } => {
            assert_eq!(code, WorkerErrorCode::FlashFailed);
            assert!(message.contains("0x08000400"), "{message}");
            assert_eq!(target_state_uncertain, TargetStateKnowledge::Uncertain);
        }
        other => panic!("not an error reply: {other:?}"),
    }
}

type Written = Vec<(u64, Vec<u8>)>;

/// Write patterned bytes via [`write_in_chunks`], record every chunk
///
/// Fails the chunk at the index in fail
pub(crate) fn chunked(
    address: u64,
    len: usize,
    supports_8bit: bool,
    fail: Option<(usize, &dyn Fn() -> probe_rs::Error)>,
) -> (Result<WorkerReply, probe_rs::Error>, Written, Vec<u8>) {
    let data: Vec<u8> = (0..len).map(|i| u8::try_from(i % 256).unwrap()).collect();
    let mut written = Written::new();
    let reply = write_in_chunks(address, &data, supports_8bit, never_stop, |at, bytes| {
        written.push((at, bytes.to_vec()));
        match fail {
            Some((index, failure)) if written.len() == index + 1 => Err(failure()),
            _ => Ok(()),
        }
    });
    (reply, written, data)
}

const ACK: WorkerReply = WorkerReply::Ack {
    stop_reason: None,
    watchpoints: Vec::new(),
    semihosting: None,
};

// Stop point of a command never cancelled
fn never_stop(_: u64) -> Option<WorkerReply> {
    None
}

// classify answer as wire name and uncertain flag
fn class(failure: &probe_rs::Error, call: CoreCall) -> (&'static str, bool) {
    let (code, knowledge) = classify(failure, call);
    (code.as_str(), knowledge.is_uncertain())
}

#[test]
fn chunks_cover_the_write_once_in_order_without_crossing_a_kib_boundary() {
    for (address, len, count) in [
        (0x2000_0003, 2000, 2),
        (0x2000_0000, 1030, 2),
        (0x2000_0400, 2048, 2),
        (0x2000_0000, 1, 1),
        (0x2000_0000, 16384, 16),
    ] {
        let (reply, written, _) = chunked(address, len, true, None);
        assert_eq!(reply.unwrap(), ACK);
        assert_eq!(written.len(), count, "{address:#x}+{len}");
        let mut next = address;
        for (at, bytes) in &written {
            assert_eq!(*at, next, "{address:#x}+{len}");
            let last = at + bytes.len() as u64 - 1;
            assert_eq!(at / WRITE_CHUNK_BYTES, last / WRITE_CHUNK_BYTES, "{at:#x}");
            next += bytes.len() as u64;
        }
        assert_eq!(next, address + len as u64);
    }
    let (reply, written, _) = chunked(0x2000_0000, 0, false, None);
    assert_eq!(reply.unwrap(), ACK);
    assert!(written.is_empty());
}

#[test]
fn an_access_fault_in_chunk_k_reports_its_start_and_the_bytes_before_it() {
    let faults: [fn() -> probe_rs::Error; 3] = [
        || probe_rs::Error::Arm(ArmError::Dap(DapError::FaultResponse)),
        || probe_rs::Error::Arm(ArmError::OutOfBounds),
        || probe_rs::Error::from(ArmError::alignment_error(0x2000_0800, 4)),
    ];
    for failure in faults {
        let fault = |address, completed_bytes| WorkerReply::WriteFault {
            code: WorkerErrorCode::AccessFault,
            message: chain_message(&failure()),
            target_state_uncertain: TargetStateKnowledge::Known,
            address,
            completed_bytes,
        };
        let (reply, written, _) = chunked(0x2000_0000, 4096, false, Some((2, &failure)));
        assert_eq!(reply.unwrap(), fault(0x2000_0800, 2048));
        assert_eq!(written.len(), 3, "chunk 3 is never written");
        let (reply, written, _) = chunked(0x2000_0010, 64, false, Some((0, &failure)));
        assert_eq!(reply.unwrap(), fault(0x2000_0010, 0));
        assert_eq!(written.len(), 1);
    }
}

#[test]
fn other_chunk_failures_answer_as_today_and_unaligned_writes_are_access_faults() {
    let others: [fn() -> probe_rs::Error; 3] = [
        || probe_rs::Error::Arm(ArmError::Dap(DapError::NoAcknowledge)),
        || probe_rs::Error::Timeout,
        || probe_rs::Error::Arm(ArmError::CoreNotHalted),
    ];
    for failure in others {
        let (reply, written, _) = chunked(0x2000_0000, 4096, false, Some((1, &failure)));
        let returned = reply.unwrap_err();
        assert_eq!(returned.to_string(), failure().to_string());
        assert_eq!(
            classify(&returned, CoreCall::Mutation),
            classify(&failure(), CoreCall::Mutation)
        );
        assert_ne!(class(&returned, CoreCall::Mutation).0, "access_fault");
        assert_eq!(written.len(), 2);
    }
    for (address, len) in [(0x2000_0000, 1030), (0x2000_0002, 8)] {
        let (reply, written, _) = chunked(address, len, false, None);
        let refused = reply.unwrap_err();
        let today = probe_rs::Error::from(ArmError::alignment_error(address, 4));
        assert_eq!(refused.to_string(), today.to_string());
        assert_eq!(class(&refused, CoreCall::Mutation), ("access_fault", false));
        assert!(written.is_empty(), "an unaligned refusal writes nothing");
        let (reply, _, _) = chunked(address, len, true, None);
        assert_eq!(reply.unwrap(), ACK);
    }
    let (reply, _, _) = chunked(0x2000_0000, 8, false, None);
    assert_eq!(reply.unwrap(), ACK);
    for (address, len, supports_8bit) in [(u64::MAX - 3, 8, false), (u64::MAX - 1, 4, true)] {
        let (reply, written, _) = chunked(address, len, supports_8bit, None);
        let refused = reply.unwrap_err();
        let past_the_end = probe_rs::Error::Arm(ArmError::OutOfBounds);
        assert_eq!(refused.to_string(), past_the_end.to_string());
        assert_eq!(class(&refused, CoreCall::Mutation), ("access_fault", false));
        assert!(written.is_empty(), "a write past the end writes nothing");
    }
}

// Alignment refusal is an access fault for reads and writes
// Error::from lifts the Arm variant to the top level
#[test]
fn an_alignment_refusal_is_an_access_fault_at_either_level() {
    let lifted = probe_rs::Error::from(ArmError::alignment_error(0x2000_0002, 4));
    assert!(matches!(lifted, probe_rs::Error::MemoryNotAligned(_)));
    let arm = probe_rs::Error::Arm(ArmError::alignment_error(0x2000_0002, 4));
    for failure in [&lifted, &arm] {
        for call in [CoreCall::Mutation, CoreCall::Read] {
            assert_eq!(
                classify(failure, call),
                (WorkerErrorCode::AccessFault, TargetStateKnowledge::Known)
            );
        }
    }
}

#[test]
fn a_successful_write_is_one_ack_with_the_bytes_in_order() {
    let (reply, written, data) = chunked(0x2000_0102, 3000, true, None);
    assert_eq!(reply.unwrap(), ACK);
    assert!(written.windows(2).all(|pair| pair[0].0 < pair[1].0));
    let bytes: Vec<u8> = written.into_iter().flat_map(|(_, bytes)| bytes).collect();
    assert_eq!(bytes, data);
}

#[test]
fn link_loss_is_a_loss_and_a_target_refusal_is_certain_for_reads() {
    let arm = |error: ArmError| probe_rs::Error::Arm(error);
    for (failure, code, uncertain) in [
        (arm(ArmError::CoreNotHalted), "core_not_halted", false),
        (arm(ArmError::OutOfBounds), "access_fault", false),
        (
            arm(ArmError::Dap(DapError::FaultResponse)),
            "access_fault",
            false,
        ),
        (
            arm(ArmError::Dap(DapError::NoAcknowledge)),
            "target_lost",
            false,
        ),
        (
            arm(ArmError::Dap(DapError::WaitResponse)),
            "target_lost",
            false,
        ),
        (arm(ArmError::Timeout), "target_lost", false),
        (probe_rs::Error::Timeout, "target_lost", false),
        (probe_rs::Error::CoreNotFound(0), "target_lost", false),
        (probe_rs::Error::Other("x".into()), "read_failed", false),
        // Refusal below non-Arm error still found in chain
        (
            probe_rs::Error::ReadRegister {
                register: "DRW".into(),
                source: Box::new(ArmError::Dap(DapError::FaultResponse)),
            },
            "access_fault",
            false,
        ),
    ] {
        assert_eq!(
            class(&failure, CoreCall::Read),
            (code, uncertain),
            "{failure:?}"
        );
    }
    // Probe failure is loss for any command, known only for a read
    let probe = probe_rs::Error::Probe(DebugProbeError::NotAttached);
    assert_eq!(class(&probe, CoreCall::Read), ("probe_failed", false));
    assert_eq!(class(&probe, CoreCall::Mutation), ("probe_failed", true));
    // Lost link under mutation leaves target state unknown
    assert_eq!(
        class(
            &arm(ArmError::Dap(DapError::NoAcknowledge)),
            CoreCall::Mutation
        ),
        ("target_lost", true)
    );
    // Mutation failing for unknown reason leaves state unknown
    assert_eq!(
        class(&probe_rs::Error::Other("x".into()), CoreCall::Mutation),
        ("target_operation_failed", true)
    );
    assert_eq!(
        class(&arm(ArmError::CoreNotHalted), CoreCall::Mutation),
        ("core_not_halted", false)
    );
}

// Failed DRW read or write: DAP error boxed in register error
fn wrapped(inner: DapError, read: bool) -> probe_rs::Error {
    in_register(Box::new(ArmError::Dap(inner)), read)
}

#[test]
fn a_fault_response_wrapped_by_the_access_port_is_an_access_fault() {
    for read in [true, false] {
        let failure = wrapped(DapError::FaultResponse, read);
        assert_eq!(class(&failure, CoreCall::Read), ("access_fault", false));
        assert_eq!(class(&failure, CoreCall::Mutation), ("access_fault", false));
    }
}

// Access-port register error holding a boxed source (DRW read or write)
fn in_register(source: Box<dyn std::error::Error + Send + Sync>, read: bool) -> probe_rs::Error {
    let error = if read {
        AccessPortError::RegisterRead {
            address: 0xd0c,
            name: "DRW",
            source,
        }
    } else {
        AccessPortError::RegisterWrite {
            address: 0xd0c,
            name: "DRW",
            source,
        }
    };
    in_access_port(error)
}

fn in_access_port(error: AccessPortError) -> probe_rs::Error {
    probe_rs::Error::Arm(ArmError::from_access_port(
        error,
        &FullyQualifiedApAddress::v1_with_default_dp(0),
    ))
}

// Link-loss table, one value per entry, with its code
type Source = Box<dyn std::error::Error + Send + Sync>;
type LossEntry = (&'static str, fn() -> Source);
fn loss_entries() -> Vec<LossEntry> {
    vec![
        ("probe_failed", || {
            Box::new(probe_rs::Error::Probe(DebugProbeError::NotAttached))
        }),
        ("target_lost", || Box::new(probe_rs::Error::CoreDisabled(0))),
        ("target_lost", || Box::new(probe_rs::Error::CoreNotFound(0))),
        ("target_lost", || Box::new(probe_rs::Error::Timeout)),
        ("target_lost", || Box::new(ArmError::Timeout)),
        ("probe_failed", || {
            Box::new(ArmError::Probe(DebugProbeError::NotAttached))
        }),
        ("target_lost", || {
            Box::new(ArmError::DebugPort(DebugPortError::Timeout))
        }),
        ("target_lost", || Box::new(ArmError::ReAttachRequired)),
        ("target_lost", || Box::new(ArmError::NoArmTarget)),
        ("target_lost", || Box::new(ArmError::CoreDisabled)),
        ("target_lost", || {
            Box::new(ArmError::NoTargetResponse {
                source: Box::new(ArmError::Dap(DapError::FaultResponse)),
            })
        }),
        ("target_lost", || {
            Box::new(ArmError::Dap(DapError::NoAcknowledge))
        }),
        ("target_lost", || {
            Box::new(ArmError::Dap(DapError::Protocol(WireProtocol::Swd)))
        }),
        ("target_lost", || {
            Box::new(ArmError::Dap(DapError::IncorrectParity))
        }),
        ("target_lost", || {
            Box::new(ArmError::Dap(DapError::WaitResponse))
        }),
        ("probe_failed", || Box::new(DebugProbeError::NotAttached)),
        ("probe_failed", || {
            Box::new(DebugProbeError::Usb(std::io::Error::other("unplugged")))
        }),
        ("target_lost", || Box::new(DebugPortError::Timeout)),
        ("probe_failed", || {
            Box::new(DebugPortError::DebugProbe(DebugProbeError::NotAttached))
        }),
        ("target_lost", || Box::new(DapError::NoAcknowledge)),
        ("target_lost", || {
            Box::new(DapError::Protocol(WireProtocol::Swd))
        }),
        ("target_lost", || Box::new(DapError::IncorrectParity)),
        ("target_lost", || Box::new(DapError::WaitResponse)),
    ]
}

// Loss below access port answers the loss, known for read only
#[test]
fn a_wrapped_link_loss_is_a_loss_known_only_for_a_read() {
    for (code, entry) in loss_entries() {
        for register_read in [true, false] {
            let failure = in_register(entry(), register_read);
            assert_eq!(
                class(&failure, CoreCall::Read),
                (code, false),
                "{failure:?}"
            );
            assert_eq!(
                class(&failure, CoreCall::Mutation),
                (code, true),
                "{failure:?}"
            );
        }
    }
    // Typed forms: a probe error in Flush, a debug-port error in DebugPort
    for (code, failure) in [
        (
            "probe_failed",
            in_access_port(AccessPortError::Flush(DebugProbeError::NotAttached)),
        ),
        (
            "probe_failed",
            in_access_port(AccessPortError::Flush(DebugProbeError::Usb(
                std::io::Error::other("unplugged"),
            ))),
        ),
        (
            "target_lost",
            in_access_port(AccessPortError::DebugPort(DebugPortError::Timeout)),
        ),
        (
            "probe_failed",
            in_access_port(AccessPortError::DebugPort(DebugPortError::DebugProbe(
                DebugProbeError::NotAttached,
            ))),
        ),
    ] {
        assert_eq!(
            class(&failure, CoreCall::Read),
            (code, false),
            "{failure:?}"
        );
        assert_eq!(
            class(&failure, CoreCall::Mutation),
            (code, true),
            "{failure:?}"
        );
    }
}

// Refusal under loss answers the loss (link in doubt)
#[test]
fn a_refusal_under_a_link_loss_answers_the_loss() {
    let under_loss = in_register(
        Box::new(ArmError::NoTargetResponse {
            source: Box::new(ArmError::Dap(DapError::FaultResponse)),
        }),
        true,
    );
    let in_port = probe_rs::Error::Arm(ArmError::DebugPort(DebugPortError::Dap(
        DapError::FaultResponse,
    )));
    for failure in [under_loss, in_port] {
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

// Core wait timeout with link answering is core_not_halted
// Outer timeout only, deeper one or other call stays a loss
#[test]
fn only_an_outer_timeout_of_a_core_wait_answers_core_not_halted() {
    use crate::failure::classify_call;
    let call = |failure: &probe_rs::Error, call| {
        let (code, knowledge) = classify_call(failure, call);
        (code.as_str(), knowledge.is_uncertain())
    };
    let arm_timeout = probe_rs::Error::Arm(ArmError::Timeout);
    assert_eq!(
        call(&arm_timeout, CoreCall::CoreWait),
        ("core_not_halted", false)
    );
    assert_eq!(
        call(&probe_rs::Error::Timeout, CoreCall::CoreWait),
        ("core_not_halted", false)
    );
    assert_eq!(
        call(&arm_timeout, CoreCall::Mutation),
        ("target_lost", true)
    );
    assert_eq!(call(&arm_timeout, CoreCall::Read), ("target_lost", false));
    let deeper = in_register(Box::new(ArmError::Timeout), true);
    assert_eq!(call(&deeper, CoreCall::CoreWait), ("target_lost", true));
    let wrapped_timeout = probe_rs::Error::Arm(ArmError::NoTargetResponse {
        source: Box::new(ArmError::Timeout),
    });
    assert_eq!(
        call(&wrapped_timeout, CoreCall::CoreWait),
        ("target_lost", true)
    );
    // Outside the split a core wait answers as a mutation
    let other = probe_rs::Error::Other("x".into());
    assert_eq!(
        call(&other, CoreCall::CoreWait),
        class(&other, CoreCall::Mutation)
    );
}

#[test]
fn a_wrapped_fault_in_chunk_k_reports_its_start_and_the_bytes_before_it() {
    let failure = || wrapped(DapError::FaultResponse, false);
    let (reply, written, _) = chunked(0x2000_3C00, 3072, false, Some((1, &failure)));
    assert_eq!(
        reply.unwrap(),
        WorkerReply::WriteFault {
            code: WorkerErrorCode::AccessFault,
            message: chain_message(&failure()),
            target_state_uncertain: TargetStateKnowledge::Known,
            address: 0x2000_4000,
            completed_bytes: 1024,
        }
    );
    assert_eq!(
        written.len(),
        2,
        "the chunk after the fault is never written"
    );
}

// Stop point that stops at the given call and records each count
fn stop_at(
    call: usize,
    seen: &std::cell::RefCell<Vec<u64>>,
) -> impl Fn(u64) -> Option<WorkerReply> {
    move |done| {
        seen.borrow_mut().push(done);
        (seen.borrow().len() == call + 1).then_some(WorkerReply::Cancelled {
            target_request_id: 7,
            completed_bytes: done,
        })
    }
}

// Write stopped before chunk k names k chunks and writes no more
#[test]
fn a_write_stopped_at_a_chunk_names_the_bytes_before_it_and_writes_no_more() {
    let data = vec![0xa5; 3 * 1024];
    for (call, done) in [(0, 0), (1, 1024), (2, 2048)] {
        let seen = std::cell::RefCell::new(Vec::new());
        let mut written = Written::new();
        let reply = write_in_chunks(
            0x2000_0000,
            &data,
            true,
            stop_at(call, &seen),
            |at, bytes| {
                written.push((at, bytes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            reply,
            WorkerReply::Cancelled {
                target_request_id: 7,
                completed_bytes: done
            }
        );
        assert_eq!(written.len(), call, "stopped before chunk {call}");
        assert_eq!(*seen.borrow(), [0, 1024, 2048][..=call]);
    }
}

// Read stopped at a stop point reads no more and names no bytes
#[test]
fn a_read_stopped_at_a_chunk_reads_no_more_and_names_no_bytes() {
    for call in 0..3 {
        let seen = std::cell::RefCell::new(Vec::new());
        let mut calls = 0;
        let reply =
            crate::flash::read_in_chunks(0x2000_0000, 3 * 1024, stop_at(call, &seen), |_, _| {
                calls += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            reply,
            WorkerReply::Cancelled {
                target_request_id: 7,
                completed_bytes: 0
            }
        );
        assert_eq!(calls, call, "stopped before chunk {call}");
        assert!(seen.borrow().iter().all(|done| *done == 0));
    }
}

// Byte fake target holds at address
fn held(address: u64) -> u8 {
    u8::try_from(address % 251).unwrap()
}

/// Read via [`read_in_chunks`] from fake target holding [`held`] bytes
///
/// Records every call address and length
/// Fails the call at the index in fail
pub(crate) fn chunked_read(
    address: u64,
    len: usize,
    fail: Option<(usize, &dyn Fn() -> probe_rs::Error)>,
) -> (Result<WorkerReply, probe_rs::Error>, Vec<(u64, usize)>) {
    let mut calls = Vec::new();
    let reply = crate::flash::read_in_chunks(address, len, never_stop, |at, bytes| {
        calls.push((at, bytes.len()));
        if let Some((index, failure)) = fail
            && calls.len() == index + 1
        {
            return Err(failure());
        }
        for (offset, byte) in bytes.iter_mut().enumerate() {
            *byte = held(at + offset as u64);
        }
        Ok(())
    });
    (reply, calls)
}

pub(crate) fn read_fault(failure: &probe_rs::Error, address: u64) -> WorkerReply {
    WorkerReply::ReadFault {
        code: WorkerErrorCode::AccessFault,
        message: chain_message(failure),
        target_state_uncertain: TargetStateKnowledge::Known,
        address,
    }
}

pub(crate) fn write_fault(
    failure: &probe_rs::Error,
    address: u64,
    completed_bytes: u64,
) -> WorkerReply {
    WorkerReply::WriteFault {
        code: WorkerErrorCode::AccessFault,
        message: chain_message(failure),
        target_state_uncertain: TargetStateKnowledge::Known,
        address,
        completed_bytes,
    }
}

// Three chunks from a chunk boundary with chunk index 1 failing
pub(crate) const CHUNK_TWO_START: u64 = 0x2000_0000;
pub(crate) const CHUNK_TWO_LEN: usize = 4096;
pub(crate) const CHUNK_TWO_INDEX: usize = 1;
// Start of the failing chunk and the bytes written before it
pub(crate) const CHUNK_TWO_AT: u64 = 0x2000_0400;
pub(crate) const CHUNK_TWO_DONE: u64 = 1024;

// Read covers range once in order, never across 1 KiB boundary
// Only first call may start and last may end off a word
#[test]
fn chunks_cover_the_read_once_in_order_without_crossing_a_kib_boundary() {
    for (address, len, count) in [
        (0x2000_0003, 2000, 2),
        (0x2000_0000, 1030, 2),
        (0x2000_0400, 2048, 2),
        (0x2000_0000, 1, 1),
        (0x2000_0000, 16384, 16),
        (0x2000_0002, 16384, 17),
    ] {
        let (reply, calls) = chunked_read(address, len, None);
        let data = (address..address + len as u64).map(held).collect();
        assert_eq!(reply.unwrap(), WorkerReply::Memory { address, data });
        assert_eq!(calls.len(), count, "{address:#x}+{len}");
        let mut next = address;
        for (index, (at, size)) in calls.iter().enumerate() {
            assert_eq!(*at, next, "{address:#x}+{len}");
            let end = at + *size as u64;
            assert_eq!(
                at / WRITE_CHUNK_BYTES,
                (end - 1) / WRITE_CHUNK_BYTES,
                "{at:#x}"
            );
            if index > 0 {
                assert_eq!(at % 4, 0, "{at:#x} starts off a word");
            }
            if index + 1 < calls.len() {
                assert_eq!(end % 4, 0, "{at:#x} ends off a word");
            }
            next = end;
        }
        assert_eq!(next, address + len as u64);
    }
}

// Access fault in chunk k answers read_fault with its start, no data
// Nothing after it is read
#[test]
fn an_access_fault_in_read_chunk_k_reports_its_start() {
    let faults: [fn() -> probe_rs::Error; 4] = [
        || probe_rs::Error::Arm(ArmError::Dap(DapError::FaultResponse)),
        || probe_rs::Error::Arm(ArmError::OutOfBounds),
        || wrapped(DapError::FaultResponse, true),
        || probe_rs::Error::from(ArmError::alignment_error(0x2000_0800, 4)),
    ];
    for failure in faults {
        let (reply, calls) = chunked_read(0x2000_0000, 4096, Some((2, &failure)));
        assert_eq!(reply.unwrap(), read_fault(&failure(), 0x2000_0800));
        assert_eq!(calls.len(), 3, "chunk 3 is never read");
        let (reply, calls) = chunked_read(0x2000_0010, 64, Some((0, &failure)));
        assert_eq!(reply.unwrap(), read_fault(&failure(), 0x2000_0010));
        assert_eq!(calls.len(), 1);
        // Cap from address off chunk boundary (last chunk at last boundary)
        let (reply, calls) = chunked_read(0x2000_0002, 16384, Some((16, &failure)));
        assert_eq!(reply.unwrap(), read_fault(&failure(), 0x2000_4000));
        assert_eq!(calls.len(), 17);
    }
}

// ST-LINK fault status in chunk 2 answers its fault reply, at any level
// Nothing after it is read or written
#[test]
fn an_stlink_fault_status_in_chunk_two_answers_its_fault_reply_at_any_depth() {
    let wdata: fn() -> DebugProbeError = || stlink(STLINK_SWD_AP_WDATA_ERROR);
    for probe in stlink_fault_probes().into_iter().chain([wdata]) {
        for depth in 0..probe_levels(probe).len() {
            let failure = || probe_levels(probe).swap_remove(depth);
            let fail = Some((CHUNK_TWO_INDEX, &failure as &dyn Fn() -> probe_rs::Error));
            let (reply, calls) = chunked_read(CHUNK_TWO_START, CHUNK_TWO_LEN, fail);
            assert_eq!(reply.unwrap(), read_fault(&failure(), CHUNK_TWO_AT));
            assert_eq!(calls.len(), 2, "chunk 3 is never read");
            let (reply, written, _) = chunked(CHUNK_TWO_START, CHUNK_TWO_LEN, false, fail);
            assert_eq!(
                reply.unwrap(),
                write_fault(&failure(), CHUNK_TWO_AT, CHUNK_TWO_DONE)
            );
            assert_eq!(written.len(), 2, "chunk 3 is never written");
        }
    }
}

// ST-LINK wait or other status in a chunk keeps its answer
#[test]
fn an_stlink_wait_or_other_status_in_a_chunk_is_returned_as_today() {
    // Status and its answer
    type Answered = (fn() -> DebugProbeError, &'static str);
    let statuses: [Answered; 3] = [
        (|| stlink(STLINK_SWD_AP_WAIT), "target_lost"),
        (|| stlink(STLINK_SWD_DP_WAIT), "target_lost"),
        (|| stlink(STLINK_OTHER_STATUS), "probe_failed"),
    ];
    for (probe, word) in statuses {
        for depth in 0..probe_levels(probe).len() {
            let failure = || probe_levels(probe).swap_remove(depth);
            let (reply, calls) = chunked_read(0x2000_0000, 4096, Some((1, &failure)));
            let returned = reply.unwrap_err();
            assert_eq!(returned.to_string(), failure().to_string());
            assert_eq!(
                class(&returned, CoreCall::Read),
                (word, false),
                "{returned:?}"
            );
            assert_eq!(calls.len(), 2);
            let (reply, written, _) = chunked(0x2000_0000, 4096, false, Some((1, &failure)));
            let returned = reply.unwrap_err();
            assert_eq!(returned.to_string(), failure().to_string());
            assert_eq!(
                class(&returned, CoreCall::Mutation),
                (word, true),
                "{returned:?}"
            );
            assert_eq!(written.len(), 2);
        }
    }
}

// Other read failure returned unchanged
// Range past end of address space refused before any read
#[test]
fn other_read_failures_are_returned_as_today() {
    let others: [fn() -> probe_rs::Error; 5] = [
        || probe_rs::Error::Arm(ArmError::Dap(DapError::NoAcknowledge)),
        || probe_rs::Error::Timeout,
        || probe_rs::Error::Arm(ArmError::CoreNotHalted),
        || probe_rs::Error::Other("x".into()),
        || wrapped(DapError::NoAcknowledge, true),
    ];
    for failure in others {
        let (reply, calls) = chunked_read(0x2000_0000, 4096, Some((1, &failure)));
        let returned = reply.unwrap_err();
        assert_eq!(returned.to_string(), failure().to_string());
        assert_eq!(
            class(&returned, CoreCall::Read),
            class(&failure(), CoreCall::Read)
        );
        assert_ne!(class(&returned, CoreCall::Read).0, "access_fault");
        assert_eq!(calls.len(), 2);
    }
    let (reply, calls) = chunked_read(u64::MAX - 3, 8, None);
    let refused = reply.unwrap_err();
    let past_the_end = probe_rs::Error::Arm(ArmError::OutOfBounds);
    assert_eq!(refused.to_string(), past_the_end.to_string());
    assert!(calls.is_empty(), "a read past the end reads nothing");
}

#[test]
fn the_message_names_every_level_of_the_chain_within_the_cap() {
    let message = chain_message(&wrapped(DapError::FaultResponse, true));
    assert!(
        message.starts_with("An ARM specific error occurred.: "),
        "{message}"
    );
    assert!(
        message.contains("Failed to read register DRW at address 0xd0c"),
        "{message}"
    );
    assert!(
        message.ends_with("Target device responded with a FAULT response to the request."),
        "{message}"
    );
    // One-level error reads as its own text
    let plain = probe_rs::Error::Timeout;
    assert_eq!(chain_message(&plain), plain.to_string());
    let long = probe_rs::Error::Other("x".repeat(2 * MESSAGE_MAX_CHARS));
    let cut = chain_message(&long);
    assert_eq!(cut.chars().count(), MESSAGE_MAX_CHARS);
    assert!(cut.ends_with(MESSAGE_CUT_MARK));
}

// Chip probe-rs reports locked: target_locked, lock text then chain
#[test]
fn a_chip_probe_rs_reports_locked_fails_attach_target_locked() {
    let locked = [
        probe_rs::Error::Arm(ArmError::MissingPermissions("erase all".into())),
        probe_rs::Error::MissingPermissions("erase all".into()),
    ];
    for failure in locked {
        let WorkerReply::Error {
            code,
            message,
            target_state_uncertain,
            ..
        } = attach_failure(&failure)
        else {
            panic!("{failure:?}");
        };
        assert_eq!(code, WorkerErrorCode::TargetLocked, "{failure:?}");
        assert_eq!(target_state_uncertain, TargetStateKnowledge::Known);
        assert!(message.starts_with("the chip is locked"), "{message}");
        assert!(message.starts_with(LOCKED_MESSAGE), "{message}");
        assert!(message.ends_with(&chain_message(&failure)), "{message}");
        assert!(message.contains("erase all"), "{message}");
    }
}

// Other attach failure keeps target_attach_failed and its chain
#[test]
fn an_attach_failure_that_is_not_a_lock_keeps_target_attach_failed_and_its_chain() {
    let others = [
        probe_rs::Error::Arm(ArmError::Timeout),
        probe_rs::Error::ChipNotFound(RegistryError::ChipNotFound("nrf52".into())),
    ];
    for failure in others {
        assert_eq!(
            attach_failure(&failure),
            WorkerReply::Error {
                code: WorkerErrorCode::TargetAttachFailed,
                message: chain_message(&failure),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            },
            "{failure:?}"
        );
    }
}

// Unnamed attach, no chip or several: target_not_detected
// Else attach_failure, named ChipNotFound stays target_attach_failed
#[test]
fn a_failed_auto_selection_is_target_not_detected_and_other_attach_failures_keep_their_code() {
    for failure in [
        probe_rs::Error::ChipNotFound(RegistryError::ChipAutodetectFailed),
        probe_rs::Error::ChipNotFound(RegistryError::ChipNotUnique(
            "STM32F0".into(),
            "STM32F072RB, STM32F072CB".into(),
        )),
    ] {
        assert_eq!(
            failed_attach(None, None, &failure),
            WorkerReply::Error {
                code: WorkerErrorCode::TargetNotDetected,
                message: chain_message(&failure),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            },
            "{failure:?}"
        );
    }
    for failure in [
        probe_rs::Error::Arm(ArmError::Timeout),
        probe_rs::Error::Probe(DebugProbeError::Timeout),
    ] {
        assert_eq!(
            failed_attach(None, None, &failure),
            attach_failure(&failure),
            "{failure:?}"
        );
    }
    let named = probe_rs::Error::ChipNotFound(RegistryError::ChipNotFound("nrf52".into()));
    assert_eq!(
        failed_attach(Some("nrf52"), None, &named),
        WorkerReply::Error {
            code: WorkerErrorCode::TargetAttachFailed,
            message: chain_message(&named),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        }
    );
}

// Long locked chain is cut within the cap, lock text kept whole
#[test]
fn a_long_locked_chain_is_cut_within_the_cap_after_the_lock_text() {
    let failure = probe_rs::Error::MissingPermissions("x".repeat(2 * MESSAGE_MAX_CHARS));
    let WorkerReply::Error { code, message, .. } = attach_failure(&failure) else {
        panic!("{failure:?}");
    };
    assert_eq!(code, WorkerErrorCode::TargetLocked);
    assert_eq!(message.chars().count(), MESSAGE_MAX_CHARS);
    assert!(message.starts_with(LOCKED_MESSAGE), "{message}");
    assert!(message.ends_with(MESSAGE_CUT_MARK), "{message}");
}

// Test error with its text and the error below it
#[derive(Debug)]
pub(crate) struct Level {
    pub(crate) text: &'static str,
    pub(crate) below: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl std::fmt::Display for Level {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.text)
    }
}

impl std::error::Error for Level {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.below
            .as_deref()
            .map(|below| below as &(dyn std::error::Error + 'static))
    }
}

impl ProbeError for Level {}

#[test]
fn an_error_reply_names_every_cause_below_the_failure() {
    // Image staging failure (worker step, file operation, OS error)
    let os = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access is denied");
    let os_text = os.to_string();
    let failure = Level {
        text: "image staging failed",
        below: Some(Box::new(Level {
            text: "could not write the staged image",
            below: Some(Box::new(os)),
        })),
    };
    assert_eq!(
        error(
            WorkerErrorCode::ImageStagingFailed,
            &failure,
            TargetStateKnowledge::Known
        ),
        WorkerReply::Error {
            code: WorkerErrorCode::ImageStagingFailed,
            message: format!("image staging failed: could not write the staged image: {os_text}"),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        }
    );
    // Worker text goes out as given
    assert_eq!(
        error_text(
            WorkerErrorCode::NotAttached,
            "no target is attached",
            TargetStateKnowledge::Uncertain
        ),
        WorkerReply::Error {
            code: WorkerErrorCode::NotAttached,
            message: "no target is attached".into(),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
            flash_unchanged: false,
            verify_effect: None,
        }
    );
}

// Program reply restarted only after successful run reset
// Failed reset logs one line, skipped RTT clear logs and restarts
// A failed reset halt also adds the reset halt warning, last
#[test]
fn a_finished_programs_reset_keeps_its_reply_and_logs_a_failure() {
    use opi_protocol::ResetAfterProgram::{Halt, Run};
    let with = |outcome, restarted, warnings: Vec<String>| WorkerReply::FlashResult {
        bytes_written: 16,
        outcome,
        restarted,
        rtt_control_block: None,
        lowest_address: None,
        warnings,
        reset_halted: false,
        verify_effect: None,
    };
    let result = |outcome, restarted| with(outcome, restarted, Vec::new());
    let at_reset = |outcome| {
        let mut reply = result(outcome, false);
        if let WorkerReply::FlashResult { reset_halted, .. } = &mut reply {
            *reset_halted = true;
        }
        reply
    };
    // Specified wording, spelled out so a changed prefix fails here
    let halt_line = format!(
        "the flash is written, but the reset halt after it failed, so the core may be running \
         (monitor reset halt stops it): {}",
        chain_message(&probe_rs::Error::Timeout)
    );
    let line = format!(
        "opi-probe-rs-worker: reset after a finished flash program failed: {}",
        chain_message(&probe_rs::Error::Timeout)
    );
    let skip = format!(
        "opi-probe-rs-worker: clearing the RTT block of the last attach after a flash program failed, skipped: {}",
        chain_message(&probe_rs::Error::Timeout)
    );
    for outcome in [FlashOutcome::Verified, FlashOutcome::Programmed] {
        assert_eq!(
            crate::adapter::after_program_reset(Run, result(outcome, false), Ok(None)),
            (result(outcome, true), None)
        );
        assert_eq!(
            crate::adapter::after_program_reset(
                Run,
                result(outcome, false),
                Err(probe_rs::Error::Timeout)
            ),
            (result(outcome, false), Some(line.clone()))
        );
        assert_eq!(
            crate::adapter::after_program_reset(Halt, result(outcome, false), Ok(None)),
            (at_reset(outcome), None)
        );
        assert_eq!(
            crate::adapter::after_program_reset(
                Halt,
                result(outcome, false),
                Err(probe_rs::Error::Timeout)
            ),
            (
                with(outcome, false, vec![halt_line.clone()]),
                Some(line.clone())
            )
        );
        // Lines the reply already holds stay, the reset halt line goes last
        assert_eq!(
            crate::adapter::after_program_reset(
                Halt,
                with(outcome, false, vec!["earlier".into()]),
                Err(probe_rs::Error::Timeout)
            ),
            (
                with(outcome, false, vec!["earlier".into(), halt_line.clone()]),
                Some(line.clone())
            )
        );
        assert_eq!(
            crate::adapter::after_program_reset(
                Run,
                result(outcome, false),
                Ok(Some(probe_rs::Error::Timeout))
            ),
            (result(outcome, true), Some(skip.clone()))
        );
        // Reset halt worked, only the RTT clear was skipped: no reset halt line
        assert_eq!(
            crate::adapter::after_program_reset(
                Halt,
                result(outcome, false),
                Ok(Some(probe_rs::Error::Timeout))
            ),
            (at_reset(outcome), Some(skip.clone()))
        );
    }
}

// Chunk lines go in front of what the flash reply holds, so the reset halt line stays last
// A reply that is not a flash result is left as it is
#[test]
fn chunk_warnings_go_before_the_reset_halt_line() {
    let reply = |warnings: Vec<String>| WorkerReply::FlashResult {
        bytes_written: 16,
        outcome: FlashOutcome::Verified,
        restarted: false,
        rtt_control_block: None,
        lowest_address: None,
        warnings,
        reset_halted: false,
        verify_effect: None,
    };
    let mut got = reply(vec!["reset".into()]);
    crate::attached::attach_chunk_warnings(&mut got, vec!["chunk 1".into(), "chunk 2".into()]);
    assert_eq!(
        got,
        reply(vec!["chunk 1".into(), "chunk 2".into(), "reset".into()])
    );
    let mut empty = reply(Vec::new());
    crate::attached::attach_chunk_warnings(&mut empty, vec!["chunk".into()]);
    assert_eq!(empty, reply(vec!["chunk".into()]));
    let refused = WorkerReply::Error {
        code: WorkerErrorCode::NotAttached,
        message: "no target is attached".into(),
        target_state_uncertain: TargetStateKnowledge::Uncertain,
        flash_unchanged: false,
        verify_effect: None,
    };
    let mut kept = refused.clone();
    crate::attached::attach_chunk_warnings(&mut kept, vec!["chunk".into()]);
    assert_eq!(kept, refused);
}

// Finished erase wrote nothing, erased, not restarted
#[test]
fn a_finished_erase_answers_erased_and_not_restarted() {
    assert_eq!(
        crate::flash::erase_reply(),
        WorkerReply::FlashResult {
            bytes_written: 0,
            outcome: FlashOutcome::Erased,
            restarted: false,
            rtt_control_block: None,
            lowest_address: None,
            warnings: Vec::new(),
            reset_halted: false,
            verify_effect: None,
        }
    );
}

// Gone comparator clear succeeds: even breakpoint or watchpoint
// Odd breakpoint cleared on Xtensa only, other errors kept with class
#[test]
fn a_gone_comparator_clears_and_every_other_clear_error_is_kept() {
    use crate::failure::gone_comparator_cleared;
    use probe_rs::{Architecture, BreakpointError, WatchpointError};

    assert!(gone_comparator_cleared(Ok(()), Architecture::Arm).is_ok());
    assert!(
        gone_comparator_cleared(
            Err(probe_rs::Error::BreakpointOperation(
                BreakpointError::NotFound(0x0800_0100)
            )),
            Architecture::Arm
        )
        .is_ok()
    );
    assert!(
        gone_comparator_cleared(
            Err(probe_rs::Error::WatchpointOperation(
                WatchpointError::NotFound(0x2000_3C00)
            )),
            Architecture::Arm
        )
        .is_ok()
    );

    let kept = [
        (
            probe_rs::Error::BreakpointOperation(BreakpointError::NotFound(0x0800_0101)),
            ("target_operation_failed", true),
        ),
        (
            probe_rs::Error::Probe(DebugProbeError::NotAttached),
            ("probe_failed", true),
        ),
        (
            probe_rs::Error::Arm(ArmError::CoreNotHalted),
            ("core_not_halted", false),
        ),
        (
            probe_rs::Error::Arm(ArmError::OutOfBounds),
            ("access_fault", false),
        ),
        (
            probe_rs::Error::WatchpointOperation(WatchpointError::NoFreeUnit),
            ("watchpoint_units_exhausted", false),
        ),
    ];
    for (failure, expected) in kept {
        let shown = format!("{failure:?}");
        let failure = gone_comparator_cleared(Err(failure), Architecture::Arm).expect_err(&shown);
        assert_eq!(format!("{failure:?}"), shown);
        assert_eq!(class(&failure, CoreCall::Mutation), expected, "{shown}");
    }
    let odd = || probe_rs::Error::BreakpointOperation(BreakpointError::NotFound(0x0800_0101));
    let kept = gone_comparator_cleared(Err(odd()), Architecture::Riscv).expect_err("riscv");
    assert_eq!(format!("{kept:?}"), format!("{:?}", odd()));
    assert!(gone_comparator_cleared(Err(odd()), Architecture::Xtensa).is_ok());
}

/// Memory call made by worker (address and words)
#[derive(Debug, Clone, PartialEq, Eq)]
enum Access {
    Read(u64, usize),
    Read8(u64, usize),
    Read16(u64, usize),
    Read32(u64, usize),
    Read64(u64, usize),
    Write(u64, Vec<u8>),
    Write8(u64, Vec<u8>),
    Write16(u64, Vec<u16>),
    Write32(u64, Vec<u32>),
    Write64(u64, Vec<u64>),
}

/// Target holding [`held`] bytes that records every memory call
///
/// Overrides probe-rs read and write (width-less call seen as itself)
struct Recorder {
    eight_bit: bool,
    asked: std::cell::Cell<usize>,
    calls: Vec<Access>,
}

impl Recorder {
    fn new(eight_bit: bool) -> Self {
        Self {
            eight_bit,
            asked: std::cell::Cell::new(0),
            calls: Vec::new(),
        }
    }
}

// Fill data with held words at address (little-endian)
fn held_words<const N: usize, T>(address: u64, data: &mut [T], from: fn([u8; N]) -> T) {
    for (index, word) in data.iter_mut().enumerate() {
        let at = address + (index * N) as u64;
        *word = from(std::array::from_fn(|byte| held(at + byte as u64)));
    }
}

impl MemoryInterface for Recorder {
    fn supports_native_64bit_access(&mut self) -> bool {
        false
    }
    fn read_64(&mut self, address: u64, data: &mut [u64]) -> Result<(), probe_rs::Error> {
        self.calls.push(Access::Read64(address, data.len()));
        held_words(address, data, u64::from_le_bytes);
        Ok(())
    }
    fn read_32(&mut self, address: u64, data: &mut [u32]) -> Result<(), probe_rs::Error> {
        self.calls.push(Access::Read32(address, data.len()));
        held_words(address, data, u32::from_le_bytes);
        Ok(())
    }
    fn read_16(&mut self, address: u64, data: &mut [u16]) -> Result<(), probe_rs::Error> {
        self.calls.push(Access::Read16(address, data.len()));
        held_words(address, data, u16::from_le_bytes);
        Ok(())
    }
    fn read_8(&mut self, address: u64, data: &mut [u8]) -> Result<(), probe_rs::Error> {
        self.calls.push(Access::Read8(address, data.len()));
        held_words(address, data, u8::from_le_bytes);
        Ok(())
    }
    fn read(&mut self, address: u64, data: &mut [u8]) -> Result<(), probe_rs::Error> {
        self.calls.push(Access::Read(address, data.len()));
        held_words(address, data, u8::from_le_bytes);
        Ok(())
    }
    fn write_64(&mut self, address: u64, data: &[u64]) -> Result<(), probe_rs::Error> {
        self.calls.push(Access::Write64(address, data.to_vec()));
        Ok(())
    }
    fn write_32(&mut self, address: u64, data: &[u32]) -> Result<(), probe_rs::Error> {
        self.calls.push(Access::Write32(address, data.to_vec()));
        Ok(())
    }
    fn write_16(&mut self, address: u64, data: &[u16]) -> Result<(), probe_rs::Error> {
        self.calls.push(Access::Write16(address, data.to_vec()));
        Ok(())
    }
    fn write_8(&mut self, address: u64, data: &[u8]) -> Result<(), probe_rs::Error> {
        self.calls.push(Access::Write8(address, data.to_vec()));
        Ok(())
    }
    fn write(&mut self, address: u64, data: &[u8]) -> Result<(), probe_rs::Error> {
        self.calls.push(Access::Write(address, data.to_vec()));
        Ok(())
    }
    fn supports_8bit_transfers(&self) -> Result<bool, probe_rs::Error> {
        self.asked.set(self.asked.get() + 1);
        Ok(self.eight_bit)
    }
    fn flush(&mut self) -> Result<(), probe_rs::Error> {
        Ok(())
    }
}

const RAM: u64 = 0x2000_0000;

// Read makes only its width calls, plain read without one (no 8-bit)
// Bytes in address order (16-bit 0x1234 reads as [0x34, 0x12])
#[test]
fn a_read_makes_only_the_calls_of_its_access_width() {
    let data: Vec<u8> = (RAM..RAM + 8).map(held).collect();
    for (width, call) in [
        (None, Access::Read(RAM, 8)),
        (Some(AccessWidth::Bits8), Access::Read8(RAM, 8)),
        (Some(AccessWidth::Bits16), Access::Read16(RAM, 4)),
        (Some(AccessWidth::Bits32), Access::Read32(RAM, 2)),
    ] {
        let mut memory = Recorder::new(true);
        let reply = read_memory(&mut memory, RAM, 8, width, never_stop).unwrap();
        assert_eq!(
            reply,
            WorkerReply::Memory {
                address: RAM,
                data: data.clone()
            },
            "{width:?}"
        );
        assert_eq!(memory.calls, [call], "{width:?}");
        if matches!(width, None | Some(AccessWidth::Bits32)) {
            assert_eq!(memory.asked.get(), 0, "{width:?}");
        }
    }
}

// Write at width makes only that width calls (words little-endian)
// Write without width makes only probe-rs write
#[test]
fn a_write_makes_only_the_calls_of_its_access_width() {
    let data = [0x34, 0x12, 0x78, 0x56];
    for (width, call) in [
        (None, Access::Write(RAM, data.to_vec())),
        (Some(AccessWidth::Bits8), Access::Write8(RAM, data.to_vec())),
        (
            Some(AccessWidth::Bits16),
            Access::Write16(RAM, vec![0x1234, 0x5678]),
        ),
        (
            Some(AccessWidth::Bits32),
            Access::Write32(RAM, vec![0x5678_1234]),
        ),
    ] {
        let mut memory = Recorder::new(true);
        assert_eq!(
            write_memory(&mut memory, RAM, &data, width, never_stop).unwrap(),
            ACK,
            "{width:?}"
        );
        assert_eq!(memory.calls, [call], "{width:?}");
    }
}

// Port without 8-bit transfers refuses 8 and 16, no memory call
// unsupported_access_width names width, state known, 32 and none work
#[test]
fn a_width_the_access_port_cannot_do_is_refused_before_any_access() {
    for width in [AccessWidth::Bits8, AccessWidth::Bits16] {
        let check = |reply: WorkerReply, memory: &Recorder, what: &str| {
            let WorkerReply::Error {
                code,
                message,
                target_state_uncertain,
                ..
            } = reply
            else {
                panic!("{what} {width:?}: not refused: {reply:?}");
            };
            assert_eq!(code, WorkerErrorCode::UnsupportedAccessWidth, "{what}");
            assert!(
                message.contains(&format!("{}-bit", width.bits())),
                "{what}: {message}"
            );
            assert_eq!(target_state_uncertain, TargetStateKnowledge::Known);
            assert!(
                memory.calls.is_empty(),
                "{what} {width:?}: {:?}",
                memory.calls
            );
        };
        let mut memory = Recorder::new(false);
        let reply = read_memory(&mut memory, RAM, 4, Some(width), never_stop).unwrap();
        check(reply, &memory, "read");
        let mut memory = Recorder::new(false);
        let reply = write_memory(&mut memory, RAM, &[1, 2, 3, 4], Some(width), never_stop).unwrap();
        check(reply, &memory, "write");
    }
    let mut memory = Recorder::new(false);
    let reply = read_memory(&mut memory, RAM, 4, Some(AccessWidth::Bits32), never_stop).unwrap();
    assert!(matches!(reply, WorkerReply::Memory { .. }), "{reply:?}");
    assert_eq!(memory.calls, [Access::Read32(RAM, 1)]);
    assert_eq!(memory.asked.get(), 0);
    let mut memory = Recorder::new(false);
    let reply = write_memory(
        &mut memory,
        RAM,
        &[1, 2, 3, 4],
        Some(AccessWidth::Bits32),
        never_stop,
    )
    .unwrap();
    assert_eq!(reply, ACK);
    assert_eq!(memory.calls, [Access::Write32(RAM, vec![0x0403_0201])]);
    let mut memory = Recorder::new(false);
    let reply = read_memory(&mut memory, RAM, 4, None, never_stop).unwrap();
    assert!(matches!(reply, WorkerReply::Memory { .. }), "{reply:?}");
    assert_eq!(memory.calls, [Access::Read(RAM, 4)]);
}

// 2 KiB width-16 read from 512 bytes below 1 KiB boundary
// Chunks contiguous, never cross boundary, every one 16-bit read
#[test]
fn a_read_across_chunks_keeps_its_access_width_in_every_chunk() {
    let start = RAM + WRITE_CHUNK_BYTES - 512;
    let mut memory = Recorder::new(true);
    let reply = read_memory(
        &mut memory,
        start,
        2048,
        Some(AccessWidth::Bits16),
        never_stop,
    )
    .unwrap();
    assert_eq!(
        reply,
        WorkerReply::Memory {
            address: start,
            data: (start..start + 2048).map(held).collect()
        }
    );
    assert_eq!(
        memory.calls,
        [
            Access::Read16(start, 256),
            Access::Read16(RAM + WRITE_CHUNK_BYTES, 512),
            Access::Read16(RAM + 2 * WRITE_CHUNK_BYTES, 256),
        ]
    );
}

// ELF RTT block only on finished program, verified or programmed
// Not on mismatch, failed program or erase, reset after keeps it
#[test]
fn only_a_finished_program_carries_the_elf_rtt_block() {
    use opi_protocol::ResetAfterProgram::{Halt, Run};
    const BLOCK: u64 = 0x2000_0400;
    let block_of = |reply: &WorkerReply| match reply {
        WorkerReply::FlashResult {
            rtt_control_block, ..
        } => *rtt_control_block,
        other => panic!("not a flash result: {other:?}"),
    };
    for verify in [true, false] {
        let finished = program_reply(Ok(()), &flash_touched(), verify, 16, Some(BLOCK));
        assert_eq!(block_of(&finished), Some(BLOCK), "{verify}");
        assert_eq!(program_reply(Ok(()), &flash_touched(), verify, 16, None), {
            let mut none = finished.clone();
            if let WorkerReply::FlashResult {
                rtt_control_block, ..
            } = &mut none
            {
                *rtt_control_block = None;
            }
            none
        });
        for after in [Run, Halt] {
            let (reset, _) = crate::adapter::after_program_reset(after, finished.clone(), Ok(None));
            assert_eq!(block_of(&reset), Some(BLOCK), "{after:?}");
        }
    }
    let mismatch = program_reply(
        Err(probe_rs::flashing::FlashError::Verify),
        &flash_touched(),
        true,
        16,
        Some(BLOCK),
    );
    assert_eq!(block_of(&mismatch), None);
    assert!(matches!(
        program_reply(
            Err(probe_rs::flashing::FlashError::Core(
                probe_rs::Error::Timeout
            )),
            &flash_touched(),
            true,
            16,
            Some(BLOCK)
        ),
        WorkerReply::Error { .. }
    ));
    assert_eq!(block_of(&crate::flash::erase_reply()), None);
}

// Run clears block then resets, else plain reset, halt resets halted
// Last block: run clears it after image (once if same), halt alone
#[test]
fn the_reset_after_a_program_is_chosen_by_its_mode_and_block() {
    use crate::adapter::{ProgramReset, program_reset};
    use opi_protocol::ResetAfterProgram::{Halt, Run};
    const BLOCK: u64 = 0x2000_0400;
    const LAST: u64 = 0x2000_1000;
    for (after, block, last, reset) in [
        (Run, Some(BLOCK), None, ProgramReset::Block(BLOCK)),
        (Run, None, None, ProgramReset::Plain),
        (Halt, Some(BLOCK), None, ProgramReset::Halt),
        (Halt, None, None, ProgramReset::Halt),
        (
            Run,
            None,
            Some(LAST),
            ProgramReset::Clear {
                image: None,
                last: LAST,
            },
        ),
        (
            Run,
            Some(BLOCK),
            Some(LAST),
            ProgramReset::Clear {
                image: Some(BLOCK),
                last: LAST,
            },
        ),
        (Run, Some(BLOCK), Some(BLOCK), ProgramReset::Block(BLOCK)),
        (Halt, None, Some(LAST), ProgramReset::HaltClear(LAST)),
        (Halt, Some(BLOCK), Some(LAST), ProgramReset::HaltClear(LAST)),
        (
            Halt,
            Some(BLOCK),
            Some(BLOCK),
            ProgramReset::HaltClear(BLOCK),
        ),
    ] {
        assert_eq!(
            program_reset(after, block, last),
            reset,
            "{after:?} {block:?} {last:?}"
        );
    }
}

// Each call kind: unknown failure and loss known only for a read
#[test]
fn every_core_call_kind_answers_an_unknown_failure_and_a_loss_as_today() {
    use TargetStateKnowledge::{Known, Uncertain};
    let unknown = probe_rs::Error::Other("x".into());
    let loss = probe_rs::Error::Arm(ArmError::Timeout);
    let calls = [
        CoreCall::Read,
        CoreCall::Mutation,
        CoreCall::CoreWait,
        CoreCall::ResetHalt,
        CoreCall::Settle,
    ];
    for call in calls {
        // Exhaustive, so a sixth kind must be added here
        let (on_unknown, loss_knowledge) = match call {
            CoreCall::Read => ((WorkerErrorCode::ReadFailed, Known), Known),
            CoreCall::Mutation | CoreCall::CoreWait | CoreCall::ResetHalt | CoreCall::Settle => (
                (WorkerErrorCode::TargetOperationFailed, Uncertain),
                Uncertain,
            ),
        };
        assert_eq!(classify(&unknown, call), on_unknown, "{call:?}");
        assert_eq!(
            classify(&loss, call),
            (WorkerErrorCode::TargetLost, loss_knowledge),
            "{call:?}"
        );
    }
}

// A link loss after an asked clock names the clock and the
// next steps ahead of today's chain; the code stays target_lost
#[test]
fn a_link_loss_after_an_asked_clock_names_the_clock_and_the_next_steps() {
    const ASKED_KHZ: u32 = 100_000;
    let failure = probe_rs::Error::Arm(ArmError::Dap(DapError::NoAcknowledge));
    let today = attach_failure(&failure);
    let WorkerReply::Error {
        code: today_code,
        target_state_uncertain: today_knowledge,
        ..
    } = today.clone()
    else {
        panic!("expected Error, got {today:?}");
    };
    assert_eq!(today_code, WorkerErrorCode::TargetLost);
    for target in [Some("STM32H743VITx"), None] {
        let reply = failed_attach(target, Some(ASKED_KHZ), &failure);
        let WorkerReply::Error {
            code,
            message,
            target_state_uncertain,
            ..
        } = reply
        else {
            panic!("expected Error, got {reply:?}");
        };
        assert_eq!(code, WorkerErrorCode::TargetLost, "{message}");
        assert_eq!(target_state_uncertain, today_knowledge, "{message}");
        let clock = message
            .find("100000 kHz")
            .unwrap_or_else(|| panic!("no clock: {message}"));
        let chain = chain_message(&failure);
        let cause = message
            .rfind(chain.as_str())
            .unwrap_or_else(|| panic!("no chain: {message}"));
        for step in ["power", "wiring", "lower"] {
            let at = message
                .find(step)
                .unwrap_or_else(|| panic!("no {step}: {message}"));
            assert!(
                clock < cause && at < cause,
                "{step} after the chain: {message}"
            );
        }
        assert!(!message.contains("refused"), "{message}");
        assert!(message.chars().count() <= MESSAGE_MAX_CHARS, "{message}");
        // Without an asked clock: today's reply, byte for byte
        assert_eq!(failed_attach(target, None, &failure), today);
    }
}

// With a clock asked, every answer that is not a link loss
// keeps today's reply (USB failure probe_failed, attach failed, locked,
// auto selection target_not_detected), and a refused clock keeps its text
#[test]
fn an_asked_clock_leaves_every_other_attach_answer_as_today() {
    const ASKED_KHZ: u32 = 100_000;
    let usb = probe_rs::Error::Probe(DebugProbeError::Usb(std::io::Error::other("unplugged")));
    let reply = failed_attach(Some("STM32H743VITx"), Some(ASKED_KHZ), &usb);
    assert_eq!(reply, attach_failure(&usb));
    let WorkerReply::Error { code, message, .. } = &reply else {
        panic!("expected Error, got {reply:?}");
    };
    assert_eq!(*code, WorkerErrorCode::ProbeFailed, "{message}");
    assert!(
        !message.contains("kHz") && !message.contains("wiring"),
        "{message}"
    );

    let named = probe_rs::Error::ChipNotFound(RegistryError::ChipNotFound("nrf52".into()));
    assert_eq!(
        failed_attach(Some("nrf52"), Some(ASKED_KHZ), &named),
        failed_attach(Some("nrf52"), None, &named)
    );
    let auto = probe_rs::Error::ChipNotFound(RegistryError::ChipAutodetectFailed);
    assert_eq!(
        failed_attach(None, Some(ASKED_KHZ), &auto),
        WorkerReply::Error {
            code: WorkerErrorCode::TargetNotDetected,
            message: chain_message(&auto),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        }
    );
    let timeout = probe_rs::Error::Probe(DebugProbeError::Timeout);
    let today = attach_failure(&timeout);
    if !matches!(
        today,
        WorkerReply::Error {
            code: WorkerErrorCode::TargetLost,
            ..
        }
    ) {
        assert_eq!(
            failed_attach(Some("STM32H743VITx"), Some(ASKED_KHZ), &timeout),
            today
        );
    }

    let refused = DebugProbeError::UnsupportedSpeed(ASKED_KHZ);
    let reply = crate::failure::speed_refused(ASKED_KHZ, &refused);
    let WorkerReply::Error { code, message, .. } = &reply else {
        panic!("expected Error, got {reply:?}");
    };
    assert_eq!(*code, WorkerErrorCode::UnsupportedSpeed);
    assert!(
        message.starts_with("speed 100000 kHz refused: "),
        "{message}"
    );
    assert!(!message.contains("wiring"), "{message}");
}

// Refused before any comparator write: certain, other breakpoints stay
#[test]
fn an_unsupported_breakpoint_address_is_a_certain_refusal() {
    for address in [0x2000_0000, 0xE000_0000, u32::MAX] {
        let refused = probe_rs::Error::Arm(ArmError::UnsupportedBreakpointAddress(address));
        assert_eq!(
            class(&refused, CoreCall::Mutation),
            ("target_operation_failed", false)
        );
    }
    let text = chain_message(&probe_rs::Error::Arm(
        ArmError::UnsupportedBreakpointAddress(0x2000_0000),
    ));
    assert!(text.contains("0x20000000"), "{text}");
    assert!(text.contains("only supported"), "{text}");
}

// Untyped refusals stay uncertain (Armv6-M text included)
#[test]
fn an_untyped_breakpoint_refusal_stays_uncertain() {
    for message in [
        "x",
        "Unsupported address 0x20000000 for HW breakpoint. Breakpoint must be at address < 0x2000_0000.",
    ] {
        let untyped = probe_rs::Error::Arm(ArmError::Other(message.into()));
        assert_eq!(
            class(&untyped, CoreCall::Mutation),
            ("target_operation_failed", true),
            "{message}"
        );
    }
}

// Error whose text spans lines, with an optional cause
#[derive(Debug)]
struct Lines(String, Option<Box<Lines>>);

impl std::fmt::Display for Lines {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Lines {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.1.as_deref().map(|cause| cause as _)
    }
}

// Line breaks inside each level fold to one space, then the cut
#[test]
fn a_message_spanning_lines_reads_as_one_line() {
    let wrapped = || Lines("a\n    b".into(), None);
    assert_eq!(chain_message(&wrapped()), "a b");
    let outer = Lines("outer".into(), Some(Box::new(wrapped())));
    assert_eq!(chain_message(&outer), "outer: a b");
    let long = Lines("x\n  y ".repeat(MESSAGE_MAX_CHARS), None);
    let cut = chain_message(&long);
    assert_eq!(cut.chars().count(), MESSAGE_MAX_CHARS);
    assert!(cut.ends_with(MESSAGE_CUT_MARK), "{cut}");
    assert!(!cut.contains('\n'), "{cut}");
    // probe-rs's refused breakpoint text wraps its sentence
    let refused = probe_rs::Error::Arm(ArmError::UnsupportedBreakpointAddress(0x2000_0000));
    let cause = std::error::Error::source(&refused).expect("an ARM cause");
    assert!(cause.to_string().contains('\n'), "{cause}");
    assert_eq!(
        chain_message(&refused),
        "An ARM specific error occurred.: Unable to create a breakpoint at address 0x20000000. \
         Hardware breakpoints are only supported at addresses < 0x2000_0000."
    );
}
