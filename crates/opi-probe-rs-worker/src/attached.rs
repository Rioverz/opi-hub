//! Bodies of the long attached command arms (one per command)
use std::ops::Range;

use opi_protocol::TargetStateKnowledge::Known;
use opi_protocol::{
    FlashRange, ResetAfterProgram, VerifyEffect, WorkerErrorCode, WorkerReply, unused_base_warning,
};
use opi_worker_runtime::Running;
use probe_rs::config::Registry;
use probe_rs::flashing::{EraseOptions, FlashProgress, erase_all_reporting, erase_reporting};
use probe_rs::{CoreStatus, Session, Target};
use probe_rs_debug::{DebugError, SteppingMode};

use crate::adapter::{PreviousBlock, reset_after_program, send};
use crate::core_state::{
    ResetLatch, find_register, note_core_reset, restore_after_reset, status_reply, stop_reason,
    with_core, with_core_read,
};
use crate::failure::{CoreCall, chain_message, classify_call, error, error_text};
use crate::flash::{
    FullErase, LoadedImage, OutsideMain, ProgramFlags, ProgramImage, RESTORE_NEEDS_SECTOR_ERASE,
    SkipContext, chip_erase_lines, chunk_warnings, erase_all_kept, erase_kept, erase_range_of,
    erase_ranges, erases_sectors, host_algorithm_refusal, image_loader, image_loader_for,
    no_algorithm_refusal, outside_main, program_reply, sectors_of, skip_line, skips_erase,
    verify_reply, with_verify_effect,
};
use crate::gdb_description::{build_target_description, gdb_memory_map};
use crate::probe_time::probed;
use crate::progress::{reporting_options, verify_reporting};
use crate::semihosting::Console;

#[allow(
    clippy::too_many_arguments,
    reason = "the image is checked against the registry the session was attached with, \
              and the reset clears the last attached and the previous image's block"
)]
pub(crate) fn flash_program(
    session: &mut Session,
    registry: &Registry,
    running: &Running<'_>,
    image: &ProgramImage<'_>,
    mut flags: ProgramFlags,
    reset: ResetAfterProgram,
    erased: Option<&[Range<u64>]>,
    last: Option<u64>,
    previous: Option<PreviousBlock>,
    user_file: bool,
) -> WorkerReply {
    let LoadedImage {
        loader,
        rtt_block,
        skipped,
    } = match image_loader(session, registry, image) {
        Ok(loaded) => loaded,
        Err(refused) => return *refused,
    };
    let verify = flags.verify;
    let chunks: Vec<_> = loader
        .data()
        .map(|(address, bytes)| address..address + bytes.len() as u64)
        .collect();
    let target = session.target();
    if let Some(refused) = outside_main_refusal(&chunks, target) {
        return refused;
    }
    let code = WorkerErrorCode::FlashFailed;
    if let Some(refused) = no_algorithm_refusal(target, &chunks, code, user_file) {
        return refused;
    }
    let mut lines = chunk_warnings(&chunks, &target.memory_map);
    // Chunks are the bytes the commit writes
    // A chip erase clears more than an erase before it did, so it still runs
    if !flags.chip_erase {
        flags.skip_erase = skips_erase(flags.skip_erase, verify, &chunks, erased);
    }
    // probe-rs erases a whole-chip flash before it reads what to keep
    if flags.restore_unwritten && !flags.skip_erase && !erases_sectors(target) {
        return error_text(
            WorkerErrorCode::UnsupportedOperation,
            RESTORE_NEEDS_SECTOR_ERASE.to_owned(),
            Known,
        );
    }
    // Safe point (nothing written before commit, no stop once started)
    if let Some(stopped) = running.safe_point() {
        return stopped;
    }
    let options = reporting_options(flags, |report| {
        send(running, report);
    });
    let written = loader.data().map(|(_, bytes)| bytes.len() as u64).sum();
    // Reset after finished program (run as cargo flash, halt for GDB)
    // Failure or verify mismatch leaves core as is (wrong bytes never run)
    let (committed, effects) = probed(|| loader.commit_reporting(session, options));
    let mut reply = match committed {
        Ok(()) => reset_after_program(
            session,
            reset,
            rtt_block,
            last,
            previous,
            program_reply(Ok(()), &effects, verify, written, rtt_block),
        ),
        failed => program_reply(failed, &effects, verify, written, None),
    };
    // Skip and chip erase lines say what probe-rs reports it did
    let context = SkipContext::Program {
        restore_unwritten: flags.restore_unwritten,
        chip_erased: effects.erase_sequence_ran || !effects.chip_erased_algorithms.is_empty(),
    };
    lines.extend(skipped.iter().map(|section| skip_line(section, context)));
    lines.extend(chip_erase_lines(
        flags.chip_erase,
        &effects,
        session.target(),
    ));
    attach_chunk_warnings(&mut reply, lines);
    attach_lowest_address(&mut reply, &chunks);
    attach_unused_base(&mut reply, image);
    reply
}

// Refusal of image bytes outside main flash or any flash algorithm
fn outside_main_refusal(chunks: &[Range<u64>], target: &Target) -> Option<WorkerReply> {
    let (range, text) = match outside_main(
        chunks.iter().cloned(),
        &target.memory_map,
        &target.flash_algorithms,
    )? {
        OutsideMain::Outside { range, place } => (range, format!("outside main flash ({place})")),
        OutsideMain::NoAlgorithm { range, place } => (
            range,
            format!("in {place}, which no flash algorithm covers"),
        ),
    };
    Some(error_text(
        WorkerErrorCode::UnsupportedFlashRegion,
        format!(
            "image bytes {:#010x}..{:#010x} are {text}",
            range.start, range.end
        ),
        Known,
    ))
}

/// Compare flash with the image, nothing erased or written
///
/// probe-rs loads the flash algorithm only when its compare needs it
/// Its report says what ran, a reply before the engine says nothing ran
/// `latch` keeps a core 0 reset seen before the verify, as a status does
pub(crate) fn flash_verify(
    session: &mut Session,
    registry: &Registry,
    latch: &mut ResetLatch,
    running: &Running<'_>,
    image: &ProgramImage<'_>,
) -> WorkerReply {
    let untouched = |reply| with_verify_effect(reply, VerifyEffect::None);
    let LoadedImage {
        loader, skipped, ..
    } = match image_loader_for(session, registry, image, true) {
        Ok(loaded) => loaded,
        Err(refused)
            if matches!(
                *refused,
                WorkerReply::Error {
                    target_state_uncertain: Known,
                    ..
                }
            ) =>
        {
            return untouched(*refused);
        }
        // An Uncertain refusal has no effect, so the hub counts it as ran
        Err(refused) => return *refused,
    };
    let chunks: Vec<_> = loader
        .data()
        .map(|(address, bytes)| address..address + bytes.len() as u64)
        .collect();
    // probe-rs would answer success with nothing compared
    if chunks.is_empty() {
        return untouched(error_text(
            WorkerErrorCode::InvalidImageEncoding,
            "the image holds no data, so there is nothing to compare".to_owned(),
            Known,
        ));
    }
    let target = session.target();
    if let Some(refused) = outside_main_refusal(&chunks, target) {
        return untouched(refused);
    }
    let mut lines = chunk_warnings(&chunks, &target.memory_map);
    lines.extend(
        skipped
            .iter()
            .map(|section| skip_line(section, SkipContext::Verify)),
    );
    // Safe point (nothing run on the target before it)
    if let Some(stopped) = running.safe_point() {
        return stopped;
    }
    // A reset the verify makes would clear the bit before a status reads it
    probed(|| {
        if let Ok(mut core) = session.core(0) {
            let _ = note_core_reset(&mut core, latch);
        }
    });
    let mut progress = verify_reporting(|report| send(running, report));
    let (result, effects) = probed(|| loader.verify_reporting(session, &mut progress));
    let mut reply = verify_reply(result, &effects);
    attach_chunk_warnings(&mut reply, lines);
    attach_lowest_address(&mut reply, &chunks);
    attach_unused_base(&mut reply, image);
    reply
}

// Attach warning lines to any flash result, verify mismatch too
// They go first, so a reset line stays last
pub(crate) fn attach_chunk_warnings(reply: &mut WorkerReply, lines: Vec<String>) {
    if let WorkerReply::FlashResult { warnings, .. } = reply {
        warnings.splice(0..0, lines);
    }
}

// Put the lowest image address in any flash result, a mismatch too
pub(crate) fn attach_lowest_address(reply: &mut WorkerReply, chunks: &[Range<u64>]) {
    if let WorkerReply::FlashResult { lowest_address, .. } = reply {
        *lowest_address = chunks.iter().map(|chunk| chunk.start).min();
    }
}

// Name a base address the image does not use, first line
pub(crate) fn attach_unused_base(reply: &mut WorkerReply, image: &ProgramImage<'_>) {
    if let WorkerReply::FlashResult {
        lowest_address: Some(lowest),
        warnings,
        ..
    } = reply
    {
        let unused = unused_base_warning(image.format, image.base_address, *lowest);
        warnings.splice(0..0, unused);
    }
}

pub(crate) fn flash_erase(
    session: &mut Session,
    running: &Running<'_>,
    user_file: bool,
) -> WorkerReply {
    let ranges = match erase_ranges(&session.target().memory_map) {
        Ok(ranges) => ranges,
        Err(refused) => return *refused,
    };
    let code = WorkerErrorCode::FlashEraseFailed;
    if let Some(refused) = no_algorithm_refusal(session.target(), &ranges, code, user_file) {
        return refused;
    }
    if let Some(refused) = host_algorithm_refusal(session.target(), &ranges) {
        return refused;
    }
    // Safe point before erase starts (as for program)
    if let Some(stopped) = running.safe_point() {
        return stopped;
    }
    erase_reported(session, running, &ranges)
}

/// Full erase of probe-rs, every region with a flash algorithm
///
/// Needs no boot flash
pub(crate) fn flash_erase_all(
    session: &mut Session,
    running: &Running<'_>,
    user_file: bool,
) -> WorkerReply {
    let target = session.target().clone();
    let erase = FullErase::of(&target);
    if let Some(refused) = erase.refusal(user_file) {
        return refused;
    }
    // Safe point before erase starts (as for program)
    if let Some(stopped) = running.safe_point() {
        return stopped;
    }
    erase_all_kept(
        &erase,
        |report| send(running, report),
        |progress, options| probed(|| erase_all_reporting(session, progress, options)),
    )
}

/// Client range erase, its reply names the sectors erased
pub(crate) fn flash_erase_sectors(
    session: &mut Session,
    running: &Running<'_>,
    range: FlashRange,
    user_file: bool,
) -> WorkerReply {
    let FlashRange { start, end } = range;
    let sectors = sectors_of(session.target(), &(start..end));
    let length = end.saturating_sub(start);
    let mut reply = flash_erase_range(session, running, start, length, user_file);
    let line = format!(
        "erased whole sectors {:#010x}..{:#010x}",
        sectors.start, sectors.end
    );
    attach_chunk_warnings(&mut reply, vec![line]);
    reply
}

/// Range erase of the boot flash sectors the range meets
///
///   `user_file`: the target comes from a user target file
pub(crate) fn flash_erase_range(
    session: &mut Session,
    running: &Running<'_>,
    address: u64,
    length: u64,
    user_file: bool,
) -> WorkerReply {
    let range = match erase_range_of(&session.target().memory_map, address, length) {
        Ok(range) => range,
        Err(refused) => return *refused,
    };
    let ranges = std::slice::from_ref(&range);
    let code = WorkerErrorCode::FlashEraseFailed;
    if let Some(refused) = no_algorithm_refusal(session.target(), ranges, code, user_file) {
        return refused;
    }
    if let Some(refused) = host_algorithm_refusal(session.target(), ranges) {
        return refused;
    }
    // Safe point before erase starts (as for program)
    if let Some(stopped) = running.safe_point() {
        return stopped;
    }
    // Reports count whole sectors, so their total does too
    let sectors = sectors_of(session.target(), &range);
    let erased_with = |progress: &mut FlashProgress<'_>, _: &Range<u64>, options: EraseOptions| {
        probed(|| erase_reporting(session, progress, range.start, range.end, options))
    };
    erase_kept(&[sectors], |report| send(running, report), erased_with)
}

// Erase each range with its progress and answer for the whole erase
// Core kept unless the target refuses, then plain probe-rs
fn erase_reported(
    session: &mut Session,
    running: &Running<'_>,
    ranges: &[Range<u64>],
) -> WorkerReply {
    // One range erased by probe-rs with the options chosen
    let erased_with =
        |progress: &mut FlashProgress<'_>, range: &Range<u64>, options: EraseOptions| {
            probed(|| erase_reporting(session, progress, range.start, range.end, options))
        };
    erase_kept(ranges, |report| send(running, report), erased_with)
}

// DHCSR via probe-rs (also reads and clears DFSR on halt)
// probe-rs decodes a semihosting call here, which may set r0 to -1
// Console answers it and resumes only a core the client ran
pub(crate) fn target_status(
    session: &mut Session,
    latch: &mut ResetLatch,
    console: &mut Console,
) -> WorkerReply {
    let mut seen = None;
    let read = with_core_read(session, |mut core| {
        note_core_reset(&mut core, latch)?;
        let status = core.status()?;
        seen = Some(status);
        Ok(status_reply(status, core.matched_hw_watchpoints()))
    });
    if latch.is_set() {
        console.restarted();
    }
    // Answers and resumes, so it runs as a write
    let read = match seen {
        Some(status) if console.found_halted(status) => with_core(session, |mut core| {
            let status = console.run_on(&mut core, status)?;
            Ok(status_reply(status, core.matched_hw_watchpoints()))
        }),
        Some(status) if console.serves(status) => with_core(session, |mut core| {
            let served = console.serve(&mut core, status)?;
            Ok(status_reply(served, core.matched_hw_watchpoints()))
        }),
        _ => read,
    };
    if !latch.is_set() || !matches!(read, WorkerReply::Status { .. }) {
        return console.finish(read);
    }
    // Writes on target, so a failure leaves its state unknown
    let read = with_core(session, |mut core| {
        let seen = restore_after_reset(&mut core, latch)?;
        // Before the hub's re-arm, whether the core runs or not
        // A watchpoint not written is logged and set again by the re-arm
        if seen {
            core.write_back_hw_watchpoints();
        }
        Ok(with_reset_seen(read, seen))
    });
    // Last, so a failed restore keeps the text for the next status
    console.finish(read)
}

// Status reply with reset_seen set (any other reply unchanged)
fn with_reset_seen(reply: WorkerReply, seen: bool) -> WorkerReply {
    match reply {
        WorkerReply::Status {
            run_state,
            stop_reason,
            semihosting,
            watchpoints,
            ..
        } => WorkerReply::Status {
            run_state,
            stop_reason,
            reset_seen: seen,
            semihosting,
            watchpoints,
        },
        other => other,
    }
}

// Register command refused on a core that runs or sleeps
pub(crate) fn running_refusal(status: CoreStatus) -> Option<WorkerReply> {
    match status {
        CoreStatus::Running | CoreStatus::Sleeping => Some(error_text(
            WorkerErrorCode::CoreNotHalted,
            format!("core is {status:?}, register not accessed"),
            Known,
        )),
        CoreStatus::Halted(_) | CoreStatus::LockedUp | CoreStatus::Unknown => None,
    }
}

// Text of the probe-rs-debug step refusal (src/debug_step.rs)
pub(crate) const STEP_NOT_HALTED: &str = "Core must be halted before stepping.";

// One instruction step through the probe-rs debugger
// It reads the status and steps only a halted core
pub(crate) fn step_instruction(
    core: &mut probe_rs::Core<'_>,
) -> Result<WorkerReply, probe_rs::Error> {
    let mut reply = step_reply(SteppingMode::StepInstruction.step(core, None))?;
    if let WorkerReply::Ack { watchpoints, .. } = &mut reply {
        *watchpoints = core.matched_hw_watchpoints();
    }
    Ok(reply)
}

// Debugger step answer as a worker reply
// Only its not-halted text is a refusal, probe errors stay errors
pub(crate) fn step_reply(
    stepped: Result<(CoreStatus, u64), DebugError>,
) -> Result<WorkerReply, probe_rs::Error> {
    match stepped {
        Ok((status, _)) => Ok(WorkerReply::ack(Some(stop_reason(status)))),
        Err(DebugError::Other(text)) if text == STEP_NOT_HALTED => Ok(error_text(
            WorkerErrorCode::CoreNotHalted,
            "core is not halted, not stepped; halt it first",
            Known,
        )),
        Err(DebugError::Probe(failure)) => Err(failure),
        Err(other) => Err(probe_rs::Error::Other(chain_message(&other))),
    }
}

// Read register after a status read (refreshes probe-rs core view)
// Refuse core that runs or sleeps, keep halt reason for next status
pub(crate) fn read_register(
    session: &mut Session,
    name: String,
    latch: &mut ResetLatch,
) -> WorkerReply {
    with_core_read(session, |mut core| {
        note_core_reset(&mut core, latch)?;
        let status = core.status()?;
        let register = find_register(core.registers(), &name);
        let Some(register) = register else {
            return Ok(WorkerReply::Register {
                name,
                value: 0,
                available: false,
            });
        };
        if let Some(refusal) = running_refusal(status) {
            return Ok(refusal);
        }
        let value = core.read_core_reg::<u64>(register.id())?;
        Ok(WorkerReply::Register {
            name,
            value,
            available: true,
        })
    })
}

// A failed reset note or halt check is a read, nothing written yet
// Halted asked first since a status read can clear pc_written
pub(crate) fn write_register(
    session: &mut Session,
    name: &str,
    value: u64,
    latch: &mut ResetLatch,
    console: &mut Console,
) -> WorkerReply {
    with_core(session, |mut core| {
        let read_failure = |failure: probe_rs::Error| {
            let (code, knowledge) = classify_call(&failure, CoreCall::Read);
            Ok(error(code, &failure, knowledge))
        };
        if let Err(failure) = note_core_reset(&mut core, latch) {
            return read_failure(failure);
        }
        let register = find_register(core.registers(), name);
        // Refuse unknown name like a watchpoint (nothing written, Known)
        let Some(register) = register else {
            return Ok(error_text(
                WorkerErrorCode::UnsupportedOperation,
                format!("unknown register {name}"),
                Known,
            ));
        };
        let id = register.id();
        let status = match core.core_halted() {
            Ok(true) => None,
            Ok(false) => match core.status() {
                Ok(status) => Some(status),
                Err(failure) => return read_failure(failure),
            },
            Err(failure) => return read_failure(failure),
        };
        if let Some(refusal) = status.and_then(running_refusal) {
            return Ok(refusal);
        }
        core.write_core_reg(id, value)?;
        if id == core.program_counter().id() {
            console.pc_written();
        }
        Ok(WorkerReply::ack(None))
    })
}

pub(crate) fn list_registers(session: &mut Session) -> WorkerReply {
    with_core_read(session, |core| {
        let registers = core
            .registers()
            .all_registers()
            .map(|register| register.name().to_owned())
            .collect();
        Ok(WorkerReply::RegisterList { registers })
    })
}

// Describe live core
// probe-rs lists FPU registers only when it found FPU at attach
pub(crate) fn describe_target(session: &mut Session) -> WorkerReply {
    let target = session.target().clone();
    with_core_read(session, |mut core| {
        let (core_type, isa) = (core.core_type(), core.instruction_set()?);
        let description = build_target_description(core.registers(), core_type, isa);
        let memory_map_xml = gdb_memory_map(&target, core_type, isa);
        Ok(description.into_reply(core.registers(), memory_map_xml))
    })
}
