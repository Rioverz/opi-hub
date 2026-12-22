//! Call stack of the halted core, walked by probe-rs with debug info
use opi_protocol::TargetStateKnowledge::Known;
use opi_protocol::{
    FrameLocation, MAX_STACK_TEXT_BYTES, STACK_REPLY_BUDGET_BYTES, StackFrameInfo, WorkerErrorCode,
    WorkerReply, cut_text,
};
use probe_rs::{CoreStatus, Session};
use probe_rs_debug::{
    ColumnType, DebugRegisters, SourceLocation, StackFrame, exception_handler_for_core,
};

use crate::core_state::{ResetLatch, note_core_reset, with_core_read};
use crate::debug_info::LoadedDebugInfo;
use crate::failure::error_text;

/// Walk the stack of the session's core, at most `max_frames` frames
///
/// Checks in order: debug info held, core halted, then probe-rs's walk
/// The walk may end early, its last frame may carry probe-rs's text
pub(crate) fn stack_trace(
    session: &mut Session,
    held: Option<&LoadedDebugInfo>,
    max_frames: u32,
    latch: &mut ResetLatch,
) -> WorkerReply {
    let Some(held) = held else {
        return error_text(
            WorkerErrorCode::NoDebugInfo,
            "no debug info loaded, load debug info first",
            Known,
        );
    };
    with_core_read(session, |mut core| {
        note_core_reset(&mut core, latch)?;
        if let Some(refusal) = not_halted_refusal(core.status()?) {
            return Ok(refusal);
        }
        let registers = DebugRegisters::from_core(&mut core);
        let handler = exception_handler_for_core(core.core_type());
        let instruction_set = core.instruction_set().ok();
        let frames = held.info().unwind(
            &mut core,
            registers,
            handler.as_ref(),
            instruction_set,
            max_frames as usize,
        )?;
        let frames = frames
            .iter()
            .map(frame_info)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(fit_frames(frames, max_frames))
    })
}

// Refuse a core not halted (locked up and unknown too, unlike registers)
fn not_halted_refusal(status: CoreStatus) -> Option<WorkerReply> {
    match status {
        CoreStatus::Halted(_) => None,
        CoreStatus::Running | CoreStatus::Sleeping | CoreStatus::LockedUp | CoreStatus::Unknown => {
            Some(error_text(
                WorkerErrorCode::CoreNotHalted,
                format!("core is {status:?}, stack not walked"),
                Known,
            ))
        }
    }
}

// probe-rs frame as sent (a pc wider than 64 bits is an error)
fn frame_info(frame: &StackFrame) -> Result<StackFrameInfo, probe_rs::Error> {
    Ok(StackFrameInfo {
        function: frame.function_name.clone(),
        pc: frame.pc.try_into()?,
        inlined: frame.is_inlined,
        location: frame.source_location.as_ref().map(location_info),
    })
}

// Path as text as probe-rs's server sends it, a left edge column is 1
fn location_info(location: &SourceLocation) -> FrameLocation {
    FrameLocation {
        file: location.path.to_path().display().to_string(),
        line: location.line,
        column: location.column.map(|column| match column {
            ColumnType::LeftEdge => 1,
            ColumnType::Column(column) => column,
        }),
    }
}

// Cut long texts, keep frames in order while the reply fits the budget
// truncated: the walk gave max_frames frames or the budget dropped any
fn fit_frames(frames: Vec<StackFrameInfo>, max_frames: u32) -> WorkerReply {
    let walked = frames.len();
    let empty = WorkerReply::StackTrace {
        frames: Vec::new(),
        truncated: true,
    };
    let mut used = encoded_len(serde_json::to_vec(&empty));
    let mut kept = Vec::with_capacity(walked);
    // probe-rs may pass its limit by an inlined chain, so cut to it
    for mut frame in frames.into_iter().take(max_frames as usize) {
        frame.function = cut_text(frame.function, MAX_STACK_TEXT_BYTES);
        if let Some(location) = frame.location.as_mut() {
            location.file = cut_text(std::mem::take(&mut location.file), MAX_STACK_TEXT_BYTES);
        }
        // One separator byte per frame
        let cost = encoded_len(serde_json::to_vec(&frame)) + 1;
        if used + cost >= STACK_REPLY_BUDGET_BYTES {
            break;
        }
        used += cost;
        kept.push(frame);
    }
    let truncated = walked >= max_frames as usize || kept.len() < walked;
    WorkerReply::StackTrace {
        frames: kept,
        truncated,
    }
}

// Encoded length (these plain types always serialize)
fn encoded_len(encoded: serde_json::Result<Vec<u8>>) -> usize {
    encoded.map_or(0, |bytes| bytes.len())
}

#[cfg(test)]
mod tests;
