//! Frame map, reply budget and refusals of the stack trace command

use opi_protocol::{
    CUT_MARKER, FrameLocation, MAX_STACK_FRAMES, MAX_STACK_TEXT_BYTES, STACK_REPLY_BUDGET_BYTES,
    StackFrameInfo, TargetStateKnowledge, WorkerCommand, WorkerErrorCode, WorkerReply,
};
use opi_worker_runtime::WorkerAdapter;
use probe_rs::{CoreStatus, HaltReason, RegisterValue};
use probe_rs_debug::{
    ColumnType, DebugRegisters, ObjectRef, SourceLocation, StackFrame, TypedPathBuf,
};

use super::{fit_frames, frame_info, not_halted_refusal};
use crate::ProbeRsAdapter;
use crate::test_support::{fake_session, refusal};
use crate::tests::{load_debug_info, minimal_elf, written};

fn location(line: Option<u64>, column: Option<ColumnType>) -> SourceLocation {
    SourceLocation {
        path: TypedPathBuf::from_unix("/src/fixture.c"),
        line,
        column,
        address: Some(0x0800_0100),
    }
}

fn walked(pc: RegisterValue, is_inlined: bool, at: Option<SourceLocation>) -> StackFrame {
    StackFrame {
        id: ObjectRef::default(),
        function_name: "chain_3 <text of the engine>".into(),
        source_location: at,
        registers: DebugRegisters::default(),
        pc,
        frame_base: Some(0x2000_1000),
        is_inlined,
        local_variables: None,
        canonical_frame_address: Some(0x2000_1008),
    }
}

// Name, pc, inlined and location reach the frame as the engine has them
#[test]
fn a_walked_frame_maps_one_to_one() {
    let file = || "/src/fixture.c".to_owned();
    for (inlined, line, column, sent) in [
        (true, Some(42), Some(ColumnType::Column(7)), Some(7)),
        (false, Some(42), Some(ColumnType::LeftEdge), Some(1)),
        (false, Some(9), None, None),
        (true, None, None, None),
    ] {
        let frame = walked(
            RegisterValue::U32(0x0800_0124),
            inlined,
            Some(location(line, column)),
        );
        let expected = StackFrameInfo {
            function: "chain_3 <text of the engine>".into(),
            pc: 0x0800_0124,
            inlined,
            location: Some(FrameLocation {
                file: file(),
                line,
                column: sent,
            }),
        };
        assert_eq!(frame_info(&frame).unwrap(), expected);
    }
    let bare = frame_info(&walked(RegisterValue::U64(u64::MAX), false, None)).unwrap();
    assert_eq!((bare.pc, bare.location), (u64::MAX, None));
    assert!(frame_info(&walked(RegisterValue::U128(u128::MAX), false, None)).is_err());
}

fn named(function: String, file: Option<String>) -> StackFrameInfo {
    StackFrameInfo {
        function,
        pc: 0x0800_0124,
        inlined: false,
        location: file.map(|file| FrameLocation {
            file,
            line: Some(1),
            column: None,
        }),
    }
}

fn fitted(frames: Vec<StackFrameInfo>, max_frames: u32) -> (Vec<StackFrameInfo>, bool, usize) {
    let reply = fit_frames(frames, max_frames);
    let encoded = serde_json::to_vec(&reply).unwrap().len();
    match reply {
        WorkerReply::StackTrace { frames, truncated } => (frames, truncated, encoded),
        other => panic!("{other:?}"),
    }
}

// Truncated from max_frames on and cut to it, an inlined chain can
// give more frames than asked
#[test]
fn a_walk_that_reached_its_frame_limit_is_truncated() {
    let frames: Vec<_> = (0..3).map(|n| named(format!("f{n}"), None)).collect();
    for (max_frames, count, truncated) in [(4, 3, false), (3, 3, true), (2, 2, true), (1, 1, true)]
    {
        let (kept, told, _) = fitted(frames.clone(), max_frames);
        assert_eq!(kept[..], frames[..count], "{max_frames}");
        assert_eq!(told, truncated, "{max_frames}");
    }
    assert_eq!(
        fitted(Vec::new(), 1),
        (Vec::new(), false, fitted(Vec::new(), 1).2)
    );
}

// Name and file over 1 KiB are cut with the marker, 1 KiB is not
#[test]
fn long_frame_texts_are_cut_with_the_marker() {
    let at_limit = "n".repeat(MAX_STACK_TEXT_BYTES);
    let over = "n".repeat(MAX_STACK_TEXT_BYTES + 1);
    let frames = vec![
        named(at_limit.clone(), Some(at_limit.clone())),
        named(over.clone(), Some(over)),
    ];
    let (kept, truncated, _) = fitted(frames, 64);
    assert!(!truncated, "a cut text drops no frame");
    let cut = format!(
        "{}{CUT_MARKER}",
        "n".repeat(MAX_STACK_TEXT_BYTES - CUT_MARKER.len())
    );
    for (frame, text) in kept.iter().zip([at_limit, cut]) {
        assert_eq!(frame.function, text);
        assert_eq!(frame.location.as_ref().unwrap().file, text);
    }
    assert_eq!(kept.len(), 2);
}

// Budget counts encoded bytes (escapes too), keeps the first frames
// and drops no frame that still fits
#[test]
fn a_reply_over_its_budget_drops_the_outer_frames() {
    assert_eq!(STACK_REPLY_BUDGET_BYTES, 512 * 1024);
    for filler in ["n", "\u{1}"] {
        let frames: Vec<_> = (0..MAX_STACK_FRAMES)
            .map(|n| {
                let text = format!("{n:03}{}", filler.repeat(MAX_STACK_TEXT_BYTES - 3));
                named(text.clone(), Some(text))
            })
            .collect();
        let one = serde_json::to_vec(&frames[0]).unwrap().len();
        let (kept, truncated, encoded) = fitted(frames.clone(), MAX_STACK_FRAMES + 1);
        assert!(truncated, "{filler:?}");
        assert!(encoded < STACK_REPLY_BUDGET_BYTES, "{encoded}");
        assert!(encoded + one + 1 >= STACK_REPLY_BUDGET_BYTES, "{encoded}");
        assert_eq!(kept[..], frames[..kept.len()]);
    }
}

// Only a halted core is walked
#[test]
fn every_status_but_halted_refuses_the_walk() {
    for (status, name) in [
        (CoreStatus::Running, "Running"),
        (CoreStatus::Sleeping, "Sleeping"),
        (CoreStatus::LockedUp, "LockedUp"),
        (CoreStatus::Unknown, "Unknown"),
    ] {
        let (code, knowledge, message) = refusal(not_halted_refusal(status).unwrap());
        assert_eq!(code, WorkerErrorCode::CoreNotHalted);
        assert_eq!(knowledge, TargetStateKnowledge::Known);
        assert_eq!(message, format!("core is {name}, stack not walked"));
    }
    for reason in [HaltReason::Request, HaltReason::Exception, HaltReason::Step] {
        assert!(not_halted_refusal(CoreStatus::Halted(reason)).is_none());
    }
}

// Not attached, then no debug info, then core not halted
#[test]
fn a_stack_trace_is_refused_in_its_check_order() {
    let trace = |adapter: &mut ProbeRsAdapter| {
        refusal(adapter.execute(WorkerCommand::StackTrace { max_frames: 64 }))
    };
    let mut adapter = ProbeRsAdapter::default();
    assert_eq!(trace(&mut adapter).0, WorkerErrorCode::NotAttached);
    adapter.session = Some(fake_session("STM32F072RB"));
    // Core runs and nothing is loaded: the missing load is told first
    adapter.execute(WorkerCommand::Run);
    let (code, knowledge, message) = trace(&mut adapter);
    assert_eq!(code, WorkerErrorCode::NoDebugInfo, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Known);
    assert!(message.contains("load debug info first"), "{message}");
    let (elf, elf_path, _) = written("stack-trace-order", &minimal_elf(8));
    load_debug_info(&mut adapter, &elf_path);
    let (code, knowledge, message) = trace(&mut adapter);
    assert_eq!(code, WorkerErrorCode::CoreNotHalted, "{message}");
    assert_eq!(knowledge, TargetStateKnowledge::Known);
    assert!(message.ends_with("stack not walked"), "{message}");
    let _ = std::fs::remove_file(elf);
}
