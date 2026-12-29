use opi_protocol::{MAX_IPC_LINE_BYTES, WorkerRunState};

use super::cold_test_values::{
    COLD_BUDGET, COLD_DELAY, COLD_DELAY_TIME, COLD_KILL_BY, COLD_WARM, COLD_WARM_FAIL_BY,
};
use super::marks::ProbeMark;
use super::*;
use crate::rpc::tests::logged;
use crate::test_child::child_stderr;
use crate::test_rtt::up_channel;

const FROZEN: CommandDeadlines = CommandDeadlines::FROZEN;
// Fixed timeout of a watched flash send (the watch times it, unused)
const WATCHED_TIMEOUT: Duration = Duration::from_secs(6);

// Failed discovery process is driver fault whatever it printed
// Trimmed text is the message, silent failure names its exit
#[test]
fn any_failed_discovery_process_is_a_driver_fault_whatever_it_prints() {
    for text in [
        // As worker --discover prints it
        "Error: \"USB device listing failed (os error 31)\"",
        "permission denied",
        "udev rule missing",
        "device busy",
        "in use",
        "unsupported",
    ] {
        assert_eq!(
            failed_discovery(format!("{text}\n").as_bytes(), Some(1)),
            DiscoveryFailure::Backend(text.into()),
            "{text}"
        );
    }
    assert_eq!(
        failed_discovery(b" \n", Some(3)),
        DiscoveryFailure::Backend("discovery exited with code 3".into())
    );
    assert_eq!(
        failed_discovery(b"", None),
        DiscoveryFailure::Backend("discovery exited with no code".into())
    );
}

#[test]
fn a_discovery_past_its_deadline_is_a_driver_fault() {
    let deadline = Duration::from_millis(1500);
    assert_eq!(
        discovery_launch_failure(&std::io::ErrorKind::TimedOut.into(), deadline),
        DiscoveryFailure::Backend("discovery did not finish within 1500 ms".into())
    );
    let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
    assert_eq!(
        discovery_launch_failure(&missing, deadline),
        DiscoveryFailure::Backend(missing.to_string())
    );
}

// Write fault is own error only for memory write (else malformed)
// Typed error maps unchanged
#[test]
fn a_write_fault_is_its_own_error_only_for_write_memory() {
    let envelope = |body| ReplyEnvelope {
        version: WORKER_IPC_VERSION,
        generation: 1,
        request_id: 1,
        body,
    };
    let fault = WorkerReply::WriteFault {
        code: WorkerErrorCode::AccessFault,
        message: "m".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        address: 0x2000_0010,
        completed_bytes: 16,
    };
    assert!(matches!(
        reply_result(envelope(fault.clone()), MemoryKind::Write),
        Err(WorkerError::WriteFault {
            code: WorkerErrorCode::AccessFault,
            target_state_uncertain: TargetStateKnowledge::Known,
            address: 0x2000_0010,
            completed_bytes: 16,
            ..
        })
    ));
    assert!(matches!(
        reply_result(envelope(fault), MemoryKind::Other),
        Err(WorkerError::Malformed(_))
    ));
    for memory in [MemoryKind::Write, MemoryKind::Other] {
        let typed = WorkerReply::Error {
            code: WorkerErrorCode::AccessFault,
            message: "m".into(),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        };
        assert!(matches!(
            reply_result(envelope(typed), memory),
            Err(WorkerError::Typed {
                code: WorkerErrorCode::AccessFault,
                target_state_uncertain: TargetStateKnowledge::Known,
                ..
            })
        ));
    }
}

// A worker's word that the failed command changed no flash reaches the
// hub error as sent
#[test]
fn an_error_reply_keeps_the_workers_flash_unchanged() {
    for flash_unchanged in [true, false] {
        let typed = WorkerReply::Error {
            code: WorkerErrorCode::FlashFailed,
            message: "m".into(),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
            flash_unchanged,
            verify_effect: None,
        };
        let envelope = ReplyEnvelope {
            version: WORKER_IPC_VERSION,
            generation: 1,
            request_id: 1,
            body: typed,
        };
        assert_eq!(
            reply_result(envelope, MemoryKind::Other),
            Err(WorkerError::Typed {
                code: WorkerErrorCode::FlashFailed,
                message: "m".into(),
                target_state_uncertain: TargetStateKnowledge::Uncertain,
                flash_unchanged,
                verify_effect: None,
            })
        );
    }
}

// Read fault is own error only for memory read (else malformed)
// Text cut as typed refusal text, other replies map unchanged
#[test]
fn a_read_fault_is_its_own_error_only_for_read_memory() {
    let envelope = |body| ReplyEnvelope {
        version: WORKER_IPC_VERSION,
        generation: 1,
        request_id: 1,
        body,
    };
    let fault = |message: &str| WorkerReply::ReadFault {
        code: WorkerErrorCode::AccessFault,
        message: message.into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        address: 0x2000_0400,
    };
    assert!(matches!(
        answer_result(envelope(fault("m")), MemoryKind::Read),
        Err(WorkerError::ReadFault {
            code: WorkerErrorCode::AccessFault,
            target_state_uncertain: TargetStateKnowledge::Known,
            address: 0x2000_0400,
            ..
        })
    ));
    for memory in [MemoryKind::Write, MemoryKind::Other] {
        assert!(matches!(
            answer_result(envelope(fault("m")), memory),
            Err(WorkerError::Malformed(_))
        ));
    }
    let long = "a".repeat(MAX_REFUSAL_MESSAGE_BYTES * 2);
    let typed = WorkerReply::Error {
        code: WorkerErrorCode::AccessFault,
        message: long.clone(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    };
    let Err(WorkerError::Typed { message: cut, .. }) =
        reply_result(envelope(typed.clone()), MemoryKind::Other)
    else {
        panic!("a typed error is a typed refusal");
    };
    match answer_result(envelope(fault(&long)), MemoryKind::Read) {
        Err(WorkerError::ReadFault { message, .. }) => assert_eq!(message, cut),
        other => panic!("not a read fault: {other:?}"),
    }
    assert!(matches!(
        answer_result(envelope(typed), MemoryKind::Read),
        Err(WorkerError::Typed {
            code: WorkerErrorCode::AccessFault,
            ..
        })
    ));
    let write_fault = WorkerReply::WriteFault {
        code: WorkerErrorCode::AccessFault,
        message: "m".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        address: 0x2000_0010,
        completed_bytes: 16,
    };
    assert!(matches!(
        answer_result(envelope(write_fault.clone()), MemoryKind::Write),
        Err(WorkerError::WriteFault { .. })
    ));
    assert!(matches!(
        answer_result(envelope(write_fault), MemoryKind::Read),
        Err(WorkerError::Malformed(_))
    ));
}

// Memory read or write cancel keeps its bytes, even 0 (at a chunk end)
// A cancel at 0 bytes of any other command is a plain cancel
#[test]
fn a_cancel_at_zero_bytes_keeps_its_bytes_only_for_a_memory_read_or_write() {
    let cancelled = || ReplyEnvelope {
        version: WORKER_IPC_VERSION,
        generation: 1,
        request_id: 1,
        body: WorkerReply::Cancelled {
            target_request_id: 1,
            completed_bytes: 0,
        },
    };
    for memory in [MemoryKind::Read, MemoryKind::Write] {
        assert_eq!(
            answer_result(cancelled(), memory),
            Err(WorkerError::CancelledAfterWrite { completed_bytes: 0 }),
            "{memory:?}"
        );
    }
    assert_eq!(
        answer_result(cancelled(), MemoryKind::Other),
        Err(WorkerError::Cancelled)
    );
}

// Refusal text over MAX_REFUSAL_MESSAGE_BYTES cut at char boundary
// Marker inside bound, text at bound kept whole
#[test]
fn a_refusal_text_over_the_bound_is_cut_and_marked() {
    let envelope = |body| ReplyEnvelope {
        version: WORKER_IPC_VERSION,
        generation: 1,
        request_id: 1,
        body,
    };
    let message_of = |reply: WorkerReply| match reply_result(envelope(reply), MemoryKind::Write) {
        Err(WorkerError::Typed { message, .. } | WorkerError::WriteFault { message, .. }) => {
            message
        }
        other => panic!("not a refusal: {other:?}"),
    };
    let typed = |message: &str| WorkerReply::Error {
        code: WorkerErrorCode::AccessFault,
        message: message.into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    };
    let fault = |message: &str| WorkerReply::WriteFault {
        code: WorkerErrorCode::AccessFault,
        message: message.into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        address: 0x2000_0010,
        completed_bytes: 16,
    };
    let euro = "\u{20ac}";
    // Three-byte char across every byte cut could fall on
    let straddling = |at: usize| format!("{}{euro}{}", "a".repeat(at), "b".repeat(1000));
    let at_bound = format!(
        "{}{euro}",
        "a".repeat(MAX_REFUSAL_MESSAGE_BYTES - euro.len())
    );
    assert_eq!(at_bound.len(), MAX_REFUSAL_MESSAGE_BYTES);
    let one_over = "a".repeat(MAX_REFUSAL_MESSAGE_BYTES + 1);
    for build in [typed, fault] {
        assert_eq!(message_of(build(&at_bound)), at_bound);
        assert_eq!(message_of(build("short")), "short");
        let mut long = vec![one_over.clone()];
        let cut_room = MAX_REFUSAL_MESSAGE_BYTES - CUT_MARKER.len();
        long.extend((cut_room - 3..=cut_room).map(straddling));
        for sent in long {
            let kept = message_of(build(&sent));
            assert!(kept.len() <= MAX_REFUSAL_MESSAGE_BYTES, "{}", kept.len());
            let text = kept
                .strip_suffix(CUT_MARKER)
                .expect("a cut text ends with the marker");
            assert!(
                sent.starts_with(text),
                "the kept text is the sent text's start"
            );
            // Cut at char boundary, not short of it
            assert!(text.len() + euro.len() > cut_room, "{}", text.len());
        }
    }
}

// Progress read past only for flash (else malformed, never final reply)
#[test]
fn progress_is_read_past_for_a_flash_and_malformed_for_anything_else() {
    let reply = |body| ReplyEnvelope {
        version: WORKER_IPC_VERSION,
        generation: 1,
        request_id: 1,
        body,
    };
    let progress = || {
        reply(WorkerReply::FlashProgress {
            stage: opi_protocol::FlashStage::Erase,
            bytes_done: 0,
            total_bytes: 4,
        })
    };
    let erase = WorkerCommand::FlashErase {
        erase_all: false,
        region: opi_protocol::FlashRegion::Main,
        authorize_destructive: true,
        range: None,
    };
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    assert_eq!(final_reply(&erase, progress()).unwrap(), None);
    assert!(matches!(
        final_reply(&read, progress()),
        Err(WorkerError::Malformed(_))
    ));
    let result = reply(WorkerReply::FlashResult {
        bytes_written: 0,
        outcome: opi_protocol::FlashOutcome::Programmed,
        restarted: false,
        rtt_control_block: None,
        lowest_address: None,
        warnings: Vec::new(),
        reset_halted: false,
        verify_effect: None,
    });
    assert_eq!(final_reply(&erase, result.clone()).unwrap(), Some(result));
}

// Hello at IPC 28 refused
#[test]
fn a_hello_answered_at_the_previous_ipc_version_28_is_refused() {
    assert_eq!(WORKER_IPC_VERSION, 29);
    let mut ready: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../contracts/fixtures/worker_reply_ready.json"
    ))
    .unwrap();
    assert!(reply_envelope(&ready.to_string()).is_ok(), "{ready}");
    ready["version"] = 28.into();
    assert!(
        matches!(
            reply_envelope(&ready.to_string()),
            Err(WorkerError::Ipc(ref f)) if f.message() == "incompatible IPC version" && f.kind().is_none()
        ),
        "{ready}"
    );
}

// Other IPC version named before body read (so bad body cannot hide it)
// Same body at our version is malformed
#[test]
fn a_reply_at_another_ipc_version_is_incompatible_before_its_body_is_read() {
    let line = |version: u16, code: &str| {
        serde_json::json!({"version": version, "generation": 1, "request_id": 7,
            "body": {"reply": "error", "code": code, "message": "m",
                     "target_state_uncertain": false}})
        .to_string()
    };
    for version in [WORKER_IPC_VERSION - 1, WORKER_IPC_VERSION + 1] {
        assert!(
            matches!(
                reply_envelope(&line(version, "not_a_code")),
                Err(WorkerError::Ipc(ref f)) if f.message() == "incompatible IPC version" && f.kind().is_none()
            ),
            "{version}"
        );
    }
    assert!(matches!(
        reply_envelope(&line(WORKER_IPC_VERSION, "not_a_code")),
        Err(WorkerError::Malformed(_))
    ));
    assert!(matches!(
        reply_envelope("not json"),
        Err(WorkerError::Malformed(_))
    ));
    let ok = reply_envelope(&line(WORKER_IPC_VERSION, "read_failed")).unwrap();
    assert_eq!(
        (ok.version, ok.generation, ok.request_id),
        (WORKER_IPC_VERSION, 1, 7)
    );
    assert!(matches!(
        ok.body,
        WorkerReply::Error {
            code: WorkerErrorCode::ReadFailed,
            ..
        }
    ));
}

// Class names match deadlines (every command without own probe timeout)
#[test]
fn deadline_classes_name_the_frozen_deadlines() {
    let samples = [
        WorkerCommand::Run,
        WorkerCommand::ListRegisters,
        WorkerCommand::Cancel {
            target_request_id: 1,
        },
        WorkerCommand::Detach,
        WorkerCommand::Reset,
        WorkerCommand::ReadMemory {
            address: 0,
            length: 4,
            access_width: None,
        },
        WorkerCommand::FlashErase {
            erase_all: false,
            region: opi_protocol::FlashRegion::Main,
            authorize_destructive: true,
            range: None,
        },
    ];
    for command in &samples {
        let expected = match CommandDeadlines::class_of(command) {
            DeadlineClass::Core => FROZEN.core,
            DeadlineClass::Attach => FROZEN.attach,
            DeadlineClass::Release => FROZEN.release_bound(),
            DeadlineClass::Short => FROZEN.short,
            // Watch times a flash, so a plain flash send gets memory
            DeadlineClass::Flash | DeadlineClass::Memory => FROZEN.memory,
        };
        assert_eq!(FROZEN.for_command(command), expected, "{command:?}");
    }
    assert_eq!(command_name(&samples[5]), "ReadMemory");
    assert_eq!(command_name(&samples[0]), "Run");
}

// status is no named core command (takes the 5 s short class)
#[test]
fn status_takes_the_short_deadline_class() {
    assert_eq!(
        CommandDeadlines::class_of(&WorkerCommand::Status),
        DeadlineClass::Short
    );
    assert_eq!(FROZEN.for_command(&WorkerCommand::Status), FROZEN.short);
    assert_eq!(FROZEN.short, Duration::from_secs(5));
    let distinct = CommandDeadlines {
        core: Duration::from_millis(111),
        attach: Duration::from_millis(333),
        memory: Duration::from_millis(444),
        short: Duration::from_millis(222),
        flash_idle: Some(Duration::from_millis(44)),
    };
    assert_eq!(
        distinct.for_command(&WorkerCommand::Status),
        Duration::from_millis(222)
    );
}

#[test]
fn timing_lines_carry_every_field_and_the_outcome() {
    let ok = timing_line(
        &ExchangeTiming {
            at_unix_ms: 1_700_000_000_123,
            request_id: 7,
            depth: 2,
            queue_wait: Duration::from_micros(12),
            exchange: Duration::from_micros(3400),
            deadline: FROZEN.core,
        },
        &WorkerCommand::Run,
        &Ok(WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None,
        }),
    );
    assert_eq!(
        ok,
        "TIMING hub-worker at_unix_ms=1700000000123 request_id=7 command=Run class=core queue_depth=2 queue_us=12 exchange_us=3400 deadline_ms=3070 outcome=ok"
    );
    let timed_out = timing_line(
        &ExchangeTiming {
            at_unix_ms: 0,
            request_id: 8,
            depth: 0,
            queue_wait: Duration::ZERO,
            exchange: FROZEN.core,
            deadline: FROZEN.core,
        },
        &WorkerCommand::Run,
        &Err(WorkerError::Timeout),
    );
    assert!(timed_out.ends_with("outcome=timeout"), "{timed_out}");
    // Typed or fault error names worker code and knowledge, not message
    let failed = |error| {
        timing_line(
            &ExchangeTiming {
                at_unix_ms: 0,
                request_id: 9,
                depth: 0,
                queue_wait: Duration::ZERO,
                exchange: Duration::ZERO,
                deadline: FROZEN.core,
            },
            &WorkerCommand::Run,
            &Err(error),
        )
    };
    let head = "TIMING hub-worker at_unix_ms=0 request_id=9 command=Run class=core queue_depth=0 queue_us=0 exchange_us=0 deadline_ms=3070";
    let typed = failed(WorkerError::Typed {
        code: WorkerErrorCode::ReadFailed,
        message: "secret".to_owned(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    });
    assert_eq!(
        typed,
        format!("{head} outcome=typed code=read_failed target_state_uncertain=false")
    );
    let uncertain = failed(WorkerError::Typed {
        code: WorkerErrorCode::TargetOperationFailed,
        message: "secret".to_owned(),
        target_state_uncertain: TargetStateKnowledge::Uncertain,
        flash_unchanged: false,
        verify_effect: None,
    });
    assert_eq!(
        uncertain,
        format!("{head} outcome=typed code=target_operation_failed target_state_uncertain=true")
    );
    let fault = failed(WorkerError::WriteFault {
        code: WorkerErrorCode::AccessFault,
        message: "secret".to_owned(),
        target_state_uncertain: TargetStateKnowledge::Uncertain,
        address: 0x2000_0000,
        completed_bytes: 4,
    });
    assert_eq!(
        fault,
        format!("{head} outcome=writefault code=access_fault target_state_uncertain=true")
    );
}

// Timing line of command and result on a fixed exchange
fn exchange_line(
    request_id: u64,
    exchange_us: u64,
    command: &WorkerCommand,
    result: &Result<WorkerReply, WorkerError>,
) -> String {
    timing_line(
        &ExchangeTiming {
            at_unix_ms: 1_700_000_000_123,
            request_id,
            depth: 0,
            queue_wait: Duration::from_micros(5),
            exchange: Duration::from_micros(exchange_us),
            deadline: FROZEN.short,
        },
        command,
        result,
    )
}

#[test]
fn rtt_poll_timing_lines_end_with_the_bytes_drained() {
    let poll = WorkerCommand::RttPoll {
        channel: 0,
        max_bytes: opi_protocol::RttReadBytes::new(1216).unwrap(),
    };
    let line = |result| exchange_line(11, 9100, &poll, &result);
    let drained = line(Ok(WorkerReply::RttData {
        channel: 0,
        data: vec![b'.'; 1216],
        lost: 0,
    }));
    assert!(
        drained.starts_with(
            "TIMING hub-worker at_unix_ms=1700000000123 request_id=11 command=RttPoll "
        ),
        "{drained}"
    );
    assert!(
        drained.ends_with(" exchange_us=9100 deadline_ms=5000 outcome=ok bytes=1216"),
        "{drained}"
    );
    let empty = line(Ok(WorkerReply::RttData {
        channel: 0,
        data: Vec::new(),
        lost: 0,
    }));
    assert!(empty.ends_with(" outcome=ok bytes=0"), "{empty}");
    let failed = line(Err(WorkerError::Timeout));
    assert!(failed.ends_with(" outcome=timeout"), "{failed}");
}

// RTT attach line ends with its up channels, lowest first
#[test]
fn an_rtt_attach_timing_line_ends_with_its_up_channels() {
    let attach = WorkerCommand::RttAttach {
        scan: opi_protocol::RttScan::Ram,
    };
    let line = |numbers: &[u32]| {
        let up_channels = numbers.iter().copied().map(up_channel).collect();
        exchange_line(
            12,
            9100,
            &attach,
            &Ok(WorkerReply::RttAttached {
                up_channels,
                down_channels: Vec::new(),
                control_block: None,
            }),
        )
    };
    let listed = line(&[1, 0]);
    assert!(listed.ends_with(" outcome=ok up_channels=0,1"), "{listed}");
    let none = line(&[]);
    assert!(none.ends_with(" outcome=ok up_channels="), "{none}");
}

// Status line ends with the core state (none on an error)
#[test]
fn status_timing_lines_end_with_the_core_state() {
    let line = |result| exchange_line(13, 800, &WorkerCommand::Status, &result);
    for (run_state, word) in [
        (WorkerRunState::Running, "running"),
        (WorkerRunState::Halted, "halted"),
        (WorkerRunState::LockedUp, "locked_up"),
    ] {
        let status = line(Ok(WorkerReply::Status {
            run_state,
            stop_reason: None,
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        }));
        assert!(
            status.starts_with(
                "TIMING hub-worker at_unix_ms=1700000000123 request_id=13 command=Status "
            ),
            "{status}"
        );
        assert!(
            status.ends_with(&format!(
                " exchange_us=800 deadline_ms=5000 outcome=ok run_state={word}"
            )),
            "{status}"
        );
    }
    let failed = line(Err(WorkerError::Timeout));
    assert!(failed.ends_with(" outcome=timeout"), "{failed}");
}

// Only an RTT poll adds bytes: other data replies keep the old line
#[test]
fn a_memory_read_timing_line_has_no_bytes_field() {
    let read = timing_line(
        &ExchangeTiming {
            at_unix_ms: 1_700_000_000_123,
            request_id: 12,
            depth: 1,
            queue_wait: Duration::from_micros(7),
            exchange: Duration::from_micros(2100),
            deadline: FROZEN.memory,
        },
        &WorkerCommand::ReadMemory {
            address: 0x2000_0000,
            length: 64,
            access_width: None,
        },
        &Ok(WorkerReply::Memory {
            address: 0x2000_0000,
            data: vec![0; 64],
        }),
    );
    assert!(
        read.starts_with(
            "TIMING hub-worker at_unix_ms=1700000000123 request_id=12 command=ReadMemory "
        ),
        "{read}"
    );
    assert!(
        read.ends_with(" queue_depth=1 queue_us=7 exchange_us=2100 deadline_ms=16000 outcome=ok"),
        "{read}"
    );
}

#[test]
fn restart_lines_carry_every_part_and_the_outcome() {
    let spawn = SpawnTiming {
        start: Duration::from_micros(800),
        hello: Duration::from_micros(1500),
    };
    let line = |cause, outcome, ending| {
        restart_line(
            1_700_000_000_123,
            3,
            &cause,
            Duration::from_micros(200),
            &spawn,
            Duration::from_micros(2600),
            outcome,
            ending,
        )
    };
    assert_eq!(
        line(
            WorkerError::Timeout,
            RestartOutcome::Ok,
            Ending::Stopped(Stop::Released)
        ),
        "TIMING hub-worker-restart at_unix_ms=1700000000123 generation=3 cause=timeout kill_us=200 spawn_us=800 hello_us=1500 total_us=2600 outcome=ok stop=released"
    );
    let failed = line(
        WorkerError::Malformed("x".into()),
        RestartOutcome::Failed,
        Ending::Terminated,
    );
    assert!(
        failed.contains(" cause=malformed ") && failed.ends_with(" outcome=failed stop=terminated"),
        "{failed}"
    );
    let exhausted = line(
        WorkerError::Crashed,
        RestartOutcome::Exhausted,
        Ending::Stopped(Stop::Killed),
    );
    assert!(
        exhausted.contains(" cause=crashed ")
            && exhausted.ends_with(" outcome=exhausted stop=killed"),
        "{exhausted}"
    );
    let exited = line(
        WorkerError::Timeout,
        RestartOutcome::Ok,
        Ending::Stopped(Stop::Exited),
    );
    assert!(exited.ends_with(" outcome=ok stop=exited"), "{exited}");
}

#[test]
fn session_worker_lines_name_the_session_pid_generation_and_event() {
    let session = SessionId::from_be_bytes(0xab_u128.to_be_bytes());
    let start = session_worker_line(
        7,
        session,
        4321,
        1,
        WorkerEvent::Start,
        WorkerPriority::AboveNormal,
    );
    assert_eq!(
        start,
        format!(
            "TIMING hub-session-worker at_unix_ms=7 session={session} pid=4321 generation=1 event=start priority=above-normal"
        )
    );
    let restart = session_worker_line(
        9,
        session,
        99,
        2,
        WorkerEvent::Restart,
        WorkerPriority::Normal,
    );
    assert!(
        restart.ends_with(" pid=99 generation=2 event=restart priority=normal"),
        "{restart}"
    );
}

#[test]
fn the_supervisor_counts_commands_ahead_in_its_channel() {
    const CAPACITY: usize = 2;
    let (sender, requests) = mpsc::sync_channel(CAPACITY);
    let inner = Inner {
        sender,
        generation: Arc::new(AtomicU64::new(1)),
        interrupt: Arc::new(Mutex::new(None)),
        queued: Arc::new(AtomicUsize::new(0)),
        tag: Arc::new(WorkerTag::default()),
        clock: Arc::new(ProbeClock::new(FROZEN)),
    };
    let send = || {
        inner.send_command(
            WorkerCommand::Run,
            Duration::from_secs(1),
            Respond::Plain(mpsc::channel().0),
            WhenFull::Refuse,
            None,
        )
    };
    send().unwrap();
    send().unwrap();
    // Refused command not counted as waiting
    assert_eq!(send(), Err(WorkerError::QueueFull));
    assert_eq!(inner.queued.load(Ordering::Acquire), CAPACITY);
    let depths: Vec<_> = requests
        .try_iter()
        .map(|request| match request {
            Request::Command { depth, .. } => depth,
            Request::Shutdown { .. } | Request::Keep { .. } => unreachable!(),
        })
        .collect();
    assert_eq!(depths, [0, 1]);
}

// Requests this thread queued: two sent count 2, a refused one none
// Take resets the count
#[test]
fn the_thread_counts_the_worker_requests_it_queued_until_taken() {
    let (sender, _requests) = mpsc::sync_channel(2);
    let inner = Inner {
        sender,
        generation: Arc::new(AtomicU64::new(1)),
        interrupt: Arc::new(Mutex::new(None)),
        queued: Arc::new(AtomicUsize::new(0)),
        tag: Arc::new(WorkerTag::default()),
        clock: Arc::new(ProbeClock::new(FROZEN)),
    };
    let send = || {
        inner.send_command(
            WorkerCommand::Run,
            Duration::from_secs(1),
            Respond::Plain(mpsc::channel().0),
            WhenFull::Refuse,
            None,
        )
    };
    let _ = take_exchanges();
    send().unwrap();
    send().unwrap();
    assert_eq!(send(), Err(WorkerError::QueueFull));
    assert_eq!(take_exchanges(), 2);
    assert_eq!(take_exchanges(), 0);
}

// A start cutoff is passed at its exact instant, not only after it
#[test]
fn a_request_is_expired_at_exactly_its_cutoff() {
    let cutoff = Instant::now();
    assert!(start_expired(Some(cutoff), cutoff));
    assert!(start_expired(
        Some(cutoff),
        cutoff + Duration::from_nanos(1)
    ));
    assert!(!start_expired(
        Some(cutoff + Duration::from_nanos(1)),
        cutoff
    ));
    assert!(!start_expired(None, cutoff));
}

#[test]
fn commands_get_their_frozen_class_deadline() {
    for command in [
        WorkerCommand::Run,
        WorkerCommand::Step,
        WorkerCommand::ListRegisters,
        WorkerCommand::BreakpointClear { address: 0 },
        WorkerCommand::Cancel {
            target_request_id: 1,
        },
    ] {
        assert_eq!(FROZEN.for_command(&command), FROZEN.core, "{command:?}");
    }
    let read = WorkerCommand::ReadMemory {
        address: 0,
        length: 4,
        access_width: None,
    };
    let attach = WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: true,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    };
    assert_eq!(
        FROZEN.for_command(&WorkerCommand::Detach),
        FROZEN.release_bound()
    );
    assert_eq!(FROZEN.for_command(&WorkerCommand::Reset), FROZEN.short);
    assert_eq!(FROZEN.for_command(&read), FROZEN.memory);
    assert_eq!(FROZEN.for_command(&attach), FROZEN.attach);
    let erase = WorkerCommand::FlashErase {
        erase_all: false,
        region: opi_protocol::FlashRegion::Main,
        authorize_destructive: true,
        range: None,
    };
    // Watch times a flash, so a plain flash send gets memory
    assert_eq!(FROZEN.for_command(&erase), FROZEN.memory);
}

// Discovery deadline is own 5 s (a class change does not move it)
#[test]
fn the_discovery_deadline_is_its_own_five_seconds() {
    assert_eq!(SupervisorConfig::DISCOVERY_DEADLINE, Duration::from_secs(5));
}

// Frozen provisional worker deadlines
#[test]
fn frozen_deadlines_are_the_decided_values() {
    let program = WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: "firmware.hex".into(),
        format: opi_protocol::ImageFormat::Hex,
        base_address: None,
        verify: true,
        runs: Vec::new(),
        reset: opi_protocol::ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    };
    let erase = WorkerCommand::FlashErase {
        erase_all: false,
        region: opi_protocol::FlashRegion::Main,
        authorize_destructive: true,
        range: None,
    };
    let attach = WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: false,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    };
    // A plain flash send with no idle gets the memory value
    assert_eq!(FROZEN.for_command(&program), Duration::from_secs(16));
    assert_eq!(FROZEN.for_command(&erase), Duration::from_secs(16));
    assert_eq!(
        FROZEN.for_command(&WorkerCommand::Run),
        Duration::from_millis(3070)
    );
    assert_eq!(FROZEN.for_command(&attach), Duration::from_secs(16));
    assert_eq!(FROZEN.for_command(&read_memory()), Duration::from_secs(16));
    assert_eq!(
        FROZEN.for_command(&WorkerCommand::Detach),
        Duration::from_secs(16)
    );
    assert_eq!(
        FROZEN.for_command(&WorkerCommand::Status),
        Duration::from_secs(5)
    );
    // No frozen flash idle (the session step times its flash)
    assert_eq!(FROZEN.flash_idle, None);
}

// Reported flash step sets flash idle to it plus the 2 s margin
// Test override wins over a step, no step gives no idle
#[test]
fn a_reported_flash_step_sets_the_flash_idle_deadline() {
    let idle = |seconds| {
        FROZEN
            .flash_idle_for(Some(Duration::from_secs(seconds)))
            .unwrap()
    };
    assert_eq!(idle(30), Duration::from_secs(32));
    assert_eq!(idle(30), idle(0) + Duration::from_secs(30));
    assert_eq!(idle(0), Duration::from_secs(2));
    assert_eq!(FROZEN.flash_idle_for(None), None);
    let fixed = Duration::from_millis(700);
    let overridden = CommandDeadlines {
        flash_idle: Some(fixed),
        ..FROZEN
    };
    assert_eq!(
        overridden.flash_idle_for(Some(Duration::from_secs(30))),
        Some(fixed)
    );
    assert_eq!(overridden.flash_idle_for(None), Some(fixed));
}

#[test]
fn a_probe_timeout_extends_the_deadline_up_to_the_halt_envelope() {
    let envelope = Duration::from_secs(5);
    let halt = |timeout_ms| FROZEN.for_command(&WorkerCommand::Halt { timeout_ms });
    assert_eq!(halt(0), FROZEN.core);
    assert_eq!(halt(1000), Duration::from_millis(3070));
    assert_eq!(halt(60_000), envelope);
    assert_eq!(halt(u64::MAX), envelope);
    let reset_halt = WorkerCommand::ResetHalt { timeout_ms: 60_000 };
    assert_eq!(FROZEN.for_command(&reset_halt), envelope);
}

// Test exchange max wait
const CANCEL_LINE_WAIT: Duration = Duration::from_secs(5);
// Ack deadline test watch sets on yes
const CANCEL_LINE_ACK: Duration = Duration::from_millis(50);

fn erase_command() -> WorkerCommand {
    WorkerCommand::FlashErase {
        erase_all: false,
        region: opi_protocol::FlashRegion::Main,
        authorize_destructive: true,
        range: None,
    }
}

fn reply_line(generation: u64, request_id: u64, body: WorkerReply) -> Input {
    let reply = ReplyEnvelope {
        version: WORKER_IPC_VERSION,
        generation,
        request_id,
        body,
    };
    Input::Line(Ok(serde_json::to_string(&reply).unwrap()))
}

// Watch saying yes to cancel ask yes_at, due CANCEL_LINE_ACK later
// Counts what exchange asked and told
struct CancelLineWatch {
    yes_at: Option<usize>,
    asked: usize,
    acked: usize,
    until: Instant,
}

impl CancelLineWatch {
    fn new(yes_at: Option<usize>) -> Self {
        Self {
            yes_at,
            asked: 0,
            acked: 0,
            until: Instant::now() + CANCEL_LINE_WAIT,
        }
    }
}

impl Watch for CancelLineWatch {
    fn start(&mut self, sent: Instant) {
        self.until = sent + CANCEL_LINE_WAIT;
    }

    fn next(&self) -> Instant {
        self.until
    }

    fn report(&mut self, _: &WorkerReply, _: Instant) {}

    fn cancel(&mut self, now: Instant) -> bool {
        self.asked += 1;
        let yes = self.yes_at == Some(self.asked);
        if yes {
            self.until = now + CANCEL_LINE_ACK;
        }
        yes
    }

    fn acked(&mut self) {
        self.acked += 1;
        self.until = Instant::now() + CANCEL_LINE_WAIT;
    }

    fn finish(self: Box<Self>, _: Result<WorkerReply, WorkerError>) {}
}

// Watched flash writes one cancel line on watch yes, however many wakes
// Ack goes to watch, caller gets the flash cancelled reply
#[test]
fn a_watched_flash_writes_one_cancel_line_and_hands_its_ack_to_the_watch() {
    let (lines, input) = mpsc::channel();
    let flash = envelope(1, erase_command());
    for _ in 0..2 {
        lines.send(Input::Cancel).unwrap();
    }
    let mut written = Vec::new();
    let mut watch = CancelLineWatch::new(Some(2));
    let reply = exchange_over(
        &mut |line: &CommandEnvelope| {
            written.push(line.clone());
            if let WorkerCommand::Cancel { target_request_id } = line.body {
                let ack = WorkerReply::CancelAck {
                    target_request_id,
                    will_stop: true,
                };
                lines
                    .send(reply_line(line.generation, line.request_id, ack))
                    .unwrap();
                let stopped = WorkerReply::Cancelled {
                    target_request_id,
                    completed_bytes: 0,
                };
                lines
                    .send(reply_line(line.generation, target_request_id, stopped))
                    .unwrap();
            }
            Ok(())
        },
        &input,
        &flash,
        WATCHED_TIMEOUT,
        Some(&mut watch),
        CancelWaits::of(FROZEN, None),
    )
    .unwrap();
    assert_eq!(written.len(), 2, "{written:?}");
    assert_eq!(written[0], flash);
    assert_eq!(
        written[1].body,
        WorkerCommand::Cancel {
            target_request_id: flash.request_id
        }
    );
    assert_eq!(written[1].generation, flash.generation);
    assert_ne!(written[1].request_id, flash.request_id);
    assert_eq!(watch.acked, 1);
    // Asked until its yes, never after its one cancel line
    assert_eq!(watch.asked, 2, "asked {} times", watch.asked);
    assert_eq!(reply.request_id, flash.request_id);
    assert_eq!(
        reply.body,
        WorkerReply::Cancelled {
            target_request_id: flash.request_id,
            completed_bytes: 0,
        }
    );
}

// No cancel line without watch yes, wakes or not
// Plain exchange (non-flash) has no watch so wake writes nothing
#[test]
fn no_cancel_line_is_written_without_the_watchs_yes() {
    let flashed = WorkerReply::FlashResult {
        bytes_written: 4,
        outcome: opi_protocol::FlashOutcome::Programmed,
        restarted: false,
        rtt_control_block: None,
        lowest_address: None,
        warnings: Vec::new(),
        reset_halted: false,
        verify_effect: None,
    };
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let acked = WorkerReply::Ack {
        stop_reason: None,
        watchpoints: Vec::new(),
        semihosting: None,
    };
    for (command, answer, watched) in [(erase_command(), flashed, true), (halt, acked, false)] {
        let (lines, input) = mpsc::channel();
        let sent = envelope(1, command);
        lines.send(Input::Cancel).unwrap();
        lines
            .send(reply_line(1, sent.request_id, answer.clone()))
            .unwrap();
        let mut written = Vec::new();
        let mut watch = CancelLineWatch::new(None);
        let reply = exchange_over(
            &mut |line: &CommandEnvelope| {
                written.push(line.clone());
                Ok(())
            },
            &input,
            &sent,
            FROZEN.for_command(&sent.body),
            watched.then_some(&mut watch as &mut dyn Watch),
            CancelWaits::of(FROZEN, None),
        )
        .unwrap();
        assert_eq!(written, std::slice::from_ref(&sent), "{:?}", sent.body);
        assert_eq!(reply.body, answer);
        assert_eq!(watch.acked, 0);
        if watched {
            assert!(watch.asked >= 2, "asked {} times", watch.asked);
        }
    }
}

// Unanswered cancel line by watch deadline ends exchange as timeout
// Restart and deadline_exceeded follow
#[test]
fn an_unanswered_cancel_line_times_the_exchange_out() {
    let (_lines, input) = mpsc::channel();
    let flash = envelope(1, erase_command());
    let mut written = Vec::new();
    let mut watch = CancelLineWatch::new(Some(1));
    let started = Instant::now();
    let result = exchange_over(
        &mut |line: &CommandEnvelope| {
            written.push(line.clone());
            Ok(())
        },
        &input,
        &flash,
        WATCHED_TIMEOUT,
        Some(&mut watch),
        CancelWaits::of(FROZEN, None),
    );
    assert!(matches!(result, Err(WorkerError::Timeout)), "{result:?}");
    assert!(
        started.elapsed() < CANCEL_LINE_WAIT,
        "{:?}",
        started.elapsed()
    );
    assert_eq!(written.len(), 2, "{written:?}");
}

// Deadline of the stop wait tests below
const STOP_WAIT_DEADLINE: Duration = Duration::from_millis(100);
// Stop waits of those tests (the chunk term well over the ack)
const STOP_WAITS: CancelWaits = CancelWaits {
    ack: Duration::from_millis(300),
    stop: Duration::from_millis(1500),
};

fn memory_read() -> WorkerCommand {
    WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    }
}

// Read past its deadline, its cancel answered as told
//   ack: will_stop of the cancel ack (None when never acked)
//   stopped: send its cancelled reply after the ack
//   return: exchange result and its time from the send
fn deadline_stop(ack: Option<bool>, stopped: bool) -> (Result<WorkerReply, WorkerError>, Duration) {
    let (lines, input) = mpsc::channel();
    let read = envelope(1, memory_read());
    let mut cancels = 0;
    let started = Instant::now();
    let result = exchange_over(
        &mut |line: &CommandEnvelope| {
            let WorkerCommand::Cancel { target_request_id } = line.body else {
                return Ok(());
            };
            cancels += 1;
            if let Some(will_stop) = ack {
                let acked = WorkerReply::CancelAck {
                    target_request_id,
                    will_stop,
                };
                lines
                    .send(reply_line(line.generation, line.request_id, acked))
                    .unwrap();
            }
            if stopped {
                let cancelled = WorkerReply::Cancelled {
                    target_request_id,
                    completed_bytes: 0,
                };
                lines
                    .send(reply_line(line.generation, target_request_id, cancelled))
                    .unwrap();
            }
            Ok(())
        },
        &input,
        &read,
        STOP_WAIT_DEADLINE,
        None,
        STOP_WAITS,
    );
    let took = started.elapsed();
    assert_eq!(cancels, 1, "one cancel line per exchange");
    (result.map(|reply| reply.body), took)
}

// Deadline cancel waits only as long as its answer allows
#[test]
fn a_deadline_cancel_is_waited_on_only_as_long_as_its_answer_allows() {
    let (unacked, took) = deadline_stop(None, false);
    assert_eq!(unacked, Err(WorkerError::Timeout));
    assert!(took >= STOP_WAIT_DEADLINE + STOP_WAITS.ack, "{took:?}");
    assert!(took < STOP_WAIT_DEADLINE + STOP_WAITS.stop, "{took:?}");
    let (refused, took) = deadline_stop(Some(false), false);
    assert_eq!(refused, Err(WorkerError::Timeout));
    assert!(took >= STOP_WAIT_DEADLINE, "{took:?}");
    assert!(took < STOP_WAIT_DEADLINE + STOP_WAITS.ack, "{took:?}");
    let (never, took) = deadline_stop(Some(true), false);
    assert_eq!(never, Err(WorkerError::Timeout));
    assert!(took >= STOP_WAIT_DEADLINE + STOP_WAITS.stop, "{took:?}");
    assert!(
        took < STOP_WAIT_DEADLINE + STOP_WAITS.stop + STOP_WAITS.ack,
        "{took:?}"
    );
    let (stopped, took) = deadline_stop(Some(true), true);
    assert_eq!(
        stopped,
        Err(WorkerError::DeadlineStopped { completed_bytes: 0 })
    );
    assert!(took < STOP_WAIT_DEADLINE + STOP_WAITS.ack, "{took:?}");
}

// How the pipe is lost once the stop sends its cancel
#[derive(Clone, Copy, Debug)]
enum Lost {
    CancelWrite,
    ReadAfterCancel,
    ChannelClosed,
}

const LOST_EVERY_WAY: [Lost; 3] = [
    Lost::CancelWrite,
    Lost::ReadAfterCancel,
    Lost::ChannelClosed,
];

fn lost_pipe() -> WorkerError {
    WorkerError::Ipc(IpcFailure::text("pipe lost"))
}

// Read stopped for why, its pipe then lost as lost says
fn stop_then_lose(why: StopWhy, lost: Lost) -> Result<WorkerReply, WorkerError> {
    let (lines, input) = mpsc::channel();
    let timeout = match why {
        StopWhy::Abort => {
            lines.send(Input::Line(Err(WorkerError::Aborted))).unwrap();
            ABORT_RELEASE_BOUND
        }
        StopWhy::Deadline => STOP_WAIT_DEADLINE,
    };
    let mut sender = Some(lines);
    exchange_over(
        &mut |line: &CommandEnvelope| {
            if !matches!(line.body, WorkerCommand::Cancel { .. }) {
                return Ok(());
            }
            match lost {
                Lost::CancelWrite => return Err(lost_pipe()),
                Lost::ReadAfterCancel => {
                    let sender = sender.as_ref().unwrap();
                    sender.send(Input::Line(Err(lost_pipe()))).unwrap();
                }
                Lost::ChannelClosed => drop(sender.take()),
            }
            Ok(())
        },
        &input,
        &envelope(1, memory_read()),
        timeout,
        None,
        STOP_WAITS,
    )
    .map(|reply| reply.body)
}

// Lost pipe during an abort stop answers aborted however it was lost
#[test]
fn a_lost_pipe_during_an_abort_stop_answers_aborted() {
    for lost in LOST_EVERY_WAY {
        let result = stop_then_lose(StopWhy::Abort, lost);
        assert_eq!(result, Err(WorkerError::Aborted), "{lost:?}");
    }
}

// Lost pipe during a deadline stop keeps its own error
#[test]
fn a_lost_pipe_during_a_deadline_stop_keeps_its_error() {
    let kept = [lost_pipe(), lost_pipe(), WorkerError::Crashed];
    for (lost, error) in LOST_EVERY_WAY.into_iter().zip(kept) {
        let result = stop_then_lose(StopWhy::Deadline, lost);
        assert_eq!(result, Err(error), "{lost:?}");
    }
}

// Endless worker output with no newline (counts bytes read from it)
struct NoNewline {
    left: usize,
    read: Arc<AtomicUsize>,
}

impl Read for NoNewline {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let count = buf.len().min(self.left);
        buf[..count].fill(b'a');
        self.left -= count;
        self.read.fetch_add(count, Ordering::SeqCst);
        Ok(count)
    }
}

// Read buffer of one fill past the line limit
const READ_BUFFER_BYTES: usize = 8 * 1024;
const OVERSIZED_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

// Lines read_lines hands the driver until its output ends
fn lines_read(stdout: impl Read) -> Vec<Result<String, WorkerError>> {
    let (sender, received) = mpsc::channel();
    read_lines(stdout, &sender);
    drop(sender);
    received
        .into_iter()
        .map(|input| match input {
            Input::Line(line) => line,
            Input::Cancel | Input::Abort(_) => panic!("read_lines sent a cancel wake"),
        })
        .collect()
}

#[test]
fn a_worker_line_over_the_cap_ends_the_read_without_reading_on() {
    let read = Arc::new(AtomicUsize::new(0));
    let lines = lines_read(NoNewline {
        left: OVERSIZED_OUTPUT_BYTES,
        read: Arc::clone(&read),
    });
    assert_eq!(lines, [Err(WorkerError::Malformed("line too long".into()))]);
    let bound = MAX_IPC_LINE_BYTES + 2 + READ_BUFFER_BYTES;
    let read = read.load(Ordering::SeqCst);
    assert!(read <= bound, "read {read} bytes, bound {bound}");
}

#[test]
fn a_worker_line_not_utf8_is_an_ipc_error() {
    let lines = lines_read(&b"{\xff}\n"[..]);
    assert_eq!(
        lines,
        [Err(WorkerError::Ipc(
            "stream did not contain valid UTF-8".into()
        ))]
    );
}

// Limit is the cap plus a CRLF, so no empty line follows either ending
#[test]
fn a_worker_line_of_exactly_the_cap_arrives_whole_with_either_ending() {
    for ending in [&b"\r\n"[..], b"\n"] {
        let mut output = vec![b'a'; MAX_IPC_LINE_BYTES];
        output.extend_from_slice(ending);
        let lines = lines_read(&output[..]);
        assert_eq!(lines.len(), 1, "{ending:?}");
        let line = lines[0].as_ref().unwrap();
        assert_eq!(line.len(), MAX_IPC_LINE_BYTES, "{ending:?}");
    }
}

// Envelope whose JSON is cap plus over bytes (body padded)
fn padded_envelope(over: usize) -> CommandEnvelope {
    let envelope = |pad: String| CommandEnvelope {
        version: WORKER_IPC_VERSION,
        generation: 1,
        request_id: 7,
        body: WorkerCommand::ReadRegister { name: pad },
    };
    let bare = serde_json::to_vec(&envelope(String::new())).unwrap().len();
    envelope("A".repeat(MAX_IPC_LINE_BYTES + over - bare))
}

// Line of exactly the cap is sent with one newline
// One byte over is refused with no bytes, message names both sizes
#[test]
fn a_line_over_the_ipc_cap_is_refused_before_anything_is_sent() {
    let at_cap = padded_envelope(0);
    let line = encode_line(&at_cap).unwrap();
    assert_eq!(line.len(), MAX_IPC_LINE_BYTES + 1);
    assert_eq!(line.last(), Some(&b'\n'));
    let sent: CommandEnvelope = serde_json::from_slice(&line[..MAX_IPC_LINE_BYTES]).unwrap();
    assert_eq!(sent, at_cap);

    let refused = encode_line(&padded_envelope(1)).unwrap_err();
    let WorkerError::LineTooLong { bytes } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(bytes, MAX_IPC_LINE_BYTES + 1);
    assert_eq!(
        refused.to_string(),
        format!(
            "worker command line is {} bytes, over the {MAX_IPC_LINE_BYTES}-byte IPC line cap",
            MAX_IPC_LINE_BYTES + 1
        )
    );
}

// Set only in stop-row child process (stop lines go to its stderr)
const STOP_CHILD: &str = "OPI_HUB_TEST_STOP_CHILD";
// Child run bound (slowest case waits out a 5 s worker exit)
const STOP_CHILD_BOUND: Duration = Duration::from_mins(1);
// Scripted worker start bound (starts under load are slow)
const SCRIPTED_START: Duration = Duration::from_secs(27);
// Scripted slow-shutdown release delay (its SLOW_SHUTDOWN)
const SCRIPTED_SLOW_RELEASE: Duration = Duration::from_millis(1500);
// Scripted ignore-shutdown run time after Shutdown, then exit unanswered
const SCRIPTED_IGNORED_LIFETIME: Duration = Duration::from_secs(5);
// Scripted slow-read answer delay (its SLOW_HELLO)
const SCRIPTED_SLOW_READ: Duration = Duration::from_millis(1500);
// Release bound with room for the slow read after an abort
const ABORT_RELEASE_BOUND: Duration = Duration::from_secs(3);
// Wait for a stop line after the last worker log line (exit, reap)
const STOP_LINE_SETTLE: Duration = Duration::from_secs(1);
// Gap between heartbeat samples (scripted heartbeat is every 10 ms)
const HEARTBEAT_SETTLE: Duration = Duration::from_millis(200);

fn in_stop_child() -> bool {
    std::env::var_os(STOP_CHILD).is_some()
}

// One supervisor stop line
#[derive(Debug)]
struct StopLine {
    word: String,
    after: Duration,
    class: String,
}

// Stop lines in order (libtest may print before one on its line)
fn stop_lines(stderr: &str) -> Vec<StopLine> {
    stderr
        .lines()
        .filter_map(|line| line.find("stop: worker generation ").map(|at| &line[at..]))
        .map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let [_, _, _, _, word, "after", ms, "ms", class, ..] = parts[..] else {
                panic!("stop line out of shape: {line}");
            };
            StopLine {
                word: word.into(),
                after: Duration::from_millis(ms.parse().unwrap()),
                class: class.strip_prefix("class=").unwrap().into(),
            }
        })
        .collect()
}

// stop= value of each restart line in order
fn restart_stops(stderr: &str) -> Vec<String> {
    stderr
        .lines()
        .filter(|line| line.contains("TIMING hub-worker-restart "))
        .map(|line| {
            line.rsplit_once(" stop=")
                .unwrap_or_else(|| panic!("no stop in {line}"))
                .1
                .into()
        })
        .collect()
}

// Command log path in temp folder, unique per call
fn command_log(label: &str) -> std::path::PathBuf {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("opi-hub-stop-{label}-{unique}.log"))
}

fn scripted(args: &[&str], deadlines: CommandDeadlines) -> WorkerSupervisor {
    WorkerSupervisor::start(SupervisorConfig {
        program: WorkerProgram::scripted(opi_spawn::scripted_worker(), args),
        queue_capacity: 4,
        startup_timeout: SCRIPTED_START,
        deadlines,
        max_restarts: 4,
        discovery_deadline: SCRIPTED_START,
    })
    .unwrap()
}

fn attach(worker: &WorkerSupervisor) {
    attach_at(worker, None);
}

fn read_memory() -> WorkerCommand {
    WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    }
}

// Worker answering its Shutdown inside the bound exits on its own
// Slow release waited for, not killed
#[test]
fn a_worker_that_answers_its_shutdown_in_the_bound_is_released_not_killed() {
    let bound = Duration::from_secs(3);
    if in_stop_child() {
        let log = command_log("slow-shutdown");
        let path = log.to_str().unwrap();
        let worker = scripted(
            &["slow-shutdown", "--command-log", path],
            CommandDeadlines::uniform(bound),
        );
        assert_eq!(worker.shutdown(), Ok(()));
        assert_eq!(logged(&log), ["hello", "shutdown"]);
        let _ = std::fs::remove_file(&log);
        return;
    }
    let stderr = child_stderr(
        "worker::tests::a_worker_that_answers_its_shutdown_in_the_bound_is_released_not_killed",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let stops = stop_lines(&stderr);
    assert_eq!(stops.len(), 1, "{stderr}");
    assert_eq!(
        (stops[0].word.as_str(), stops[0].class.as_str()),
        ("released", "none"),
        "{stderr}"
    );
    assert!(stops[0].after >= SCRIPTED_SLOW_RELEASE, "{stderr}");
    assert!(stops[0].after < bound, "{stderr}");
}

// Worker not answering its Shutdown is killed at the bound, not before
// Caller told it failed, worker writes nothing after
#[test]
fn a_worker_that_never_answers_its_shutdown_is_killed_at_the_bound() {
    let bound = Duration::from_secs(1);
    if in_stop_child() {
        let log = command_log("ignore-shutdown");
        let path = log.to_str().unwrap();
        let worker = scripted(
            &["ignore-shutdown", "--command-log", path],
            CommandDeadlines::uniform(bound),
        );
        assert!(worker.shutdown().is_err());
        let heartbeats = || logged(&log).iter().filter(|l| *l == "heartbeat").count();
        let before = heartbeats();
        thread::sleep(HEARTBEAT_SETTLE);
        assert!(before > 0, "the worker never reached the shutdown");
        assert_eq!(heartbeats(), before, "the worker still runs after its stop");
        let _ = std::fs::remove_file(&log);
        return;
    }
    let stderr = child_stderr(
        "worker::tests::a_worker_that_never_answers_its_shutdown_is_killed_at_the_bound",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let stops = stop_lines(&stderr);
    assert_eq!(stops.len(), 1, "{stderr}");
    assert_eq!(
        (stops[0].word.as_str(), stops[0].class.as_str()),
        ("killed", "none"),
        "{stderr}"
    );
    assert!(stops[0].after >= bound, "{stderr}");
}

// Worker exiting unasked inside the bound is not killed again
// Stop ends at its exit, not at the bound
#[test]
fn a_worker_that_exits_without_answering_is_not_killed_or_waited_on() {
    let bound = Duration::from_secs(9);
    if in_stop_child() {
        let worker = scripted(&["ignore-shutdown"], CommandDeadlines::uniform(bound));
        let asked = Instant::now();
        assert!(worker.shutdown().is_err());
        assert!(asked.elapsed() < bound, "{:?}", asked.elapsed());
        return;
    }
    let stderr = child_stderr(
        "worker::tests::a_worker_that_exits_without_answering_is_not_killed_or_waited_on",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let stops = stop_lines(&stderr);
    assert_eq!(stops.len(), 1, "{stderr}");
    assert_eq!(
        (stops[0].word.as_str(), stops[0].class.as_str()),
        ("exited", "none"),
        "{stderr}"
    );
    assert!(stops[0].after >= SCRIPTED_IGNORED_LIFETIME, "{stderr}");
    assert!(stops[0].after < bound, "{stderr}");
}

// Fields of first timing line with this prefix holding needle
fn timing_fields<'a>(
    stderr: &'a str,
    prefix: &str,
    needle: &str,
) -> std::collections::BTreeMap<&'a str, &'a str> {
    stderr
        .lines()
        .filter_map(|line| line.find(prefix).map(|at| &line[at..]))
        .find(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("no {prefix}line with {needle} in {stderr}"))
        .split_whitespace()
        .skip(2)
        .filter_map(|part| part.split_once('='))
        .collect()
}

// Slow read ended by the reap (exchange and kill from before it)
fn waited_out_the_read(exchange: Duration, kill: Duration) -> bool {
    exchange + kill >= SCRIPTED_SLOW_READ
}

// Session worker lines in order as (session, pid, generation, event)
fn session_worker_lines(stderr: &str) -> Vec<(String, u32, u64, String)> {
    stderr
        .lines()
        .filter_map(|line| {
            line.find("TIMING hub-session-worker ")
                .map(|at| &line[at..])
        })
        .map(|line| {
            let fields: std::collections::BTreeMap<&str, &str> = line
                .split_whitespace()
                .skip(2)
                .filter_map(|part| part.split_once('='))
                .collect();
            (
                fields["session"].to_owned(),
                fields["pid"].parse().unwrap(),
                fields["generation"].parse().unwrap(),
                fields["event"].to_owned(),
            )
        })
        .collect()
}

// Timeout restart on a supervisor tagged or not
fn restart_once(tag: Option<SessionId>) {
    let deadline = Duration::from_millis(1200);
    let worker = scripted(
        &["slow-read"],
        CommandDeadlines {
            flash_idle: Some(deadline),
            ..CommandDeadlines::uniform(deadline)
        },
    );
    if let Some(session) = tag {
        worker.tag_session(session);
        // Second tag keeps the first and writes nothing
        worker.tag_session(SessionId::from_be_bytes(0x35a_u128.to_be_bytes()));
    }
    attach(&worker);
    assert_eq!(worker.request(read_memory()), Err(WorkerError::Timeout));
    attach(&worker);
    assert_eq!(worker.shutdown(), Ok(()));
}

// Tagged worker writes a start line then a restart line with new pid
// Untagged supervisor restarts with no line
#[test]
fn a_tagged_worker_writes_its_start_and_each_restart_with_the_new_pid() {
    let session = SessionId::from_be_bytes(0x359_u128.to_be_bytes());
    if in_stop_child() {
        restart_once(None);
        restart_once(Some(session));
        return;
    }
    let stderr = child_stderr(
        "worker::tests::a_tagged_worker_writes_its_start_and_each_restart_with_the_new_pid",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let lines = session_worker_lines(&stderr);
    assert_eq!(restart_stops(&stderr).len(), 2, "{stderr}");
    let [(first, started, 1, start), (second, restarted, 2, restart)] = &lines[..] else {
        panic!("two lines at generations 1 and 2 expected: {stderr}");
    };
    assert_eq!(
        (start.as_str(), restart.as_str()),
        ("start", "restart"),
        "{stderr}"
    );
    assert_eq!(
        (first, second),
        (&session.to_string(), &session.to_string())
    );
    assert!(*started != 0 && started != restarted, "{stderr}");
}

// Timing off: untagged worker stops with session=- and no start line
// Tagged one writes start, stop with pid and session, then new start
#[test]
fn a_restart_writes_the_stop_and_start_lines_keyed_by_session_with_timing_off() {
    let session = SessionId::from_be_bytes(0x35b_u128.to_be_bytes());
    if in_stop_child() {
        eprintln!("case untagged");
        restart_once(None);
        eprintln!("case tagged");
        restart_once(Some(session));
        eprintln!("case done");
        return;
    }
    let stderr = child_stderr(
        "worker::tests::a_restart_writes_the_stop_and_start_lines_keyed_by_session_with_timing_off",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        false,
    );
    let part = |from: &str, to: &str| {
        let start = stderr.find(from).unwrap_or_else(|| panic!("{stderr}"));
        &stderr[start..stderr.find(to).unwrap_or_else(|| panic!("{stderr}"))]
    };
    // (head, pid, session) of each stop and start line in order
    let keyed = |text: &str| -> Vec<(String, u32, String)> {
        text.lines()
            .filter_map(|line| {
                let at = line
                    .find("stop: worker generation ")
                    .or_else(|| line.find("start: session "))?;
                let line = &line[at..];
                if let Some(rest) = line.strip_prefix("start: session ") {
                    let (id, pid) = rest.split_once(": worker pid ").unwrap();
                    return Some(("start".into(), pid.trim().parse().unwrap(), id.into()));
                }
                let field = |key: &str| {
                    line.split_whitespace()
                        .find_map(|part| part.strip_prefix(key))
                        .unwrap_or_else(|| panic!("no {key} in {line}"))
                        .to_owned()
                };
                Some((
                    "stop".into(),
                    field("pid=").parse().unwrap(),
                    field("session="),
                ))
            })
            .collect()
    };
    assert!(!stderr.contains("TIMING "), "{stderr}");
    let untagged = keyed(part("case untagged", "case tagged"));
    assert_eq!(untagged.len(), 2, "{stderr}");
    assert!(
        untagged
            .iter()
            .all(|(head, _, id)| head == "stop" && id == "-"),
        "{stderr}"
    );
    assert_ne!(untagged[0].1, untagged[1].1, "{stderr}");
    let tagged = keyed(part("case tagged", "case done"));
    let id = session.to_string();
    let heads: Vec<(&str, &str)> = tagged
        .iter()
        .map(|(head, _, at)| (head.as_str(), at.as_str()))
        .collect();
    assert_eq!(
        heads,
        [
            ("start", id.as_str()),
            ("stop", id.as_str()),
            ("start", id.as_str()),
            ("stop", id.as_str())
        ],
        "{stderr}"
    );
    let pids: Vec<u32> = tagged.iter().map(|(_, pid, _)| *pid).collect();
    assert_eq!((pids[0], pids[2]), (pids[1], pids[3]), "{stderr}");
    assert_ne!(pids[0], pids[2], "{stderr}");
}

// Session worker above normal after each restart and rebuild
// opi-hub process itself stays at normal
#[cfg(windows)]
#[test]
fn session_workers_start_restart_and_rebuild_above_normal_on_windows() {
    let pid = |worker: &WorkerSupervisor| worker.inner.tag.pid.load(Ordering::Acquire);
    let class = |pid: u32| opi_spawn::priority_class(pid).unwrap();
    assert_eq!(class(std::process::id()), "Normal");
    let deadline = Duration::from_millis(1200);
    let deadlines = CommandDeadlines::uniform(deadline);
    let worker = scripted(&["slow-read"], deadlines);
    attach(&worker);
    let first = pid(&worker);
    assert_eq!(class(first), "AboveNormal");
    assert_eq!(worker.request(read_memory()), Err(WorkerError::Timeout));
    attach(&worker);
    let restarted = pid(&worker);
    assert_ne!(restarted, first);
    assert_eq!(class(restarted), "AboveNormal");
    assert_eq!(worker.shutdown(), Ok(()));
    // Rebuild starts its replacement through WorkerSupervisor start
    let rebuilt = scripted(&["slow-read"], deadlines);
    attach(&rebuilt);
    assert_eq!(class(pid(&rebuilt)), "AboveNormal");
    assert_eq!(rebuilt.shutdown(), Ok(()));
}

// With timing off a tag and a restart write no session worker line
#[test]
fn a_tagged_worker_writes_no_line_with_timing_off() {
    if in_stop_child() {
        restart_once(Some(SessionId::from_be_bytes(0x359_u128.to_be_bytes())));
        return;
    }
    let stderr = child_stderr(
        "worker::tests::a_tagged_worker_writes_no_line_with_timing_off",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        false,
    );
    assert!(!stderr.contains("TIMING "), "{stderr}");
}

// Worker of a command past deadline asked to stop, answers in bound
// Restart line says how the old worker ended
#[test]
fn a_command_past_its_deadline_stops_its_worker_before_the_restart() {
    // Read outlives its timeout, the bound (same class) leaves room
    let deadline = Duration::from_millis(1200);
    if in_stop_child() {
        let worker = scripted(&["slow-read"], CommandDeadlines::uniform(deadline));
        attach(&worker);
        assert_eq!(worker.request(read_memory()), Err(WorkerError::Timeout));
        // Replacement answers
        attach(&worker);
        assert_eq!(worker.shutdown(), Ok(()));
        return;
    }
    let stderr = child_stderr(
        "worker::tests::a_command_past_its_deadline_stops_its_worker_before_the_restart",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let stops = stop_lines(&stderr);
    assert_eq!(stops.len(), 2, "{stderr}");
    assert_eq!(
        (stops[0].word.as_str(), stops[0].class.as_str()),
        ("released", "memory"),
        "{stderr}"
    );
    // Waited for the read to end, counted from its real timeout
    let read = timing_fields(&stderr, "TIMING hub-worker ", " command=ReadMemory ");
    let restart = timing_fields(&stderr, "TIMING hub-worker-restart ", "");
    let micros = |fields: &std::collections::BTreeMap<&str, &str>, key: &str| -> u64 {
        fields[key].parse().unwrap()
    };
    let millis = |fields: &std::collections::BTreeMap<&str, &str>, key: &str| -> i64 {
        fields[key].parse().unwrap()
    };
    let exchange = Duration::from_micros(micros(&read, "exchange_us"));
    let kill = Duration::from_micros(micros(&restart, "kill_us"));
    // Upper bound on the gap to about 1 ms
    let gap_ms = millis(&restart, "at_unix_ms")
        - i64::try_from(micros(&restart, "total_us") / 1000).unwrap()
        - millis(&read, "at_unix_ms");
    println!(
        "deadline-stop exchange_us={} kill_us={} after_ms={} gap_ms={gap_ms}",
        exchange.as_micros(),
        kill.as_micros(),
        stops[0].after.as_millis()
    );
    assert!(waited_out_the_read(exchange, kill), "{stderr}");
    assert!(stops[0].after < deadline, "{stderr}");
    assert_eq!(restart_stops(&stderr), ["released"], "{stderr}");
    assert_eq!(stops[1].class, "none", "{stderr}");
}

// Slow-host shape (its after values stand in for kill)
#[test]
fn a_late_read_timeout_still_counts_as_waiting_out_the_read() {
    let exchange = Duration::from_millis(1214);
    let nominal = SCRIPTED_SLOW_READ.saturating_sub(Duration::from_millis(1200));
    assert!(Duration::from_millis(296) < nominal);
    assert!(waited_out_the_read(exchange, Duration::from_millis(296)));
    assert!(!waited_out_the_read(exchange, Duration::from_millis(280)));
}

// Command past its deadline never ending: worker killed at the bound
#[test]
fn a_command_that_never_ends_has_its_worker_killed_at_the_bound() {
    let deadline = Duration::from_secs(1);
    if in_stop_child() {
        let worker = scripted(&["timeout-on-read"], CommandDeadlines::uniform(deadline));
        attach(&worker);
        assert_eq!(worker.request(read_memory()), Err(WorkerError::Timeout));
        attach(&worker);
        assert_eq!(worker.shutdown(), Ok(()));
        return;
    }
    let stderr = child_stderr(
        "worker::tests::a_command_that_never_ends_has_its_worker_killed_at_the_bound",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let stops = stop_lines(&stderr);
    assert_eq!(stops.len(), 2, "{stderr}");
    assert_eq!(
        (stops[0].word.as_str(), stops[0].class.as_str()),
        ("killed", "memory"),
        "{stderr}"
    );
    assert!(stops[0].after >= deadline, "{stderr}");
    assert_eq!(restart_stops(&stderr), ["killed"], "{stderr}");
}

// Worker that cannot answer is still killed at once (no stop asked)
// Crash, malformed reply and failed handshake (an abort stops, below)
#[test]
fn a_worker_that_cannot_answer_is_killed_at_once_without_a_stop() {
    let deadlines = CommandDeadlines::uniform(Duration::from_secs(2));
    if in_stop_child() {
        // Held to the end (a dropped one asks a stop)
        let mut held = Vec::new();
        for (scenario, error) in [
            ("crash-on-read", WorkerError::Crashed),
            ("malformed-on-read", WorkerError::Malformed(String::new())),
        ] {
            let worker = scripted(&[scenario], deadlines);
            attach(&worker);
            let read = worker.request(read_memory());
            assert_eq!(
                std::mem::discriminant(&read.unwrap_err()),
                std::mem::discriminant(&error),
                "{scenario}"
            );
            eprintln!("case {scenario} done");
            held.push(worker);
        }
        let started = WorkerSupervisor::start(SupervisorConfig {
            program: WorkerProgram::scripted(
                opi_spawn::scripted_worker(),
                &["hello-other-version"],
            ),
            queue_capacity: 4,
            startup_timeout: SCRIPTED_START,
            deadlines,
            max_restarts: 0,
            discovery_deadline: SCRIPTED_START,
        });
        assert!(started.is_err());
        eprintln!("case handshake done");
        return;
    }
    let stderr = child_stderr(
        "worker::tests::a_worker_that_cannot_answer_is_killed_at_once_without_a_stop",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let cases: Vec<&str> = stderr
        .lines()
        .filter_map(|line| line.find("case ").map(|at| &line[at..]))
        .collect();
    assert_eq!(
        cases,
        [
            "case crash-on-read done",
            "case malformed-on-read done",
            "case handshake done",
        ],
        "{stderr}"
    );
    // No stop asked for a command (dropped supervisors stop with none)
    let stops = stop_lines(&stderr);
    assert!(stops.iter().all(|stop| stop.class == "none"), "{stderr}");
    // Failed handshake asks no stop (earlier workers still held)
    let handshake = &stderr[stderr.find("case malformed-on-read done").unwrap()..];
    let handshake = &handshake[..handshake.find("case handshake done").unwrap()];
    assert!(stop_lines(handshake).is_empty(), "{stderr}");
    assert_eq!(
        restart_stops(&stderr),
        ["terminated", "terminated"],
        "{stderr}"
    );
}

// Aborted command stops its worker at its next command boundary
#[test]
fn an_aborted_command_stops_its_worker_at_its_next_command_boundary() {
    let deadlines = CommandDeadlines::uniform(ABORT_RELEASE_BOUND);
    if in_stop_child() {
        for (case, aborts) in [("abort", 1), ("second abort", 2)] {
            let worker = Arc::new(scripted(&["slow-read"], deadlines));
            attach(&worker);
            let reader = Arc::clone(&worker);
            let started = Instant::now();
            let read = thread::spawn(move || reader.request(read_memory()));
            thread::sleep(HEARTBEAT_SETTLE);
            let asked = Instant::now();
            for _ in 0..aborts {
                worker.abort();
                thread::sleep(HEARTBEAT_SETTLE);
            }
            assert_eq!(read.join().unwrap(), Err(WorkerError::Aborted), "{case}");
            // Waited for the read to end, inside the bound
            let (read_for, answered) = (started.elapsed(), asked.elapsed());
            assert!(read_for >= SCRIPTED_SLOW_READ, "{case} {read_for:?}");
            assert!(answered < deadlines.release_bound(), "{case} {answered:?}");
            eprintln!("case {case} answered");
            drop(worker);
        }
        return;
    }
    let stderr = child_stderr(
        "worker::tests::an_aborted_command_stops_its_worker_at_its_next_command_boundary",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    // Dropped supervisors stop with none
    let class = CommandDeadlines::class_of(&read_memory()).to_string();
    assert_eq!(class, "memory");
    let stops: Vec<(String, String)> = stop_lines(&stderr)
        .into_iter()
        .filter(|stop| stop.class != "none")
        .map(|stop| (stop.word, stop.class))
        .collect();
    assert_eq!(
        stops,
        [
            ("released".into(), class.clone()),
            ("exited".into(), class.clone())
        ],
        "{stderr}"
    );
    // Each stop line before its caller heard
    for case in ["abort", "second abort"] {
        let answered = stderr.find(&format!("case {case} answered")).unwrap();
        let stopped = stop_lines(&stderr[..answered])
            .iter()
            .filter(|stop| stop.class == class)
            .count();
        assert_eq!(stopped, if case == "abort" { 1 } else { 2 }, "{stderr}");
    }
    assert!(restart_stops(&stderr).is_empty(), "{stderr}");
}

// Child half of an abort test, a read held by scenario then aborted
// Returns the time from the abort to its Aborted answer
fn abort_held_read(
    scenario: &str,
    deadlines: CommandDeadlines,
    command: WorkerCommand,
    held: Duration,
) -> Duration {
    let worker = Arc::new(scripted(&[scenario], deadlines));
    attach(&worker);
    let reader = Arc::clone(&worker);
    let read = thread::spawn(move || reader.request(command));
    thread::sleep(held);
    let asked = Instant::now();
    worker.abort();
    assert_eq!(
        read.join().unwrap(),
        Err(WorkerError::Aborted),
        "the read was not still held {held:?} after it was sent"
    );
    let answered = asked.elapsed();
    eprintln!("case abort answered");
    answered
}

// Stop lines a stop child printed before its abort was answered
fn stops_before_abort_answer(stderr: &str) -> Vec<StopLine> {
    stop_lines(&stderr[..stderr.find("case abort answered").unwrap()])
}

// Aborted command never ending: worker killed at the bound, not before
#[test]
fn an_aborted_command_that_never_ends_has_its_worker_killed_at_the_bound() {
    let deadlines = CommandDeadlines::uniform(Duration::from_secs(1));
    if in_stop_child() {
        let answered = abort_held_read(
            "timeout-on-read",
            deadlines,
            read_memory(),
            HEARTBEAT_SETTLE,
        );
        assert!(answered >= deadlines.release_bound(), "{answered:?}");
        return;
    }
    let stderr = child_stderr(
        "worker::tests::an_aborted_command_that_never_ends_has_its_worker_killed_at_the_bound",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let class = CommandDeadlines::class_of(&read_memory()).to_string();
    let stops = stops_before_abort_answer(&stderr);
    assert_eq!(stops.len(), 1, "{stderr}");
    assert_eq!(
        (stops[0].word.as_str(), stops[0].class.as_str()),
        ("killed", class.as_str()),
        "{stderr}"
    );
    assert!(stops[0].after >= deadlines.release_bound(), "{stderr}");
    assert!(restart_stops(&stderr).is_empty(), "{stderr}");
}

// Aborted read whose worker exits on its cancel answers aborted
#[test]
fn an_aborted_read_whose_worker_exits_on_its_cancel_answers_aborted_without_a_restart() {
    let deadlines = CommandDeadlines::uniform(ABORT_RELEASE_BOUND);
    if in_stop_child() {
        let answered =
            abort_held_read("exit-on-cancel", deadlines, read_memory(), HEARTBEAT_SETTLE);
        assert!(answered < deadlines.release_bound(), "{answered:?}");
        return;
    }
    let stderr = child_stderr(
        "worker::tests::an_aborted_read_whose_worker_exits_on_its_cancel_answers_aborted_without_a_restart",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let class = CommandDeadlines::class_of(&read_memory()).to_string();
    let stops: Vec<(String, String)> = stops_before_abort_answer(&stderr)
        .into_iter()
        .map(|stop| (stop.word, stop.class))
        .collect();
    assert_eq!(stops, [("exited".into(), class)], "{stderr}");
    assert!(restart_stops(&stderr).is_empty(), "{stderr}");
}

// Stall scenario hold per 1 KiB chunk (its STALL_PER_CHUNK)
const SCRIPTED_STALL_CHUNK: Duration = Duration::from_millis(400);
// Deadlines of the stall tests (short ack, so the chunk term shows)
const STALL_DEADLINES: CommandDeadlines = CommandDeadlines {
    core: Duration::from_millis(300),
    attach: Duration::from_secs(1),
    memory: Duration::from_secs(1),
    short: Duration::from_secs(1),
    flash_idle: None,
};
// Stall read of 16 chunks, past its deadline, stop wait and bound
const STALL_READ_BYTES: usize = 16 * 1024;
// Stall write of 6 chunks, past its deadline only
const STALL_WRITE_BYTES: usize = 6 * 1024;
// Scheduling slack of a stall test time bound
const STALL_SLACK: Duration = Duration::from_secs(1);

fn stall_cancel_wait() -> Duration {
    opi_protocol::HubBounds {
        deadlines: STALL_DEADLINES,
        ..opi_protocol::HubBounds::FROZEN
    }
    .cancel_wait()
}

// Abort time of the stop-point read past its first stall chunk
fn stall_abort_after() -> Duration {
    SCRIPTED_STALL_CHUNK + SCRIPTED_STALL_CHUNK / 2
}

fn stall_read() -> WorkerCommand {
    WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: STALL_READ_BYTES,
        access_width: None,
    }
}

// Milliseconds a child printed on its case line (case name ms=N)
fn case_ms(stderr: &str, case: &str) -> Duration {
    let tail = format!("case {case} ms=");
    let at = stderr
        .find(&tail)
        .unwrap_or_else(|| panic!("no {case} line: {stderr}"));
    let ms = stderr[at + tail.len()..].split_whitespace().next().unwrap();
    Duration::from_millis(ms.parse().unwrap())
}

// Stuck read honouring its cancel stops with no stop line or restart
#[test]
fn a_read_stuck_between_chunks_stops_at_its_deadline_without_a_stop_or_restart() {
    if in_stop_child() {
        let worker = scripted(&["stall-between-chunks"], STALL_DEADLINES);
        attach(&worker);
        let generation = worker.generation();
        let started = Instant::now();
        assert_eq!(
            worker.request(stall_read()),
            Err(WorkerError::DeadlineStopped { completed_bytes: 0 })
        );
        eprintln!("case stopped ms={}", started.elapsed().as_millis());
        assert_eq!(worker.generation(), generation);
        let again = worker.request(read_memory());
        assert!(matches!(again, Ok(WorkerReply::Memory { .. })), "{again:?}");
        eprintln!("case read again");
        return;
    }
    let stderr = child_stderr(
        "worker::tests::a_read_stuck_between_chunks_stops_at_its_deadline_without_a_stop_or_restart",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let stopped = case_ms(&stderr, "stopped");
    assert!(stopped >= STALL_DEADLINES.memory, "{stderr}");
    assert!(
        stopped < STALL_DEADLINES.memory + SCRIPTED_STALL_CHUNK + STALL_SLACK,
        "{stderr}"
    );
    let before = &stderr[..stderr.find("case read again").unwrap()];
    assert!(stop_lines(before).is_empty(), "{stderr}");
    assert!(restart_stops(&stderr).is_empty(), "{stderr}");
}

// Stuck write stops naming the whole chunks it wrote
#[test]
fn a_write_stuck_between_chunks_stops_with_the_bytes_it_wrote() {
    let worker = scripted(&["stall-between-chunks"], STALL_DEADLINES);
    attach(&worker);
    let generation = worker.generation();
    let written = worker.request(WorkerCommand::WriteMemory {
        address: 0x2000_0000,
        data: vec![0x5a; STALL_WRITE_BYTES],
        access_width: None,
    });
    let Err(WorkerError::DeadlineStopped { completed_bytes }) = written else {
        panic!("{written:?}");
    };
    assert!(completed_bytes > 0, "{written:?}");
    assert!(completed_bytes < STALL_WRITE_BYTES as u64, "{written:?}");
    assert_eq!(completed_bytes % 1024, 0, "{written:?}");
    assert_eq!(worker.generation(), generation);
    let again = worker.request(read_memory());
    assert!(matches!(again, Ok(WorkerReply::Memory { .. })), "{again:?}");
    assert_eq!(worker.shutdown(), Ok(()));
}

// Worker that does not stop is killed after the wait its answer allows
#[test]
fn a_worker_that_does_not_stop_is_killed_after_the_wait_its_answer_allows() {
    let bound = STALL_DEADLINES.release_bound();
    if in_stop_child() {
        for (case, scenario) in [
            ("refuses", "timeout-on-read"),
            ("ignores", "stall-ignoring-cancel"),
        ] {
            let worker = scripted(&[scenario], STALL_DEADLINES);
            attach(&worker);
            assert_eq!(worker.request(stall_read()), Err(WorkerError::Timeout));
            eprintln!("case {case} done");
            drop(worker);
        }
        return;
    }
    let stderr = child_stderr(
        "worker::tests::a_worker_that_does_not_stop_is_killed_after_the_wait_its_answer_allows",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let class = CommandDeadlines::class_of(&stall_read()).to_string();
    let split = stderr.find("case refuses done").unwrap();
    let mut waits = Vec::new();
    for case in [&stderr[..split], &stderr[split..]] {
        let killed: Vec<StopLine> = stop_lines(case)
            .into_iter()
            .filter(|stop| stop.class == class)
            .collect();
        assert_eq!(killed.len(), 1, "{stderr}");
        assert_eq!(killed[0].word, "killed", "{stderr}");
        assert!(killed[0].after >= bound, "{stderr}");
        assert!(killed[0].after < bound + STALL_SLACK, "{stderr}");
        let read = timing_fields(case, "TIMING hub-worker ", " command=ReadMemory ");
        let exchange = Duration::from_micros(read["exchange_us"].parse().unwrap());
        waits.push(exchange.saturating_sub(STALL_DEADLINES.memory));
    }
    println!("waited past the deadline: {waits:?}");
    assert!(waits[0] < STALL_DEADLINES.core, "{stderr}");
    assert!(waits[1] >= stall_cancel_wait(), "{stderr}");
    assert!(waits[1] < stall_cancel_wait() + STALL_SLACK, "{stderr}");
}

// Aborted read stops at its stop point with no kill
#[test]
fn an_aborted_read_with_stop_points_stops_at_its_stop_point_without_a_kill() {
    if in_stop_child() {
        assert!(SCRIPTED_STALL_CHUNK * 2 < STALL_DEADLINES.memory);
        let answered = abort_held_read(
            "stall-between-chunks",
            STALL_DEADLINES,
            stall_read(),
            stall_abort_after(),
        );
        eprintln!("case abort ms={}", answered.as_millis());
        return;
    }
    let stderr = child_stderr(
        "worker::tests::an_aborted_read_with_stop_points_stops_at_its_stop_point_without_a_kill",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let class = CommandDeadlines::class_of(&stall_read()).to_string();
    let stops: Vec<(String, String)> = stops_before_abort_answer(&stderr)
        .into_iter()
        .map(|stop| (stop.word, stop.class))
        .collect();
    assert_eq!(stops, [("released".into(), class)], "{stderr}");
    let abort = case_ms(&stderr, "abort");
    assert!(abort < SCRIPTED_STALL_CHUNK + STALL_SLACK, "{stderr}");
    assert!(restart_stops(&stderr).is_empty(), "{stderr}");
}

// Dropped supervisor asks its worker to stop (not killed)
#[test]
fn a_dropped_supervisor_stops_its_worker() {
    if in_stop_child() {
        let log = command_log("dropped");
        let path = log.to_str().unwrap();
        drop(scripted(
            &["success", "--command-log", path],
            CommandDeadlines::uniform(Duration::from_secs(2)),
        ));
        // Driver stops the worker on its own thread
        let asked = Instant::now();
        while !logged(&log).iter().any(|line| line == "shutdown") {
            assert!(
                asked.elapsed() < STOP_CHILD_BOUND / 2,
                "never asked to stop"
            );
            thread::sleep(HEARTBEAT_SETTLE);
        }
        thread::sleep(STOP_LINE_SETTLE);
        let _ = std::fs::remove_file(&log);
        return;
    }
    let stderr = child_stderr(
        "worker::tests::a_dropped_supervisor_stops_its_worker",
        STOP_CHILD,
        STOP_CHILD_BOUND,
        true,
    );
    let stops = stop_lines(&stderr);
    assert_eq!(stops.len(), 1, "{stderr}");
    assert_eq!(
        (stops[0].word.as_str(), stops[0].class.as_str()),
        ("released", "none"),
        "{stderr}"
    );
}

// Probe a marked test worker holds
const MARKED_PROBE: &str = "scripted-probe";

// Worker reporting its kills of MARKED_PROBE to the returned marks
fn marked(args: &[&str], deadlines: CommandDeadlines) -> (WorkerSupervisor, ProbeMarks) {
    let marks = ProbeMarks::default();
    let worker = WorkerSupervisor::start_marked(
        SupervisorConfig {
            program: WorkerProgram::scripted(opi_spawn::scripted_worker(), args),
            queue_capacity: 4,
            startup_timeout: SCRIPTED_START,
            deadlines,
            max_restarts: 4,
            discovery_deadline: SCRIPTED_START,
        },
        marks.clone(),
        MARKED_PROBE,
        None,
    )
    .unwrap();
    (worker, marks)
}

// Exit marker path in temp folder, written by a worker ending on its own
// Killed worker writes nothing there
fn exit_marker(label: &str) -> std::path::PathBuf {
    command_log(label).with_extension("exit")
}

fn stopped_on_its_own(marker: &std::path::Path) -> bool {
    logged(marker).iter().any(|line| line == "stopped")
}

// An attached worker killed at its stop marks the probe (path=stop)
#[test]
fn an_attached_worker_killed_at_its_shutdown_marks_the_probe_killed_in_use() {
    let (worker, marks) = marked(
        &["ignore-shutdown"],
        CommandDeadlines::uniform(Duration::from_secs(1)),
    );
    attach(&worker);
    assert!(worker.shutdown().is_err());
    assert_eq!(
        marks.mark(MARKED_PROBE),
        Some(ProbeMark::KilledInUse(KillPath::Stop))
    );
}

// Open failing off the probe is no probe failure, the mark stays
// Cases: no target, held elsewhere, cancel, fault with a non-probe code
#[test]
fn an_open_that_finds_no_target_keeps_the_killed_in_use_mark() {
    for (row, error) in [
        (
            "no target",
            WorkerError::Typed {
                code: WorkerErrorCode::TargetNotDetected,
                message: "no target".to_owned(),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            },
        ),
        (
            "held by another program",
            WorkerError::Typed {
                code: WorkerErrorCode::ProbeBusy,
                message: "interface is held".to_owned(),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            },
        ),
        ("cancel", WorkerError::Cancelled),
        (
            "write fault",
            WorkerError::WriteFault {
                code: WorkerErrorCode::AccessFault,
                message: "write fault".to_owned(),
                target_state_uncertain: TargetStateKnowledge::Known,
                address: 0x2000_0010,
                completed_bytes: 16,
            },
        ),
        (
            "read fault",
            WorkerError::ReadFault {
                code: WorkerErrorCode::AccessFault,
                message: "read fault".to_owned(),
                target_state_uncertain: TargetStateKnowledge::Known,
                address: 0x2000_0400,
            },
        ),
    ] {
        let marks = ProbeMarks::default();
        marks.killed(MARKED_PROBE, KillPath::Stop);
        marks.opened(MARKED_PROBE, &Err(error));
        assert_eq!(
            marks.mark(MARKED_PROBE),
            Some(ProbeMark::KilledInUse(KillPath::Stop)),
            "{row}"
        );
        assert_eq!(marks.needs_replug(MARKED_PROBE), None, "{row}");
    }
}

// Attached worker answering its stop is released, probe unmarked
#[test]
fn an_attached_worker_released_at_its_shutdown_leaves_the_probe_unmarked() {
    let (worker, marks) = marked(
        &["success"],
        CommandDeadlines::uniform(Duration::from_secs(2)),
    );
    attach(&worker);
    assert_eq!(worker.shutdown(), Ok(()));
    assert_eq!(marks.mark(MARKED_PROBE), None);
}

// Dropped supervisor with attached worker not answering its stop
// Worker killed at the bound, probe marked path=stop
#[test]
fn a_dropped_supervisor_whose_worker_is_killed_marks_the_probe_killed_in_use() {
    let (worker, marks) = marked(
        &["ignore-shutdown"],
        CommandDeadlines::uniform(Duration::from_secs(1)),
    );
    attach(&worker);
    drop(worker);
    // Driver stops the worker on its own thread
    let dropped = Instant::now();
    while marks.mark(MARKED_PROBE).is_none() {
        assert!(
            dropped.elapsed() < STOP_CHILD_BOUND / 2,
            "the killed worker never marked the probe"
        );
        thread::sleep(HEARTBEAT_SETTLE);
    }
    assert_eq!(
        marks.mark(MARKED_PROBE),
        Some(ProbeMark::KilledInUse(KillPath::Stop))
    );
}

// Dropped supervisor with attached worker answering its stop
// Worker released, probe unmarked
#[test]
fn a_dropped_supervisor_whose_worker_is_released_leaves_the_probe_unmarked() {
    let marker = exit_marker("dropped-released");
    let (worker, marks) = marked(
        &["success", "--exit-marker", marker.to_str().unwrap()],
        CommandDeadlines::uniform(Duration::from_secs(2)),
    );
    attach(&worker);
    drop(worker);
    let dropped = Instant::now();
    while !stopped_on_its_own(&marker) {
        assert!(
            dropped.elapsed() < STOP_CHILD_BOUND / 2,
            "the released worker never stopped"
        );
        thread::sleep(HEARTBEAT_SETTLE);
    }
    // The driver marks (or not) after its stop returns
    thread::sleep(STOP_LINE_SETTLE);
    assert_eq!(marks.mark(MARKED_PROBE), None);
    let _ = std::fs::remove_file(&marker);
}

// Start whose Hello never comes kills its worker before the error
// Held worker, released after, does not end on its own
#[test]
fn a_start_that_never_answers_hello_kills_its_worker() {
    let log = command_log("held-start");
    let release = log.with_extension("release");
    let marker = exit_marker("held-start");
    let started = WorkerSupervisor::start(SupervisorConfig {
        program: WorkerProgram::scripted(
            opi_spawn::scripted_worker(),
            &[
                "success",
                "--command-log",
                log.to_str().unwrap(),
                "--hold-hello",
                release.to_str().unwrap(),
                "--hold-hello-start",
                "1",
                "--exit-marker",
                marker.to_str().unwrap(),
            ],
        ),
        queue_capacity: 4,
        startup_timeout: Duration::from_secs(1),
        deadlines: FROZEN,
        max_restarts: 0,
        discovery_deadline: SCRIPTED_START,
    });
    assert!(started.is_err(), "a held Hello started");
    std::fs::write(&release, b"").unwrap();
    thread::sleep(STOP_LINE_SETTLE);
    assert!(
        !stopped_on_its_own(&marker),
        "the worker of the failed start was still running"
    );
    for file in [&log, &release, &marker] {
        let _ = std::fs::remove_file(file);
    }
}

// Malformed reply kills its worker before the replacement starts
// Old worker does not end on its own, probe marked path=crash
#[test]
fn a_malformed_reply_kills_its_worker_before_the_replacement() {
    let marker = exit_marker("malformed");
    let (worker, marks) = marked(
        &["malformed", "--exit-marker", marker.to_str().unwrap()],
        CommandDeadlines::uniform(Duration::from_secs(2)),
    );
    assert!(matches!(
        worker.request(read_memory()),
        Err(WorkerError::Malformed(_))
    ));
    thread::sleep(STOP_LINE_SETTLE);
    assert!(
        !stopped_on_its_own(&marker),
        "the worker that sent the malformed reply was not killed"
    );
    assert_eq!(
        marks.mark(MARKED_PROBE),
        Some(ProbeMark::KilledInUse(KillPath::Crash))
    );
    // Blocks until the replacement is stopped, so its marker is down first
    let _ = worker.shutdown();
    let _ = std::fs::remove_file(&marker);
}

// Only typed and fault errors carry a worker code and knowledge
#[test]
fn a_crashed_or_queue_full_line_names_no_worker_code_or_knowledge() {
    for (error, word) in [
        (WorkerError::Crashed, "crashed"),
        (WorkerError::QueueFull, "queuefull"),
    ] {
        let line = timing_line(
            &ExchangeTiming {
                at_unix_ms: 0,
                request_id: 9,
                depth: 0,
                queue_wait: Duration::ZERO,
                exchange: Duration::ZERO,
                deadline: FROZEN.core,
            },
            &WorkerCommand::Run,
            &Err(error),
        );
        assert!(line.ends_with(&format!(" outcome={word}")), "{line}");
        assert!(
            !line.contains(" code=") && !line.contains("target_state_uncertain="),
            "{line}"
        );
    }
}

// Read fault names its worker code and knowledge, not its message
#[test]
fn a_read_fault_line_names_its_worker_code_and_knowledge() {
    let line = timing_line(
        &ExchangeTiming {
            at_unix_ms: 0,
            request_id: 9,
            depth: 0,
            queue_wait: Duration::ZERO,
            exchange: Duration::ZERO,
            deadline: FROZEN.core,
        },
        &WorkerCommand::Run,
        &Err(WorkerError::ReadFault {
            code: WorkerErrorCode::AccessFault,
            message: "secret".to_owned(),
            target_state_uncertain: TargetStateKnowledge::Known,
            address: 0x2000_0400,
        }),
    );
    assert!(
        line.ends_with(" outcome=readfault code=access_fault target_state_uncertain=false"),
        "{line}"
    );
    assert!(!line.contains("secret"), "{line}");
}

// A restart after a typed error keeps its one cause word
#[test]
fn a_restart_after_a_typed_error_keeps_its_cause_word() {
    let spawn = SpawnTiming {
        start: Duration::from_micros(800),
        hello: Duration::from_micros(1500),
    };
    let line = restart_line(
        1_700_000_000_123,
        3,
        &WorkerError::Typed {
            code: WorkerErrorCode::TargetOperationFailed,
            message: "secret".to_owned(),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
            flash_unchanged: false,
            verify_effect: None,
        },
        Duration::from_micros(200),
        &spawn,
        Duration::from_micros(2600),
        RestartOutcome::Ok,
        Ending::Stopped(Stop::Released),
    );
    assert_eq!(
        line,
        "TIMING hub-worker-restart at_unix_ms=1700000000123 generation=3 cause=typed kill_us=200 spawn_us=800 hello_us=1500 total_us=2600 outcome=ok stop=released"
    );
}

fn cold_config(program: WorkerProgram) -> SupervisorConfig {
    SupervisorConfig {
        program,
        queue_capacity: 4,
        startup_timeout: COLD_WARM,
        deadlines: CommandDeadlines::uniform(Duration::from_secs(2)),
        max_restarts: 4,
        discovery_deadline: COLD_WARM,
    }
}

// Session start with the cold state, and how long it took
fn cold_start(
    config: &SupervisorConfig,
    cold: &Arc<ColdStarts>,
) -> (Result<WorkerSupervisor, WorkerError>, Duration) {
    let started = Instant::now();
    let worker = WorkerSupervisor::start_marked(
        config.clone(),
        ProbeMarks::default(),
        "scripted-probe",
        Some(cold),
    );
    (worker, started.elapsed())
}

fn delayed_hellos(log: &std::path::Path, starts: &str) -> Vec<String> {
    [
        "success",
        "--command-log",
        log.to_str().unwrap(),
        "--hello-delay-ms",
        COLD_DELAY,
        "--hello-delay-starts",
        starts,
    ]
    .map(str::to_owned)
    .to_vec()
}

fn program_of(executable: std::path::PathBuf, args: &[String]) -> WorkerProgram {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    WorkerProgram::scripted(executable, &args)
}

fn shut(worker: Result<WorkerSupervisor, WorkerError>, what: &str) {
    let worker = worker.unwrap_or_else(|error| panic!("{what} failed: {error:?}"));
    worker.shutdown().unwrap();
}

#[test]
fn a_first_start_waits_the_cold_budget_and_the_next_start_of_the_build_waits_warm_s() {
    let log = command_log("cold-first");
    let program = program_of(opi_spawn::scripted_worker(), &delayed_hellos(&log, "1,2"));
    let cold = ColdStarts::new(program.clone(), COLD_BUDGET);
    let config = cold_config(program);
    let (first, took) = cold_start(&config, &cold);
    assert!(
        took >= COLD_DELAY_TIME,
        "the first Hello was not delayed: {took:?}"
    );
    shut(first, "the cold first start");
    let (second, took) = cold_start(&config, &cold);
    assert!(
        second.is_err(),
        "the second start of a warm build waited past warm S"
    );
    assert!(
        took >= COLD_WARM && took < COLD_WARM_FAIL_BY,
        "the warm start did not fail at warm S: {took:?}"
    );
    let _ = std::fs::remove_file(log);
}

// A start that never answers fails at the cold budget (build stays cold)
#[test]
fn a_cold_start_that_never_answers_hello_fails_at_the_cold_budget_and_leaves_the_build_cold() {
    let log = command_log("cold-held");
    let release = log.with_extension("release");
    let mut args = delayed_hellos(&log, "2");
    args.extend(
        [
            "--hold-hello",
            release.to_str().unwrap(),
            "--hold-hello-start",
            "1",
        ]
        .map(str::to_owned),
    );
    let program = program_of(opi_spawn::scripted_worker(), &args);
    let cold = ColdStarts::new(program.clone(), COLD_BUDGET);
    let config = cold_config(program);
    let (held, took) = cold_start(&config, &cold);
    assert!(held.is_err(), "a held Hello started");
    assert!(
        took >= COLD_BUDGET && took < COLD_BUDGET + COLD_KILL_BY,
        "the held cold start did not fail at the cold budget: {took:?}"
    );
    let (next, took) = cold_start(&config, &cold);
    assert!(
        took >= COLD_DELAY_TIME,
        "the next Hello was not delayed: {took:?}"
    );
    shut(next, "the start after a failed cold start");
    let _ = std::fs::remove_file(log);
}

// Appending bytes changes size and mtime and leaves the exe runnable
#[test]
fn a_rebuilt_worker_at_the_same_path_is_cold_again() {
    let log = command_log("cold-rebuilt");
    let folder = log.with_extension("bin");
    std::fs::create_dir_all(&folder).unwrap();
    let copy = folder.join(opi_spawn::scripted_worker().file_name().unwrap());
    std::fs::copy(opi_spawn::scripted_worker(), &copy).unwrap();
    let program = program_of(copy.clone(), &delayed_hellos(&log, "1,2,3"));
    let cold = ColdStarts::new(program.clone(), COLD_BUDGET);
    let config = cold_config(program);
    let (first, _) = cold_start(&config, &cold);
    shut(first, "the first start of the copy");
    let (warm, took) = cold_start(&config, &cold);
    assert!(warm.is_err(), "the warm copy waited past warm S: {took:?}");
    // No worker of the copy runs now (Windows locks a running exe)
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&copy)
        .unwrap();
    std::io::Write::write_all(&mut file, b"rebuilt").unwrap();
    drop(file);
    let (rebuilt, took) = cold_start(&config, &cold);
    assert!(
        took >= COLD_DELAY_TIME,
        "the rebuilt Hello was not delayed: {took:?}"
    );
    shut(rebuilt, "the first start of the rebuilt copy");
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_dir_all(folder);
}

// Stop aborts a cold Hello in flight, and no cold start waits after it
#[test]
fn a_hub_stop_aborts_a_cold_hello_in_flight() {
    let log = command_log("cold-stop");
    let release = log.with_extension("release");
    let args = [
        "success",
        "--command-log",
        log.to_str().unwrap(),
        "--hold-hello",
        release.to_str().unwrap(),
        "--hold-hello-start",
        "1",
    ];
    let program = WorkerProgram::scripted(opi_spawn::scripted_worker(), &args);
    let long_budget = Duration::from_secs(20);
    let cold = ColdStarts::new(program.clone(), long_budget);
    let config = cold_config(program);
    let starting = {
        let (config, cold) = (config.clone(), Arc::clone(&cold));
        thread::spawn(move || cold_start(&config, &cold))
    };
    let waited = Instant::now();
    while !logged(&log).iter().any(|line| line == "hello") {
        assert!(
            waited.elapsed() < SCRIPTED_START,
            "the held start never sent Hello"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let stopped = Instant::now();
    cold.stop();
    let (held, _) = starting.join().unwrap();
    assert!(held.is_err(), "the held start survived the stop");
    assert!(
        stopped.elapsed() < COLD_KILL_BY,
        "the stop did not cut the cold Hello: {:?}",
        stopped.elapsed()
    );
    let (after, took) = cold_start(&config, &cold);
    assert!(
        matches!(after, Err(WorkerError::Aborted)),
        "a cold start after the stop: {:?}",
        after.map(|_| ())
    );
    assert!(took < COLD_KILL_BY, "{took:?}");
    let _ = std::fs::remove_file(log);
}

// Only a budget above the warm value is cold, and only until warmed
#[test]
fn only_a_budget_above_the_warm_wait_is_cold_until_the_build_is_warmed() {
    let program = WorkerProgram::scripted(opi_spawn::scripted_worker(), &["success"]);
    for budget in [Duration::ZERO, COLD_WARM] {
        let wait = ColdStarts::new(program.clone(), budget).discovery(COLD_WARM);
        assert!(!wait.is_cold(), "budget {budget:?} was cold");
        assert_eq!(wait.timeout, COLD_WARM);
    }
    let cold = ColdStarts::new(program.clone(), COLD_BUDGET);
    let first = cold.discovery(COLD_WARM);
    assert!(first.is_cold());
    assert_eq!(first.timeout, COLD_BUDGET);
    assert_eq!(
        cold.discovery(COLD_WARM).timeout,
        COLD_BUDGET,
        "a wait warmed the build"
    );
    cold.warmed(&first);
    let after = cold.discovery(COLD_WARM);
    assert!(!after.is_cold());
    assert_eq!(after.timeout, COLD_WARM);
    let missing = WorkerProgram::scripted(std::env::temp_dir().join("opi-hub-no-such-worker"), &[]);
    assert_eq!(
        ColdStarts::new(missing, COLD_BUDGET)
            .discovery(COLD_WARM)
            .timeout,
        COLD_WARM,
        "an unreadable exe took the cold budget"
    );
}

// Missing worker program fails the start as IPC failure of NotFound kind
// Failure names the program and the OS error
#[test]
fn a_missing_worker_program_is_an_ipc_failure_of_kind_not_found() {
    let missing = std::env::temp_dir()
        .join("opi-no-such-worker")
        .join("opi-probe-rs-worker");
    assert!(!missing.exists(), "{}", missing.display());
    let started = WorkerSupervisor::start(cold_config(program_of(missing.clone(), &[])));
    let Err(WorkerError::Ipc(failure)) = started.as_ref().map(|_| "started") else {
        panic!("not an IPC failure: {:?}", started.map(|_| "started"));
    };
    assert_eq!(failure.kind(), Some(std::io::ErrorKind::NotFound));
    let message = failure.message();
    let named = format!("cannot start {}: ", missing.display());
    assert!(message.starts_with(&named), "{message}");
    assert!(message.contains("os error"), "{message}");
    // The text a session and a client read
    let text = WorkerError::Ipc(failure.clone()).to_string();
    assert_eq!(text, format!("worker IPC failed: {message}"));
    println!("session text: {text}");
}

// Discovery with a missing worker program prints its backend text
#[test]
fn a_discovery_with_a_missing_worker_program_reports_a_backend_failure() {
    let missing = std::env::temp_dir()
        .join("opi-no-such-worker")
        .join("opi-probe-rs-worker");
    let found = discover_via_worker(
        &program_of(missing.clone(), &[]),
        Duration::from_secs(5),
        None,
    );
    let Err(DiscoveryFailure::Backend(text)) = found else {
        panic!("not a backend failure: {found:?}");
    };
    assert!(text.contains("os error"), "{text}");
    println!("discovery text: {text}");
}

// Base memory class of clock cases (short, so a scaled one shows)
const CLOCK_BASE_MEMORY: Duration = Duration::from_secs(1);
// Memory class 65551 x 29 / 525 = 3.62 s, over base and 1.5 s waits
const CLOCK_525_KHZ: u32 = 525;
// Stop chunk term 1024 x 29 / 10 = 2.97 s, past the 2 s floor
const CLOCK_10_KHZ: u32 = 10;

// Deadlines of the clock cases (base memory 1 s, the rest frozen)
fn clock_base() -> CommandDeadlines {
    CommandDeadlines {
        memory: CLOCK_BASE_MEMORY,
        ..FROZEN
    }
}

fn attach_at(worker: &WorkerSupervisor, speed_khz: Option<u32>) {
    let attached = worker.request(WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: false,
        speed_khz,
        semihosting: false,
        client_running: false,
    });
    assert!(
        matches!(attached, Ok(WorkerReply::Attached { .. })),
        "{attached:?}"
    );
}

// Supervisor deadlines and stop waits take the attach reply clock
#[test]
fn a_supervisor_takes_the_clock_its_attach_reply_reports() {
    let base = clock_base();
    let reported = CLOCK_10_KHZ.to_string();
    let worker = scripted(&["success", "--report-speed-khz", &reported], base);
    assert_eq!((worker.clock(), worker.deadlines()), (None, base));
    attach(&worker);
    let scaled = base.at_clock(Some(CLOCK_10_KHZ));
    assert_ne!(scaled.memory, base.memory);
    assert_eq!(worker.clock(), Some(CLOCK_10_KHZ));
    assert_eq!(worker.deadlines(), scaled);
    let waits = worker.waits();
    assert_ne!(waits, CancelWaits::of(base, None));
    let bounds = opi_protocol::HubBounds {
        deadlines: scaled,
        clock: opi_protocol::TransferClock {
            speed_khz: Some(CLOCK_10_KHZ),
            scan_bytes: 0,
        },
        ..opi_protocol::HubBounds::FROZEN
    };
    assert_eq!(waits.stop, bounds.cancel_wait());
}

// Hub stop and its abort take unscaled stop waits at a reported clock
#[test]
fn a_hub_stop_takes_the_unscaled_stop_waits_at_a_reported_clock() {
    let base = clock_base();
    let worker = scripted(&["success"], base);
    attach_at(&worker, Some(CLOCK_10_KHZ));
    let scaled = (worker.deadlines(), worker.waits());
    let unscaled = (base, CancelWaits::of(base, None));
    assert_ne!(scaled, unscaled);
    assert_eq!(worker.stop_waits(), scaled);
    worker.hub_stop();
    assert_eq!(worker.stop_waits(), unscaled);
    let (lines, aborts) = mpsc::channel();
    *lock(&worker.inner.interrupt) = Some((worker.generation(), lines));
    worker.abort();
    assert!(matches!(aborts.try_recv(), Ok(Input::Abort(waits)) if waits == unscaled.1));
}

// Each attach reply sets the clock, not only the first
#[test]
fn a_supervisor_takes_each_attach_replys_clock() {
    let base = clock_base();
    let worker = scripted(&["success"], base);
    attach_at(&worker, Some(CLOCK_10_KHZ));
    assert_eq!(worker.clock(), Some(CLOCK_10_KHZ));
    let detached = worker.request(WorkerCommand::Detach);
    assert!(
        matches!(detached, Ok(WorkerReply::Detached { .. })),
        "{detached:?}"
    );
    attach_at(&worker, Some(CLOCK_525_KHZ));
    assert_eq!(worker.clock(), Some(CLOCK_525_KHZ));
    assert_eq!(worker.deadlines(), base.at_clock(Some(CLOCK_525_KHZ)));
}

// Read past base memory class but inside scaled one is answered
#[test]
fn a_read_at_a_reported_clock_outlives_the_base_memory_deadline() {
    const RELEASE_AFTER: Duration = Duration::from_millis(1500);
    let release = std::env::temp_dir().join(format!("opi-hub-clock-read-{}", std::process::id()));
    std::fs::remove_file(&release).ok();
    let reported = CLOCK_525_KHZ.to_string();
    let hold = release.to_str().unwrap();
    let worker = scripted(
        &[
            "slow-read",
            "--hold-read",
            hold,
            "--report-speed-khz",
            &reported,
        ],
        clock_base(),
    );
    attach(&worker);
    assert!(worker.deadlines().memory > RELEASE_AFTER * 2);
    let releaser = {
        let release = release.clone();
        std::thread::spawn(move || {
            std::thread::sleep(RELEASE_AFTER);
            std::fs::write(release, b"go").unwrap();
        })
    };
    let read = worker.request(memory_read());
    releaser.join().unwrap();
    std::fs::remove_file(&release).ok();
    assert!(matches!(read, Ok(WorkerReply::Memory { .. })), "{read:?}");
}

// Driver refuses a command whose cutoff passed behind a held read
// One handoff counted, nothing sent to the worker
#[test]
fn the_driver_refuses_a_command_whose_cutoff_passed_in_its_channel() {
    use crate::rpc::tests::{HELD_PAST_CUTOFF, QUEUED_START_WITHIN, held_read, released};
    let (worker, read, release, log) = held_read("driver-cutoff");
    let worker = Arc::new(worker);
    let queued = Arc::clone(&worker);
    let cutoff = Instant::now() + QUEUED_START_WITHIN;
    let reset = thread::spawn(move || {
        let _ = take_exchanges();
        let reset = queued.request_by(WorkerCommand::Reset, Some(cutoff));
        (reset, take_exchanges())
    });
    thread::sleep(HELD_PAST_CUTOFF);
    assert!(!reset.is_finished(), "answered before the read ended");
    let commands = released(read, &release, &log);
    let (reset, handoffs) = reset.join().unwrap();
    assert_eq!(reset, Err(WorkerError::Expired));
    assert_eq!(handoffs, 1);
    assert_eq!(commands, ["read_memory"]);
    // The worker answers the next read (the refusal wrote nothing)
    std::fs::write(&release, b"go").unwrap();
    assert!(
        matches!(
            worker.request(memory_read()),
            Ok(WorkerReply::Memory { .. })
        ),
        "a read after the refusal"
    );
    std::fs::remove_file(&release).ok();
    std::fs::remove_file(&log).ok();
}

// Slow-shutdown worker at 525 kHz, release bound scaled above base
fn slow_shutdown_at_a_reported_clock() -> (WorkerSupervisor, ProbeMarks) {
    slow_at_a_reported_clock("slow-shutdown")
}

// Worker of a slow scenario at 525 kHz (release bound 3.62 s, base 1 s)
fn slow_at_a_reported_clock(scenario: &str) -> (WorkerSupervisor, ProbeMarks) {
    let reported = CLOCK_525_KHZ.to_string();
    let (worker, marks) = marked(&[scenario, "--report-speed-khz", &reported], clock_base());
    attach(&worker);
    assert!(worker.deadlines().release_bound() > CLOCK_BASE_MEMORY);
    (worker, marks)
}

// Stop at reported clock waits scaled bound (answer 1.5 s, no 1 s kill)
#[test]
fn a_stop_at_a_reported_clock_waits_the_scaled_release_bound() {
    let (worker, marks) = slow_shutdown_at_a_reported_clock();
    assert_eq!(worker.shutdown(), Ok(()));
    assert_eq!(marks.mark(MARKED_PROBE), None);
}

// Hub stop in the exit wait, after the answer, cuts it from the stop
// Kill near 1.1 s, before the 1.5 s exit the 3.62 s scaled bound waits for
#[test]
fn a_hub_stop_during_the_exit_wait_kills_at_the_unscaled_release_bound() {
    const HUB_STOP_AFTER: Duration = Duration::from_millis(100);
    let (worker, marks) = slow_at_a_reported_clock("slow-exit");
    let stopping = worker.clone();
    let shutdown = thread::spawn(move || stopping.shutdown());
    thread::sleep(HUB_STOP_AFTER);
    worker.hub_stop();
    let _ = shutdown.join().unwrap();
    assert_eq!(
        marks.mark(MARKED_PROBE),
        Some(ProbeMark::KilledInUse(KillPath::Stop))
    );
}

// With no hub stop the exit wait keeps the scaled bound (1.5 s exit, no kill)
#[test]
fn an_exit_wait_with_no_hub_stop_keeps_the_scaled_bound() {
    let (worker, marks) = slow_at_a_reported_clock("slow-exit");
    assert_eq!(worker.shutdown(), Ok(()));
    assert_eq!(marks.mark(MARKED_PROBE), None);
}

// Hub stop during a scaled session stop kills at unscaled bound (1 s)
// Kill comes before the 1.5 s answer the scaled bound would wait for
#[test]
fn a_hub_stop_during_a_scaled_stop_kills_it_at_the_unscaled_release_bound() {
    const HUB_STOP_AFTER: Duration = Duration::from_millis(200);
    let (worker, marks) = slow_shutdown_at_a_reported_clock();
    let stopping = worker.clone();
    let shutdown = thread::spawn(move || stopping.shutdown());
    thread::sleep(HUB_STOP_AFTER);
    worker.hub_stop();
    worker.abort();
    let _ = shutdown.join().unwrap();
    assert_eq!(
        marks.mark(MARKED_PROBE),
        Some(ProbeMark::KilledInUse(KillPath::Stop))
    );
}

// Drop flag of a file the driver keeps
struct KeptFile(Arc<std::sync::atomic::AtomicBool>);

impl Drop for KeptFile {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

fn kept_file() -> (Box<dyn Send>, Arc<std::sync::atomic::AtomicBool>) {
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    (Box::new(KeptFile(Arc::clone(&dropped))), dropped)
}

fn dropped(flag: &std::sync::atomic::AtomicBool) -> bool {
    flag.load(std::sync::atomic::Ordering::Acquire)
}

// Round trip after keep requests, so the driver has read them
fn round_trip(worker: &WorkerSupervisor) {
    let read = worker.request(read_memory());
    assert!(read.is_ok(), "{read:?}");
}

// Max wait for a driver to end once its requests close (stop included)
const DRIVER_END_BOUND: Duration = SCRIPTED_START;

// Driver keeps current worker file until replaced, drops stale
// generation file at once, and drops kept file on shutdown
#[test]
fn a_kept_file_lasts_until_replaced_or_shutdown_and_a_stale_one_drops() {
    let worker = scripted(&["success"], CommandDeadlines::FROZEN);
    attach(&worker);
    let (first, first_dropped) = kept_file();
    worker.keep_file(first, worker.generation());
    let (stale, stale_dropped) = kept_file();
    worker.keep_file(stale, worker.generation() + 1);
    round_trip(&worker);
    assert!(!dropped(&first_dropped));
    assert!(dropped(&stale_dropped));
    let (second, second_dropped) = kept_file();
    worker.keep_file(second, worker.generation());
    round_trip(&worker);
    assert!(dropped(&first_dropped));
    assert!(!dropped(&second_dropped));
    worker.shutdown().unwrap();
    assert!(dropped(&second_dropped));
}

// Driver whose requests close drops kept file once worker stopped
#[test]
fn a_kept_file_drops_when_the_supervisor_goes() {
    let worker = scripted(&["success"], CommandDeadlines::FROZEN);
    attach(&worker);
    let (file, file_dropped) = kept_file();
    worker.keep_file(file, worker.generation());
    round_trip(&worker);
    assert!(!dropped(&file_dropped));
    drop(worker);
    let started = Instant::now();
    while !dropped(&file_dropped) {
        assert!(
            started.elapsed() < DRIVER_END_BOUND,
            "the kept file outlived its driver"
        );
        thread::sleep(HEARTBEAT_SETTLE);
    }
}

// Aborted command drops kept file before its caller hears
#[test]
fn an_aborted_command_drops_the_kept_file_before_its_caller_hears() {
    let deadlines = CommandDeadlines::uniform(ABORT_RELEASE_BOUND);
    let worker = Arc::new(scripted(&["slow-read"], deadlines));
    attach(&worker);
    let (file, file_dropped) = kept_file();
    worker.keep_file(file, worker.generation());
    let reader = Arc::clone(&worker);
    let read = thread::spawn(move || reader.request(read_memory()));
    thread::sleep(HEARTBEAT_SETTLE);
    worker.abort();
    assert_eq!(read.join().unwrap(), Err(WorkerError::Aborted));
    assert!(dropped(&file_dropped));
}

// Kept file whose drop takes a while (flag set at the end of drop)
struct SlowKeptFile(Arc<std::sync::atomic::AtomicBool>);

impl Drop for SlowKeptFile {
    fn drop(&mut self) {
        thread::sleep(HEARTBEAT_SETTLE);
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

// keep_file returns only once the file it made the driver drop is
// fully dropped: earlier one on replace, a stale one at once
#[test]
fn keep_file_returns_after_the_files_it_replaces_are_dropped() {
    let worker = scripted(&["success"], CommandDeadlines::FROZEN);
    attach(&worker);
    let first_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let first = Box::new(SlowKeptFile(Arc::clone(&first_dropped)));
    worker.keep_file(first, worker.generation());
    assert!(!dropped(&first_dropped));
    let (second, second_dropped) = kept_file();
    worker.keep_file(second, worker.generation());
    assert!(dropped(&first_dropped));
    assert!(!dropped(&second_dropped));
    let stale_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stale = Box::new(SlowKeptFile(Arc::clone(&stale_dropped)));
    worker.keep_file(stale, worker.generation() + 1);
    assert!(dropped(&stale_dropped));
    assert!(!dropped(&second_dropped));
    worker.shutdown().unwrap();
    assert!(dropped(&second_dropped));
    // Driver gone: file dropped in the call
    let (late, late_dropped) = kept_file();
    worker.keep_file(late, worker.generation());
    assert!(dropped(&late_dropped));
}
