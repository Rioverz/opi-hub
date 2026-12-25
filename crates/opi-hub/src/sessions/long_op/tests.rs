use opi_protocol::CommandDeadlines;

use super::*;
use crate::sessions::test_driver::TestHub;

// Flash idle of these tests (no frozen idle, a step sets it)
const IDLE: Duration = Duration::from_secs(6);
const REPORT_EVERY: Duration = Duration::from_millis(100);

#[test]
fn a_client_sees_every_stage_but_fill() {
    assert_eq!(forwarded(FlashStage::Fill), None);
    assert_eq!(
        forwarded(FlashStage::Erase),
        Some(FlashProgressStage::Erase)
    );
    assert_eq!(
        forwarded(FlashStage::Program),
        Some(FlashProgressStage::Program)
    );
    assert_eq!(
        forwarded(FlashStage::Verify),
        Some(FlashProgressStage::Verify)
    );
}

fn test_hub() -> TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory> {
    let probe = ProbeRecord {
        selector: "a".into(),
        serial: Some("A".into()),
        firmware: None,
        capabilities: vec!["cmsis-dap".into()],
        connection_state: ConnectionState::Available,
    };
    TestHub::new(
        ScriptedDiscoverySource::probes(vec![probe]),
        ScriptedWorkerFactory::default(),
    )
}

fn progress_events(hub: &SessionHub<ScriptedWorker>) -> usize {
    hub.events
        .iter()
        .filter(|event| matches!(event.kind, SessionEventKind::FlashProgress { .. }))
        .count()
}

#[test]
fn only_a_report_of_the_operation_in_flight_at_its_generation_is_recorded() {
    let mut hub = test_hub();
    let owner = ConnectionCredential::issue();
    // Kept unread so every later event stays stored
    let _recording = hub.subscribe(&ConnectionCredential::issue());
    let session = super::test_driver::attach(&mut hub, "a", &owner).unwrap();
    let pending = hub
        .begin_command(session, &owner, Method::DebugRun, &WorkerCommand::Run)
        .unwrap();
    let report = Report {
        stage: FlashProgressStage::Program,
        bytes_done: 1,
        total_bytes: 2,
    };
    let (generation, operation_id) = (pending.generation, pending.operation_id);
    assert!(!hub.record_progress(session, generation - 1, operation_id, &report));
    assert!(!hub.record_progress(session, generation, operation_id + 1, &report));
    assert_eq!(progress_events(&hub), 0);
    assert!(hub.record_progress(session, generation, operation_id, &report));
    assert_eq!(progress_events(&hub), 1);
    hub.complete_command(session, pending, CommandOutcome::Succeeded(None))
        .unwrap();
    assert!(!hub.record_progress(session, generation, operation_id, &report));
    assert_eq!(progress_events(&hub), 1);
}

#[test]
fn a_timeout_reaches_the_waiting_thread_after_its_reports() {
    let (deliveries, received) = mpsc::channel();
    let mut watch = CommandWatch::new(
        IDLE,
        CommandDeadlines::FROZEN.core,
        Arc::default(),
        deliveries,
    );
    watch.start(Instant::now());
    for bytes_done in [1, 2] {
        let reply = WorkerReply::FlashProgress {
            stage: FlashStage::Program,
            bytes_done,
            total_bytes: 2,
        };
        watch.report(&reply, Instant::now());
    }
    Box::new(watch).finish(Err(WorkerError::Timeout));
    let read: Vec<Delivery> = received.try_iter().collect();
    assert_eq!(read.len(), 3);
    for (delivery, bytes_done) in read.iter().zip([1, 2]) {
        assert!(matches!(delivery, Delivery::Report(report) if report.bytes_done == bytes_done));
    }
    assert!(matches!(read[2], Delivery::Done(Err(WorkerError::Timeout))));
}

// A long preverify compare moves the idle deadline with each new count
// Repeated count does not, and clients get the stage
#[test]
fn compare_progress_moves_the_idle_deadline_and_is_forwarded() {
    let (deliveries, received) = mpsc::channel();
    let mut watch = CommandWatch::new(
        IDLE,
        CommandDeadlines::FROZEN.core,
        Arc::default(),
        deliveries,
    );
    let start = Instant::now();
    watch.start(start);
    let compared = |bytes_done| WorkerReply::FlashProgress {
        stage: FlashStage::Compare,
        bytes_done,
        total_bytes: 8,
    };
    for step in 1..=4_u32 {
        let at = start + REPORT_EVERY * step;
        watch.report(&compared(u64::from(step)), at);
        assert_eq!(watch.next(), at + IDLE, "report {step}");
    }
    let last = start + REPORT_EVERY * 4;
    watch.report(&compared(4), last + REPORT_EVERY);
    assert_eq!(watch.next(), last + IDLE);
    drop(watch);
    let stages: Vec<FlashProgressStage> = received
        .try_iter()
        .filter_map(|delivery| match delivery {
            Delivery::Report(report) => Some(report.stage),
            _ => None,
        })
        .collect();
    assert!(!stages.is_empty());
    assert!(
        stages
            .iter()
            .all(|stage| *stage == FlashProgressStage::Compare),
        "{stages:?}"
    );
}

// Flash sends one cancel line however often asked (none unless asked)
#[test]
fn a_flash_sends_its_cancel_line_once() {
    let at = Instant::now();
    let mut cancel = CancelClock::new(CommandDeadlines::FROZEN.core);
    assert!(cancel.request(at));
    assert!(!cancel.request(at));
    cancel.acked();
    assert!(!cancel.request(at + REPORT_EVERY));
    let asked = Arc::new(AtomicBool::new(false));
    let (deliveries, _received) = mpsc::channel();
    let mut watch = CommandWatch::new(
        IDLE,
        CommandDeadlines::FROZEN.core,
        Arc::clone(&asked),
        deliveries,
    );
    watch.start(at);
    assert!(!watch.cancel(at), "a cancel no disconnect asked for");
    asked.store(true, Ordering::Release);
    assert!(watch.cancel(at + REPORT_EVERY));
    assert!(!watch.cancel(at + REPORT_EVERY * 2));
}

// Cancel ack due within core class of send, before idle deadline
// Progress keeps ack deadline, idle deadline back once ack answered
#[test]
fn an_unanswered_cancel_line_is_due_within_the_core_class() {
    let deadlines = CommandDeadlines::FROZEN;
    assert!(deadlines.core < IDLE);
    let (deliveries, _received) = mpsc::channel();
    let mut watch = CommandWatch::new(
        IDLE,
        deadlines.core,
        Arc::new(AtomicBool::new(true)),
        deliveries,
    );
    let sent = Instant::now();
    watch.start(sent);
    assert_eq!(watch.next(), sent + IDLE);
    let cancelled = sent + REPORT_EVERY;
    assert!(watch.cancel(cancelled));
    assert_eq!(watch.next(), cancelled + deadlines.core);
    let reported = cancelled + REPORT_EVERY;
    let progress = WorkerReply::FlashProgress {
        stage: FlashStage::Program,
        bytes_done: 1,
        total_bytes: 2,
    };
    watch.report(&progress, reported);
    assert_eq!(watch.next(), cancelled + deadlines.core);
    watch.acked();
    assert_eq!(watch.next(), reported + IDLE);
}

// A stop waits with the largest core asked, in either walk order
#[test]
fn the_stop_pick_is_the_largest_core_in_either_order() {
    use opi_protocol::ProbeProtocol;
    let jlink = CommandDeadlines::for_driver(Some(ProbeProtocol::Jlink));
    let cmsis_dap = CommandDeadlines::for_driver(Some(ProbeProtocol::CmsisDap));
    assert!(jlink.core < cmsis_dap.core);
    assert_eq!(stop_deadlines([jlink, cmsis_dap]), Some(cmsis_dap));
    assert_eq!(stop_deadlines([cmsis_dap, jlink]), Some(cmsis_dap));
    assert_eq!(stop_deadlines([]), None);
}
